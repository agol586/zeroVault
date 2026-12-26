//go:build darwin

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
)

type mcpFrame struct {
	line []byte
	err  error
}

// Keep the reader responsive to cancellation while one tool owns the broker.
func readMCP(ctx context.Context, in io.Reader, frames chan<- mcpFrame) {
	reader := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := readLineLimited(reader, maxMCPFrameBytes)
		select {
		case frames <- mcpFrame{line, err}:
		case <-ctx.Done():
			return
		}
		if err != nil {
			return
		}
	}
}

const maxWaitingTools = 8
const maxPendingReplies = 8

type waitingTool struct {
	rpcRequest
	behindTool bool
}

type toolCall struct {
	id     string
	ctx    context.Context
	cancel context.CancelFunc
}

func startTool(parent context.Context, b mcpBroker, req rpcRequest, results chan<- *rpcResponse, queued, clean bool) *toolCall {
	ctx, cancel := context.WithCancel(parent)
	server := mcpServer{b: b, ctx: ctx, queued: queued, clean: clean}
	go func() { results <- server.handle(req) }()
	return &toolCall{id: req.key, ctx: ctx, cancel: cancel}
}

func cancellationID(req rpcRequest) string {
	var params struct {
		RequestID json.RawMessage `json:"requestId"`
		Reason    string          `json:"reason"`
		Meta      json.RawMessage `json:"_meta"`
	}
	if req.Method != "notifications/cancelled" || decodeWire(req.Params, &params) != nil {
		return ""
	}
	return rpcID(params.RequestID)
}

func queuedIndex(queue []waitingTool, id string) int {
	return slices.IndexFunc(queue, func(r waitingTool) bool { return r.key == id })
}

func runMCP(in io.Reader, out io.Writer, b mcpBroker, clean bool) error {
	path, _ := os.Executable()
	return serveMCP(in, out, b, clean, path)
}

func serveMCP(in io.Reader, out io.Writer, b mcpBroker, clean bool, path string) error {
	// Remember the launch path before an installer moves the old bundle.
	original, _ := os.Stat(path)
	var retiring bool
	// Termination belongs to the bridge for its entire lifetime, including
	// while git or ssh owns the active tool. Cancelling closes its scope.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	frames := make(chan mcpFrame)
	go readMCP(ctx, in, frames)
	encoder := json.NewEncoder(out)
	results := make(chan *rpcResponse, 1)
	var queue []waitingTool
	var pending []*rpcResponse
	var written chan error
	var active *toolCall
	var batchStarted bool
	defer func() {
		// Continue catching termination signals until the active tool has
		// closed the scope and reaped its child, including on input EOF.
		if active != nil {
			active.cancel()
			<-results
		}
	}()
	for {
		if ctx.Err() != nil {
			return nil
		}
		if active == nil && len(queue) == 0 {
			batchStarted = false
		}
		// Keep a single writer. While stdout is blocked, process cancellation
		// and EOF, but don't dispatch more work or collect another tool result.
		var completed <-chan *rpcResponse
		if len(pending) == 0 {
			completed = results
			if active == nil && len(queue) > 0 {
				next := queue[0]
				queue = slices.Delete(queue, 0, 1)
				// Only retire between calls. Let the client launch the replacement
				// with a fresh handshake. Never exec a changed path or replay a call.
				if original != nil {
					current, err := os.Stat(path)
					if os.IsNotExist(err) || (err == nil && !os.SameFile(original, current)) {
						retiring = true
						pending = append(pending, &rpcResponse{JSONRPC: "2.0", ID: next.ID,
							Result: textResult("ZeroVault's zv executable was replaced or removed. This request did not start. Reload the ZeroVault MCP server in your client, or restart the client.", true)})
						continue
					}
				}
				active = startTool(ctx, b, next.rpcRequest, results, next.behindTool, clean)
			}
		} else if written == nil {
			written = make(chan error, 1)
			go func(reply *rpcResponse, done chan<- error) {
				done <- encoder.Encode(reply)
			}(pending[0], written)
		}
		var response *rpcResponse
		select {
		case <-ctx.Done():
			return nil
		case err := <-written:
			if err != nil {
				return err
			}
			if retiring {
				return nil
			}
			pending = slices.Delete(pending, 0, 1)
			written = nil
			continue
		case response = <-completed:
			cancelled := active.ctx.Err() != nil
			if result, ok := response.Result.(toolResult); !cancelled && ok && result.current != nil && !result.current() {
				response.Result = textResult(refused, true)
			}
			active.cancel()
			active = nil
			if cancelled {
				continue
			}
		case frame := <-frames:
			if frame.err != nil {
				if errors.Is(frame.err, io.EOF) {
					return nil
				}
				return frame.err
			}
			if len(bytes.TrimSpace(frame.line)) == 0 {
				continue
			}
			var req rpcRequest
			if response = decodeRPC(frame.line, &req); response != nil {
				break
			}
			if len(req.ID) == 0 {
				if id := cancellationID(req); id != "" {
					if active != nil && id == active.id && active.ctx.Err() == nil {
						active.cancel()
						// Start a new batch at the cancellation notification, not
						// when socket cleanup completes. Keep older calls queued.
						batchStarted = slices.ContainsFunc(queue, func(r waitingTool) bool { return !r.behindTool })
					}
					if i := queuedIndex(queue, id); i >= 0 {
						if !queue[i].behindTool {
							batchStarted = false
						}
						queue = slices.Delete(queue, i, i+1)
					}
				}
				continue
			}
			id := req.key
			switch {
			case active != nil && active.id == id || queuedIndex(queue, id) >= 0 ||
				slices.ContainsFunc(pending, func(r *rpcResponse) bool { return rpcID(r.ID) == id }):
				response = &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32600, "duplicate request id"}}
			case req.Method != "tools/call":
				response = (&mcpServer{b: b}).handle(req)
			case len(queue) >= maxWaitingTools:
				response = &rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{-32000, "request queue full"}}
			default:
				queue = append(queue, waitingTool{req, batchStarted})
				batchStarted = true
				continue
			}
		}
		if len(pending) >= maxPendingReplies {
			return errors.New("MCP client stopped reading responses")
		}
		pending = append(pending, response)
	}
}
