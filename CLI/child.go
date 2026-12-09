//go:build darwin

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"
)

// fileInject 经匿名管道把一个值交给子进程：环境变量得到 /dev/fd/N，值从不落盘。
type fileInject struct {
	Env   string
	Value string
}

type childOptions struct {
	Path   string
	Argv   []string
	Env    []string
	Dir    string
	Files  []fileInject
	Redact map[string]string // 非 nil 时脱敏输出
	Stdin  io.Reader         // nil 表示 /dev/null
	Stdout io.Writer
	Stderr io.Writer
	// Timeout 大于 0 时到期强制结束子进程。
	Timeout time.Duration
}

// runChild 启动子进程并等待结束，返回被脱敏的次数；非零退出码以 exitError 返回。
func runChild(o childOptions) (int, error) {
	cmd := exec.Command(o.Path, o.Argv[1:]...)
	cmd.Args[0] = o.Argv[0]
	cmd.Dir = o.Dir
	cmd.Env = append([]string(nil), o.Env...)
	cmd.Stdin = o.Stdin
	// 有超时（非交互）时使用独立进程组，可整组终止；交互运行保持前台进程组以便读取终端。
	group := o.Timeout > 0
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: group}
	cmd.WaitDelay = 2 * time.Second
	kill := func(sig syscall.Signal) {
		if group {
			_ = syscall.Kill(-cmd.Process.Pid, sig)
		} else {
			_ = cmd.Process.Signal(sig)
		}
	}
	var readers, writers []*os.File
	closeAll := func(files []*os.File) {
		for _, f := range files {
			f.Close()
		}
	}
	defer closeAll(writers)
	for i, f := range o.Files {
		r, w, err := os.Pipe()
		if err != nil {
			closeAll(readers)
			return 0, err
		}
		readers, writers = append(readers, r), append(writers, w)
		cmd.ExtraFiles = append(cmd.ExtraFiles, r)
		cmd.Env = append(cmd.Env, f.Env+"=/dev/fd/"+strconv.Itoa(3+i))
	}
	var stdout, stderr *redactor
	if o.Redact != nil {
		stdout, stderr = newRedactor(o.Stdout, o.Redact), newRedactor(o.Stderr, o.Redact)
		cmd.Stdout, cmd.Stderr = stdout, stderr
	} else {
		cmd.Stdout, cmd.Stderr = o.Stdout, o.Stderr
	}
	err := cmd.Start()
	closeAll(readers)
	if err != nil {
		return 0, err
	}
	for i, f := range o.Files {
		// 管道容量有限：写入在子进程读取前阻塞，子进程退出后得到 EPIPE。
		go func(w *os.File, value string) { _, _ = w.WriteString(value); w.Close() }(writers[i], f.Value)
	}
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		for sig := range signals {
			if s, ok := sig.(syscall.Signal); ok {
				kill(s)
			}
		}
	}()
	var timedOut atomic.Bool
	if o.Timeout > 0 {
		timer := time.AfterFunc(o.Timeout, func() { timedOut.Store(true); kill(syscall.SIGKILL) })
		defer timer.Stop()
	}
	waitErr := cmd.Wait()
	signal.Stop(signals)
	close(signals)
	count := 0
	var flushErr error
	if stdout != nil {
		flushErr = errors.Join(stdout.Flush(), stderr.Flush())
		count = stdout.count + stderr.count
	}
	if waitErr != nil {
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				if timedOut.Load() {
					return count, errors.New("子进程运行超时")
				}
				return count, exitError(128 + int(status.Signal()))
			}
			return count, exitError(exit.ExitCode())
		}
		return count, waitErr
	}
	return count, flushErr
}

// capBuffer 只保留前 limit 字节，其余丢弃并标记截断。
type capBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	n := len(p)
	room := c.limit - c.buf.Len()
	if room < n {
		c.truncated = true
		p = p[:max(room, 0)]
	}
	c.buf.Write(p)
	return n, nil
}
