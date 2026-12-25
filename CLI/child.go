//go:build darwin

package main

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// fileInject delivers a value to the child via an anonymous pipe: the env var gets /dev/fd/N and the value never hits disk.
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
	Redact map[string]string // redacts output when non-nil
	Stdin  io.Reader         // nil means /dev/null
	Stdout io.Writer
	Stderr io.Writer
	// Timeout forcefully stops the child when greater than 0.
	Timeout time.Duration
	Revoked <-chan struct{}
}

// runChild launches the child and waits for exit, returning redaction count; non-zero exit codes return exitError.
func runChild(o childOptions) (int, error) {
	cmd := exec.Command(o.Path, o.Argv[1:]...)
	cmd.Args[0] = o.Argv[0]
	cmd.Dir = o.Dir
	// A nil exec.Cmd.Env would silently inherit the parent environment.
	cmd.Env = append([]string{}, o.Env...)
	cmd.Stdin = o.Stdin
	// Use a dedicated process group when a timeout is set; interactive runs stay in the foreground group for terminal I/O.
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
	defer func() { closeAll(writers) }()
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
		rules := compileRedactions(o.Redact)
		stdout, stderr = rules.writer(o.Stdout), rules.writer(o.Stderr)
		cmd.Stdout, cmd.Stderr = stdout, stderr
	} else {
		cmd.Stdout, cmd.Stderr = o.Stdout, o.Stderr
	}
	select {
	case <-o.Revoked:
		closeAll(readers)
		return 0, errors.New("authorization revoked")
	default:
	}
	err := cmd.Start()
	closeAll(readers)
	if err != nil {
		return 0, err
	}
	for i, f := range o.Files {
		// Pipe capacity is bounded: writes block until read and fail with EPIPE after exit.
		go func(w *os.File, value string) { _, _ = w.WriteString(value); w.Close() }(writers[i], f.Value)
	}
	waitErr := waitChild(cmd, o.Timeout, o.Revoked, kill)
	if group {
		if err := finishChildGroup(cmd.Process.Pid); err != nil {
			waitErr = err
		}
	}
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
				return count, exitError(128 + int(status.Signal()))
			}
			return count, exitError(exit.ExitCode())
		}
		return count, waitErr
	}
	return count, flushErr
}

// Wait reaps only the command leader. A background helper may still exist,
// including a child forked during cancellation. Stop at the first ESRCH.
func finishChildGroup(pgid int) error {
	if pgid <= 1 || pgid == syscall.Getpgrp() {
		return errors.New("invalid child process group")
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		err := syscall.Kill(-pgid, syscall.SIGKILL)
		if err == syscall.ESRCH {
			return nil
		}
		if err != nil && err != syscall.EINTR {
			return err
		}
		if time.Now().After(deadline) {
			return errors.New("child process group did not exit in time")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// One owner handles signals, deadlines and revocation until the child is reaped.
// A forced stop is not a command result that the MCP client can consume.
func waitChild(cmd *exec.Cmd, timeout time.Duration, revoked <-chan struct{}, kill func(syscall.Signal)) error {
	// Only interactive CLI commands forward terminal signals. MCP owns its
	// signals and closes the revocation channel on shutdown.
	var signals chan os.Signal
	if revoked == nil {
		signals = make(chan os.Signal, 4)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		defer signal.Stop(signals)
	}
	var deadline <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		deadline = timer.C
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	for {
		select {
		case sig := <-signals:
			if s, ok := sig.(syscall.Signal); ok {
				kill(s)
			}
		case <-revoked:
			kill(syscall.SIGKILL)
			<-done
			return errors.New("authorization revoked")
		case <-deadline:
			kill(syscall.SIGKILL)
			<-done
			return errors.New("child process timed out")
		case err := <-done:
			select {
			case <-revoked:
				return errors.New("authorization revoked")
			default:
				return err
			}
		}
	}
}
