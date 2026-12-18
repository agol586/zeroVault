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
	Revoked <-chan struct{}
}

// runChild 启动子进程并等待结束，返回被脱敏的次数；非零退出码以 exitError 返回。
func runChild(o childOptions) (int, error) {
	cmd := exec.Command(o.Path, o.Argv[1:]...)
	cmd.Args[0] = o.Argv[0]
	cmd.Dir = o.Dir
	// A nil exec.Cmd.Env would silently inherit the parent environment.
	cmd.Env = append([]string{}, o.Env...)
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
		return 0, errors.New("授权已撤销")
	default:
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
		return errors.New("子进程组无效")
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
			return errors.New("子进程组未能及时退出")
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
			return errors.New("授权已撤销")
		case <-deadline:
			kill(syscall.SIGKILL)
			<-done
			return errors.New("子进程运行超时")
		case err := <-done:
			select {
			case <-revoked:
				return errors.New("授权已撤销")
			default:
				return err
			}
		}
	}
}
