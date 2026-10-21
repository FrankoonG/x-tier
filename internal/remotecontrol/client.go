package remotecontrol

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

type Options struct {
	Timeout   time.Duration
	CheckFile func(string, int64) error
}
type commandRunner func(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error
type Client struct {
	profile    Profile
	options    Options
	run        commandRunner
	executable func() (string, error)
	mu         sync.Mutex
	closed     bool
	cancel     context.CancelFunc
	done       chan struct{}
}

func NewClient(profile Profile, options Options) (*Client, error) {
	if ValidateProfile(profile) != nil || options.CheckFile == nil {
		return nil, ErrProfile
	}
	if options.Timeout == 0 {
		options.Timeout = DefaultTimeout
	}
	if options.Timeout < time.Second || options.Timeout > time.Minute {
		return nil, ErrProfile
	}
	profile.Allow = normalizedScopes(profile.Allow)
	return &Client{profile: profile, options: options, run: runSSH, executable: systemSSH}, nil
}
func systemSSH() (string, error) {
	name := "/usr/bin/ssh"
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if !filepath.IsAbs(root) {
			return "", ErrTransport
		}
		name = filepath.Join(root, "System32", "OpenSSH", "ssh.exe")
	}
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() {
		return "", ErrTransport
	}
	return name, nil
}
func runSSH(ctx context.Context, binary string, args []string, in io.Reader, out, stderr io.Writer) error {
	command := exec.CommandContext(ctx, binary, args...)
	command.Stdin = in
	command.Stdout = out
	command.Stderr = stderr
	command.WaitDelay = 2 * time.Second
	return command.Run()
}
func sshConfigPath(path string) string { return "\"" + strings.ReplaceAll(path, "\\", "\\\\") + "\"" }
func sshArguments(profile Profile) ([]string, error) {
	command, err := remoteCommand(profile)
	if err != nil {
		return nil, err
	}
	args := []string{"-F", "none", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + sshConfigPath(profile.KnownHostsFile), "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no", "-o", "IdentityAgent=none", "-o", "AddKeysToAgent=no", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "PreferredAuthentications=publickey", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ProxyCommand=none", "-o", "ProxyJump=none", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "PermitLocalCommand=no", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2", "-o", "LogLevel=ERROR", "-p", strconv.Itoa(int(profile.Port)), "-l", profile.User, "-i", profile.IdentityFile, "--", profile.Host, command}
	return args, nil
}

type deliveryReader struct {
	reader    *bytes.Reader
	delivered atomic.Bool
}

func (r *deliveryReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.delivered.Store(true)
	}
	return n, err
}

// Execute starts one SSH process and always joins it. There is no automatic
// retry: a failed exchange after stdin consumption conservatively preserves a
// mutation's uncertain outcome and its original caller-selected request ID.
func (c *Client) Execute(parent context.Context, request controlapi.Request) (controlapi.Response, error) {
	if c == nil || parent == nil {
		return controlapi.Response{}, ErrProfile
	}
	operation, err := ValidateCommand(request, c.profile.Allow)
	if err != nil {
		return controlapi.Response{}, err
	}
	frame, err := encodeFrame(request, MaxRequestBytes)
	if err != nil {
		return controlapi.Response{}, err
	}
	defer clear(frame)
	ctx, cancel := context.WithTimeout(parent, c.options.Timeout)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		cancel()
		return controlapi.Response{}, ErrClosed
	}
	if c.done != nil {
		c.mu.Unlock()
		cancel()
		return controlapi.Response{}, ErrBusy
	}
	done := make(chan struct{})
	c.done, c.cancel = done, cancel
	c.mu.Unlock()
	defer func() { cancel(); c.mu.Lock(); c.done, c.cancel = nil, nil; close(done); c.mu.Unlock() }()
	for _, file := range []string{c.profile.IdentityFile, c.profile.KnownHostsFile} {
		if c.options.CheckFile(file, 1<<20) != nil {
			return controlapi.Response{}, ErrProfile
		}
	}
	if ctx.Err() != nil {
		return controlapi.Response{}, ctx.Err()
	}
	binary, err := c.executable()
	if err != nil {
		return controlapi.Response{}, err
	}
	args, err := sshArguments(c.profile)
	if err != nil {
		return controlapi.Response{}, err
	}
	input := &deliveryReader{reader: bytes.NewReader(frame)}
	output := &boundedWriter{limit: MaxResponseBytes + 1, cancel: cancel}
	stderr := &boundedWriter{limit: 16 << 10, cancel: cancel, discard: true}
	err = c.run(ctx, binary, args, input, output, stderr)
	uncertain := func(err error) (controlapi.Response, error) {
		if operation.Mutation && !request.DryRun && input.delivered.Load() {
			return controlapi.Response{ExitCode: controlapi.IndeterminateExitCode, Outcome: controlapi.MutationOutcomeIndeterminate}, errors.Join(ErrIndeterminate, err)
		}
		return controlapi.Response{}, err
	}
	if err != nil || ctx.Err() != nil || output.overflow || stderr.overflow {
		return uncertain(ErrTransport)
	}
	var response controlapi.Response
	if err = readFrame(bytes.NewReader(output.buffer.Bytes()), MaxResponseBytes, &response); err != nil {
		return uncertain(err)
	}
	if err = ValidateResponse(response, operation, request.DryRun); err != nil {
		return uncertain(err)
	}
	return response, nil
}
func (c *Client) Close(ctx context.Context) error {
	if c == nil {
		return nil
	}
	if ctx == nil {
		return ErrProfile
	}
	c.mu.Lock()
	c.closed = true
	cancel, done := c.cancel, c.done
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done == nil {
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}
