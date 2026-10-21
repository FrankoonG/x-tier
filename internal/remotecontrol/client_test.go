package remotecontrol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func testProfile(t *testing.T) Profile {
	t.Helper()
	root := t.TempDir()
	return Profile{Version: 1, Name: "managed", Host: "127.0.0.1", Port: 22, User: "operator", IdentityFile: filepath.Join(root, "identity"), KnownHostsFile: filepath.Join(root, "known_hosts"), RemoteConfigPath: "/var/lib/x-tier/config.json", RemoteBinary: "/usr/local/bin/xtierctl", Allow: []string{"node.read", "node.write"}}
}
func testClient(t *testing.T, runner commandRunner) *Client {
	t.Helper()
	client, err := NewClient(testProfile(t), Options{CheckFile: func(string, int64) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	client.run = runner
	client.executable = func() (string, error) { return "/synthetic/ssh", nil }
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := client.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return client
}
func readRequest() controlapi.Request {
	return controlapi.Request{Args: []string{"local", "status"}, JSON: true, Revision: -1, RequestID: strings.Repeat("a", 32)}
}
func writeRequest() controlapi.Request {
	return controlapi.Request{Args: []string{"local", "identity", "rename", "changed"}, JSON: true, Revision: 8, RequestID: strings.Repeat("b", 32)}
}

func TestSSHUsesFixedArgumentsAndExactRequestIDCAS(t *testing.T) {
	request := writeRequest()
	client := testClient(t, func(ctx context.Context, binary string, args []string, in io.Reader, out, stderr io.Writer) error {
		if binary != "/synthetic/ssh" {
			t.Fatal("test attempted actual executable")
		}
		joined := strings.Join(args, "\n")
		for _, required := range []string{"BatchMode=yes", "IdentitiesOnly=yes", "StrictHostKeyChecking=yes", "GlobalKnownHostsFile=none", "UpdateHostKeys=no", "IdentityAgent=none", "ForwardAgent=no", "ClearAllForwardings=yes", "ProxyCommand=none", "ProxyJump=none", "PermitLocalCommand=no"} {
			if !strings.Contains(joined, required) {
				t.Fatal("missing SSH restriction", required)
			}
		}
		for _, forbidden := range []string{"accept-new", "StrictHostKeyChecking=no", "changed"} {
			if strings.Contains(joined, forbidden) {
				t.Fatal("operation or unsafe override leaked into SSH argv")
			}
		}
		var decoded controlapi.Request
		if err := readFrame(in, MaxRequestBytes, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.RequestID != request.RequestID || decoded.Revision != request.Revision || strings.Join(decoded.Args, " ") != strings.Join(request.Args, " ") {
			t.Fatal("request changed")
		}
		frame, _ := encodeFrame(controlapi.Response{Applied: true, Outcome: controlapi.MutationOutcomeApplied, Stdout: "applied\n"}, MaxResponseBytes)
		_, err := out.Write(frame)
		return err
	})
	response, err := client.Execute(context.Background(), request)
	if err != nil || !response.Applied {
		t.Fatal(response, err)
	}
}

func TestPostSubmissionFailureIsUnknownWithoutRetryOrStderrLeak(t *testing.T) {
	for _, mode := range []string{"exit", "banner", "oversize", "partial-response"} {
		t.Run(mode, func(t *testing.T) {
			calls := 0
			client := testClient(t, func(_ context.Context, _ string, _ []string, in io.Reader, out, stderr io.Writer) error {
				calls++
				_, _ = io.Copy(io.Discard, in)
				_, _ = io.WriteString(stderr, "secret-key-path-and-sensitive-server-output")
				switch mode {
				case "exit":
					return errors.New("sensitive process error")
				case "banner":
					_, _ = io.WriteString(out, "SSH banner\n")
				case "oversize":
					_, _ = out.Write(bytes.Repeat([]byte{'x'}, MaxResponseBytes+2))
				case "partial-response":
					_, _ = io.WriteString(out, `{"exit_code":0`)
				}
				return nil
			})
			response, err := client.Execute(context.Background(), writeRequest())
			if !errors.Is(err, ErrIndeterminate) || response.Outcome != controlapi.MutationOutcomeIndeterminate || response.ExitCode != controlapi.IndeterminateExitCode || calls != 1 {
				t.Fatal("uncertain mutation replayed or misreported", response, err)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("SSH diagnostics leaked")
			}
		})
	}
}
func TestFailureBeforeStdinDoesNotClaimRemoteMutation(t *testing.T) {
	client := testClient(t, func(context.Context, string, []string, io.Reader, io.Writer, io.Writer) error {
		return errors.New("start refused")
	})
	_, err := client.Execute(context.Background(), writeRequest())
	if err == nil || errors.Is(err, ErrIndeterminate) {
		t.Fatal("undelivered request marked unknown", err)
	}
}
func TestCloseCancelsAndJoinsTheOnlyProcess(t *testing.T) {
	started := make(chan struct{})
	finished := make(chan struct{})
	client := testClient(t, func(ctx context.Context, _ string, _ []string, in io.Reader, _ io.Writer, _ io.Writer) error {
		_, _ = io.Copy(io.Discard, in)
		close(started)
		<-ctx.Done()
		close(finished)
		return ctx.Err()
	})
	done := make(chan error, 1)
	go func() { _, err := client.Execute(context.Background(), writeRequest()); done <- err }()
	<-started
	if _, err := client.Execute(context.Background(), readRequest()); !errors.Is(err, ErrBusy) {
		t.Fatal("concurrent process admitted", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.Close(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	default:
		t.Fatal("Close returned before child joined")
	}
	if err := <-done; !errors.Is(err, ErrIndeterminate) {
		t.Fatal(err)
	}
	if _, err := client.Execute(context.Background(), readRequest()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
func TestRemoteCommandPOSIXQuotingAndProfileOutput(t *testing.T) {
	profile := testProfile(t)
	profile.RemoteConfigPath = "/var/lib/config'$(touch nope);.json"
	command, err := remoteCommand(profile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(command, `'"'"'`) {
		t.Fatal("single quote was not POSIX escaped")
	}
	if !strings.Contains(command, "'control' 'stdio'") || !strings.Contains(command, "'--scope' 'node.read,node.write'") {
		t.Fatal("fixed command/scope lost")
	}
	raw, _ := json.Marshal(profile.Public())
	if bytes.Contains(raw, []byte(profile.IdentityFile)) || bytes.Contains(raw, []byte(profile.KnownHostsFile)) || bytes.Contains(raw, []byte(profile.RemoteConfigPath)) {
		t.Fatal("public profile exposed machine-local paths")
	}
	for _, host := range []string{"-oProxyCommand=bad", "user@host", "host;touch", "host\nother"} {
		bad := profile
		bad.Host = host
		if ValidateProfile(bad) == nil {
			t.Fatal("unsafe host token accepted")
		}
	}
}

type closeBuffer struct {
	bytes.Buffer
	mu     sync.Mutex
	closed bool
}

func (b *closeBuffer) Close() error { b.mu.Lock(); b.closed = true; b.mu.Unlock(); return nil }
func TestStdioSingleRequestScopesBoundedResponseAndNoBanners(t *testing.T) {
	request := readRequest()
	request.OperatorScopes = []string{"node.read"}
	wire, _ := encodeFrame(request, MaxRequestBytes)
	output := new(closeBuffer)
	calls := 0
	err := ServeStdio(context.Background(), io.NopCloser(bytes.NewReader(wire)), output, []string{"node.read", "node.write"}, func(_ context.Context, got controlapi.Request) (controlapi.Response, error) {
		calls++
		if got.RequestID != request.RequestID || len(got.OperatorScopes) != 1 || got.OperatorScopes[0] != "node.read" {
			t.Fatal("stdio widened operation scope")
		}
		return controlapi.Response{Stdout: "ok\n"}, nil
	})
	if err != nil || calls != 1 {
		t.Fatal(err)
	}
	var response controlapi.Response
	if err := readFrame(bytes.NewReader(output.Bytes()), MaxResponseBytes, &response); err != nil || response.Stdout != "ok\n" {
		t.Fatal(response, err)
	}
	for _, bad := range [][]byte{append(append([]byte(nil), wire...), wire...), append([]byte("banner\n"), wire...), []byte(`{"args":[],"args":[]}` + "\n"), wire[:len(wire)-1]} {
		calls := 0
		err := ServeStdio(context.Background(), io.NopCloser(bytes.NewReader(bad)), new(closeBuffer), []string{"node.read"}, func(context.Context, controlapi.Request) (controlapi.Response, error) {
			calls++
			return controlapi.Response{}, nil
		})
		if err == nil || calls != 0 {
			t.Fatal("multiple/noncanonical command reached executor")
		}
	}
}
func TestOperationScopesCannotAuthorizeShellSecretsOrWidenServer(t *testing.T) {
	for _, args := range [][]string{{"sh", "-c", "echo unsafe"}, {"--config", "/private", "local", "status"}, {"remote", "exec", "other", "--", "local", "status"}, {"web", "credential", "show"}, {"local", "backup", "create"}, {"local", "peer", "egress", "set", "peer"}} {
		req := readRequest()
		req.Args = args
		if _, err := ValidateCommand(req, []string{"node.read", "node.write", "book.write", "user.write"}); err == nil {
			t.Fatal("forbidden operation accepted", args)
		}
	}
	request := readRequest()
	request.OperatorScopes = []string{"node.write"}
	if _, err := ValidateCommand(request, []string{"node.read"}); err == nil {
		t.Fatal("client widened fixed scope")
	}
	request = writeRequest()
	request.Revision = -1
	if _, err := ValidateCommand(request, []string{"node.write"}); err == nil {
		t.Fatal("mutation bypassed CAS")
	}
}
