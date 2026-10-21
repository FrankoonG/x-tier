package controlserver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func bootstrapExchangeRequest() controlapi.Request {
	return controlapi.Request{Args: []string{"local", "book", "bootstrap", "exchange", strings.Repeat("a", 32), "--proof-file", "proof", "--invite-file", "invite", "--target", "127.0.0.1:24444", "--helper-inbound", "bootstrap-main"}, RequestID: strings.Repeat("b", 32), JSON: true, Revision: -1}
}
func bootstrapControlServer(t *testing.T) (*Server, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	return startTestServer(t, path), controlapi.TokenPath(path)
}
func bootstrapRPC(t *testing.T, s *Server, token string, req controlapi.Request) controlapi.Response {
	t.Helper()
	status, body := postCommandResponse(t, s.Addr(), token, req)
	if status != http.StatusOK {
		t.Fatalf("signed command rejected: %d %s", status, body)
	}
	var response controlapi.Response
	if err := json.Unmarshal(body, &response); err != nil {
		t.Fatal(err)
	}
	return response
}

type exchangeRPCResult struct {
	response controlapi.Response
	err      error
}

func asyncBootstrapRPC(s *Server, token string, req controlapi.Request) <-chan exchangeRPCResult {
	done := make(chan exchangeRPCResult, 1)
	go func() {
		response, err := controlapi.Execute(s.Addr(), token, req)
		done <- exchangeRPCResult{response, err}
	}()
	return done
}
func awaitBootstrapRPC(t *testing.T, done <-chan exchangeRPCResult) controlapi.Response {
	t.Helper()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatal(result.err)
		}
		return result.response
	case <-time.After(3 * time.Second):
		t.Fatal("RPC did not return")
		return controlapi.Response{}
	}
}

func TestBootstrapExchangeSignedRPCIdempotencyWithoutMutationGates(t *testing.T) {
	s, token := bootstrapControlServer(t)
	req := bootstrapExchangeRequest()
	var calls atomic.Int64
	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	stop := func() { releaseOnce.Do(func() { close(release) }) }
	defer stop()
	s.execute = func(_ context.Context, _ []string, out, _ io.Writer) cli.ExecutionResult {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		_, _ = io.WriteString(out, `{"ok":true,"result":"exact-first-result"}`)
		return cli.ExecutionResult{}
	}
	// The complete exchange remains runnable while both local gates are held.
	gateCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	unlock, err := s.acquireConfigMutation(gateCtx)
	if err != nil {
		t.Fatal(err)
	}
	first := asyncBootstrapRPC(s, token, req)
	select {
	case <-entered:
	case <-time.After(time.Second):
		unlock()
		t.Fatal("bootstrap took a config/reload gate or required a revision")
	}
	second := asyncBootstrapRPC(s, token, req)
	stop()
	a, b := awaitBootstrapRPC(t, first), awaitBootstrapRPC(t, second)
	unlock()
	if calls.Load() != 1 || a != b || a.ExitCode != 0 || !strings.Contains(a.Stdout, "exact-first-result") {
		t.Fatal("same request ID executed twice or lost first result", calls.Load(), a, b)
	}
	if replay := bootstrapRPC(t, s, token, req); replay != a || calls.Load() != 1 {
		t.Fatal("completed replay executed again")
	}
	changed := req
	changed.Args = append(append([]string(nil), req.Args...), "changed")
	status, _ := postCommandResponse(t, s.Addr(), token, changed)
	if status != http.StatusConflict || calls.Load() != 1 {
		t.Fatal("request ID reused for another operation")
	}
	s.requestsMu.Lock()
	entry := s.requests[req.RequestID]
	protected := entry != nil && entry.protected
	s.requestsMu.Unlock()
	if !protected {
		t.Fatal("non-CAS result became evictable")
	}
}

func TestBootstrapExchangePanicAndTimeoutStayIndeterminateOnReplay(t *testing.T) {
	for _, mode := range []string{"panic", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			s, token := bootstrapControlServer(t)
			s.mutationWait = 50 * time.Millisecond
			req := bootstrapExchangeRequest()
			var calls atomic.Int64
			release := make(chan struct{})
			var once sync.Once
			stop := func() { once.Do(func() { close(release) }) }
			defer stop()
			finished := make(chan struct{})
			s.execute = func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
				calls.Add(1)
				defer close(finished)
				if mode == "panic" {
					panic("synthetic worker panic")
				}
				<-release
				return cli.ExecutionResult{}
			}
			first := bootstrapRPC(t, s, token, req)
			if first.ExitCode != controlapi.IndeterminateExitCode || first.Outcome != controlapi.MutationOutcomeIndeterminate || first.Applied {
				t.Fatal("uncertain exchange became ordinary failure", first)
			}
			if second := bootstrapRPC(t, s, token, req); second != first || calls.Load() != 1 {
				t.Fatal("uncertain request executed again", calls.Load())
			}
			stop()
			select {
			case <-finished:
			case <-time.After(time.Second):
				t.Fatal("exchange worker did not end")
			}
			if third := bootstrapRPC(t, s, token, req); third != first || calls.Load() != 1 {
				t.Fatal("late worker success reopened cached unknown")
			}
		})
	}
}

type exchangeCancelLifecycle struct {
	stop            func()
	finished        <-chan struct{}
	pauses, resumes atomic.Int64
}

func (*exchangeCancelLifecycle) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}
func (p *exchangeCancelLifecycle) PauseBookSecurity(ctx context.Context) error {
	p.pauses.Add(1)
	p.stop()
	select {
	case <-p.finished:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (p *exchangeCancelLifecycle) ResumeBookSecurity(context.Context) error {
	p.resumes.Add(1)
	return nil
}
func TestBookCancellationCanJoinAnActiveBootstrapExchange(t *testing.T) {
	s, token := bootstrapControlServer(t)
	stop := make(chan struct{})
	finished := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(stop) }) }
	defer release()
	p := &exchangeCancelLifecycle{stop: release, finished: finished}
	s.status = p
	var mutations atomic.Int64
	s.execute = func(_ context.Context, args []string, out, _ io.Writer) cli.ExecutionResult {
		if strings.Contains(strings.Join(args, " "), "bootstrap exchange") {
			close(entered)
			<-stop
			close(finished)
			return cli.ExecutionResult{ExitCode: 3, Outcome: controlapi.MutationOutcomeIndeterminate}
		}
		mutations.Add(1)
		_, _ = io.WriteString(out, `{"ok":true}`)
		return cli.ExecutionResult{Applied: true, Outcome: controlapi.MutationOutcomeApplied}
	}
	first := asyncBootstrapRPC(s, token, bootstrapExchangeRequest())
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("exchange never entered")
	}
	req := controlapi.Request{Args: []string{"local", "book", "enrollment", "cancel", strings.Repeat("a", 32)}, RequestID: strings.Repeat("c", 32), Revision: 0, JSON: true}
	second := awaitBootstrapRPC(t, asyncBootstrapRPC(s, token, req))
	initial := awaitBootstrapRPC(t, first)
	if !second.Applied || second.Outcome != controlapi.MutationOutcomeApplied || initial.Outcome != controlapi.MutationOutcomeIndeterminate || mutations.Load() != 1 || p.pauses.Load() != 1 || p.resumes.Load() != 1 {
		t.Fatal("cancellation did not stop/join exchange before changing book", initial, second)
	}
}

func TestBootstrapExchangeCachePressureRejectsInsteadOfReexecuting(t *testing.T) {
	s, token := bootstrapControlServer(t)
	req := bootstrapExchangeRequest()
	var calls atomic.Int64
	s.execute = func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
		calls.Add(1)
		return cli.ExecutionResult{}
	}
	first := bootstrapRPC(t, s, token, req)
	s.requestsMu.Lock()
	for i := 1; i < requestCacheCapacity; i++ {
		id := fmt.Sprintf("%032x", i)
		done := make(chan struct{})
		close(done)
		s.requests[id] = &cachedResponse{request: controlapi.Request{RequestID: id}, done: done, completed: true, protected: true}
	}
	s.requestsMu.Unlock()
	newRequest := req
	newRequest.RequestID = strings.Repeat("d", 32)
	status, _ := postCommandResponse(t, s.Addr(), token, newRequest)
	if status != http.StatusServiceUnavailable || calls.Load() != 1 {
		t.Fatal("full protected cache admitted new side effect")
	}
	if replay := bootstrapRPC(t, s, token, req); replay != first || calls.Load() != 1 {
		t.Fatal("capacity pressure forgot original result")
	}
	// Ordinary reads retain their uncached behavior even at side-effect capacity.
	read := controlapi.Request{Args: []string{"local", "book", "bootstrap", "status"}, RequestID: strings.Repeat("e", 32), Revision: -1, JSON: true}
	_ = bootstrapRPC(t, s, token, read)
	_ = bootstrapRPC(t, s, token, read)
	if calls.Load() != 3 {
		t.Fatal("ordinary read was blocked/cached as a side effect")
	}
}
