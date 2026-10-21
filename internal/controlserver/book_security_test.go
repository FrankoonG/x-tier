package controlserver

import (
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

type bookSecurityProbe struct {
	events              []string
	pauseErr, resumeErr error
}

func (*bookSecurityProbe) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}
func (p *bookSecurityProbe) PauseBookSecurity(context.Context) error {
	p.events = append(p.events, "pause")
	return p.pauseErr
}
func (p *bookSecurityProbe) ResumeBookSecurity(context.Context) error {
	p.events = append(p.events, "resume")
	return p.resumeErr
}

func TestBookSecurityMutationBarrierOrdersAndPreservesCommitOutcome(t *testing.T) {
	for _, scenario := range []string{"applied", "rejected", "unknown", "pause-failed", "resume-failed", "dry-run", "read-only"} {
		t.Run(scenario, func(t *testing.T) {
			probe := &bookSecurityProbe{}
			if scenario == "pause-failed" {
				probe.pauseErr = errors.New("owned-session join incomplete")
			}
			if scenario == "resume-failed" {
				probe.resumeErr = errors.New("key material unavailable")
			}
			result := cli.ExecutionResult{Applied: true, Outcome: controlapi.MutationOutcomeApplied}
			if scenario == "rejected" {
				result = cli.ExecutionResult{ExitCode: 1, Outcome: controlapi.MutationOutcomeNotApplied}
			}
			if scenario == "unknown" {
				result = cli.ExecutionResult{ExitCode: controlapi.IndeterminateExitCode, Outcome: controlapi.MutationOutcomeIndeterminate}
			}
			s := &Server{configPath: "synthetic", status: probe, execute: func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
				probe.events = append(probe.events, "execute")
				return result
			}}
			req := controlapi.Request{Args: []string{"local", "book", "invite", "revoke", "book", "invite"}, JSON: true, Revision: 7}
			if scenario == "dry-run" {
				req.DryRun = true
			}
			if scenario == "read-only" {
				req.Args = []string{"local", "book", "invite", "show", "book", "invite"}
			}
			response := s.executeConfigCLICommand(context.Background(), req)
			want := []string{"pause", "execute", "resume"}
			if scenario == "dry-run" || scenario == "read-only" {
				want = []string{"execute"}
			}
			if scenario == "pause-failed" {
				want = []string{"pause"}
			}
			if !reflect.DeepEqual(probe.events, want) {
				t.Fatal("runtime/store ordering changed", probe.events, want)
			}
			if scenario == "pause-failed" {
				if response.Applied || response.ExitCode == 0 {
					t.Fatal("mutation ran without stopping old book sessions")
				}
				return
			}
			if response.Applied != result.Applied || response.Outcome != result.Outcome {
				t.Fatal("runtime barrier rewrote durable commit outcome", response)
			}
			// The existing control protocol reserves outcome/exit 0 for a known
			// durable commit, even if runtime reconciliation reports an error.
			if scenario == "resume-failed" && (!strings.Contains(response.Stdout, "service.book_security_resume_failed") || !strings.Contains(response.Stdout, `"ok":false`)) {
				t.Fatal("failed admission restart was hidden from its public result", response)
			}
		})
	}
}

// The daemon's PullBook and presence publish take the single-holder book
// security gate themselves. Taking it again around the command would wait
// on a gate the same request already holds, until the mutation deadline.
func TestBookSecuritySelfBarrieredCommandsAreNotWrapped(t *testing.T) {
	for _, args := range [][]string{
		{"local", "book", "sync", "pull", "book", "--peer", "node", "--target", "192.0.2.1:443", "--inbound", "sync"},
		{"local", "book", "presence", "publish", "book", "--lifetime", "1m"},
	} {
		probe := &bookSecurityProbe{}
		s := &Server{configPath: "synthetic", status: probe, execute: func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
			probe.events = append(probe.events, "execute")
			return cli.ExecutionResult{Applied: true, Outcome: controlapi.MutationOutcomeApplied}
		}}
		s.executeConfigCLICommand(context.Background(), controlapi.Request{Args: args, JSON: true, Revision: 3})
		if !reflect.DeepEqual(probe.events, []string{"execute"}) {
			t.Fatalf("%s took the outer book barrier: %v", strings.Join(args[:4], " "), probe.events)
		}
	}
}
