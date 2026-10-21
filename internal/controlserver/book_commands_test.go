package controlserver

import (
	"context"
	"io"
	"testing"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

type bookRevisionProbe struct{ revisions []int64 }

func (*bookRevisionProbe) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}
func (p *bookRevisionProbe) ReconcileCommittedRevision(_ context.Context, revision int64) (controlapi.ReconcileStatus, error) {
	p.revisions = append(p.revisions, revision)
	return controlapi.ReconcileStatus{}, nil
}

func TestBookCommandRevisionDoesNotEnterConfigReconciler(t *testing.T) {
	probe := &bookRevisionProbe{}
	server := &Server{configPath: "fixture-config", status: probe, execute: func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
		return cli.ExecutionResult{ExitCode: 0, Applied: true, Outcome: controlapi.MutationOutcomeApplied}
	}}
	request := controlapi.Request{Args: []string{"local", "book", "publish-profile", "book-id", "--display-name", "new"}, Revision: 700}
	response := server.executeConfigCLICommand(context.Background(), request)
	if !response.Applied || response.ExitCode != 0 || len(probe.revisions) != 0 {
		t.Fatal("book inventory CAS was treated as a configuration generation")
	}
	request.Args = []string{"local", "settings", "set", "--log-level", "info"}
	_ = server.executeConfigCLICommand(context.Background(), request)
	if len(probe.revisions) != 1 || probe.revisions[0] != 701 {
		t.Fatal("ordinary configuration writes lost the existing runtime barrier")
	}
}
