package controlserver

import (
	"context"
	"io"
	"testing"

	"github.com/FrankoonG/x-tier/internal/cli"
)

func forbidDomainCLIExecution(server *Server) {
	server.execute = func(context.Context, []string, io.Writer, io.Writer) cli.ExecutionResult {
		panic("typed domain operation invoked CLI")
	}
}

func assertDomainNeverEnteredCLI(t *testing.T, server *Server) {
	t.Helper()
	if server.commandIngress.Load() != 0 || server.commandExecutions.Load() != 0 {
		t.Fatalf("domain operations entered CLI: ingress=%d executions=%d", server.commandIngress.Load(), server.commandExecutions.Load())
	}
}
