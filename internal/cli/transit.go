package cli

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// `xtierctl transit` (14 §11.3) reads the transit view, GET
// /v1/domain/transit, the same route the panel reads: the port mappings
// this node grants, the nesting it carries and the transit it uses. It is
// read-only. Transit is automatic, so there is no revoke: a requester with
// the right would ask again at once; an operator who stops offering
// transit turns transit.serve off (13 §12.3). With --target it reads
// another node's view through remote full control.

const transitUsage = "use transit (read-only, no arguments; to stop offering transit set transit.serve off)"

// TransitConnection is how the transit command reaches the local daemon.
type TransitConnection struct {
	Control string
	Token   string
	JSON    bool
}

func transitUsageError() error {
	return commandError{"transit.arguments", errors.New(transitUsage)}
}

// runTransitClient runs `xtierctl transit` against the local daemon.
func runTransitClient(g globals, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		return writeCommandError(g, stdout, stderr, transitUsageError())
	}
	if g.offline {
		return writeCommandError(g, stdout, stderr, commandError{"transit.daemon_required", errors.New("the transit view needs the running daemon")})
	}
	token, err := readConfigStoreToken(g.configPath, statestore.ControlToken)
	if err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"control.token_unavailable", err})
	}
	ctx := g.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	return RunTransit(ctx, TransitConnection{Control: g.control, Token: token, JSON: g.json}, args, stdout, stderr)
}

// RunTransit reads the transit view and prints the daemon's answer as it
// came: compact with JSON output, indented otherwise. It returns the exit
// code.
func RunTransit(ctx context.Context, conn TransitConnection, args []string, stdout, stderr io.Writer) int {
	g := globals{json: conn.JSON}
	if len(args) != 0 {
		return writeCommandError(g, stdout, stderr, transitUsageError())
	}
	status, body, err := controlapi.AuthenticatedRequestTokenContext(ctx, conn.Control, conn.Token, http.MethodGet, controlapi.DomainTransitPath, nil)
	if err != nil {
		return writeCommandError(g, stdout, stderr, err)
	}
	if status != http.StatusOK {
		return writeRealmFailure(g, stdout, stderr, body)
	}
	if err := writeRealmBody(conn.JSON, body, stdout); err != nil {
		return writeCommandError(g, stdout, stderr, commandError{"transit.output_failed", err})
	}
	return 0
}

// transitInDaemon refuses the transit command inside the daemon (the
// command endpoint SSH remote uses): the view is the typed route's, read
// by the local xtierctl process or the panel.
func transitInDaemon() error {
	return commandError{"transit.local_process_required", errors.New("the transit view is read by the local xtierctl process")}
}
