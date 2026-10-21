package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

type bootstrapRuntimeFixture struct {
	result bootstrapauth.Outcome
	err    error
	calls  int
}

func (f *bootstrapRuntimeFixture) RunBootstrap(context.Context, string, []byte, []byte, string, string) (bootstrapauth.Outcome, error) {
	f.calls++
	return f.result, f.err
}
func (*bootstrapRuntimeFixture) BookBootstrapStatus(context.Context) (any, error) {
	return map[string]any{"paused": false, "client_in_use": 0}, nil
}

func TestBootstrapCLIRequiresOwnerAndPreservesUnknownRemoteOutcome(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	proof, invite := filepath.Join(t.TempDir(), "proof.json"), filepath.Join(t.TempDir(), "invite.json")
	for _, file := range []string{proof, invite} {
		if _, err := controlapi.CreateToken(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte("synthetic public artifact; validation belongs to runtime"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--json", "--config", store.ConfigPath(), "local", "book", "bootstrap", "exchange", strings.Repeat("a", 32), "--proof-file", proof, "--invite-file", invite, "--target", "127.0.0.1:24444", "--helper-inbound", "bootstrap-test"}
	var out, errOut bytes.Buffer
	if result := RunOwnedDaemonStoreContext(context.Background(), args, store.ConfigPath(), store, &out, &errOut); result.ExitCode == 0 || !strings.Contains(out.String(), "book.bootstrap_unavailable") {
		t.Fatal("CLI invented daemon runtime", out.String())
	}
	for _, state := range []string{"membership-prepared", "joined", "commit-unknown", "rejected"} {
		t.Run(state, func(t *testing.T) {
			f := &bootstrapRuntimeFixture{result: bootstrapauth.Outcome{State: state, Membership: []byte("public signed artifact")}}
			if state == "commit-unknown" {
				f.err = errors.New("response lost after submitted proof")
			}
			var stdout, stderr bytes.Buffer
			ctx := WithBootstrapRuntime(context.Background(), f)
			result := RunOwnedDaemonStoreContext(ctx, args, store.ConfigPath(), store, &stdout, &stderr)
			if f.calls != 1 {
				t.Fatal("runtime not called exactly once")
			}
			switch state {
			case "joined":
				if result.ExitCode != 0 || !strings.Contains(stdout.String(), `"book_installed": true`) {
					t.Fatal(result, stdout.String())
				}
			case "membership-prepared":
				if result.ExitCode != 0 || !strings.Contains(stdout.String(), `"book_installed": false`) {
					t.Fatal(result, stdout.String())
				}
			case "commit-unknown":
				if result.ExitCode != controlapi.IndeterminateExitCode || result.Outcome != controlapi.MutationOutcomeIndeterminate || !strings.Contains(stdout.String(), "book.bootstrap_commit_unknown") {
					t.Fatal("remote uncertainty collapsed to ordinary failure", result, stdout.String())
				}
			case "rejected":
				if result.ExitCode == 0 {
					t.Fatal("rejected grant reported success")
				}
			}
		})
	}
	if CommandMutates(args[3:]) {
		t.Fatal("network exchange took local inventory mutation lock and would block cancellation")
	}
	if code, _ := runCLI(t, append([]string{"--offline"}, args...)...); code == 0 {
		t.Fatal("offline client borrowed daemon network owner")
	}
}
