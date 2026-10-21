package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestNodeSecurityCLIReadAndCASMutationDoNotClaimRuntimeReadiness(t *testing.T) {
	cfg := storedRouteCLIConfig(t)
	store := openCLIStore(t, seedConfig(t, cfg))
	binding := configstore.NodeSecurityBinding{Version: 1, Mode: "direct-v1", BookID: strings.Repeat("a", 64), PeerName: cfg.Peers[0].Name, RemoteInboundID: "remote-node", ExpectedRuntimeInstanceID: strings.Repeat("b", 32), Enabled: true}
	file := filepath.Join(t.TempDir(), "node-security.json")
	if _, err := controlapi.CreateToken(file); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(binding)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	g := globals{stateStore: store, configPath: store.ConfigPath(), daemon: true, revision: 0, json: true, ctx: context.Background()}
	var output bytes.Buffer
	g.dryRun = true
	if err := localNodeSecurity(g, []string{"put", "primary", "--file", file}, &output); err != nil {
		t.Fatal(err)
	}
	unchanged, err := configstore.LoadStoreExisting(store)
	if err != nil || len(unchanged.NodeSecurity) != 0 {
		t.Fatal("dry-run wrote a binding", err)
	}
	g.dryRun = false
	output.Reset()
	if err := localNodeSecurity(g, []string{"put", "primary", "--file", file}, &output); err != nil {
		t.Fatal(err)
	}
	if err := localNodeSecurity(g, []string{"remove", "primary"}, &output); err == nil {
		t.Fatal("stale revision removed a binding")
	}
	output.Reset()
	if err := localNodeSecurity(g, []string{"show", "primary"}, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"runtime": null`) || !strings.Contains(output.String(), `"runtime_checked": false`) || !strings.Contains(output.String(), `"book_authorization_checked": false`) {
		t.Fatal("configuration display invented runtime or book authority")
	}
	g.revision = 1
	if err := localNodeSecurity(g, []string{"remove", "primary"}, &output); err != nil {
		t.Fatal(err)
	}
}

func TestNodeSecurityCLIRejectsUnknownAndDuplicateBindingFields(t *testing.T) {
	for _, raw := range []string{`{"version":1,"version":1}`, `{"private-unrecognized-value":"must-not-echo"}`} {
		file := filepath.Join(t.TempDir(), "binding.json")
		if _, err := controlapi.CreateToken(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err := localNodeSecurity(globals{}, []string{"put", "primary", "--file", file}, &output)
		if err == nil || strings.Contains(err.Error(), "must-not-echo") || output.Len() != 0 {
			t.Fatal("invalid binding fields were accepted or exposed")
		}
	}
}
