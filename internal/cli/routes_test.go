package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func storedRouteCLIConfig(t *testing.T) configstore.Config {
	t.Helper()
	cfg := configstore.DefaultConfig()
	aSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{91}, 32))
	a, _ := identity.FromSeed(aSeed)
	cfg.Node.NodeID, cfg.Node.PublicKey = a.NodeID().String(), a.Public().PublicKey
	cfg.Inbounds = []configstore.InboundConfig{{ID: "user-entry", Name: "User entry", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:22445", Enabled: true, Native: &configstore.NativeInbound{Settings: json.RawMessage(`{"auth":"noauth","udp":true}`)}}}
	return cfg
}

func storedRouteTerminal(t *testing.T) string {
	t.Helper()
	bSeed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{92}, 32))
	b, _ := identity.FromSeed(bSeed)
	return b.NodeID().String()
}
func TestRouteCLIPersistsCASAndAppliedBindingsWithoutDirectFallback(t *testing.T) {
	cfg := storedRouteCLIConfig(t)
	store := openCLIStore(t, seedConfig(t, cfg))
	terminal := storedRouteTerminal(t)
	intent := configstore.RouteIntent{ID: "office", Name: "Office egress", Enabled: true, TerminalNodeID: terminal, Networks: []string{"tcp", "udp"}, Strategy: route.StrategySelector,
		Paths: []configstore.RoutePath{{ID: "direct", Hops: []configstore.RouteHop{{NodeID: terminal}}}}}
	file := filepath.Join(t.TempDir(), "intent.json")
	if _, err := controlapi.CreateToken(file); err != nil {
		t.Fatal(err)
	}
	write := func(v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(intent)
	before, _ := store.ReadConfig(1 << 20)
	if code, out := runStoreDaemonCLI(t, store, "--json", "--dry-run", "--revision", "0", "local", "route", "put", "office", "--file", file); code != 0 {
		t.Fatal(out)
	}
	after, _ := store.ReadConfig(1 << 20)
	if !bytes.Equal(before, after) {
		t.Fatal("preview persisted route")
	}
	call := func(wantOK bool, args ...string) string {
		t.Helper()
		code, out := runStoreDaemonCLI(t, store, append([]string{"--json"}, args...)...)
		if (code == 0) != wantOK {
			t.Fatal(code, out)
		}
		return out
	}
	call(true, "--revision", "0", "local", "route", "put", "office", "--file", file)
	call(false, "--revision", "0", "local", "route", "apply", "office", "--inbound", "user-entry")
	call(true, "--revision", "1", "local", "route", "apply", "office", "--inbound", "user-entry")
	stored, err := configstore.LoadStoreExisting(store)
	if err != nil || stored.Revision != 2 || stored.Inbounds[0].RouteIntentID != "office" || stored.RouteIntents["office"].Paths[0].Hops[0].NodeID != terminal {
		t.Fatal("persistent route binding", err)
	}
	out := call(true, "local", "route", "explain", "office")
	if !strings.Contains(out, `"runtime": null`) || !strings.Contains(out, `"configured_candidate_available": true`) {
		t.Fatal("offline explain invented runtime evidence", out)
	}
	// Strict unsupported fields cannot be silently dropped before publication.
	var unsupported map[string]any
	raw, _ := json.Marshal(intent)
	_ = json.Unmarshal(raw, &unsupported)
	unsupported["locator"] = "127.0.0.1:22446"
	write(unsupported)
	call(false, "--revision", "2", "local", "route", "put", "office", "--file", file)
	intent.Paths[0].Hops[0].NodeID = cfg.Node.NodeID
	write(intent)
	call(false, "--revision", "2", "local", "route", "put", "office", "--file", file)
	stored, _ = configstore.LoadStoreExisting(store)
	if stored.Revision != 2 || stored.RouteIntents["office"].Paths[0].Hops[0].NodeID != terminal {
		t.Fatal("failed path update modified desired state")
	}
	call(true, "--revision", "2", "local", "route", "disable", "office")
	stored, _ = configstore.LoadStoreExisting(store)
	if stored.Inbounds[0].Enabled {
		t.Fatal("disabled route kept inbound enabled")
	}
	call(true, "--revision", "3", "local", "route", "enable", "office")
	call(false, "--revision", "4", "local", "route", "remove", "office")
	call(true, "--revision", "4", "local", "route", "unbind", "user-entry")
	stored, _ = configstore.LoadStoreExisting(store)
	if stored.Inbounds[0].Enabled || stored.Inbounds[0].RouteIntentID != "" {
		t.Fatal("unbind silently became a Direct route")
	}
	call(true, "--revision", "5", "local", "route", "remove", "office")
	stored, _ = configstore.LoadStoreExisting(store)
	if stored.Revision != 6 || len(stored.RouteIntents) != 0 {
		t.Fatal("route removal not persistent")
	}
	if _, err := store.Read(statestore.LastKnownGood, 1<<20); err == nil {
		t.Fatal("CLI unit execution should not fabricate runtime reconciliation")
	}
}
