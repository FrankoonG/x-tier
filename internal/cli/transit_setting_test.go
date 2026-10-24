package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// `local transit set --file` replaces the node-local transit setting
// (13 §5.9) as the panel's transit form does; `local transit show` reads
// it, the defaults when none is set; a document with unknown fields or an
// invalid range changes nothing.
func TestLocalTransitSetAndShow(t *testing.T) {
	store := openCLIStore(t, seedConfig(t, configstore.Config{Node: node("A")}))
	file := filepath.Join(t.TempDir(), "transit.json")
	if _, err := controlapi.CreateToken(file); err != nil {
		t.Fatal(err)
	}
	write := func(doc string) {
		t.Helper()
		if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	show := func() configstore.TransitConfig {
		t.Helper()
		code, out := runStoreDaemonCLI(t, store, "--json", "local", "transit", "show")
		if code != 0 {
			t.Fatal(out)
		}
		var got struct {
			Transit configstore.TransitConfig `json:"transit"`
		}
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return got.Transit
	}
	if got := show(); !got.Serve || !got.PortMapping.Enabled || got.PortMapping.PortRange != nil || got.Kernel != nil {
		t.Fatalf("default transit = %+v", got)
	}
	write(`{"serve": true, "port_mapping": {"enabled": false, "port_range": {"first": 41000, "last": 41099}}, "kernel": null}`)
	if code, out := runStoreDaemonCLI(t, store, "--json", "--revision", "0", "local", "transit", "set", "--file", file); code != 0 {
		t.Fatal(out)
	}
	got := show()
	if !got.Serve || got.PortMapping.Enabled || got.PortMapping.PortRange == nil || got.PortMapping.PortRange.First != 41000 || got.PortMapping.PortRange.Last != 41099 {
		t.Fatalf("transit after set = %+v", got)
	}
	for doc, code := range map[string]string{
		`{"serve": false, "extra": 1}`: "config.transit_invalid",
		`[]`:                           "config.transit_invalid",
		`{"serve": true, "port_mapping": {"enabled": true, "port_range": {"first": 80, "last": 90}}, "kernel": null}`: "config.transit_port_range_invalid",
	} {
		write(doc)
		exit, out := runStoreDaemonCLI(t, store, "--json", "--revision", "1", "local", "transit", "set", "--file", file)
		if exit == 0 || !strings.Contains(out, code) {
			t.Fatalf("%s: exit %d %s, want %s", doc, exit, out, code)
		}
	}
	if got := show(); got.PortMapping.Enabled || got.PortMapping.PortRange == nil {
		t.Fatalf("a refused document changed the setting: %+v", got)
	}
	if exit, out := runStoreDaemonCLI(t, store, "--json", "--revision", "1", "local", "transit", "set"); exit == 0 || !strings.Contains(out, "transit.arguments") {
		t.Fatalf("set without a file: %d %s", exit, out)
	}
}
