package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestVPNCLIRejectsMalformedPrivateConfigWithoutEcho(t *testing.T) {
	for _, raw := range []string{`{"version":1,"version":2}`, `{"id":"vpn","unrecognized_secret":"synthetic-private-value"}`, `{"id":"other"}`} {
		file := filepath.Join(t.TempDir(), "vpn.json")
		if _, err := controlapi.CreateToken(file); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err := localVPN(globals{}, []string{"put", "vpn", "--file", file}, &output)
		if err == nil || strings.Contains(err.Error(), "synthetic-private-value") || output.Len() != 0 {
			t.Fatal("malformed private config accepted or echoed")
		}
	}
}

type fakeVPNRuntime struct{ called bool }

func (f *fakeVPNRuntime) VPNStatus(context.Context, string) (any, error) {
	f.called = true
	return map[string]any{"state": "stopped"}, nil
}
func (f *fakeVPNRuntime) VPNCapabilities(context.Context, string) (any, error) {
	f.called = true
	return nil, errors.New("not installed")
}
func TestVPNRuntimeCommandsRequireOwner(t *testing.T) {
	for _, action := range []string{"status", "capabilities"} {
		fake := new(fakeVPNRuntime)
		g := globals{ctx: WithVPNRuntime(context.Background(), fake)}
		var output bytes.Buffer
		if localVPN(g, []string{action, "vpn"}, &output) == nil || fake.called {
			t.Fatal("offline command entered runtime")
		}
		g.daemon = true
		g.dryRun = true
		if localVPN(g, []string{action, "vpn"}, &output) == nil || fake.called {
			t.Fatal("dry run entered runtime")
		}
	}
}
func TestVPNHelperInterceptIsNarrow(t *testing.T) {
	if handled, err := VPNHookCommand(context.Background(), []string{"local", "vpn", "list"}); handled || err != nil {
		t.Fatal("intercepted ordinary command")
	}
	if handled, err := VPNHookCommand(context.Background(), []string{"vpn-hook", "/private/socket", "arbitrary"}); !handled || err == nil {
		t.Fatal("unknown helper verb accepted")
	}
}
