package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestBookHistoryCLIExportsExactBundleAndPinsPagedRead(t *testing.T) {
	g, manager, book, now := directoryCLIFixture(t)
	var out bytes.Buffer
	if err := localBookHistory(g, manager, []string{"export", book}, now, &out); err != nil {
		t.Fatal(err)
	}
	var exported struct {
		Bundle bookstore.GovernanceExport `json:"control_bundle"`
		Wire   string                     `json:"bundle_wire_base64url"`
	}
	if json.Unmarshal(out.Bytes(), &exported) != nil || len(exported.Bundle.History) == 0 {
		t.Fatal("history export omitted accepted intermediates")
	}
	wire, err := base64.RawURLEncoding.DecodeString(exported.Wire)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bookstore.DecodeControlBundle(wire); err != nil {
		t.Fatal("CLI pretty printing modified exact control wire", err)
	}
	file := filepath.Join(t.TempDir(), "control.json")
	if _, err := controlapi.CreateToken(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, wire, 0600); err != nil {
		t.Fatal(err)
	}
	if err := localBookHistory(g, manager, []string{"apply", book, "--file", file}, now, io.Discard); err != nil {
		t.Fatal("already accepted history was not idempotent", err)
	}
	if err := localBookHistory(g, manager, []string{"export", book, "--source-revision", strconv.FormatInt(g.revision, 10), "--cursor", "0"}, now, io.Discard); err != nil {
		t.Fatal("revision-pinned page failed", err)
	}
	if err := localBookHistory(g, manager, []string{"export", book, "--cursor", "0"}, now, io.Discard); err == nil {
		t.Fatal("paged export accepted no source revision")
	}
	g.revision = -1
	for _, args := range [][]string{{"apply", book, "--file", file}, {"renew-member", book, "--node", "unknown", "--grant", "grant", "--lifetime", "30s"}, {"renew-admission", book}} {
		if err := localBookHistory(g, manager, args, now, io.Discard); err == nil {
			t.Fatal("history mutation bypassed books CAS")
		}
	}
}
