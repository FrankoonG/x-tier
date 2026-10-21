package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func TestBookAuthCLIPublishesOnlyPublicDescriptorAndRotatesWithBooksCAS(t *testing.T) {
	g, manager, book, now := directoryCLIFixture(t)
	file := filepath.Join(t.TempDir(), "inbound.json")
	if _, err := controlapi.CreateToken(file); err != nil {
		t.Fatal(err)
	}
	publication := bookstore.InboundPublication{Inbound: bookstore.PresenceInbound{ID: "node-main", Protocol: "vless", Locator: "127.0.0.1:24443", Services: []string{"rendr"}, Stream: true}, Security: "trusted-private", Enabled: true}
	raw, _ := json.Marshal(publication)
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before, _ := g.stateStore.Read(statestore.BookInventory, bookstore.MaxInventoryBytes)
	g.dryRun = true
	if err := localBookAuth(g, manager, []string{"publish", book, "--file", file, "--lifetime", "30s"}, now, io.Discard); err != nil {
		t.Fatal(err)
	}
	after, _ := g.stateStore.Read(statestore.BookInventory, bookstore.MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("auth preview persisted signed advertisement")
	}
	g.dryRun = false
	var out bytes.Buffer
	if err := localBookAuth(g, manager, []string{"publish", book, "--file", file, "--lifetime", "30s"}, now, &out); err != nil {
		t.Fatal(err)
	}
	var result struct {
		Result bookstore.DirectoryResult `json:"result"`
	}
	if json.Unmarshal(out.Bytes(), &result) != nil || result.Result.Published == nil {
		t.Fatal("publish lost exact public signed bytes")
	}
	g.revision = result.Result.AfterRevision
	out.Reset()
	if err := localBookAuth(g, manager, []string{"rotate", book, "--inbound", "node-main", "--lifetime", "30s"}, now, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"auth_epoch": 2`) {
		t.Fatal("auth rotate did not advance separate signed epoch")
	}
	for _, forbidden := range []string{`"uuid"`, `"password"`, `"material"`, `"private_key"`} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatal("ordinary CLI output exposed private credential", forbidden)
		}
	}
	if err := os.WriteFile(file, []byte(`{"inbound":{},"uuid":"must-not-be-accepted"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := localBookAuth(g, manager, []string{"publish", book, "--file", file, "--lifetime", "30s"}, now, io.Discard); err == nil {
		t.Fatal("auth CLI accepted an injected credential field")
	}
}
