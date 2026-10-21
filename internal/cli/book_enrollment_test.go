package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
)

func TestEnrollmentCLIProtectsRequestKeyAndKeepsIndependentCAS(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	if code, output := runStoreDaemonCLI(t, store, "--json", "--revision", "0", "local", "identity", "init", "--name", "Applicant"); code != 0 {
		t.Fatal(output)
	}
	before, _ := store.ReadConfig(1 << 20)
	book := strings.Repeat("b", 64)
	args := []string{"--json", "--revision", "0", "local", "book", "enrollment", "prepare", "--book-id", book, "--group", "members", "--lifetime", "1h"}
	if code, output := runStoreDaemonCLI(t, store, append([]string{"--dry-run"}, args...)...); code != 0 || strings.Contains(output, "wire_base64url") {
		t.Fatal("prepare preview exposed unpublished request", output)
	}
	code, output := runStoreDaemonCLI(t, store, args...)
	if code != 0 {
		t.Fatal(output)
	}
	var prepared struct {
		Result bookstore.JoinRequestResult `json:"result"`
	}
	if json.Unmarshal([]byte(output), &prepared) != nil || prepared.Result.Request == nil {
		t.Fatal("missing public request", output)
	}
	r := prepared.Result.Request
	wire, err := base64.RawURLEncoding.DecodeString(r.WireBase64URL)
	if err != nil || !bytes.Contains(wire, []byte("root_signature")) {
		t.Fatal("invalid exported signed request")
	}
	if strings.Contains(output, "private_key") || strings.Contains(output, "material") || r.State != "pending-invitation" {
		t.Fatal("prepare output not public pending artifact", output)
	}
	if code, _ = runStoreDaemonCLI(t, store, args...); code == 0 {
		t.Fatal("stale enrollment CAS accepted")
	}
	if code, output = runCLI(t, "--offline", "--config", path, "--json", "local", "book", "enrollment", "show", r.RequestID); code != 0 || !strings.Contains(output, r.WireBase64URL) {
		t.Fatal("restart public request read failed", output)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "--revision", "1", "local", "book", "enrollment", "cancel", r.RequestID); code != 0 {
		t.Fatal("cancel failed", output)
	}
	if code, output = runCLI(t, "--offline", "--config", path, "--json", "local", "book", "enrollment", "show", r.RequestID); code != 0 || !strings.Contains(output, `"state": "canceled"`) || strings.Contains(output, "wire_base64url") {
		t.Fatal("canceled key revived on restart", output)
	}
	after, _ := store.ReadConfig(1 << 20)
	if !bytes.Equal(before, after) {
		t.Fatal("enrollment changed config revision")
	}
	if code, _ = runCLI(t, "--offline", "--config", path, "--json", "--revision", "2", "local", "book", "enrollment", "cancel", r.RequestID); code == 0 {
		t.Fatal("offline enrollment write accepted")
	}
	for _, action := range []string{"prepare", "cancel"} {
		if !CommandMutates([]string{"local", "book", "enrollment", action}) {
			t.Fatal("untracked enrollment mutation", action)
		}
	}
	for _, action := range []string{"list", "show"} {
		if CommandMutates([]string{"local", "book", "enrollment", action}) {
			t.Fatal("enrollment read classified mutation", action)
		}
	}
}
