package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func TestGovernanceCLIUsesBookCASAndPreservesConfig(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	if code, output := runStoreDaemonCLI(t, store, "--json", "--revision", "0", "local", "identity", "init", "--name", "Governance CLI"); code != 0 {
		t.Fatal(output)
	}
	code, output := runStoreDaemonCLI(t, store, append([]string{"--json", "--revision", "0"}, bookInitArguments()...)...)
	if code != 0 {
		t.Fatal(output)
	}
	var created struct {
		Result bookstore.MutationResult `json:"result"`
	}
	if json.Unmarshal([]byte(output), &created) != nil || created.Result.BookID == "" {
		t.Fatal("book response missing")
	}
	id := created.Result.BookID
	before, err := store.ReadConfig(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	o := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 86400, PolicyLifetimeSeconds: 3600, CheckpointLifetimeSeconds: 900, GrantLifetimeSeconds: 3600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, a := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		o.RevocationSLA[a] = bookstore.GovernanceSLA{Immediate: true}
		o.ExpirySLA[a] = bookstore.GovernanceSLA{Immediate: true}
	}
	input := filepath.Join(t.TempDir(), "governance-options.json")
	if _, err := controlapi.CreateToken(input); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(o)
	if err := os.WriteFile(input, raw, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--json", "--revision", "1", "local", "book", "governance", "init", id, "--file", input}
	code, output = runStoreDaemonCLI(t, store, append([]string{"--dry-run"}, args...)...)
	if code != 0 || !strings.Contains(output, `"dry_run": true`) {
		t.Fatal("preview", output)
	}
	code, output = runStoreDaemonCLI(t, store, args...)
	if code != 0 {
		t.Fatal("init", output)
	}
	if code, _ = runStoreDaemonCLI(t, store, args...); code == 0 {
		t.Fatal("stale governance CAS accepted")
	}
	if code, output = runCLI(t, "--offline", "--config", path, "--json", "local", "book", "governance", "show", id); code != 0 {
		t.Fatal("restart read", output)
	}
	var shown struct {
		Governance bookstore.GovernanceView `json:"governance"`
	}
	if json.Unmarshal([]byte(output), &shown) != nil || !shown.Governance.Initialized || shown.Governance.InventoryRevision != 2 {
		t.Fatal("missing persistent governance", output)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "--revision", "2", "local", "book", "governance", "checkpoint", id, "--lifetime", "15m"); code != 0 {
		t.Fatal("checkpoint", output)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "local", "book", "governance", "export", id); code != 0 || !strings.Contains(output, "current-control-facts-v1") {
		t.Fatal("public facts", output)
	}
	var public struct {
		Governance bookstore.GovernanceExport `json:"governance"`
	}
	if json.Unmarshal([]byte(output), &public) != nil {
		t.Fatal("public proof DTO could not be read")
	}
	wire, err := base64.RawURLEncoding.DecodeString(public.Governance.TrustBindingWireBase64URL)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = bookstore.VerifyGovernanceTrust(id, created.Result.Book.Genesis, wire, time.Now().UTC()); err != nil {
		t.Fatal("CLI rendering changed signed trust proof", err)
	}
	genesisFile := filepath.Join(t.TempDir(), "genesis.json")
	bindingFile := filepath.Join(t.TempDir(), "binding.json")
	for _, file := range []string{genesisFile, bindingFile} {
		if _, err := controlapi.CreateToken(file); err != nil {
			t.Fatal(err)
		}
	}
	genesisRaw, _ := json.Marshal(created.Result.Book.Genesis)
	if err := os.WriteFile(genesisFile, genesisRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bindingFile, wire, 0600); err != nil {
		t.Fatal(err)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "local", "book", "governance", "verify-trust", id, "--genesis-file", genesisFile, "--binding-file", bindingFile); code != 0 || !strings.Contains(output, `"membership_authorized": false`) {
		t.Fatal("public trust CLI inspection failed or claimed membership", output)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "local", "book", "governance", "proof-export", id); code != 0 {
		t.Fatal("checkpoint proof export failed", output)
	}
	var proofExport struct {
		Wire string `json:"proof_wire_base64url"`
	}
	if json.Unmarshal([]byte(output), &proofExport) != nil {
		t.Fatal("proof response")
	}
	proofRaw, err := base64.RawURLEncoding.DecodeString(proofExport.Wire)
	if err != nil {
		t.Fatal(err)
	}
	proofFile := filepath.Join(t.TempDir(), "checkpoint-proof.json")
	if _, err = controlapi.CreateToken(proofFile); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(proofFile, proofRaw, 0600); err != nil {
		t.Fatal(err)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "local", "book", "governance", "proof-check", id, "--file", proofFile); code != 0 || !strings.Contains(output, `"installs_membership": false`) {
		t.Fatal("CLI proof verification failed or installed membership", output)
	}
	if strings.Contains(output, "private_key") || strings.Contains(output, "material") || strings.Contains(output, "local_snapshot") {
		t.Fatal("export contains protected recovery data")
	}
	after, err := store.ReadConfig(1 << 20)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("governance rewrote config")
	}
	if code, _ = runCLI(t, "--offline", "--config", path, "--json", "--revision", "3", "local", "book", "governance", "checkpoint", id, "--lifetime", "15m"); code == 0 {
		t.Fatal("offline governance mutation accepted")
	}
}

func TestGovernanceMutationClassifier(t *testing.T) {
	for _, action := range []string{"init", "publish", "checkpoint", "apply", "trust-publish"} {
		if !CommandMutates([]string{"local", "book", "governance", action, "book"}) {
			t.Fatal("untracked governance write", action)
		}
	}
	for _, action := range []string{"show", "evaluate", "export", "verify-trust", "proof-export", "proof-check"} {
		if CommandMutates([]string{"local", "book", "governance", action, "book"}) {
			t.Fatal("read marked mutation", action)
		}
	}
}
