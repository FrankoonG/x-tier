package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func bookInitArguments() []string {
	return []string{"local", "book", "init", "--name", "CLI book", "--governance", "single-admin", "--display-name", "First node",
		"--checkpoint-max-age", "15m", "--record-max-age", "24h", "--clock-skew", "1m", "--key-lifetime", "168h"}
}

func TestBookCLIHasIndependentCASAndPreservesNodeConfig(t *testing.T) {
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	if code, _ := runStoreDaemonCLI(t, store, "--json", "--revision", "0", "local", "identity", "init", "--name", "Book operator"); code != 0 {
		t.Fatal("node identity initialization failed")
	}
	before, err := store.ReadConfig(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	init := append([]string{"--json", "--revision", "0"}, bookInitArguments()...)
	preview := append([]string{"--dry-run"}, init...)
	code, output := runStoreDaemonCLI(t, store, preview...)
	if code != 0 {
		t.Fatal("book preview failed:", output)
	}
	var response struct {
		Result bookstore.MutationResult `json:"result"`
	}
	if json.Unmarshal([]byte(output), &response) != nil || !response.Result.DryRun || !response.Result.WouldCreate || response.Result.BookID != "" {
		t.Fatal("preview must not generate a new identity or book commitment")
	}
	if code, output = runStoreDaemonCLI(t, store, init...); code != 0 {
		t.Fatal("book creation failed:", output)
	}
	if json.Unmarshal([]byte(output), &response) != nil || response.Result.RevisionScope != "books" || response.Result.BeforeRevision != 0 || response.Result.AfterRevision != 1 || response.Result.BookID == "" {
		t.Fatal("book mutation did not report its independent revision")
	}
	bookID := response.Result.BookID
	if code, _ := runStoreDaemonCLI(t, store, init...); code == 0 {
		t.Fatal("stale book inventory revision was accepted")
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "--revision", "1", "local", "book", "publish-profile", bookID, "--display-name", "Renamed node"); code != 0 {
		t.Fatal("profile publication failed:", output)
	}
	if code, output = runStoreDaemonCLI(t, store, "--json", "--revision", "2", "local", "book", "rotate-keys", bookID, "--key-lifetime", "168h"); code != 0 {
		t.Fatal("operational key rotation failed:", output)
	}
	if json.Unmarshal([]byte(output), &response) != nil || response.Result.Book == nil || response.Result.Book.KeyEpoch != 2 || response.Result.Book.Profile.DisplayName != "Renamed node" {
		t.Fatal("rotation lost the existing profile or did not advance the key epoch")
	}
	after, err := store.ReadConfig(1 << 20)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("book transactions rewrote the independent node configuration")
	}
	// A new local CLI process reads persisted public facts without exporting the
	// private inventory or any key material; no cached Manager is reused.
	if code, output = runCLI(t, "--offline", "--config", path, "--json", "local", "book", "show", bookID); code != 0 {
		t.Fatal("persisted book read failed:", output)
	}
	var shown struct {
		Book bookstore.BookView `json:"book"`
	}
	if json.Unmarshal([]byte(output), &shown) != nil || shown.Book.KeyEpoch != 2 || len(shown.Book.Heads) != 2 {
		t.Fatal("persisted book heads are incomplete")
	}
	for _, forbidden := range []string{"private_material", "record_seed", "session_seed", "exchange_private", "seed_material"} {
		if bytes.Contains([]byte(output), []byte(forbidden)) {
			t.Fatal("CLI output contains a private storage field")
		}
	}
	if code, output = runCLI(t, "--offline", "--config", path, "--json", "local", "book", "export", bookID); code != 0 {
		t.Fatal("public export failed:", output)
	}
	var exported struct {
		Public bookstore.PublicExport `json:"public_export"`
	}
	if json.Unmarshal([]byte(output), &exported) != nil || len(exported.Public.Records) != 2 {
		t.Fatal("public export omitted signed records")
	}
	keysetWire, err := base64.RawURLEncoding.DecodeString(exported.Public.KeySetWireBase64URL)
	if err != nil {
		t.Fatal("invalid keyset wire encoding")
	}
	root, err := identity.LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	// Trust comes from the existing local root and accepted head, never from
	// an identity/key/epoch asserted by the incoming public export itself.
	_, err = nodekeys.Verify(keysetWire, nodekeys.VerificationContext{
		TrustedRoot: root.Public(), ExpectedBookID: bookID, ExpectedNodeID: root.NodeID(),
		AcceptedEpoch: 2, AcceptedDigest: shown.Book.KeySetDigest, Now: time.Now(),
	})
	if err != nil {
		t.Fatal("CLI formatting changed signed keyset wire bytes:", err)
	}
	for _, record := range exported.Public.Records {
		wire, err := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		if err != nil {
			t.Fatal("invalid record wire encoding")
		}
		canonical, err := addressbook.CanonicalPayload(wire)
		if err != nil || !bytes.Equal(canonical, wire) {
			t.Fatal("CLI formatting changed canonical record wire bytes")
		}
	}
}

func TestBookCLIRequiresExplicitPolicyAndPreservesUnknownOutcome(t *testing.T) {
	args := bookInitArguments()[3:]
	if _, err := parseBookCreate(args); err != nil {
		t.Fatal(err)
	}
	for index := 0; index < len(args); index += 2 {
		missing := append(append([]string(nil), args[:index]...), args[index+2:]...)
		if _, err := parseBookCreate(missing); err == nil {
			t.Fatalf("omitted %s was silently defaulted", args[index])
		}
	}
	err := bookCommandError(errors.Join(bookstore.ErrUnavailable, statestore.ErrCommitOutcomeUnknown))
	applied, outcome := mutationErrorOutcome(err)
	if applied || outcome != controlapi.MutationOutcomeIndeterminate {
		t.Fatal("unknown durable book publication was reported as a definite failure or success")
	}
	for _, action := range []string{"init", "publish-profile", "rotate-keys"} {
		args := []string{"local", "book", action}
		if !CommandMutates(args) || !BookResourceCommand(args) {
			t.Fatal("book write omitted from daemon mutation/idempotency boundaries")
		}
	}
}
