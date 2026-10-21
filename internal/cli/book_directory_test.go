package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

type presenceRuntimeFixture struct {
	calls    int
	revision int64
	book     string
	lifetime int64
	dryRun   bool
	result   bookstore.DirectoryResult
	err      error
}

func (f *presenceRuntimeFixture) PublishBookPresence(_ context.Context, revision int64, book string, lifetime int64, dryRun bool) (bookstore.DirectoryResult, error) {
	f.calls++
	f.revision = revision
	f.book = book
	f.lifetime = lifetime
	f.dryRun = dryRun
	return f.result, f.err
}

func TestPresenceCLIOnlyDelegatesObservedRuntimePublication(t *testing.T) {
	book := strings.Repeat("a", 64)
	f := &presenceRuntimeFixture{result: bookstore.DirectoryResult{Action: "publish-presence", Changed: true, BeforeRevision: 7, AfterRevision: 8}}
	g := globals{ctx: WithBookPresenceRuntime(context.Background(), f), daemon: true, json: true, revision: 7}
	var output bytes.Buffer
	if err := localBookPresence(g, []string{"publish", book, "--lifetime", "2m"}, &output); err != nil {
		t.Fatal(err)
	}
	if f.calls != 1 || f.book != book || f.revision != 7 || f.lifetime != 120 || f.dryRun {
		t.Fatal("runtime publication arguments changed")
	}
	for _, args := range [][]string{
		{"publish", book, "--lifetime", "2m", "--runtime-instance-id", strings.Repeat("b", 32)},
		{"publish", book, "--lifetime", "2m", "--file", "presence.json"},
		{"publish", book}, {"publish", book, "--lifetime", "0s"}, {"publish", book, "--lifetime", "301s"}, {"publish", book, "--lifetime", "1.5s"},
	} {
		if err := localBookPresence(g, args, io.Discard); err == nil {
			t.Fatal("untrusted/runtime or invalid TTL option accepted", args)
		}
	}
	if f.calls != 1 {
		t.Fatal("invalid CLI arguments reached daemon")
	}
	for _, changed := range []globals{{ctx: g.ctx, daemon: false, revision: 7}, {ctx: context.Background(), daemon: true, revision: 7}, {ctx: g.ctx, daemon: true, revision: -1}} {
		if err := localBookPresence(changed, []string{"publish", book, "--lifetime", "2m"}, io.Discard); err == nil {
			t.Fatal("offline/missing-owner/missing-CAS presence accepted")
		}
	}
	g.dryRun = true
	if err := localBookPresence(g, []string{"publish", book, "--lifetime", "30s"}, io.Discard); err != nil || !f.dryRun {
		t.Fatal("preview flag not passed to owning runtime", err)
	}
}

type directoryBrokenWriter struct{}

func (directoryBrokenWriter) Write([]byte) (int, error) { return 0, errors.New("output unavailable") }

func TestDirectoryOutputFailurePreservesActualMutationOutcome(t *testing.T) {
	for _, changed := range []bool{false, true} {
		g := globals{json: true, ctx: context.Background()}
		err := writeDirectoryResult(g, directoryBrokenWriter{}, bookstore.DirectoryResult{Changed: changed})
		var applied appliedCommandError
		if err == nil || errors.As(err, &applied) != changed {
			t.Fatal("lost actual directory mutation outcome", changed, err)
		}
	}
	for _, err := range []error{statestore.ErrCommitOutcomeUnknown, addressbook.ErrCommitUnknown} {
		if mapped := directoryCommandError(err); !errors.Is(mapped, configstore.ErrCommitOutcomeUnknown) {
			t.Fatal("directory uncertainty collapsed", mapped)
		}
	}
	f := &presenceRuntimeFixture{result: bookstore.DirectoryResult{Changed: true}, err: errors.New("runtime owner resume failed")}
	g := globals{ctx: WithBookPresenceRuntime(context.Background(), f), daemon: true, json: true, revision: 3}
	err := localBookPresence(g, []string{"publish", strings.Repeat("a", 64), "--lifetime", "30s"}, io.Discard)
	var applied appliedCommandError
	if !errors.As(err, &applied) {
		t.Fatal("post-commit resume error reported unapplied", err)
	}
}

func directoryCLIFixture(t *testing.T) (globals, *bookstore.Manager, string, time.Time) {
	t.Helper()
	path := seedConfig(t, configstore.DefaultConfig())
	store := openCLIStore(t, path)
	if code, out := runStoreDaemonCLI(t, store, "--json", "--revision", "0", "local", "identity", "init", "--name", "Directory CLI"); code != 0 {
		t.Fatal(out)
	}
	code, out := runStoreDaemonCLI(t, store, append([]string{"--json", "--revision", "0"}, bookInitArguments()...)...)
	if code != 0 {
		t.Fatal(out)
	}
	var created struct {
		Result bookstore.MutationResult `json:"result"`
	}
	if json.Unmarshal([]byte(out), &created) != nil {
		t.Fatal("missing book result")
	}
	root, err := identity.LoadStore(store)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	o := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 86400, PolicyLifetimeSeconds: 3600, CheckpointLifetimeSeconds: 900, GrantLifetimeSeconds: 3600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		o.RevocationSLA[action] = bookstore.GovernanceSLA{Immediate: true}
		o.ExpirySLA[action] = bookstore.GovernanceSLA{Immediate: true}
	}
	result, err := manager.InitGovernance(context.Background(), created.Result.AfterRevision, created.Result.BookID, o, now, false)
	if err != nil {
		t.Fatal(err)
	}
	return globals{ctx: context.Background(), stateStore: store, daemon: true, json: true, revision: result.AfterRevision}, manager, created.Result.BookID, now
}

func TestDirectoryCLIReadExportAndApplyPreserveSignedWireAndIndependentCAS(t *testing.T) {
	g, manager, book, now := directoryCLIFixture(t)
	before, _ := g.stateStore.ReadConfig(1 << 20)
	var listed bytes.Buffer
	if err := localBookDirectory(g, manager, []string{"list", book}, now, &listed); err != nil {
		t.Fatal(err)
	}
	var view struct {
		Directory bookstore.DirectoryView `json:"directory"`
	}
	if json.Unmarshal(listed.Bytes(), &view) != nil || len(view.Directory.Records) != 1 {
		t.Fatal("directory list missing own public record")
	}
	node := view.Directory.Records[0].NodeID
	if err := localBookDirectory(g, manager, []string{"show", book, node.String()}, now, io.Discard); err != nil {
		t.Fatal(err)
	}
	var exported bytes.Buffer
	if err := localBookDirectory(g, manager, []string{"export", book}, now, &exported); err != nil {
		t.Fatal(err)
	}
	var artifact struct {
		Bundle bookstore.DirectoryBundle `json:"directory_bundle"`
		Wire   string                    `json:"bundle_wire_base64url"`
	}
	if json.Unmarshal(exported.Bytes(), &artifact) != nil {
		t.Fatal("public export missing")
	}
	wire, err := base64.RawURLEncoding.DecodeString(artifact.Wire)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := bookstore.DecodeDirectoryBundle(wire)
	if err != nil || bundle.BookID != book || len(bundle.Records) != 1 {
		t.Fatal("CLI formatting modified signed wire", err)
	}
	input := filepath.Join(t.TempDir(), "directory.json")
	if _, err := controlapi.CreateToken(input); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, wire, 0600); err != nil {
		t.Fatal(err)
	}
	for _, preview := range []bool{true, false} {
		g.dryRun = preview
		if err := localBookDirectory(g, manager, []string{"apply", book, "--file", input}, now, io.Discard); err != nil {
			t.Fatal("exact public bundle failed import", err)
		}
	}
	g.revision--
	if err := localBookDirectory(g, manager, []string{"apply", book, "--file", input}, now, io.Discard); !errors.Is(err, bookstore.ErrRevisionConflict) {
		var command commandError
		if !errors.As(err, &command) || command.code != "book.revision_conflict" {
			t.Fatal("directory apply used wrong CAS namespace", err)
		}
	}
	after, _ := g.stateStore.ReadConfig(1 << 20)
	if !bytes.Equal(before, after) {
		t.Fatal("directory command rewrote node configuration")
	}
	for _, forbidden := range []string{"private_material", "record_seed", "session_seed", "exchange_private", "store_key"} {
		if strings.Contains(exported.String(), forbidden) {
			t.Fatal("directory CLI exported protected state", forbidden)
		}
	}
	if err := os.WriteFile(input, append([]byte(" "), wire...), 0600); err != nil {
		t.Fatal(err)
	}
	g.revision++
	if err := localBookDirectory(g, manager, []string{"apply", book, "--file", input}, now, io.Discard); err == nil {
		t.Fatal("nonexact bundle accepted")
	}
}
