package controlserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// bookBarrierProbe records the daemon's book-security barrier, which must
// surround committed book changes that do not own their own barrier.
type bookBarrierProbe struct {
	mu     sync.Mutex
	events []string
}

func (*bookBarrierProbe) Status(context.Context) (controlapi.DaemonStatus, error) {
	return controlapi.DaemonStatus{}, nil
}
func (p *bookBarrierProbe) PauseBookSecurity(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, "pause")
	return nil
}
func (p *bookBarrierProbe) ResumeBookSecurity(context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.events = append(p.events, "resume")
	return nil
}
func (p *bookBarrierProbe) take() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	events := p.events
	p.events = nil
	return events
}

type bookDomainFixture struct {
	server  *Server
	store   *statestore.Store
	token   string
	probe   *bookBarrierProbe
	bookID  string
	joinID  string
	nodeID  string
	request func(method, path string, payload any) (int, []byte)
}

func newBookDomainFixture(t *testing.T) bookDomainFixture {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	store, err := statestore.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	root, err := identity.CreateStore(store)
	if err != nil {
		t.Fatal(err)
	}
	cfg := configstore.DefaultConfig()
	cfg.Node.NodeID, cfg.Node.PublicKey = root.NodeID().String(), root.Public().PublicKey
	cfg.Node.RendrCapable = true
	if err := configstore.SaveStore(store, cfg); err != nil {
		t.Fatal(err)
	}
	manager, err := bookstore.NewManager(store, root)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC()
	created, err := manager.Create(ctx, 0, bookstore.CreateOptions{Name: "Panel test", Governance: bookstore.GovernanceSingleAdmin, CheckpointMaxAgeSeconds: 900, MaxRecordLifetimeSeconds: 86400, MaxFutureSkewSeconds: 60, KeyLifetimeSeconds: 604800, Profile: bookstore.Profile{DisplayName: "Panel node"}}, now, false)
	if err != nil {
		t.Fatal(err)
	}
	governance := bookstore.GovernanceOptions{Rules: membership.Rules{Governance: membership.Governance, GrantCompatibility: membership.InvalidatePrevious, ControlVisibility: membership.FullBook, CommonSettings: []string{}}, AuthorityLifetimeSeconds: 86400, PolicyLifetimeSeconds: 3600, CheckpointLifetimeSeconds: 900, GrantLifetimeSeconds: 3600, SessionLifetimeSeconds: 60, RevocationSLA: map[membership.Action]bookstore.GovernanceSLA{}, ExpirySLA: map[membership.Action]bookstore.GovernanceSLA{}}
	for _, action := range []membership.Action{membership.Admit, membership.Sync, membership.Relay, membership.Forward, membership.Admin, membership.UserEgress, membership.CredentialDelivery, membership.BootstrapAction} {
		governance.RevocationSLA[action] = bookstore.GovernanceSLA{Immediate: true}
		governance.ExpirySLA[action] = bookstore.GovernanceSLA{Immediate: true}
	}
	initialized, err := manager.InitGovernance(ctx, created.AfterRevision, created.BookID, governance, now, false)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := manager.PrepareJoin(ctx, initialized.AfterRevision, strings.Repeat("e", 64), "members", 3600, now, false)
	if err != nil {
		t.Fatal(err)
	}
	probe := &bookBarrierProbe{}
	serverCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := StartOwnedStore(serverCtx, "127.0.0.1:0", store, path, probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	forbidDomainCLIExecution(server)
	token, err := controlapi.ReadStoreToken(store, statestore.ControlToken)
	if err != nil {
		t.Fatal(err)
	}
	fixture := bookDomainFixture{server: server, store: store, token: token, probe: probe, bookID: created.BookID, joinID: prepared.Request.RequestID, nodeID: root.NodeID().String()}
	fixture.request = func(method, path string, payload any) (int, []byte) {
		t.Helper()
		var body []byte
		if payload != nil {
			if body, err = json.Marshal(payload); err != nil {
				t.Fatal(err)
			}
		}
		status, response, err := controlapi.AuthenticatedRequestTokenContext(context.Background(), server.Addr(), token, method, path, body)
		if err != nil {
			t.Fatal(err)
		}
		return status, response
	}
	return fixture
}

func bookReadBody(bookID string) controlapi.BookReadRequest {
	return controlapi.BookReadRequest{APIVersion: controlapi.DomainAPIVersion, BookID: bookID}
}

func TestDomainBookReadsUseBooksRevisionAndDropExchangeWires(t *testing.T) {
	f := newBookDomainFixture(t)

	status, body := f.request(http.MethodGet, controlapi.DomainBooksPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"revision_scope":"books"`)) || !bytes.Contains(body, []byte(`"revision":3`)) || !bytes.Contains(body, []byte(f.bookID)) {
		t.Fatalf("book list=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookShowPath, bookReadBody(f.bookID)); status != http.StatusOK || !bytes.Contains(body, []byte(`"book":{`)) {
		t.Fatalf("book show=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookShowPath, bookReadBody(strings.Repeat("f", 64))); status != http.StatusNotFound || !bytes.Contains(body, []byte("book.unknown")) {
		t.Fatalf("unknown book=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookShowPath, controlapi.BookReadRequest{APIVersion: controlapi.DomainAPIVersion}); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.arguments")) {
		t.Fatalf("missing book_id=%d %s", status, body)
	}
	extra := bookReadBody(f.bookID)
	extra.InviteID = strings.Repeat("1", 32)
	if status, body := f.request(http.MethodPost, controlapi.DomainBookShowPath, extra); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.arguments")) {
		t.Fatalf("unexpected field=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookGovernancePath, bookReadBody(f.bookID)); status != http.StatusOK || !bytes.Contains(body, []byte(`"governance":{`)) {
		t.Fatalf("governance=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookDirectoryPath, bookReadBody(f.bookID)); status != http.StatusOK || !bytes.Contains(body, []byte(`"directory":{`)) {
		t.Fatalf("directory=%d %s", status, body)
	}
	directoryShow := bookReadBody(f.bookID)
	directoryShow.NodeID = "not-a-node"
	if status, body := f.request(http.MethodPost, controlapi.DomainBookDirectoryShowPath, directoryShow); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.directory_arguments")) {
		t.Fatalf("directory show invalid node=%d %s", status, body)
	}
	other := forwardingTestNodes(t)[2].NodeID().String()
	directoryShow.NodeID = other
	if status, body := f.request(http.MethodPost, controlapi.DomainBookDirectoryShowPath, directoryShow); status != http.StatusNotFound || !bytes.Contains(body, []byte("book.directory_node_unknown")) {
		t.Fatalf("directory show unknown node=%d %s", status, body)
	}
	auth := bookReadBody(f.bookID)
	auth.NodeID = f.nodeID
	if status, body := f.request(http.MethodPost, controlapi.DomainBookNodeAuthPath, auth); status != http.StatusOK || !bytes.Contains(body, []byte(`"inbounds":[]`)) {
		t.Fatalf("node auth=%d %s", status, body)
	}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookInvitesPath, bookReadBody(f.bookID)); status != http.StatusOK || !bytes.Contains(body, []byte(`"invitations":{`)) {
		t.Fatalf("invites=%d %s", status, body)
	}
	inviteShow := bookReadBody(f.bookID)
	inviteShow.InviteID = strings.Repeat("1", 32)
	if status, body := f.request(http.MethodPost, controlapi.DomainBookInviteShowPath, inviteShow); status != http.StatusNotFound || !bytes.Contains(body, []byte("book.invite_unknown")) {
		t.Fatalf("unknown invite=%d %s", status, body)
	}

	status, body = f.request(http.MethodGet, controlapi.DomainBookEnrollmentsPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(f.joinID)) || !bytes.Contains(body, []byte(`"revision":3`)) || bytes.Contains(body, []byte("wire_base64url")) {
		t.Fatalf("enrollments=%d %s", status, body)
	}
	show := controlapi.BookEnrollmentReadRequest{APIVersion: controlapi.DomainAPIVersion, JoinRequestID: f.joinID}
	status, body = f.request(http.MethodPost, controlapi.DomainBookEnrollmentShowPath, show)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"state":"pending-invitation"`)) || bytes.Contains(body, []byte("wire_base64url")) {
		t.Fatalf("enrollment show=%d %s", status, body)
	}

	// Daemon-owned book reads need the owning daemon.
	for _, path := range []string{controlapi.DomainBookSyncStatusPath, controlapi.DomainBookBootstrapStatusPath} {
		if status, body := f.request(http.MethodPost, path, controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion}); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("book.runtime_required")) {
			t.Fatalf("%s without daemon=%d %s", path, status, body)
		}
	}
	assertDomainNeverEnteredCLI(t, f.server)
}

func TestDomainBookMutationsUseTheBooksCASNotTheConfigRevision(t *testing.T) {
	f := newBookDomainFixture(t)
	mutation := func(revision int64, requestID string) controlapi.DomainMutationRequest {
		return domainMutationRequest(revision, requestID)
	}
	cancel := controlapi.BookEnrollmentCancelRequest{DomainMutationRequest: mutation(0, "f1000000000000000000000000000001"), JoinRequestID: f.joinID}
	// Revision 0 is the current CONFIGURATION revision; the books revision is 3.
	if status, body := f.request(http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, cancel); status != http.StatusConflict || !bytes.Contains(body, []byte("book.revision_conflict")) || !bytes.Contains(body, []byte(`"outcome":"not_applied"`)) {
		t.Fatalf("config revision accepted for a books CAS=%d %s", status, body)
	}
	if events := f.probe.take(); !reflect.DeepEqual(events, []string{"pause", "resume"}) {
		t.Fatal("committed book mutation did not run inside the book-security barrier", events)
	}

	cancel.Revision, cancel.RequestID, cancel.DryRun = 3, "f1000000000000000000000000000002", true
	status, body := f.request(http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, cancel)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"dry_run":true`)) || !bytes.Contains(body, []byte(`"after_revision":4`)) || bytes.Contains(body, []byte("wire_base64url")) {
		t.Fatalf("dry-run cancel=%d %s", status, body)
	}
	if events := f.probe.take(); len(events) != 0 {
		t.Fatal("dry run paused live book sessions", events)
	}
	_, after := f.request(http.MethodGet, controlapi.DomainBookEnrollmentsPath, nil)
	if !bytes.Contains(after, []byte(`"revision":3`)) || !bytes.Contains(after, []byte("pending-invitation")) {
		t.Fatalf("dry run changed the books inventory: %s", after)
	}

	cancel.DryRun, cancel.RequestID = false, "f1000000000000000000000000000003"
	status, body = f.request(http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, cancel)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"revision_scope":"books"`)) || !bytes.Contains(body, []byte(`"after_revision":4`)) || !bytes.Contains(body, []byte(`"state":"canceled"`)) {
		t.Fatalf("cancel=%d %s", status, body)
	}
	if events := f.probe.take(); !reflect.DeepEqual(events, []string{"pause", "resume"}) {
		t.Fatal("cancel barrier", events)
	}
	// Replaying the request_id returns the recorded result without a second commit.
	if status, replay := f.request(http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, cancel); status != http.StatusOK || !bytes.Equal(replay, body) {
		t.Fatalf("replay=%d %s", status, replay)
	}
	if events := f.probe.take(); len(events) != 0 {
		t.Fatal("replay executed again", events)
	}
	cfg, err := configstore.LoadStoreExisting(f.store)
	if err != nil || cfg.Revision != 0 {
		t.Fatal("a books commit advanced the configuration revision", cfg.Revision, err)
	}

	revoke := controlapi.BookInviteRevokeRequest{DomainMutationRequest: mutation(4, "f1000000000000000000000000000004"), BookID: f.bookID, InviteID: strings.Repeat("1", 32)}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookInviteRevokePath, revoke); status != http.StatusNotFound || !bytes.Contains(body, []byte("book.invite_unknown")) {
		t.Fatalf("revoke unknown=%d %s", status, body)
	}
	revoke.InviteID, revoke.RequestID = "", "f1000000000000000000000000000005"
	if status, body := f.request(http.MethodPost, controlapi.DomainBookInviteRevokePath, revoke); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.invite_arguments")) {
		t.Fatalf("revoke without invite=%d %s", status, body)
	}
	if events := f.probe.take(); !reflect.DeepEqual(events, []string{"pause", "resume"}) {
		t.Fatal("revoke barrier", events)
	}

	// Sync pull and presence publication are daemon-owned.
	pull := controlapi.BookSyncPullRequest{DomainMutationRequest: mutation(4, "f1000000000000000000000000000006"), BookID: f.bookID, PeerNodeID: f.nodeID, Target: "127.0.0.1:1", InboundID: "node-entry"}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookSyncPullPath, pull); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("book.runtime_required")) {
		t.Fatalf("pull without daemon=%d %s", status, body)
	}
	pull.DryRun, pull.RequestID = true, "f1000000000000000000000000000007"
	if status, body := f.request(http.MethodPost, controlapi.DomainBookSyncPullPath, pull); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.sync_dry_run_unsupported")) {
		t.Fatalf("dry-run pull=%d %s", status, body)
	}
	presence := controlapi.BookPresencePublishRequest{DomainMutationRequest: mutation(4, "f1000000000000000000000000000008"), BookID: f.bookID, LifetimeSeconds: 60}
	if status, body := f.request(http.MethodPost, controlapi.DomainBookPresencePublishPath, presence); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("book.runtime_required")) {
		t.Fatalf("presence without daemon=%d %s", status, body)
	}
	presence.LifetimeSeconds, presence.RequestID = 301, "f1000000000000000000000000000009"
	if status, body := f.request(http.MethodPost, controlapi.DomainBookPresencePublishPath, presence); status != http.StatusBadRequest || !bytes.Contains(body, []byte("book.presence_arguments")) {
		t.Fatalf("presence lifetime=%d %s", status, body)
	}
	// Daemon-owned operations hold their own barrier; none was taken here.
	if events := f.probe.take(); len(events) != 0 {
		t.Fatal("daemon-owned book operation took an outer barrier", events)
	}
	assertDomainNeverEnteredCLI(t, f.server)
}

func TestDomainBooksRequireTheProtectedStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	server := startTestServer(t, path)
	forbidDomainCLIExecution(server)
	if status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainBooksPath, nil); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("book.store_required")) {
		t.Fatalf("book list without store=%d %s", status, body)
	}
	cancel := controlapi.BookEnrollmentCancelRequest{DomainMutationRequest: domainMutationRequest(0, "f200000000000000000000000000000a"), JoinRequestID: strings.Repeat("1", 32)}
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, cancel); status != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("book.store_required")) {
		t.Fatalf("cancel without store=%d %s", status, body)
	}
	assertDomainNeverEnteredCLI(t, server)
}

// bookDaemonProbe stands in for the owning daemon's book runtime. Pull and
// presence own their barrier inside the daemon, so the control server must not
// pause around them.
type bookDaemonProbe struct {
	bookBarrierProbe
	pullErr error
}

func (p *bookDaemonProbe) BookSyncStatus(context.Context) (any, error) {
	return map[string]any{"addr": "127.0.0.1:1"}, nil
}
func (p *bookDaemonProbe) PullBook(_ context.Context, revision int64, bookID, _, _, _ string) (bookstore.SyncResult, error) {
	p.mu.Lock()
	p.events = append(p.events, "pull")
	p.mu.Unlock()
	result := bookstore.SyncResult{BookID: bookID, BeforeRevision: revision, AfterRevision: revision + 1, RevisionScope: bookstore.RevisionScope, Changed: true}
	return result, p.pullErr
}
func (p *bookDaemonProbe) PublishBookPresence(_ context.Context, revision int64, bookID string, _ int64, dryRun bool) (bookstore.DirectoryResult, error) {
	p.mu.Lock()
	p.events = append(p.events, "presence")
	p.mu.Unlock()
	return bookstore.DirectoryResult{Action: "presence", BookID: bookID, BeforeRevision: revision, AfterRevision: revision + 1, RevisionScope: bookstore.RevisionScope, DryRun: dryRun, Changed: true, Outcomes: []string{}, Skipped: []bookstore.DirectorySkip{}}, nil
}

func TestDomainBookDaemonOperationsReportTheBooksRevisionTransition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := configstore.Save(path, configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	probe := &bookDaemonProbe{}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	server, err := Start(ctx, "127.0.0.1:0", path, probe)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	forbidDomainCLIExecution(server)

	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainBookSyncStatusPath, controlapi.DomainRequest{APIVersion: controlapi.DomainAPIVersion}); status != http.StatusOK || !bytes.Contains(body, []byte(`"sync":{"addr"`)) {
		t.Fatalf("sync status=%d %s", status, body)
	}
	bookID := strings.Repeat("a", 64)
	pull := controlapi.BookSyncPullRequest{DomainMutationRequest: domainMutationRequest(7, "f3000000000000000000000000000001"), BookID: bookID, PeerNodeID: "peer", Target: "127.0.0.1:1", InboundID: "node-entry"}
	status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainBookSyncPullPath, pull)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"revision_scope":"books"`)) || !bytes.Contains(body, []byte(`"before_revision":7`)) || !bytes.Contains(body, []byte(`"after_revision":8`)) || !bytes.Contains(body, []byte(`"outcome":"applied"`)) {
		t.Fatalf("pull=%d %s", status, body)
	}
	if events := probe.take(); !reflect.DeepEqual(events, []string{"pull"}) {
		t.Fatal("pull took an outer barrier the daemon's own pause would deadlock on", events)
	}
	// A pull that committed and then failed is reported as applied.
	probe.mu.Lock()
	probe.pullErr = bookstore.ErrUnavailable
	probe.mu.Unlock()
	pull.RequestID = "f3000000000000000000000000000002"
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainBookSyncPullPath, pull)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"ok":false`)) || !bytes.Contains(body, []byte(`"applied":true`)) {
		t.Fatalf("committed pull failure=%d %s", status, body)
	}
	probe.take()

	presence := controlapi.BookPresencePublishRequest{DomainMutationRequest: domainMutationRequest(8, "f3000000000000000000000000000003"), BookID: bookID, LifetimeSeconds: 60}
	presence.DryRun = true
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainBookPresencePublishPath, presence)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"dry_run":true`)) || !bytes.Contains(body, []byte(`"before_revision":8`)) || bytes.Contains(body, []byte(`"outcome"`)) {
		t.Fatalf("presence dry run=%d %s", status, body)
	}
	if events := probe.take(); !reflect.DeepEqual(events, []string{"presence"}) {
		t.Fatal("presence barrier", events)
	}
	assertDomainNeverEnteredCLI(t, server)
}
