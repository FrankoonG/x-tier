package realmsync

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

var (
	// ErrInvalidConfig reports a Config the service cannot run with.
	ErrInvalidConfig = errors.New("realmsync: invalid configuration")
	// ErrClosed reports a call after Close.
	ErrClosed = errors.New("realmsync: service is closed")
	// ErrUnreachable reports that no member could be reached for a call
	// that needs one (join, leave).
	ErrUnreachable = errors.New("realmsync: no member of the realm could be reached")
	// ErrNoSeedInbound reports a token request on a node with no node
	// inbound a token can describe (raw TCP with TLS or REALITY).
	ErrNoSeedInbound = errors.New("realmsync: no node inbound can seed a join token")
	// ErrUnknownRealm reports a realm this node holds no record of.
	ErrUnknownRealm = errors.New("realmsync: unknown realm")
	// ErrSyncBusy reports that the peers reached refused the call by their
	// summary rate (12 §6.2): this node called them too often from its
	// address. A *SyncBusyError carries when to retry.
	ErrSyncBusy = errors.New("realmsync: the peer is limiting sync calls from this node")
)

// SyncBusyError is ErrSyncBusy with the wait the peer asked for.
type SyncBusyError struct {
	// RetryAfter is at most SummaryInterval; zero when the peer named no
	// wait (an older build), in which case SummaryInterval is enough.
	RetryAfter time.Duration
}

func (e *SyncBusyError) Error() string {
	wait := e.RetryAfter
	if wait <= 0 {
		wait = SummaryInterval
	}
	return ErrSyncBusy.Error() + "; retry in " + strconv.Itoa(retrySeconds(wait)) + "s"
}

// retrySeconds rounds a wait up to whole seconds, at least one.
func retrySeconds(wait time.Duration) int {
	seconds := int((wait + time.Second - 1) / time.Second)
	return max(seconds, 1)
}

func (e *SyncBusyError) Is(target error) bool { return target == ErrSyncBusy }

// Default timings (12 §5.3, §2.1; default and changeable).
const (
	// PullInterval is how often each tree pulls from one member.
	PullInterval = 60 * time.Second
	// PushDebounce delays pushing local changes so bursts go together.
	PushDebounce = 2 * time.Second
	// PushFanout bounds the members an ordinary change is pushed to.
	PushFanout = 3
	// CallTimeout bounds one exchange with a peer.
	CallTimeout = 20 * time.Second
	// SummaryInterval is the sustained rate of summary calls of one
	// principal from one source: one per interval (12 §6.2).
	SummaryInterval = 10 * time.Second
	// SummaryBurst is how many summary calls of one principal from one
	// source are served back to back before the interval applies. The
	// rate guards the cost of computing heads for a caller that loops; it
	// is not a "once per 10 s" rule for honest callers. One operator
	// action can take two summaries in a few seconds (the panel's join
	// preview, then the apply; or two members behind one NAT sharing the
	// realm account and address), so the bucket holds two. Sustained
	// calls still get one summary per SummaryInterval, and a refusal
	// tells the caller when the next one will be served.
	SummaryBurst = 2
	// MaxStreamsPerPrincipal bounds concurrent sync connections of one
	// principal from one source (12 §6.2).
	MaxStreamsPerPrincipal = 4
	// tickInterval is the period of the maintenance loop.
	tickInterval = 15 * time.Second
	// rotationFanout bounds concurrent dials of an immediate rotation push.
	rotationFanout = 8
	// installWait bounds how long this node holds back the announcement
	// of an epoch it just adopted (the rotation it wrote, its card
	// republished at the epoch) until its own listeners take that epoch's
	// accounts (Config.AwaitKeys). The node it removed gets no grace
	// (11 §10.6-10.7), so past the bound the announcement goes out anyway;
	// a listener still behind then refuses only the first attempts, which
	// announceRetry repeats.
	installWait = 300 * time.Millisecond
	// announceRetry is the first wait before a node that adopted a new
	// epoch announces its card again to members that refused the new
	// account or could not be reached. It doubles for announceAttempts
	// attempts in all; after them the periodic exchange takes over.
	announceRetry    = 200 * time.Millisecond
	announceAttempts = 6
	// ExpediteInterval is the least time between two exchanges of one tree
	// that Expedite brings forward.
	ExpediteInterval = 15 * time.Second
)

// Config opens a Service.
type Config struct {
	// Store is the realm state machine; the service owns the directory
	// document stored beside its ledger.
	Store *realmstate.Store
	// Identity signs directory records.
	Identity *identity.Identity
	// Recipient is this node's key-delivery public key (11 §5.2),
	// published in its member_profile.
	Recipient realmkey.RecipientPublicKey
	// Dialer reaches peers' node inbounds. Nil disables every outgoing
	// call; the service then only serves.
	Dialer Dialer
	// OnKeysChanged is called after a committed change of the keyring (a
	// new realm, epoch or key, or a dropped realm). The caller recompiles
	// node accounts and routes (12 §12.2). It must not block.
	OnKeysChanged func()
	// AwaitKeys, when set, blocks until the data plane runs the node
	// accounts of key generation generation (KeyGeneration) or a later
	// one, or ctx ends. A node announces an epoch it adopted only once its
	// own listeners accept that epoch's accounts, so a member answering at
	// once with them is not refused (12 §12.2). Nil takes a committed
	// keyring as applied at once.
	AwaitKeys func(ctx context.Context, generation uint64) error
	// OnRoutesChanged is called after the route generation moved
	// (RouteGeneration). It must not block.
	OnRoutesChanged func()
	// Now defaults to time.Now.
	Now func() time.Time
}

// Service is the realm channel of one node: the sync server, the sync
// client and the realm operations built on them. It is safe for concurrent
// use.
type Service struct {
	store     *realmstate.Store
	node      *identity.Identity
	signer    addressbook.RecordSigner
	recipient realmkey.RecipientPublicKey
	dialer    Dialer
	onKeys    func()
	awaitKeys func(context.Context, uint64) error
	onRoutes  func()
	now       func() time.Time

	// installWait and announceRetry are the package defaults; tests may
	// shorten or lengthen them before the service is used.
	installWait   time.Duration
	announceRetry time.Duration

	// mu guards the directories and the local description. Network calls
	// never run under it.
	mu    sync.Mutex
	dirs  map[realm.TreeID]realmdir.Directory
	local LocalInfo

	limitMu   sync.Mutex
	summaries map[streamKey]time.Time
	streams   map[streamKey]int
	rotatedAt map[realm.RealmID]time.Time
	leaves    map[realm.RealmID]realmstate.LeaveRequest
	// reconciling marks the trees a reconcileTree runs for; reconcileAgain
	// asks the running one for another pass. suspects holds hidden
	// recipients per realm since first seen (resetSuspects).
	reconciling    map[realm.TreeID]bool
	reconcileAgain map[realm.TreeID]bool
	suspects       map[realm.RealmID]map[identity.NodeID]time.Time
	// parked keeps rotation records whose writer the view does not place
	// yet (parked.go).
	parked parkedRotations

	pushMu      sync.Mutex
	pushPending map[realm.TreeID]bool
	pushTimer   *time.Timer

	// links tracks the pushes down the tree (sync_tree.go).
	links linkState

	// expedite carries the trees whose exchange Expedite asked to bring
	// forward to the background loop (Run).
	expedite chan realm.TreeID
	// forceDue makes publishLocked republish every record of this node
	// (followReplaced). Guarded by mu.
	forceDue bool

	lifeMu sync.Mutex
	closed bool
	// active counts the background workers running now. Unlike workers,
	// it may be read while new work starts (a timer or a served request
	// starting work when none runs).
	active  atomic.Int64
	ctx     context.Context
	cancel  context.CancelFunc
	workers sync.WaitGroup

	// routeMu guards the route generation (RouteGeneration).
	routeMu     sync.Mutex
	routeDigest [32]byte
	routeGen    uint64
}

// Open loads the directories stored beside the realm ledger.
func Open(config Config) (*Service, error) {
	if config.Store == nil || config.Identity == nil {
		return nil, ErrInvalidConfig
	}
	signer, err := addressbook.NewIdentitySigner(config.Identity)
	if err != nil {
		return nil, ErrInvalidConfig
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}
	dirs, err := decodeDirectories(config.Store.Directory())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Service{
		store: config.Store, node: config.Identity, signer: signer, recipient: config.Recipient,
		dialer: config.Dialer, onKeys: config.OnKeysChanged, awaitKeys: config.AwaitKeys, onRoutes: config.OnRoutesChanged,
		now: now, installWait: installWait, announceRetry: announceRetry, dirs: dirs,
		summaries: map[streamKey]time.Time{}, streams: map[streamKey]int{}, pushPending: map[realm.TreeID]bool{},
		expedite: make(chan realm.TreeID, 16), ctx: ctx, cancel: cancel,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// A realm whose ledger entry is gone (left, removed) has no directory;
	// a held realm without one (state written by an older build) gets an
	// empty one.
	changed := false
	held := map[realm.TreeID]realm.RealmID{}
	for _, info := range s.store.Realms() {
		if info.Role == realmstate.RoleMember {
			held[info.Tree] = info.ID
		}
	}
	for tree := range s.dirs {
		if _, ok := held[tree]; !ok {
			delete(s.dirs, tree)
			changed = true
		}
	}
	for tree, id := range held {
		if dir, ok := s.dirs[tree]; !ok || dir.Self() != id {
			fresh, err := realmdir.New(id)
			if err != nil {
				return nil, err
			}
			s.dirs[tree] = fresh
			changed = true
		}
	}
	if changed {
		if err := s.saveLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Close stops the background loop and every outgoing call. It does not
// close the store.
func (s *Service) Close() error {
	s.lifeMu.Lock()
	if s.closed {
		s.lifeMu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	s.lifeMu.Unlock()
	s.pushMu.Lock()
	if s.pushTimer != nil {
		s.pushTimer.Stop()
	}
	s.pushMu.Unlock()
	s.workers.Wait()
	return nil
}

// goWork runs f in the background unless the service is closed.
func (s *Service) goWork(f func(ctx context.Context)) {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.closed {
		return
	}
	s.workers.Add(1)
	s.active.Add(1)
	go func() {
		defer s.workers.Done()
		defer s.active.Add(-1)
		f(s.ctx)
	}()
}

// Self returns this node's NodeID.
func (s *Service) Self() identity.NodeID { return s.node.NodeID() }

// Store returns the realm state machine (read-only use by the API layer).
func (s *Service) Store() *realmstate.Store { return s.store }

func (s *Service) env() realmdir.Env {
	return realmdir.Env{Keys: realmdir.KeyRingKeys{Ring: s.store.KeyRing(), Rosters: s.roster}, Now: s.now()}
}

// roster is the base roster the directory builds on: the members the realm
// state fixed by rotations and verified profiles.
func (s *Service) roster(id realm.RealmID) []identity.NodeID {
	members, err := s.store.Members(id)
	if err != nil {
		return nil
	}
	out := make([]identity.NodeID, 0, len(members))
	for _, m := range members {
		out = append(out, m.Node)
	}
	return out
}

func (s *Service) keysChanged() {
	if s.onKeys != nil {
		s.onKeys()
	}
}

// awaitInstalled waits, at most installWait, until the data plane runs the
// node accounts of key generation generation (Config.AwaitKeys).
func (s *Service) awaitInstalled(ctx context.Context, generation uint64) {
	if s.awaitKeys == nil {
		return
	}
	wait, cancel := context.WithTimeout(ctx, s.installWait)
	defer cancel()
	_ = s.awaitKeys(wait, generation)
}

// saveLocked commits the directories. The caller holds mu.
func (s *Service) saveLocked() error {
	data, err := encodeDirectories(s.dirs)
	if err != nil {
		return err
	}
	return s.store.SetDirectory(data)
}

// directory returns the directory of tree.
func (s *Service) directory(tree realm.TreeID) (realmdir.Directory, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, ok := s.dirs[tree]
	return dir, ok
}

// Trees lists the trees this node keeps a directory for.
func (s *Service) Trees() []realm.TreeID {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]realm.TreeID, 0, len(s.dirs))
	for tree := range s.dirs {
		out = append(out, tree)
	}
	slices.Sort(out)
	return out
}

// View returns the directory view of one tree (12 §4.1), for the API and
// the route planner.
func (s *Service) View(tree realm.TreeID) (realmdir.View, error) {
	dir, ok := s.directory(tree)
	if !ok {
		return realmdir.View{}, ErrUnknownRealm
	}
	return dir.View(s.env())
}

// DirectoryEvents returns the directory's local events of a realm.
func (s *Service) DirectoryEvents(tree realm.TreeID, id realm.RealmID) []realmdir.Event {
	dir, ok := s.directory(tree)
	if !ok {
		return nil
	}
	return dir.Events(id)
}

// currentRealms lists this node's realms it acts for: current or behind
// members that are not leaving. Kicked and departed realms are excluded.
func (s *Service) currentRealms() []realm.RealmID {
	var out []realm.RealmID
	for _, info := range s.store.Realms() {
		if info.Role != realmstate.RoleMember || info.Leaving {
			continue
		}
		if info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind {
			out = append(out, info.ID)
		}
	}
	return out
}

// NodeRealms is the realm input of an inbound compile (12 §9.1). The keyring
// is the store's live one; nothing is copied.
func (s *Service) NodeRealms() *xrayconfig.NodeRealms {
	return &xrayconfig.NodeRealms{Node: s.Self(), Keys: s.store.KeyRing(), Realms: s.currentRealms(), Removed: s.removedRealms()}
}

// removedRealms lists the realms a rotation removed this node from whose
// keys it still holds (the fork window): their old accounts keep answering
// catchup, so a member that missed the rotation can count this node as one
// of the two former members it takes the chain from (11 §10.5), as an
// honest removed node.
func (s *Service) removedRealms() []realm.RealmID {
	ring := s.store.KeyRing()
	var out []realm.RealmID
	for _, info := range s.store.Realms() {
		if info.Role != realmstate.RoleMember || info.Status != realmstate.StatusKicked {
			continue
		}
		if _, held := ring.Current(info.ID); held {
			out = append(out, info.ID)
		}
	}
	return out
}

// RouteRealms is the realm input of a route compile (13 §3).
func (s *Service) RouteRealms() *xrayconfig.RouteRealms {
	routes := &xrayconfig.RouteRealms{Self: s.Self(), Keys: s.store.KeyRing()}
	for _, tree := range s.Trees() {
		if view, err := s.View(tree); err == nil {
			routes.Trees = append(routes.Trees, view)
			if info, ok := s.store.Realm(view.Self); ok && info.Role == realmstate.RoleMember && info.Status == realmstate.StatusKicked {
				routes.Removed = append(routes.Removed, tree)
			}
		}
	}
	return routes
}

// KeyGeneration is the realm generation the reconcile key combines with the
// config revision (12 §12.2).
func (s *Service) KeyGeneration() uint64 { return s.store.KeyGeneration() }

// RouteGeneration changes whenever what routes are compiled from changes in
// the directories: a member's inbounds, its behind state, its Rendr and
// transit offers, the realms and epochs in view (13 §4.1: a changed record
// publishes a new outbound generation). Presence heartbeats are left out,
// so a heartbeat never recompiles anything (12 §6.1). Right after a
// rotation every other member is behind until its republished card
// arrives; without this, a route compiled in that moment would stay
// unavailable until the next key change.
func (s *Service) RouteGeneration() uint64 {
	s.routeMu.Lock()
	defer s.routeMu.Unlock()
	return s.routeGen
}

// routeProjection is the part of a node in view routes depend on.
type routeProjection struct {
	ID           identity.NodeID           `json:"id"`
	Tree         realm.TreeID              `json:"tree"`
	Realm        realm.RealmID             `json:"realm"`
	Decision     realm.Decision            `json:"tier"`
	Behind       bool                      `json:"behind"`
	RendrCapable bool                      `json:"rendr_capable"`
	Transit      realmdir.TransitOffer     `json:"transit"`
	Inbounds     []realmdir.InboundLocator `json:"inbounds"`
}

// refreshRoutes recomputes the route generation. It takes mu, so callers
// must not hold it.
func (s *Service) refreshRoutes() {
	routes := s.RouteRealms()
	view, err := localview.Build(routes.Self, routes.Trees...)
	if err != nil {
		return
	}
	nodes := make([]routeProjection, 0, len(view.Nodes))
	for _, n := range view.Nodes {
		nodes = append(nodes, routeProjection{ID: n.ID, Tree: n.Tree, Realm: n.Realm, Decision: n.Decision, Behind: n.Behind,
			RendrCapable: n.RendrCapable, Transit: n.Transit, Inbounds: n.Inbounds})
	}
	epochs := map[realm.RealmID]realm.Epoch{}
	for _, tree := range routes.Trees {
		for _, r := range tree.Realms {
			epochs[r.ID] = r.Epoch
		}
	}
	encoded, err := json.Marshal(struct {
		Nodes  []routeProjection             `json:"nodes"`
		Epochs map[realm.RealmID]realm.Epoch `json:"epochs"`
	}{nodes, epochs})
	if err != nil {
		return
	}
	digest := sha256.Sum256(encoded)
	s.routeMu.Lock()
	moved := digest != s.routeDigest
	if moved {
		s.routeDigest = digest
		s.routeGen++
	}
	s.routeMu.Unlock()
	if moved && s.onRoutes != nil {
		s.onRoutes()
	}
}

// observeLocked tells the realm state about the members the directory has
// verified (12 §3.3) and the effective display name. The caller holds mu.
func (s *Service) observeLocked(dir realmdir.Directory) {
	view, err := dir.View(s.env())
	if err != nil {
		return
	}
	for _, rv := range view.Realms {
		// Realms held as an ancestor keep their rosters too: an ancestor
		// acting in a descendant seals to every member (10 §4.3).
		info, known := s.store.Realm(rv.ID)
		if !rv.Held || !known || info.Status != realmstate.StatusCurrent {
			continue
		}
		for _, m := range rv.Members {
			// This node's own card counts too: the roster shows it behind
			// until its republished card is in the directory.
			if m.Profile == nil || m.ProfileEpoch < realm.FirstEpoch {
				continue
			}
			key, ok := decodeRecipient(m.Profile.KeyAgreementPublic)
			if !ok {
				continue
			}
			_ = s.store.ObserveMember(rv.ID, m.Node, key, m.ProfileEpoch)
		}
		if rv.DisplayName != "" && rv.DisplayName != info.Name {
			_ = s.store.SetName(rv.ID, rv.DisplayName)
		}
	}
}

func decodeRecipient(text string) ([32]byte, bool) {
	var key [32]byte
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(raw) != len(key) {
		return key, false
	}
	copy(key[:], raw)
	return key, true
}

// ingest applies a received batch to tree's directory and persists it.
func (s *Service) ingest(ctx context.Context, tree realm.TreeID, source realmdir.Source, bundle realmdir.Bundle) (realmdir.IngestResult, error) {
	result, err := s.ingestLocked(ctx, tree, source, bundle)
	if result.Applied > 0 || len(result.Pruned) > 0 {
		s.refreshRoutes()
		// The tree may have changed: a link, a mark, a grant, a new
		// holder (reconcileTree).
		s.scheduleReconcile(tree)
	}
	if result.Applied > 0 {
		// The view may place the writer of a parked rotation now.
		s.retryParked(ctx, tree)
	}
	return result, err
}

func (s *Service) ingestLocked(ctx context.Context, tree realm.TreeID, source realmdir.Source, bundle realmdir.Bundle) (realmdir.IngestResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, ok := s.dirs[tree]
	if !ok {
		return realmdir.IngestResult{}, ErrUnknownRealm
	}
	next, result, err := dir.Ingest(ctx, s.env(), source, bundle)
	if err != nil {
		return result, err
	}
	if result.Applied == 0 && len(result.Pruned) == 0 {
		return result, nil
	}
	s.dirs[tree] = next
	s.observeLocked(next)
	return result, s.saveLocked()
}
