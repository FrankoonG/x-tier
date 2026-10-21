package bookruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const maxNodePrefix = 4 << 10
const maxNodeResponse = 2 << 20
const maxNodeRecord = 64 << 10
const maxNodeServiceSessions = 8

var ErrNodeProtocol = errors.New("bookruntime: invalid address-sync control frame")
var ErrNodeExchange = errors.New("bookruntime: authenticated address-sync exchange failed")

type NodeOptions struct {
	BookID      string
	InboundID   string
	Listen      string
	MaxSessions int
	Budget      time.Duration
}
type NodeStatus struct {
	Addr        string `json:"addr,omitempty"`
	BookID      string `json:"book_id,omitempty"`
	InboundID   string `json:"inbound_id,omitempty"`
	Paused      bool   `json:"paused"`
	Closed      bool   `json:"closed"`
	ServerInUse int    `json:"server_in_use"`
	ClientInUse int    `json:"client_in_use"`
	MaxSessions int    `json:"max_sessions"`
	LastError   string `json:"last_error,omitempty"`
}
type NodeService struct {
	ctx                            context.Context
	cancel                         context.CancelFunc
	store                          *statestore.Store
	opts                           NodeOptions
	listener                       net.Listener
	addr                           string
	acceptDone, closeDone          chan struct{}
	gate                           chan struct{}
	closeOnce                      sync.Once
	mu                             sync.Mutex
	changed                        chan struct{}
	paused, closed, listenerFailed bool
	version                        uint64
	generation                     context.Context
	cancelGeneration, buildCancel  context.CancelFunc
	owner                          *nodesession.Owner
	manager                        *bookstore.Manager
	authority                      *bookstore.NodeSessionAuthority
	servers, clients               int
	lastError                      string
	closeErr                       error
	stopParent                     func() bool
}

func (*NodeService) String() string   { return "[REDACTED owned node service]" }
func (*NodeService) GoString() string { return "[REDACTED owned node service]" }

func nodeDigest(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	var b byte
	for _, v := range raw {
		b |= v
	}
	return b != 0
}
func normalizeNodeOptions(o NodeOptions) (NodeOptions, error) {
	if o.MaxSessions == 0 {
		o.MaxSessions = maxNodeServiceSessions
	}
	if o.Budget == 0 {
		o.Budget = 10 * time.Second
	}
	if o.MaxSessions < 1 || o.MaxSessions > maxNodeServiceSessions || o.Budget <= 0 || o.Budget > time.Minute {
		return NodeOptions{}, ErrConfig
	}
	if o.BookID == "" && o.InboundID == "" && o.Listen == "" {
		return o, nil
	}
	if !nodeDigest(o.BookID, 32) || !inboundToken(o.InboundID) || len(o.InboundID) > 64 || o.Listen == "" {
		return NodeOptions{}, ErrConfig
	}
	if _, err := literalAddress(o.Listen, true); err != nil {
		return NodeOptions{}, err
	}
	return o, nil
}

// NewNodeService owns one direct authenticated control-pull listener/controller.
// It never owns store, discovers peers, changes membership, or applies exports.
func NewNodeService(ctx context.Context, store *statestore.Store, opts NodeOptions) (*NodeService, error) {
	if ctx == nil || ctx.Err() != nil || store == nil {
		return nil, ErrConfig
	}
	opts, err := normalizeNodeOptions(opts)
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	s := &NodeService{ctx: owned, cancel: cancel, store: store, opts: opts, acceptDone: make(chan struct{}), closeDone: make(chan struct{}), gate: make(chan struct{}, 1), changed: make(chan struct{}), paused: true}
	s.gate <- struct{}{}
	if err := s.Resume(ctx); err != nil {
		cancel()
		return nil, err
	}
	if opts.Listen != "" {
		address, _ := literalAddress(opts.Listen, true)
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
		if err != nil {
			s.invalidate()
			if s.owner != nil {
				_ = s.owner.Close(context.Background())
			}
			cancel()
			return nil, err
		}
		s.listener = listener
		s.addr = listener.Addr().String()
		go s.acceptLoop()
	} else {
		close(s.acceptDone)
	}
	s.mu.Lock()
	s.stopParent = context.AfterFunc(ctx, s.initiateClose)
	s.mu.Unlock()
	if ctx.Err() != nil {
		_ = s.Close(context.Background())
		return nil, ErrClosed
	}
	return s, nil
}
func (s *NodeService) notifyLocked() { close(s.changed); s.changed = make(chan struct{}) }
func (s *NodeService) lockGate(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.gate:
		return nil
	}
}
func (s *NodeService) unlockGate() { s.gate <- struct{}{} }
func (s *NodeService) invalidate() {
	s.mu.Lock()
	s.paused = true
	s.version++
	generation, build := s.cancelGeneration, s.buildCancel
	s.notifyLocked()
	s.mu.Unlock()
	if generation != nil {
		generation()
	}
	if build != nil {
		build()
	}
}
func (s *NodeService) drain(ctx context.Context) error {
	s.mu.Lock()
	owner := s.owner
	s.mu.Unlock()
	if owner != nil {
		if err := owner.Close(ctx); err != nil {
			return errors.Join(ErrShutdownIncomplete, err)
		}
	}
	for {
		s.mu.Lock()
		if s.servers == 0 && s.clients == 0 {
			if s.owner == owner {
				s.owner = nil
				s.manager = nil
				s.authority = nil
			}
			s.mu.Unlock()
			return nil
		}
		changed := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return errors.Join(ErrShutdownIncomplete, ctx.Err())
		case <-changed:
		}
	}
}
func (s *NodeService) Pause(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrConfig
	}
	s.invalidate()
	if err := s.lockGate(ctx); err != nil {
		return errors.Join(ErrShutdownIncomplete, err)
	}
	defer s.unlockGate()
	s.invalidate()
	if err := s.drain(ctx); err != nil {
		s.setError("pause_incomplete")
		return err
	}
	return nil
}
func (s *NodeService) Resume(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrConfig
	}
	s.mu.Lock()
	version := s.version
	s.mu.Unlock()
	if err := s.lockGate(ctx); err != nil {
		return err
	}
	defer s.unlockGate()
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		return ErrClosed
	}
	if s.listenerFailed {
		s.mu.Unlock()
		return ErrListener
	}
	if s.version != version {
		s.mu.Unlock()
		return ErrPaused
	}
	if !s.paused {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	if err := s.drain(ctx); err != nil {
		return err
	}
	build, cancel := context.WithCancel(s.ctx)
	stopCaller := context.AfterFunc(ctx, cancel)
	s.mu.Lock()
	stale := s.version != version || s.closed
	if !stale {
		s.buildCancel = cancel
	}
	s.mu.Unlock()
	if stale {
		stopCaller()
		cancel()
		return ErrPaused
	}
	owner, err := nodesession.NewOwner(nodesession.AddressSync, s.opts.MaxSessions)
	var manager *bookstore.Manager
	var authority *bookstore.NodeSessionAuthority
	if err == nil && s.opts.Listen != "" {
		manager, _, err = loadManager(build, s.store)
		if err == nil {
			authority, err = manager.NodeSessionAuthority(build, s.opts.BookID)
		}
	}
	stopCaller()
	s.mu.Lock()
	s.buildCancel = nil
	if err == nil && (build.Err() != nil || ctx.Err() != nil || s.closed || s.version != version) {
		err = ErrPaused
	}
	if err == nil {
		s.owner = owner
		s.manager = manager
		s.authority = authority
		s.generation = build
		s.cancelGeneration = cancel
		s.paused = false
		s.lastError = ""
		s.notifyLocked()
	} else {
		s.lastError = "resume_failed"
	}
	s.mu.Unlock()
	if err != nil {
		cancel()
		if owner != nil {
			_ = owner.Close(context.Background())
		}
	}
	return err
}

type nodeJob struct {
	ctx, revocation context.Context
	owner           *nodesession.Owner
	manager         *bookstore.Manager
	authority       *bookstore.NodeSessionAuthority
	finish          func()
}

func (s *NodeService) begin(ctx context.Context, server bool) (nodeJob, error) {
	if ctx == nil {
		return nodeJob{}, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nodeJob{}, err
	}
	s.mu.Lock()
	if s.closed || s.ctx.Err() != nil {
		s.mu.Unlock()
		return nodeJob{}, ErrClosed
	}
	if s.paused || s.generation == nil || s.generation.Err() != nil {
		s.mu.Unlock()
		return nodeJob{}, ErrPaused
	}
	if s.owner == nil || s.clients+s.servers >= s.opts.MaxSessions || server && (s.authority == nil || s.manager == nil) {
		s.mu.Unlock()
		return nodeJob{}, ErrCapacity
	}
	job := nodeJob{revocation: s.generation, owner: s.owner, manager: s.manager, authority: s.authority}
	if server {
		s.servers++
	} else {
		s.clients++
	}
	s.notifyLocked()
	s.mu.Unlock()
	owned, cancel := context.WithTimeout(ctx, s.opts.Budget)
	stop := context.AfterFunc(job.revocation, cancel)
	job.ctx = owned
	var once sync.Once
	job.finish = func() {
		once.Do(func() {
			stop()
			cancel()
			s.mu.Lock()
			if server {
				s.servers--
			} else {
				s.clients--
			}
			s.notifyLocked()
			s.mu.Unlock()
		})
	}
	return job, nil
}
func (s *NodeService) acceptLoop() {
	defer close(s.acceptDone)
	for {
		raw, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closing := s.closed
			if !closing {
				s.listenerFailed = true
				s.lastError = "listener_failed"
			}
			s.mu.Unlock()
			if !closing {
				s.invalidate()
			}
			return
		}
		job, err := s.begin(s.ctx, true)
		if err != nil {
			_ = raw.Close()
			continue
		}
		go func() {
			defer job.finish()
			if err := s.serve(job, raw); err != nil && job.ctx.Err() == nil {
				s.setError("server_exchange_failed")
			}
		}()
	}
}
func nodeManifest(book string, source, target identity.NodeID, inbound string) (string, error) {
	if !nodeDigest(book, 32) || !inboundToken(inbound) || len(inbound) > 64 || source == target {
		return "", ErrNodeProtocol
	}
	if _, err := identity.ParseNodeID(source.String()); err != nil {
		return "", ErrNodeProtocol
	}
	if _, err := identity.ParseNodeID(target.String()); err != nil {
		return "", ErrNodeProtocol
	}
	raw, err := addressbook.CanonicalPayload(mustJSON(struct {
		Book    string              `json:"book_id"`
		Source  identity.NodeID     `json:"source"`
		Target  identity.NodeID     `json:"target"`
		Inbound string              `json:"inbound"`
		Service nodesession.Service `json:"service"`
	}{book, source, target, inbound, nodesession.AddressSync}))
	if err != nil {
		return "", ErrNodeProtocol
	}
	sum := sha256.Sum256(append([]byte("xtier/direct-address-sync-descriptor/v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}
func mustJSON(v any) []byte { raw, _ := json.Marshal(v); return raw }
func validateNodeBinding(b nodesession.ExpectedBinding, book string, local identity.NodeID, inbound string) error {
	want, err := nodeManifest(book, b.SourceNodeID, local, inbound)
	if err != nil || b.BookID != book || b.TargetNodeID != local || b.InboundID != inbound || b.Mode != nodesession.Hop || b.Service != nodesession.AddressSync || b.ClaimedNodeID != b.SourceNodeID || b.ClaimedPrincipal != b.SourceNodeID.String() || b.PrincipalClass != "node" || b.ManifestDigest != want || !nodeDigest(b.RequestID, 16) || !nodeDigest(b.Nonce, 32) {
		return ErrNodeProtocol
	}
	return nil
}
func readNodeFrame(r io.Reader, max int) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, ErrNodeProtocol
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > uint32(max) {
		return nil, ErrNodeProtocol
	}
	raw := make([]byte, int(n))
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, ErrNodeProtocol
	}
	return raw, nil
}
func writeNodeFrame(w io.Writer, raw []byte, max int) error {
	if len(raw) == 0 || len(raw) > max {
		return ErrNodeProtocol
	}
	header := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	for _, part := range [][]byte{header, raw} {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil || n <= 0 || n > len(part) {
				return ErrNodeExchange
			}
			part = part[n:]
		}
	}
	return nil
}
func decodeNodeJSON(raw []byte, dst any, canonical bool) error {
	if canonical {
		normalized, err := addressbook.CanonicalPayload(raw)
		if err != nil || !bytes.Equal(raw, normalized) {
			return ErrNodeProtocol
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(dst) != nil || d.Decode(new(any)) != io.EOF {
		return ErrNodeProtocol
	}
	round, err := json.Marshal(dst)
	if err != nil {
		return ErrNodeProtocol
	}
	if canonical {
		round, err = addressbook.CanonicalPayload(round)
		if err != nil {
			return ErrNodeProtocol
		}
	}
	if !bytes.Equal(round, raw) {
		return ErrNodeProtocol
	}
	return nil
}
func (s *NodeService) serve(job nodeJob, raw net.Conn) error {
	defer raw.Close()
	stop := watchConnection(job.ctx, raw)
	defer stop()
	deadline, _ := job.ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return ErrNodeExchange
	}
	prefix, err := readNodeFrame(raw, maxNodePrefix)
	if err != nil {
		return err
	}
	var binding nodesession.ExpectedBinding
	if decodeNodeJSON(prefix, &binding, true) != nil || validateNodeBinding(binding, s.opts.BookID, job.authority.LocalNodeID(), s.opts.InboundID) != nil {
		return ErrNodeProtocol
	}
	cfg, err := job.authority.Prepare(binding, job.owner, job.revocation)
	if err != nil {
		return ErrNodeExchange
	}
	cfg.HandshakeBudget = min(s.opts.Budget, nodesession.HandshakeTimeout)
	secure, err := nodesession.Server(job.ctx, raw, cfg)
	if err != nil {
		return ErrNodeExchange
	}
	defer secure.CloseContext(context.Background())
	exported, err := job.manager.ExportSyncedState(job.ctx, s.opts.BookID, time.Now().UTC())
	if err != nil {
		return ErrNodeExchange
	}
	if err := validateSyncedExport(exported, s.opts.BookID); err != nil {
		return err
	}
	if job.ctx.Err() != nil || job.revocation.Err() != nil {
		return ErrClosed
	}
	response, err := json.Marshal(exported)
	if err != nil {
		return ErrNodeProtocol
	}
	return writeNodeFrame(secure, response, maxNodeResponse)
}

// Fetch returns authenticated transport facts only. A caller must still apply
// signature, current-policy, monotonic-head and revocation verification in its
// protected transaction; reception alone is never a membership update.
func (s *NodeService) Fetch(ctx context.Context, bookID string, peer identity.NodeID, targetAddr, inbound string) (bookstore.GovernanceExport, error) {
	state, err := s.FetchState(ctx, bookID, peer, targetAddr, inbound)
	return state.Control, err
}

func (s *NodeService) FetchState(ctx context.Context, bookID string, peer identity.NodeID, targetAddr, inbound string) (bookstore.SyncedState, error) {
	if s == nil {
		return bookstore.SyncedState{}, ErrConfig
	}
	address, err := literalAddress(targetAddr, false)
	if err != nil {
		return bookstore.SyncedState{}, err
	}
	if !nodeDigest(bookID, 32) || !inboundToken(inbound) || len(inbound) > 64 {
		return bookstore.SyncedState{}, ErrConfig
	}
	if _, err := identity.ParseNodeID(peer.String()); err != nil {
		return bookstore.SyncedState{}, ErrConfig
	}
	job, err := s.begin(ctx, false)
	if err != nil {
		return bookstore.SyncedState{}, err
	}
	defer job.finish()
	manager, _, err := loadManager(job.ctx, s.store)
	if err != nil {
		return bookstore.SyncedState{}, err
	}
	authority, err := manager.NodeSessionAuthority(job.ctx, bookID)
	if err != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	manifest, err := nodeManifest(bookID, authority.LocalNodeID(), peer, inbound)
	if err != nil {
		return bookstore.SyncedState{}, err
	}
	binding, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{BookID: bookID, SourceNodeID: authority.LocalNodeID(), TargetNodeID: peer, InboundID: inbound, ClaimedPrincipal: authority.LocalNodeID().String(), ClaimedNodeID: authority.LocalNodeID(), PrincipalClass: "node", Mode: nodesession.Hop, Service: nodesession.AddressSync, ManifestDigest: manifest})
	if err != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	cfg, err := authority.Prepare(binding, job.owner, job.revocation)
	if err != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	cfg.HandshakeBudget = min(s.opts.Budget, nodesession.HandshakeTimeout)
	raw, err := (&net.Dialer{Timeout: min(3*time.Second, s.opts.Budget)}).DialContext(job.ctx, "tcp", address)
	if err != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	defer raw.Close()
	stop := watchConnection(job.ctx, raw)
	defer stop()
	deadline, _ := job.ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	prefix, err := addressbook.CanonicalPayload(mustJSON(binding))
	if err != nil || writeNodeFrame(raw, prefix, maxNodePrefix) != nil {
		return bookstore.SyncedState{}, ErrNodeProtocol
	}
	secure, err := nodesession.Client(job.ctx, raw, cfg)
	if err != nil {
		return bookstore.SyncedState{}, ErrNodeExchange
	}
	defer secure.CloseContext(context.Background())
	response, err := readNodeFrame(secure, maxNodeResponse)
	if err != nil {
		return bookstore.SyncedState{}, err
	}
	var exported bookstore.SyncedState
	if decodeNodeJSON(response, &exported, false) != nil || validateSyncedExport(exported, bookID) != nil {
		return bookstore.SyncedState{}, ErrNodeProtocol
	}
	if job.ctx.Err() != nil || job.revocation.Err() != nil {
		return bookstore.SyncedState{}, ErrClosed
	}
	return exported, nil
}
func validateSyncedExport(exported bookstore.SyncedState, bookID string) error {
	if exported.Format != bookstore.SyncedStateFormat || validateNodeExport(exported.Control, bookID) != nil || exported.Directory.Format != bookstore.DirectoryFormat || exported.Directory.BookID != bookID || exported.Directory.Records == nil || len(exported.Directory.Records) > bookstore.MaxDirectoryRecords {
		return ErrNodeProtocol
	}
	// The transport does not authorize these records. Signature, owner scope,
	// monotonic versions and fork handling remain the protected apply's job.
	raw, err := json.Marshal(exported.Directory)
	if err != nil || len(raw) > bookstore.MaxDirectoryBundleBytes {
		return ErrNodeProtocol
	}
	for _, record := range exported.Directory.Records {
		if record.Kind != addressbook.NodeProfile && record.Kind != addressbook.NodePresence && record.Kind != addressbook.InboundAdvertisement || !nodeDigest(string(record.Digest), 32) || len(record.WireBase64URL) > base64.RawURLEncoding.EncodedLen(maxNodeRecord) {
			return ErrNodeProtocol
		}
		wire, err := base64.RawURLEncoding.Strict().DecodeString(record.WireBase64URL)
		if err != nil || len(wire) == 0 || len(wire) > maxNodeRecord || base64.RawURLEncoding.EncodeToString(wire) != record.WireBase64URL {
			return ErrNodeProtocol
		}
	}
	return nil
}

func validateNodeExport(exported bookstore.GovernanceExport, bookID string) error {
	if len(exported.History) > membership.MaxControlHistoryRecords {
		return ErrNodeProtocol
	}
	historyBytes := 0
	for _, record := range exported.History {
		wire, err := base64.RawURLEncoding.Strict().DecodeString(record.WireBase64URL)
		historyBytes += len(wire) + 512
		if err != nil || historyBytes > membership.MaxControlHistoryBytes {
			return ErrNodeProtocol
		}
		one := exported
		one.History = nil
		one.Records = []bookstore.PublicRecordExport{record}
		if validateNodeExport(one, bookID) != nil {
			return ErrNodeProtocol
		}
	}
	if exported.Format != "current-control-facts-v1" || exported.BookID != bookID || !nodeDigest(bookID, 32) || exported.InventoryRevision < 0 || exported.InventoryRevision >= 1<<53 || exported.Records == nil || len(exported.Records) == 0 || len(exported.Records) > bookstore.MaxStreamsPerBook+1 || len(exported.TrustBinding) > bookstore.MaxGovernanceTrustBytes {
		return ErrNodeProtocol
	}
	binding, err := base64.RawURLEncoding.DecodeString(exported.TrustBindingWireBase64URL)
	if err != nil || len(binding) == 0 || len(binding) > bookstore.MaxGovernanceTrustBytes || base64.RawURLEncoding.EncodeToString(binding) != exported.TrustBindingWireBase64URL || !bytes.Equal(binding, exported.TrustBinding) {
		return ErrNodeProtocol
	}
	seen := map[addressbook.Digest]bool{}
	for _, record := range exported.Records {
		if !nodeDigest(string(record.Digest), 32) || len(record.WireBase64URL) > base64.RawURLEncoding.EncodedLen(maxNodeRecord) {
			return ErrNodeProtocol
		}
		wire, err := base64.RawURLEncoding.DecodeString(record.WireBase64URL)
		if err != nil || len(wire) == 0 || len(wire) > maxNodeRecord || base64.RawURLEncoding.EncodeToString(wire) != record.WireBase64URL {
			return ErrNodeProtocol
		}
		var envelope struct {
			addressbook.Header
			Payload   json.RawMessage `json:"canonical_payload"`
			Signature string          `json:"signature"`
		}
		if decodeNodeJSON(wire, &envelope, true) != nil || envelope.BookID != addressbook.BookID(bookID) || envelope.Kind != record.Kind || envelope.Version != addressbook.Version || envelope.Suite != addressbook.Suite || envelope.Purpose != addressbook.Purpose || seen[envelope.StreamID] {
			return ErrNodeProtocol
		}
		seen[envelope.StreamID] = true
		switch record.Kind {
		case addressbook.BookPolicy, addressbook.BookCheckpoint, addressbook.NodeKeySet, addressbook.CapabilityGrant, addressbook.MembershipGrant, addressbook.Revocation:
		default:
			return ErrNodeProtocol
		}
		signature, err := base64.RawURLEncoding.DecodeString(envelope.Signature)
		if err != nil || len(signature) != 64 || base64.RawURLEncoding.EncodeToString(signature) != envelope.Signature {
			return ErrNodeProtocol
		}
		unsigned, err := addressbook.CanonicalPayload(mustJSON(struct {
			addressbook.Header
			Payload json.RawMessage `json:"canonical_payload"`
		}{envelope.Header, envelope.Payload}))
		if err != nil {
			return ErrNodeProtocol
		}
		sum := sha256.Sum256(append([]byte("xtier/addressbook/signed-envelope/v1\x00"), unsigned...))
		if hex.EncodeToString(sum[:]) != string(record.Digest) {
			return ErrNodeProtocol
		}
	}
	return nil
}
func (s *NodeService) setError(code string) {
	s.mu.Lock()
	if !s.closed {
		s.lastError = code
	}
	s.mu.Unlock()
}
func (s *NodeService) Status() NodeStatus {
	if s == nil {
		return NodeStatus{Paused: true, Closed: true, LastError: "unavailable"}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return NodeStatus{Addr: s.addr, BookID: s.opts.BookID, InboundID: s.opts.InboundID, Paused: s.paused, Closed: s.closed, ServerInUse: s.servers, ClientInUse: s.clients, MaxSessions: s.opts.MaxSessions, LastError: s.lastError}
}
func (s *NodeService) initiateClose() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		s.paused = true
		s.version++
		cancel, build, stop := s.cancelGeneration, s.buildCancel, s.stopParent
		s.notifyLocked()
		s.mu.Unlock()
		if stop != nil {
			stop()
		}
		s.cancel()
		if cancel != nil {
			cancel()
		}
		if build != nil {
			build()
		}
		if s.listener != nil {
			_ = s.listener.Close()
		}
		go func() {
			_ = s.lockGate(context.Background())
			err := s.drain(context.Background())
			<-s.acceptDone
			s.mu.Lock()
			s.closeErr = err
			s.mu.Unlock()
			s.unlockGate()
			close(s.closeDone)
		}()
	})
}
func (s *NodeService) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		return ErrConfig
	}
	s.initiateClose()
	select {
	case <-s.closeDone:
		s.mu.Lock()
		err := s.closeErr
		s.mu.Unlock()
		return err
	default:
	}
	select {
	case <-s.closeDone:
		s.mu.Lock()
		err := s.closeErr
		s.mu.Unlock()
		return err
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}
