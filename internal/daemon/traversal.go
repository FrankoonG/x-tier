package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/traversal"
	"github.com/FrankoonG/x-tier/internal/traversalquic"
	"github.com/FrankoonG/x-tier/internal/traversalstate"
)

type traversalOwner struct {
	mu      sync.Mutex
	daemon  *Daemon
	ctx     context.Context
	cancel  context.CancelFunc
	manager *traversal.Manager
	jobs    map[string]*traversalJob
	closed  bool
}
type traversalJob struct {
	mu                    sync.Mutex
	ctx                   context.Context
	cancel                context.CancelFunc
	view                  traversalquic.ManualView
	source                connectivity.Selection
	socket                *net.UDPConn
	identity              traversalquic.Identity
	offer                 traversalquic.ManualSignal
	offerWire, acceptWire []byte
	checkpoint            string
	request               *traversal.Request
	peerCertificate       []byte
	peerIdentity          traversalquic.PeerIdentity
	server                bool
	start                 chan struct{}
	done                  chan struct{}
	started, taken        bool
	endpoint              *traversalquic.Endpoint
	serving               bool
	consumers             sync.WaitGroup
	session               *traversal.Session
}

func (j *traversalJob) snapshot() traversalquic.ManualView {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.view
}

func validTraversalID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
func traversalHash(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func (d *Daemon) traversalAuthority(ctx context.Context, book string) (*bookstore.NodeSessionAuthority, error) {
	root, err := identity.LoadStore(d.stateStore)
	if err != nil {
		return nil, err
	}
	books, err := bookstore.NewManager(d.stateStore, root)
	if err != nil {
		return nil, err
	}
	return books.NodeSessionAuthority(ctx, book)
}
func traversalOperation(signal traversalquic.ManualSignal) membership.Request {
	return membership.Request{Subject: signal.Initiator, Action: membership.Action(signal.Action), Target: signal.Target, Resource: signal.InboundID, PrincipalClass: "node"}
}
func (d *Daemon) ensureTraversal(ctx context.Context) (*traversalOwner, error) {
	if d == nil || d.stateStore == nil || d.ctx == nil || ctx == nil {
		return nil, traversal.ErrClosed
	}
	d.traversalMu.Lock()
	defer d.traversalMu.Unlock()
	if d.bookSecurityHeld.Load() || d.ctx.Err() != nil {
		return nil, traversal.ErrClosed
	}
	if d.traversal != nil {
		return d.traversal, nil
	}
	replay, err := traversal.NewReplayLedger(ctx, traversalstate.Store{State: d.stateStore})
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(d.ctx)
	owner := &traversalOwner{daemon: d, ctx: owned, cancel: cancel, jobs: map[string]*traversalJob{}}
	manager, err := traversal.New(owned, traversal.Options{Replay: replay, MaxSessions: 8, MaxPerPeer: 2, MaxPerBook: 8, Authorize: func(ctx context.Context, request traversal.Request) (traversal.Evidence, error) {
		owner.mu.Lock()
		job := owner.jobs[request.Ticket.ID]
		owner.mu.Unlock()
		if job == nil {
			return traversal.Evidence{}, traversal.ErrDenied
		}
		job.mu.Lock()
		expected := job.request
		checkpoint := job.checkpoint
		job.mu.Unlock()
		if expected == nil || traversal.TicketDigest(expected.Ticket) != traversal.TicketDigest(request.Ticket) {
			return traversal.Evidence{}, traversal.ErrDenied
		}
		if err := owner.validate(ctx, job); err != nil {
			return traversal.Evidence{}, err
		}
		return traversal.Evidence{TicketDigest: traversal.TicketDigest(request.Ticket), Generation: checkpoint, ValidUntil: request.Ticket.ExpiresAt, Revocation: job.ctx}, nil
	}})
	if err != nil {
		cancel()
		return nil, err
	}
	owner.manager = manager
	d.traversal = owner
	return owner, nil
}
func (o *traversalOwner) validate(ctx context.Context, job *traversalJob) error {
	if ctx == nil || ctx.Err() != nil || job.ctx.Err() != nil {
		return traversal.ErrDenied
	}
	job.mu.Lock()
	offer := job.offer
	offerWire, acceptWire := bytes.Clone(job.offerWire), bytes.Clone(job.acceptWire)
	checkpoint := job.checkpoint
	expires := job.view.ExpiresAt
	job.mu.Unlock()
	defer clear(offerWire)
	defer clear(acceptWire)
	authority, err := o.daemon.traversalAuthority(ctx, offer.BookID)
	if err != nil {
		return traversal.ErrDenied
	}
	cp, ok := authority.CurrentCheckpoint()
	if !ok || string(cp.Digest) != checkpoint {
		return traversal.ErrStale
	}
	decision, err := authority.AuthorizeOperation(ctx, traversalOperation(offer), time.Now().UTC())
	if err != nil || decision.ValidUntil.Before(expires) {
		return traversal.ErrDenied
	}
	if _, err := authority.VerifyRendezvous(offerWire, offer.Initiator, time.Now().UTC()); err != nil {
		return traversal.ErrDenied
	}
	if len(acceptWire) > 0 {
		if _, err := authority.VerifyRendezvous(acceptWire, offer.Target, time.Now().UTC()); err != nil {
			return traversal.ErrDenied
		}
	}
	return nil
}

func (o *traversalOwner) register(job *traversalJob) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || len(o.jobs) >= 8 || o.jobs[job.view.ID] != nil {
		return traversal.ErrCapacity
	}
	o.jobs[job.view.ID] = job
	go o.run(job)
	return nil
}
func (o *traversalOwner) run(job *traversalJob) {
	defer close(job.done)
	defer func() {
		job.mu.Lock()
		if job.view.State != "failed" {
			job.view.State = "closing"
		}
		job.cancel()
		job.mu.Unlock()
		if job.endpoint != nil {
			_ = job.endpoint.CloseContext(context.Background())
		}
		job.consumers.Wait()
		if job.session != nil {
			_ = job.session.Close()
		}
		_ = job.socket.Close()
		job.mu.Lock()
		if job.view.State != "failed" {
			job.view.State = "closed"
		}
		job.view.StreamAvailable = false
		job.mu.Unlock()
	}()
	select {
	case <-job.start:
	case <-job.ctx.Done():
		return
	}
	job.mu.Lock()
	request := *job.request
	peerCertificate := bytes.Clone(job.peerCertificate)
	server := job.server
	job.view.State = "checking"
	job.mu.Unlock()
	session, err := o.manager.Start(job.ctx, request, job.socket)
	if err != nil {
		o.failJob(job, "checks_start_failed")
		return
	}
	job.session = session
	packet, err := session.Nominate(job.ctx)
	if err != nil {
		o.failJob(job, "udp_nomination_failed")
		return
	}
	digestRaw, _ := hex.DecodeString(traversal.TicketDigest(request.Ticket))
	var digest [32]byte
	copy(digest[:], digestRaw)
	config := traversalquic.Config{Identity: job.identity, PeerCertificate: peerCertificate, Peer: job.peerIdentity, TicketDigest: digest, Deadline: request.Ticket.ExpiresAt, Revocation: job.ctx, Authorize: func(ctx context.Context) error { return o.validate(ctx, job) }}
	var endpoint *traversalquic.Endpoint
	if server {
		endpoint, err = traversalquic.AcceptEndpoint(job.ctx, packet, config)
	} else {
		endpoint, err = traversalquic.DialEndpoint(job.ctx, packet, config)
	}
	if err != nil {
		o.failJob(job, "quic_identity_or_handshake_failed")
		return
	}
	job.mu.Lock()
	job.endpoint = endpoint
	job.view.State = "ready"
	job.view.StreamAvailable = true
	job.mu.Unlock()
	select {
	case <-job.ctx.Done():
	case <-endpoint.Done():
	}
}
func (o *traversalOwner) failJob(job *traversalJob, code string) {
	job.mu.Lock()
	job.view.State = "failed"
	job.view.FailureCode = code
	job.view.StreamAvailable = false
	job.mu.Unlock()
}
func newTraversalLocal(sourceIP string, index int, port uint16, expires time.Time) (connectivity.Selection, *net.UDPConn, traversalquic.Identity, traversal.Peer, error) {
	ip, err := netip.ParseAddr(sourceIP)
	if err != nil {
		return connectivity.Selection{}, nil, traversalquic.Identity{}, traversal.Peer{}, traversal.ErrInvalid
	}
	view, err := connectivity.Inventory(context.Background())
	if err != nil {
		return connectivity.Selection{}, nil, traversalquic.Identity{}, traversal.Peer{}, err
	}
	source, err := connectivity.SelectSource(view, index, ip, false)
	if err != nil {
		return source, nil, traversalquic.Identity{}, traversal.Peer{}, err
	}
	network := "udp4"
	if ip.Is6() {
		network = "udp6"
	}
	socket, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, port)))
	if err != nil {
		return source, nil, traversalquic.Identity{}, traversal.Peer{}, err
	}
	id, err := traversalquic.NewIdentity(expires)
	if err != nil {
		_ = socket.Close()
		return source, nil, id, traversal.Peer{}, err
	}
	credentials, err := traversal.NewCredentials()
	if err != nil {
		_ = socket.Close()
		return source, nil, id, traversal.Peer{}, err
	}
	generation, err := traversal.NewSocketGeneration()
	if err != nil {
		_ = socket.Close()
		return source, nil, id, traversal.Peer{}, err
	}
	endpoint := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	peer := traversal.Peer{SocketGeneration: generation, SourceGeneration: source.Generation, Credentials: credentials, Candidates: []traversal.Candidate{{ID: "explicit-host", Kind: traversal.Host, Endpoint: endpoint, Base: endpoint, SocketGeneration: generation, SourceGeneration: source.Generation, Priority: 2130706431, EvidenceDigest: traversalHash([]byte(endpoint.String() + generation)), ValidUntil: expires}}}
	return source, socket, id, peer, nil
}

func (d *Daemon) PrepareTraversal(ctx context.Context, request traversalquic.PrepareRequest) (traversalquic.ManualView, error) {
	if d == nil || ctx == nil {
		return traversalquic.ManualView{}, traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return traversalquic.ManualView{}, err
	}
	defer d.endOperation()
	if !validTraversalID(request.ID) || !validTraversalID(request.InboundID) || request.Action != "forward" && request.Action != "relay" || !filepath.IsAbs(request.OutputFile) || filepath.Clean(request.OutputFile) != request.OutputFile {
		return traversalquic.ManualView{}, traversal.ErrInvalid
	}
	peerID, err := identity.ParseNodeID(request.PeerID)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	owner, err := d.ensureTraversal(ctx)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	authority, err := d.traversalAuthority(ctx, request.BookID)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	if authority.LocalNodeID() == peerID {
		return traversalquic.ManualView{}, traversal.ErrInvalid
	}
	expires, err := authority.RouteManifestDeadline(time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	offer := traversalquic.ManualSignal{Version: 1, Phase: "offer", ID: request.ID, BookID: request.BookID, Initiator: authority.LocalNodeID(), Target: peerID, InboundID: request.InboundID, Action: request.Action, ExpiresAt: expires}
	decision, err := authority.AuthorizeOperation(ctx, traversalOperation(offer), time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	if decision.ValidUntil.Before(expires) {
		expires = decision.ValidUntil.UTC().Truncate(time.Second)
		offer.ExpiresAt = expires
	}
	source, socket, tlsIdentity, local, err := newTraversalLocal(request.SourceIP, request.InterfaceIndex, request.Port, expires)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	local.NodeID = authority.LocalNodeID()
	offer.Peer = local
	offer.Certificate = tlsIdentity.Certificate()
	payload, err := traversalquic.EncodeManual(offer)
	if err != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, err
	}
	defer clear(payload)
	wire, err := authority.SignRendezvous(payload, expires, time.Now().UTC())
	if err != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, err
	}
	cp, _ := authority.CurrentCheckpoint()
	lifetime, cancel := context.WithDeadline(owner.ctx, expires)
	job := &traversalJob{ctx: lifetime, cancel: cancel, view: traversalquic.ManualView{ID: request.ID, BookID: request.BookID, PeerID: request.PeerID, State: "prepared", LocalEndpoint: socket.LocalAddr().String(), ExpiresAt: expires}, source: source, socket: socket, identity: tlsIdentity, offer: offer, offerWire: wire, checkpoint: string(cp.Digest), start: make(chan struct{}), done: make(chan struct{})}
	if err := owner.register(job); err != nil {
		cancel()
		_ = socket.Close()
		return job.snapshot(), err
	}
	if err := statestore.WriteSecretExportExclusive(request.OutputFile, wire); err != nil {
		cancel()
		return job.snapshot(), err
	}
	return job.snapshot(), nil
}

func (d *Daemon) AcceptTraversal(ctx context.Context, request traversalquic.AcceptRequest) (traversalquic.ManualView, error) {
	if d == nil || ctx == nil {
		return traversalquic.ManualView{}, traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return traversalquic.ManualView{}, err
	}
	defer d.endOperation()
	if !validTraversalID(request.ID) || request.PeerFile == "" {
		return traversalquic.ManualView{}, traversal.ErrInvalid
	}
	peerID, err := identity.ParseNodeID(request.PeerID)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	owner, err := d.ensureTraversal(ctx)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	authority, err := d.traversalAuthority(ctx, request.BookID)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	wire, err := configReadTraversalFile(request.PeerFile)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	defer clear(wire)
	verified, err := authority.VerifyRendezvous(wire, peerID, time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	signal, err := traversalquic.DecodeManual(verified.Payload())
	if err != nil || signal.ID != request.ID || signal.BookID != request.BookID || !signal.ExpiresAt.Equal(verified.ExpiresAt()) {
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	if signal.Phase == "offer" {
		if signal.Initiator != peerID || signal.Peer.NodeID != peerID {
			return traversalquic.ManualView{}, traversal.ErrDenied
		}
		return owner.acceptOffer(ctx, request, authority, signal, wire)
	}
	if signal.Phase != "accept" || signal.Target != peerID || signal.Initiator != authority.LocalNodeID() || signal.Ticket == nil {
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	trustedPeer, err := traversalquic.PeerFromRendezvous(verified)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	owner.mu.Lock()
	job := owner.jobs[request.ID]
	owner.mu.Unlock()
	if job == nil {
		return traversalquic.ManualView{}, traversal.ErrStale
	}
	job.mu.Lock()
	if job.started || job.ctx.Err() != nil || signal.OfferDigest != traversalHash(job.offerWire) || !bytes.Equal(signal.OfferWire, job.offerWire) || signal.Peer.NodeID != peerID {
		job.mu.Unlock()
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	if signal.Action != job.offer.Action || signal.InboundID != job.offer.InboundID || signal.ExpiresAt.After(job.offer.ExpiresAt) {
		job.mu.Unlock()
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	ticket := buildManualTicket(job.offer, job.offerWire, signal)
	if traversal.TicketDigest(ticket) != traversal.TicketDigest(*signal.Ticket) {
		job.mu.Unlock()
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	tie, err := traversal.NewTieBreaker()
	if err != nil {
		job.mu.Unlock()
		return traversalquic.ManualView{}, err
	}
	r := traversal.Request{Ticket: ticket, Local: job.offer.Peer, Remote: signal.Peer, Source: job.source, Role: traversal.Controlling, TieBreaker: tie}
	if traversal.ValidateRequest(r) != nil {
		job.mu.Unlock()
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	job.request = &r
	job.peerCertificate = bytes.Clone(signal.Certificate)
	job.peerIdentity = trustedPeer
	job.acceptWire = bytes.Clone(wire)
	job.view.ExpiresAt = signal.ExpiresAt
	job.started = true
	job.view.State = "checking"
	view := job.view
	close(job.start)
	job.mu.Unlock()
	return view, nil
}

func (o *traversalOwner) acceptOffer(ctx context.Context, request traversalquic.AcceptRequest, authority *bookstore.NodeSessionAuthority, offer traversalquic.ManualSignal, offerWire []byte) (traversalquic.ManualView, error) {
	if offer.Initiator != offer.Peer.NodeID || offer.Target != authority.LocalNodeID() || offer.Action != "forward" && offer.Action != "relay" || !validTraversalID(offer.InboundID) || len(offer.Certificate) > 4096 || !filepath.IsAbs(request.OutputFile) || filepath.Clean(request.OutputFile) != request.OutputFile {
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	verified, err := authority.VerifyRendezvous(offerWire, offer.Peer.NodeID, time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	trustedPeer, err := traversalquic.PeerFromRendezvous(verified)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	decision, err := authority.AuthorizeOperation(ctx, traversalOperation(offer), time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	expires, err := authority.RouteManifestDeadline(time.Now().UTC())
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	if offer.ExpiresAt.Before(expires) {
		expires = offer.ExpiresAt
	}
	if decision.ValidUntil.Before(expires) {
		expires = decision.ValidUntil.UTC().Truncate(time.Second)
	}
	source, socket, tlsIdentity, peer, err := newTraversalLocal(request.SourceIP, request.InterfaceIndex, request.Port, expires)
	if err != nil {
		return traversalquic.ManualView{}, err
	}
	peer.NodeID = authority.LocalNodeID()
	accept := traversalquic.ManualSignal{Version: 1, Phase: "accept", ID: offer.ID, BookID: offer.BookID, Initiator: offer.Initiator, Target: offer.Target, InboundID: offer.InboundID, Action: offer.Action, ExpiresAt: expires, Peer: peer, Certificate: tlsIdentity.Certificate(), OfferDigest: traversalHash(offerWire), OfferWire: bytes.Clone(offerWire)}
	ticket := buildManualTicket(offer, offerWire, accept)
	accept.Ticket = &ticket
	tie, err := traversal.NewTieBreaker()
	if err != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, err
	}
	r := traversal.Request{Ticket: ticket, Local: peer, Remote: offer.Peer, Source: source, Role: traversal.Controlled, TieBreaker: tie}
	if traversal.ValidateRequest(r) != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, traversal.ErrDenied
	}
	payload, err := traversalquic.EncodeManual(accept)
	if err != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, err
	}
	defer clear(payload)
	wire, err := authority.SignRendezvous(payload, expires, time.Now().UTC())
	if err != nil {
		_ = socket.Close()
		return traversalquic.ManualView{}, err
	}
	cp, _ := authority.CurrentCheckpoint()
	lifetime, cancel := context.WithDeadline(o.ctx, expires)
	job := &traversalJob{ctx: lifetime, cancel: cancel, view: traversalquic.ManualView{ID: offer.ID, BookID: offer.BookID, PeerID: offer.Initiator.String(), State: "checking", LocalEndpoint: socket.LocalAddr().String(), ExpiresAt: expires}, source: source, socket: socket, identity: tlsIdentity, offer: offer, offerWire: bytes.Clone(offerWire), acceptWire: wire, checkpoint: string(cp.Digest), request: &r, peerCertificate: bytes.Clone(offer.Certificate), server: true, start: make(chan struct{}), done: make(chan struct{}), started: true}
	job.peerIdentity = trustedPeer
	if err := o.register(job); err != nil {
		cancel()
		_ = socket.Close()
		return job.snapshot(), err
	}
	if err := statestore.WriteSecretExportExclusive(request.OutputFile, wire); err != nil {
		cancel()
		return job.snapshot(), err
	}
	close(job.start)
	return job.snapshot(), nil
}

func buildManualTicket(offer traversalquic.ManualSignal, offerWire []byte, accept traversalquic.ManualSignal) traversal.Ticket {
	candidateDigest, credentialDigest := traversal.PeerDigests(offer.Peer, accept.Peer)
	commitment := accept
	commitment.Ticket = nil
	raw, _ := traversalquic.EncodeManual(commitment)
	defer clear(raw)
	scope := []byte("xtier/manual-traversal/v1\x00" + offer.BookID + "\x00" + offer.ID + "\x00" + offer.InboundID + "\x00" + offer.Action)
	return traversal.Ticket{Version: 1, ID: offer.ID, BookID: offer.BookID, Initiator: offer.Initiator, Target: offer.Target, PathID: offer.ID, OrderedHops: []identity.NodeID{offer.Initiator, offer.Target}, ManifestDigest: traversalHash(scope), CandidateDigest: candidateDigest, CredentialDigest: credentialDigest, InitiatorChannelBinding: traversalHash(offerWire), TargetAcceptDigest: traversalHash(raw), NotBefore: offer.ExpiresAt.Add(-time.Minute), ExpiresAt: accept.ExpiresAt, Budget: traversal.Budget{CheckDuration: 10 * time.Second, MaxControlPackets: 512, MaxControlBytes: 256 << 10, ControlRate: 40, DataByteRate: 8 << 20, DataPacketRate: 10000, MaxDataBytes: 64 << 20, MaxPayload: 1200}}
}

func (d *Daemon) TraversalStatus(ctx context.Context) ([]traversalquic.ManualView, error) {
	if d == nil || ctx == nil {
		return nil, traversal.ErrInvalid
	}
	d.traversalMu.Lock()
	owner := d.traversal
	d.traversalMu.Unlock()
	if owner == nil {
		return []traversalquic.ManualView{}, nil
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	views := make([]traversalquic.ManualView, 0, len(owner.jobs))
	for _, job := range owner.jobs {
		job.mu.Lock()
		views = append(views, job.view)
		job.mu.Unlock()
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	return views, nil
}
func (d *Daemon) RemoveTraversal(ctx context.Context, id string) error {
	if d == nil || ctx == nil {
		return traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	d.traversalMu.Lock()
	owner := d.traversal
	d.traversalMu.Unlock()
	if owner == nil {
		return traversal.ErrClosed
	}
	owner.mu.Lock()
	job := owner.jobs[id]
	owner.mu.Unlock()
	if job == nil {
		return traversal.ErrStale
	}
	job.cancel()
	_ = job.socket.Close()
	select {
	case <-job.done:
		owner.mu.Lock()
		delete(owner.jobs, id)
		owner.mu.Unlock()
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TakeTraversalCarrier gives a daemon adapter this already authenticated single
// stream once. Consumers still perform their own NodeSession/service binding;
// this method does not silently install a route or bypass explicit data hops.
func (d *Daemon) TakeTraversalCarrier(ctx context.Context, id string) (net.Conn, error) {
	if d == nil || ctx == nil {
		return nil, traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	d.traversalMu.Lock()
	owner := d.traversal
	d.traversalMu.Unlock()
	if owner == nil {
		return nil, traversal.ErrClosed
	}
	owner.mu.Lock()
	job := owner.jobs[id]
	owner.mu.Unlock()
	if job == nil {
		return nil, traversal.ErrStale
	}
	if err := owner.validate(ctx, job); err != nil {
		return nil, err
	}
	job.mu.Lock()
	if job.taken || job.endpoint == nil || job.view.State != "ready" || job.ctx.Err() != nil {
		job.mu.Unlock()
		return nil, traversal.ErrStale
	}
	job.taken = true
	endpoint, server := job.endpoint, job.server
	job.mu.Unlock()
	if server {
		return endpoint.AcceptStream(ctx)
	}
	return endpoint.DialStream(ctx)
}

// DialTraversalCarrier opens another bounded stream on the same nominated
// socket and authenticated QUIC endpoint. No route is installed implicitly.
func (d *Daemon) DialTraversalCarrier(ctx context.Context, id string) (net.Conn, error) {
	if d == nil || ctx == nil {
		return nil, traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return nil, err
	}
	defer d.endOperation()
	owner, job, err := d.readyTraversal(id)
	if err != nil {
		return nil, err
	}
	if err := owner.validate(ctx, job); err != nil {
		return nil, err
	}
	job.mu.Lock()
	endpoint, server := job.endpoint, job.server
	job.mu.Unlock()
	if server {
		return nil, traversal.ErrInvalid
	}
	return endpoint.DialStream(ctx)
}

// ServeTraversalCarriers hands a private, certificate-bound peer receipt to
// each consumer. Consumers must honor ctx and join their flows before returning.
// This supplies QUIC underlay identity, never fabricated Xray bearer metadata.
func (d *Daemon) ServeTraversalCarriers(ctx context.Context, id string, consumer func(context.Context, *traversalquic.VerifiedCarrier) error) error {
	if d == nil || ctx == nil || consumer == nil {
		return traversal.ErrInvalid
	}
	if err := d.beginOperation(); err != nil {
		return err
	}
	defer d.endOperation()
	owner, job, err := d.readyTraversal(id)
	if err != nil {
		return err
	}
	if err := owner.validate(ctx, job); err != nil {
		return err
	}
	job.mu.Lock()
	if !job.server || job.serving || job.ctx.Err() != nil || job.view.State != "ready" {
		job.mu.Unlock()
		return traversal.ErrStale
	}
	job.serving = true
	job.consumers.Add(1)
	endpoint := job.endpoint
	job.mu.Unlock()
	defer job.consumers.Done()
	lifetime, cancel := linkedRuntimeContext(ctx, job.ctx)
	var handlers sync.WaitGroup
	defer func() { cancel(); handlers.Wait() }()
	for {
		carrier, err := endpoint.AcceptVerified(lifetime)
		if err != nil {
			if lifetime.Err() != nil {
				return lifetime.Err()
			}
			if errors.Is(err, context.DeadlineExceeded) {
				continue
			}
			return err
		}
		handlers.Add(1)
		go func() {
			defer handlers.Done()
			defer carrier.Close()
			stop := context.AfterFunc(lifetime, func() { _ = carrier.Close() })
			defer stop()
			_ = consumer(lifetime, carrier)
		}()
	}
}
func (d *Daemon) readyTraversal(id string) (*traversalOwner, *traversalJob, error) {
	d.traversalMu.Lock()
	owner := d.traversal
	d.traversalMu.Unlock()
	if owner == nil {
		return nil, nil, traversal.ErrClosed
	}
	owner.mu.Lock()
	job := owner.jobs[id]
	owner.mu.Unlock()
	if job == nil {
		return nil, nil, traversal.ErrStale
	}
	job.mu.Lock()
	ready := job.endpoint != nil && job.view.State == "ready" && job.ctx.Err() == nil
	job.mu.Unlock()
	if !ready {
		return nil, nil, traversal.ErrStale
	}
	return owner, job, nil
}
func (d *Daemon) stopTraversal(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		return traversal.ErrInvalid
	}
	d.traversalMu.Lock()
	owner := d.traversal
	d.traversalMu.Unlock()
	if owner == nil {
		return nil
	}
	owner.mu.Lock()
	owner.closed = true
	owner.cancel()
	jobs := make([]*traversalJob, 0, len(owner.jobs))
	for _, job := range owner.jobs {
		jobs = append(jobs, job)
	}
	owner.mu.Unlock()
	var result error
	for _, job := range jobs {
		job.cancel()
		_ = job.socket.Close()
		select {
		case <-job.done:
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	}
	result = errors.Join(result, owner.manager.Close(ctx))
	if result == nil {
		d.traversalMu.Lock()
		if d.traversal == owner {
			d.traversal = nil
		}
		d.traversalMu.Unlock()
	}
	return result
}

func configReadTraversalFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || strings.TrimSpace(path) != path {
		return nil, traversal.ErrInvalid
	}
	return configstore.ReadProtectedFile(path, bookstore.MaxRendezvousWire)
}
