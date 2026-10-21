// Package directsession owns bounded, generation-pinned direct node carriers.
// It does not resolve routes, trust advertised membership, or implement relay.
package directsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

const MaxCarriers = 64
const MaxDescriptorBytes = 4096
const DialBudget = 15 * time.Second

var ErrUnavailable = errors.New("directsession: required secure carrier is unavailable")
var ErrDescriptor = errors.New("directsession: invalid direct descriptor")
var ErrCapacity = errors.New("directsession: carrier capacity reached")
var ErrIncomplete = errors.New("directsession: carrier shutdown incomplete")

type Descriptor struct {
	Version       uint32              `json:"version"`
	Mode          string              `json:"mode"`
	BookID        string              `json:"book_id"`
	Source        identity.NodeID     `json:"source_node_id"`
	Target        identity.NodeID     `json:"target_node_id"`
	Inbound       string              `json:"target_inbound"`
	Service       nodesession.Service `json:"service"`
	Endpoint      string              `json:"endpoint_kind"`
	Runtime       string              `json:"expected_runtime_instance_id"`
	CarrierDigest string              `json:"carrier_descriptor_digest"`
	Generation    int64               `json:"generation"`
	RequestID     string              `json:"request_id"`
	Nonce         string              `json:"nonce"`
	IssuedAt      uint64              `json:"issued_at"`
	Deadline      uint64              `json:"deadline"`
}

type BindingStatus struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	DialState   string `json:"dial_state"`
	AcceptState string `json:"accept_state"`
}

type binding struct {
	spec                     xrayconfig.NodeSecurityPeer
	authority                *bookstore.NodeSessionAuthority
	expected                 [16]byte
	presenceUntil            time.Time
	stream, packet           bool
	dialReason, acceptReason string
}

type Generation struct {
	relay       *nodesession.Owner
	replay      *circuit.Replay
	directories map[string]bookstore.DirectoryView
	relayDial   RelayDialer

	plan          *xrayconfig.NodeSecurityPlan
	bindings      map[string]binding
	ctx           context.Context
	cancel        context.CancelFunc
	hop, terminal *nodesession.Owner
	mu            sync.Mutex
	closed        bool
	jobs          map[*job]struct{}
	done          chan struct{}
}

func (*Generation) String() string   { return "[REDACTED secure direct generation]" }
func (*Generation) GoString() string { return "[REDACTED secure direct generation]" }

// New retains deny bindings when accepted book authority or Presence is absent.
// The owning daemon can therefore start control/sync and repair readiness.
func New(ctx context.Context, store *statestore.Store, plan *xrayconfig.NodeSecurityPlan) (*Generation, error) {
	return Prepare(ctx, ctx, store, plan)
}

// Prepare separates a bounded generation build from its longer-lived owner.
func Prepare(ctx, lifetime context.Context, store *statestore.Store, plan *xrayconfig.NodeSecurityPlan, relayDial ...RelayDialer) (*Generation, error) {
	if ctx == nil || lifetime == nil || plan == nil {
		return nil, ErrUnavailable
	}
	plan = clonePlan(plan)
	owned, cancel := context.WithCancel(lifetime)
	if !plan.AuthDeadline.IsZero() {
		cancel()
		owned, cancel = context.WithDeadline(lifetime, plan.AuthDeadline)
	}
	hop, err := nodesession.NewOwner(nodesession.Rendr, MaxCarriers)
	if err != nil {
		cancel()
		return nil, err
	}
	terminal, err := nodesession.NewOwner(nodesession.Rendr, MaxCarriers)
	if err != nil {
		cancel()
		_ = hop.Close(context.Background())
		return nil, err
	}
	relay, _ := nodesession.NewOwner(nodesession.Relay, MaxCarriers)
	g := &Generation{relay: relay, replay: circuit.NewReplay(store), directories: map[string]bookstore.DirectoryView{}, plan: plan, bindings: map[string]binding{}, ctx: owned, cancel: cancel, hop: hop, terminal: terminal, jobs: map[*job]struct{}{}, done: make(chan struct{})}
	if len(relayDial) > 0 {
		g.relayDial = relayDial[0]
	}
	enabled := false
	for peer, spec := range plan.Peers {
		reason := "disabled"
		if spec.Binding.Enabled {
			enabled = true
			reason = "book_unavailable"
		}
		g.bindings[peer] = binding{spec: spec, dialReason: reason, acceptReason: reason}
	}
	if !enabled {
		return g, nil
	}
	var manager *bookstore.Manager
	if store != nil {
		var root *identity.Identity
		err := configstore.WithStoreLock(store, func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			cfg, err := configstore.LoadStoreExisting(store)
			if err != nil {
				return err
			}
			root, err = identity.LoadStore(store)
			if err != nil {
				return err
			}
			if cfg.Node.NodeID != root.NodeID().String() || cfg.Node.PublicKey != root.Public().PublicKey || plan.LocalNodeID != root.NodeID().String() {
				return ErrUnavailable
			}
			digest, err := configstore.ContentDigest(cfg)
			if err != nil || cfg.Revision != plan.Revision || digest != plan.SourceDigest {
				return ErrUnavailable
			}
			return nil
		})
		if err == nil {
			manager, _ = bookstore.NewManager(store, root)
		}
	}
	if manager == nil {
		return g, nil
	}
	authorities := map[string]*bookstore.NodeSessionAuthority{}
	directories := map[string]bookstore.DirectoryView{}
	loaded := map[string]bool{}
	now := time.Now().UTC()
	for peer, b := range g.bindings {
		if !b.spec.Binding.Enabled {
			continue
		}
		book := b.spec.Binding.BookID
		if !loaded[book] {
			loaded[book] = true
			authorities[book], _ = manager.NodeSessionAuthority(ctx, book)
			directories[book], _ = manager.Directory(ctx, book, now)
			g.directories[book] = directories[book]
		}
		b.authority = authorities[book]
		if b.authority == nil {
			continue
		}
		b.dialReason, b.acceptReason = "", ""
		if b.spec.CanDial {
			b.dialReason = "presence_unavailable"
			for _, record := range directories[book].Records {
				if record.NodeID.String() != peer || record.Head.Kind != addressbook.NodePresence || record.State != "current" || record.Head.Fork || record.Head.Quarantined || record.Tombstone || record.Presence == nil {
					continue
				}
				p := record.Presence
				if p.RuntimeInstanceID != b.spec.Binding.ExpectedRuntimeInstanceID {
					b.dialReason = "runtime_pin_mismatch"
					break
				}
				raw, err := hex.DecodeString(p.RuntimeInstanceID)
				if err != nil || len(raw) != 16 {
					break
				}
				copy(b.expected[:], raw)
				for _, in := range p.Inbounds {
					if in.ID == b.spec.Binding.RemoteInboundID && in.Protocol == "vless" && slices.Contains(in.Services, "rendr") && in.Stream {
						b.stream, b.packet = in.Stream, in.Packet
						b.presenceUntil = time.Unix(int64(record.Head.ValidUntil), 0)
						b.dialReason = ""
						break
					}
				}
				break
			}
			if b.spec.ClientPrincipal == "" {
				b.dialReason = "carrier_principal_unavailable"
			}
		}
		if b.spec.CanAccept && b.spec.ServerPrincipal == "" {
			b.acceptReason = "carrier_principal_unavailable"
		}
		g.bindings[peer] = b
	}
	return g, nil
}

func clonePlan(plan *xrayconfig.NodeSecurityPlan) *xrayconfig.NodeSecurityPlan {
	copy := *plan
	copy.Paths = maps.Clone(plan.Paths)
	for tag, path := range copy.Paths {
		path.Hops = slices.Clone(path.Hops)
		copy.Paths[tag] = path
	}
	copy.Peers = maps.Clone(plan.Peers)
	copy.Outbounds = maps.Clone(plan.Outbounds)
	copy.OutboundDescriptors = maps.Clone(plan.OutboundDescriptors)
	copy.Inbounds = maps.Clone(plan.Inbounds)
	return &copy
}
func (g *Generation) Plan() *xrayconfig.NodeSecurityPlan { return clonePlan(g.plan) }
func (g *Generation) Matches(plan *xrayconfig.NodeSecurityPlan) bool {
	return g != nil && plan != nil && g.plan.SourceDigest == plan.SourceDigest && g.plan.Revision == plan.Revision && g.plan.AuthDigest == plan.AuthDigest
}
func (g *Generation) Status() []BindingStatus {
	result := []BindingStatus{}
	g.mu.Lock()
	closed := g.closed || g.ctx.Err() != nil
	g.mu.Unlock()
	now := time.Now()
	for _, b := range g.bindings {
		dialReason, acceptReason := b.dialReason, b.acceptReason
		if b.spec.CanDial && dialReason == "" && !b.presenceUntil.After(now) {
			dialReason = "presence_expired"
		}
		if closed {
			dialReason, acceptReason = "generation_paused", "generation_paused"
		}
		view := BindingStatus{ID: b.spec.ID, State: "prepared", DialState: "not_configured", AcceptState: "not_configured"}
		if b.spec.CanDial {
			view.DialState = "prepared"
			if dialReason != "" {
				view.DialState = "unavailable"
				view.State = "unavailable"
				view.Reason = dialReason
			}
		}
		if b.spec.CanAccept {
			view.AcceptState = "prepared"
			if acceptReason != "" {
				view.AcceptState = "unavailable"
				view.State = "unavailable"
				if view.Reason == "" {
					view.Reason = acceptReason
				}
			}
		}
		if !b.spec.Binding.Enabled {
			view.State, view.Reason = "disabled", "disabled"
			if b.spec.CanDial {
				view.DialState = "disabled"
			}
			if b.spec.CanAccept {
				view.AcceptState = "disabled"
			}
		}
		result = append(result, view)
	}
	slices.SortFunc(result, func(a, b BindingStatus) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	return result
}

type job struct {
	owner       *Generation
	ctx         context.Context
	cancel      context.CancelFunc
	stop        func() bool
	once        sync.Once
	application bool
	expiryMu    sync.Mutex
	expires     time.Time
	expiryTimer *time.Timer
}

func (g *Generation) begin(parent context.Context) (*job, error) {
	return g.beginKind(parent, false)
}
func (g *Generation) beginKind(parent context.Context, application bool) (*job, error) {
	if parent == nil {
		return nil, ErrUnavailable
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed || g.ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	count := 0
	for existing := range g.jobs {
		if existing.application == application {
			count++
		}
	}
	if count >= MaxCarriers {
		return nil, ErrCapacity
	}
	ctx, cancel := context.WithCancel(parent)
	j := &job{owner: g, ctx: ctx, cancel: cancel, application: application}
	j.stop = context.AfterFunc(g.ctx, cancel)
	g.jobs[j] = struct{}{}
	return j, nil
}
func (j *job) finish() {
	j.once.Do(func() {
		j.stop()
		j.cancel()
		j.expiryMu.Lock()
		if j.expiryTimer != nil {
			j.expiryTimer.Stop()
		}
		j.expiryMu.Unlock()
		g := j.owner
		g.mu.Lock()
		delete(g.jobs, j)
		if g.closed && len(g.jobs) == 0 {
			close(g.done)
		}
		g.mu.Unlock()
	})
}

// Each logical application gets its own proof lease. Redials can tighten it
// but cannot extend an earlier authenticated authorization window.
func (j *job) narrowExpiry(deadline time.Time) {
	if j == nil {
		return
	}
	j.expiryMu.Lock()
	defer j.expiryMu.Unlock()
	if j.ctx.Err() != nil {
		return
	}
	if deadline.IsZero() || !deadline.After(time.Now()) {
		j.cancel()
		return
	}
	if !j.expires.IsZero() && !deadline.Before(j.expires) {
		return
	}
	j.expires = deadline
	if j.expiryTimer != nil {
		j.expiryTimer.Stop()
	}
	j.expiryTimer = time.AfterFunc(time.Until(deadline), j.cancel)
}
func (g *Generation) Close(ctx context.Context) error {
	if g == nil {
		return nil
	}
	if ctx == nil {
		return ErrUnavailable
	}
	g.mu.Lock()
	if !g.closed {
		g.closed = true
		g.cancel()
		if len(g.jobs) == 0 {
			close(g.done)
		}
	}
	g.mu.Unlock()
	err := errors.Join(g.terminal.Close(ctx), g.hop.Close(ctx), g.relay.Close(ctx))
	select {
	case <-g.done:
		return err
	case <-ctx.Done():
		return errors.Join(ErrIncomplete, err, ctx.Err())
	}
}

func watchRaw(ctx context.Context, raw net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); _ = raw.Close() })
	return func() {
		if stop() {
			close(done)
		}
		<-done
	}
}

func descriptorWire(value Descriptor) ([]byte, string, error) {
	if value.Version != 1 || value.Mode != configstore.NodeSecurityDirectV1 || value.Service != nodesession.Rendr || value.Source == value.Target || !configstore.ValidInboundID(value.Inbound) || value.Generation < 0 || value.Endpoint != "stream" && value.Endpoint != "packet" || value.Deadline <= value.IssuedAt || value.Deadline-value.IssuedAt > uint64(DialBudget/time.Second)+1 {
		return nil, "", ErrDescriptor
	}
	if _, err := identity.ParseNodeID(value.Source.String()); err != nil {
		return nil, "", ErrDescriptor
	}
	if _, err := identity.ParseNodeID(value.Target.String()); err != nil {
		return nil, "", ErrDescriptor
	}
	for _, pair := range []struct {
		text string
		size int
	}{{value.CarrierDigest, 32}, {value.BookID, 32}, {value.Runtime, 16}, {value.RequestID, 16}, {value.Nonce, 32}} {
		raw, err := hex.DecodeString(pair.text)
		if err != nil || len(raw) != pair.size || hex.EncodeToString(raw) != pair.text {
			return nil, "", ErrDescriptor
		}
		var b byte
		for _, v := range raw {
			b |= v
		}
		if b == 0 {
			return nil, "", ErrDescriptor
		}
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, "", ErrDescriptor
	}
	raw, err = addressbook.CanonicalPayload(raw)
	if err != nil || len(raw) > MaxDescriptorBytes {
		return nil, "", ErrDescriptor
	}
	digest := sha256.Sum256(append([]byte("xtier/secure-direct-descriptor/v1\x00"), raw...))
	return raw, hex.EncodeToString(digest[:]), nil
}

func writeDescriptor(w io.Writer, raw []byte) error {
	if len(raw) == 0 || len(raw) > MaxDescriptorBytes {
		return ErrDescriptor
	}
	for _, part := range [][]byte{binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw} {
		for len(part) > 0 {
			n, err := w.Write(part)
			if err != nil || n <= 0 || n > len(part) {
				return ErrDescriptor
			}
			part = part[n:]
		}
	}
	return nil
}
func readDescriptor(r io.Reader) (Descriptor, string, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return Descriptor{}, "", ErrDescriptor
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > MaxDescriptorBytes {
		return Descriptor{}, "", ErrDescriptor
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return Descriptor{}, "", ErrDescriptor
	}
	var value Descriptor
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil || decoder.Decode(new(any)) != io.EOF {
		return Descriptor{}, "", ErrDescriptor
	}
	expected, digest, err := descriptorWire(value)
	if err != nil || !bytes.Equal(raw, expected) {
		return Descriptor{}, "", ErrDescriptor
	}
	return value, digest, nil
}

func sessionBinding(d Descriptor, digest, principal string, mode nodesession.Mode) nodesession.ExpectedBinding {
	b := nodesession.ExpectedBinding{BookID: d.BookID, SourceNodeID: d.Source, TargetNodeID: d.Target, Mode: mode, Service: nodesession.Rendr, ManifestDigest: digest, RequestID: d.RequestID, Nonce: d.Nonce}
	if mode == nodesession.Hop {
		b.InboundID = d.Inbound
		b.ClaimedNodeID = d.Source
		b.ClaimedPrincipal = principal
		b.PrincipalClass = "node"
	}
	return b
}

// Wrap retains the caller's pinned carrier ownership, even for deny bindings.
// The factory's attempt context owns only the handshake; the application and
// generation contexts own the resulting connection after successful return.
func (g *Generation) Wrap(parent context.Context, peerTag, network string, raw *rendradapter.CarrierBinding) *rendradapter.CarrierBinding {
	peer, configured := g.plan.Outbounds[peerTag]
	if !configured {
		return raw
	}
	b := g.bindings[peer]
	wrapped := *raw
	wrapped.ExpectedRuntime = b.expected
	wrapped.Authority = g.ctx
	var application *job
	var appErr error
	if b.dialReason == "" && b.spec.Binding.Enabled && b.spec.CanDial {
		application, appErr = g.beginKind(parent, true)
	}
	if application != nil {
		parent = application.ctx
		wrapped.Authority = application.ctx
		var releaseOnce sync.Once
		var releaseErr error
		wrapped.Release = func() error {
			releaseOnce.Do(func() {
				if raw.Release != nil {
					releaseErr = raw.Release()
				}
				application.finish()
			})
			return releaseErr
		}
	}
	wrapped.Dial = func(attempt context.Context) (net.Conn, error) {
		if appErr != nil || raw.Dial == nil || attempt == nil || b.dialReason != "" || !b.spec.Binding.Enabled || !b.spec.CanDial || !b.presenceUntil.After(time.Now()) || network != "tcp" && network != "udp" || network == "udp" && !b.packet {
			return nil, ErrUnavailable
		}
		return g.dial(parent, attempt, b, network, g.plan.OutboundDescriptors[peerTag], raw.Dial, application)
	}
	return &wrapped
}

func (g *Generation) dial(parent, attempt context.Context, b binding, network, carrierDigest string, dial func(context.Context) (net.Conn, error), application *job) (_ net.Conn, resultErr error) {
	j, err := g.begin(parent)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			j.finish()
		}
	}()
	budget, cancelBudget := context.WithTimeout(attempt, DialBudget)
	defer cancelBudget()
	stopAttempt := context.AfterFunc(budget, j.cancel)
	defer stopAttempt()
	raw, err := dial(budget)
	if err != nil {
		return nil, err
	}
	stopRaw := watchRaw(j.ctx, raw)
	var hop, terminal *nodesession.Conn
	defer func() {
		if !transferred {
			_ = raw.Close()
			if terminal != nil {
				_ = terminal.CloseContext(context.Background())
			}
			if hop != nil {
				_ = hop.CloseContext(context.Background())
			}
			stopRaw()
		}
	}()
	request, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{})
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	endpoint := "stream"
	if network == "udp" {
		endpoint = "packet"
	}
	d := Descriptor{Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: b.spec.Binding.BookID, Source: identity.NodeID(g.plan.LocalNodeID), Target: identity.NodeID(b.spec.PeerNodeID), Inbound: b.spec.Binding.RemoteInboundID, Service: nodesession.Rendr, Endpoint: endpoint, Runtime: b.spec.Binding.ExpectedRuntimeInstanceID, CarrierDigest: carrierDigest, Generation: g.plan.Revision, RequestID: request.RequestID, Nonce: request.Nonce, IssuedAt: uint64(now.Unix()), Deadline: uint64(now.Add(DialBudget).Unix())}
	wire, digest, err := descriptorWire(d)
	if err != nil {
		return nil, err
	}
	deadline, _ := budget.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return nil, ErrUnavailable
	}
	if err := writeDescriptor(raw, wire); err != nil {
		return nil, err
	}
	cfg, err := b.authority.PrepareRendr(sessionBinding(d, digest, b.spec.ClientPrincipal, nodesession.Hop), d.Inbound, g.hop, g.ctx)
	if err != nil {
		return nil, err
	}
	hop, err = nodesession.Client(j.ctx, raw, cfg)
	if err != nil {
		return nil, err
	}
	cfg, err = b.authority.PrepareRendr(sessionBinding(d, digest, "", nodesession.Terminal), d.Inbound, g.terminal, g.ctx)
	if err != nil {
		return nil, err
	}
	terminal, err = nodesession.Client(j.ctx, hop, cfg)
	if err != nil {
		return nil, err
	}
	if _, err = rendradapter.SecureCarrier(budget, terminal, b.expected); err != nil {
		return nil, err
	}
	proofDeadline, err := terminal.TerminalProofDeadline()
	if err != nil {
		return nil, err
	}
	application.narrowExpiry(proofDeadline)
	if !stopAttempt() || budget.Err() != nil || j.ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	if err := terminal.SetDeadline(time.Time{}); err != nil {
		return nil, err
	}
	transferred = true
	go func() { <-terminal.Done(); _ = hop.CloseContext(context.Background()); stopRaw(); j.finish() }()
	return terminal, nil
}

type ServerIngress struct {
	PeerNodeID    string
	InboundID     string
	Account       string
	Valid         func() bool
	PacketAllowed bool
}

// Accept takes the actual Xray ingress receipt and a captured Runtime reserve
// method. It retains the job until both secure layers are fully closed.
func (g *Generation) Accept(parent context.Context, in ServerIngress, raw net.Conn, reserve func(*nodesession.Conn) (*rendradapter.TerminalIngress, error)) error {
	b, configured := g.bindings[in.PeerNodeID]
	if !configured || !b.spec.Binding.Enabled || !b.spec.CanAccept || b.acceptReason != "" || b.authority == nil || b.spec.ServerPrincipal == "" || in.Account != b.spec.ServerPrincipal || in.InboundID != b.spec.Binding.LocalInboundID || in.Valid == nil || !in.Valid() || reserve == nil {
		return ErrUnavailable
	}
	j, err := g.begin(parent)
	if err != nil {
		return err
	}
	defer j.finish()
	budget, cancelBudget := context.WithTimeout(j.ctx, DialBudget)
	defer cancelBudget()
	stopAttempt := context.AfterFunc(budget, j.cancel)
	defer stopAttempt()
	stopRaw := watchRaw(j.ctx, raw)
	defer stopRaw()
	defer raw.Close()
	deadline, _ := budget.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return ErrUnavailable
	}
	wire, err := readControl(raw)
	if err != nil {
		return err
	}
	var selector struct {
		Mode string `json:"mode"`
	}
	_ = json.Unmarshal(wire, &selector)
	if selector.Mode == "relay-v1" {
		if !stopAttempt() || budget.Err() != nil {
			return ErrUnavailable
		}
		cancelBudget()
		return g.acceptCircuit(j.ctx, b, in, wire, raw, reserve)
	}
	d, digest, err := readDescriptor(bytes.NewReader(append(binary.BigEndian.AppendUint32(nil, uint32(len(wire))), wire...)))
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if d.BookID != b.spec.Binding.BookID || d.Source.String() != in.PeerNodeID || d.Target.String() != g.plan.LocalNodeID || d.Inbound != in.InboundID || d.IssuedAt > uint64(now.Unix())+1 || d.Deadline <= uint64(now.Unix()) {
		return ErrDescriptor
	}
	if d.Endpoint == "packet" && !in.PacketAllowed {
		return ErrUnavailable
	}
	remaining, cancelRemaining := context.WithDeadline(budget, time.Unix(int64(d.Deadline), 0))
	defer cancelRemaining()
	stopRemaining := context.AfterFunc(remaining, j.cancel)
	defer stopRemaining()
	cfg, err := b.authority.PrepareRendr(sessionBinding(d, digest, in.Account, nodesession.Hop), in.InboundID, g.hop, g.ctx)
	if err != nil {
		return err
	}
	hop, err := nodesession.Server(j.ctx, raw, cfg)
	if err != nil {
		return err
	}
	defer hop.CloseContext(context.Background())
	proof, err := hop.Proof()
	if err != nil {
		return err
	}
	binding := sessionBinding(d, digest, "", nodesession.Terminal)
	cfg, err = b.authority.PrepareRendr(binding, in.InboundID, g.terminal, g.ctx)
	if err != nil {
		return err
	}
	ingress := nodesession.IngressContext{Mode: nodesession.IngressDirect, ImmediateNodeID: d.Source, InboundID: in.InboundID, AccountHandle: in.Account, PrincipalClass: "node", ManifestDigest: digest}
	cfg.ServerIngress = &ingress
	cfg.ValidateIngress = func(ctx context.Context, want nodesession.ExpectedBinding, actual nodesession.IngressContext, _ nodesession.Phase) error {
		if ctx.Err() != nil || want != binding || actual != ingress || !in.Valid() {
			return nodesession.ErrIngress
		}
		return hop.VerifyProof(proof)
	}
	terminal, err := nodesession.Server(j.ctx, hop, cfg)
	if err != nil {
		return err
	}
	defer terminal.CloseContext(context.Background())
	reservation, err := reserve(terminal)
	if err != nil {
		return err
	}
	defer reservation.Close()
	if err := reservation.Accept(remaining); err != nil {
		return err
	}
	if !stopRemaining() || remaining.Err() != nil || !stopAttempt() || budget.Err() != nil || j.ctx.Err() != nil {
		return ErrUnavailable
	}
	select {
	case <-terminal.Done():
		return nil
	case <-j.ctx.Done():
		return j.ctx.Err()
	}
}
