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
)

type RelayDialer func(context.Context, string) (net.Conn, func(), error)

func readControl(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > circuit.MaxWire {
		return nil, circuit.ErrManifest
	}
	raw := make([]byte, n)
	_, err := io.ReadFull(r, raw)
	return raw, err
}
func writeControl(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) > circuit.MaxWire {
		return circuit.ErrManifest
	}
	raw = append(binary.BigEndian.AppendUint32(nil, uint32(len(raw))), raw...)
	for len(raw) > 0 {
		n, err := w.Write(raw)
		if err != nil {
			return err
		}
		if n < 1 || n > len(raw) {
			return io.ErrShortWrite
		}
		raw = raw[n:]
	}
	return nil
}
func decodeControl(raw []byte, v any) error {
	if configstore.ValidateJSONObject(raw) != nil {
		return circuit.ErrManifest
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		return circuit.ErrManifest
	}
	return nil
}

type circuitReady struct {
	Mode   string   `json:"mode"`
	Digest string   `json:"digest"`
	Hops   []string `json:"actual_hops"`
}

func circuitDigest(signed []byte) string {
	sum := sha256.Sum256(append([]byte("xtier/circuit-manifest/v1\x00"), signed...))
	return hex.EncodeToString(sum[:])
}
func circuitBinding(m circuit.Manifest, digest, source, target, inbound, principal string, terminal bool) nodesession.ExpectedBinding {
	b := nodesession.ExpectedBinding{BookID: m.BookID, SourceNodeID: identity.NodeID(source), TargetNodeID: identity.NodeID(target), Mode: nodesession.Hop, Service: nodesession.Relay, InboundID: inbound, ClaimedNodeID: identity.NodeID(source), ClaimedPrincipal: principal, PrincipalClass: "node", ManifestDigest: digest, RequestID: m.RequestID, Nonce: m.Nonce}
	if terminal {
		b.Mode = nodesession.Terminal
		b.Service = nodesession.Rendr
		b.InboundID = ""
		b.ClaimedNodeID = ""
		b.ClaimedPrincipal = ""
		b.PrincipalClass = ""
	}
	return b
}
func (g *Generation) terminalPresence(book string, path configstore.RoutePath, packet bool) ([16]byte, time.Time, error) {
	var runtime [16]byte
	last := path.Hops[len(path.Hops)-1]
	for _, record := range g.directories[book].Records {
		if record.NodeID.String() != last.NodeID || record.Presence == nil || record.Head.Kind != addressbook.NodePresence || record.State != "current" || record.Head.Fork || record.Head.Quarantined || record.Tombstone {
			continue
		}
		p := record.Presence
		if p.RuntimeInstanceID != path.ExpectedRuntime {
			return runtime, time.Time{}, ErrUnavailable
		}
		until := time.Unix(int64(record.Head.ValidUntil), 0)
		if !until.After(time.Now()) {
			return runtime, until, ErrUnavailable
		}
		for _, in := range p.Inbounds {
			if in.ID != last.InboundID || !in.Stream || packet && !in.Packet {
				continue
			}
			for _, service := range in.Services {
				if service == "rendr" {
					raw, err := hex.DecodeString(p.RuntimeInstanceID)
					if err != nil || len(raw) != 16 {
						return runtime, until, ErrUnavailable
					}
					copy(runtime[:], raw)
					return runtime, until, nil
				}
			}
		}
	}
	return runtime, time.Time{}, ErrUnavailable
}

func (g *Generation) WrapPath(parent context.Context, tag, network string, path configstore.RoutePath, raw *rendradapter.CarrierBinding) *rendradapter.CarrierBinding {
	path.Hops = slices.Clone(path.Hops)
	wrapped := *raw
	peer, exists := g.plan.Outbounds[tag]
	b := g.bindings[peer]
	expected, until, err := g.terminalPresence(b.spec.Binding.BookID, path, network == "udp")
	wrapped.ExpectedRuntime = expected
	wrapped.Authority = g.ctx
	var app *job
	if exists && err == nil && b.authority != nil && b.spec.Binding.Enabled && b.spec.CanDial {
		app, err = g.beginKind(parent, true)
	} else {
		err = ErrUnavailable
	}
	if app != nil {
		wrapped.Authority = app.ctx
		var releaseOnce sync.Once
		var releaseErr error
		wrapped.Release = func() error {
			releaseOnce.Do(func() {
				defer app.finish()
				if raw.Release != nil {
					releaseErr = raw.Release()
				}
			})
			return releaseErr

		}
	}
	wrapped.Dial = func(attempt context.Context) (net.Conn, error) {
		if err != nil || app == nil || !until.After(time.Now()) || network != "tcp" && network != "udp" {
			return nil, ErrUnavailable
		}
		return g.dialCircuit(app, attempt, b, network, tag, path, expected, raw.Dial)
	}
	return &wrapped
}

func (g *Generation) dialCircuit(app *job, attempt context.Context, b binding, network, tag string, path configstore.RoutePath, expected [16]byte, dial func(context.Context) (net.Conn, error)) (_ net.Conn, resultErr error) {
	j, err := g.begin(app.ctx)
	if err != nil {
		return nil, err
	}
	transferred := false
	defer func() {
		if !transferred {
			j.finish()
		}
	}()
	budget, cancel := context.WithTimeout(attempt, bookstore.MaxRouteManifestLifetime)
	defer cancel()
	stop := context.AfterFunc(budget, j.cancel)
	defer stop()
	cp, ok := b.authority.CurrentCheckpoint()
	if !ok {
		return nil, ErrUnavailable
	}
	req, err := nodesession.NewRequestBinding(nodesession.ExpectedBinding{})
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	endpoint := "stream"
	if network == "udp" {
		endpoint = "packet"
	}
	m := circuit.Manifest{Version: 1, BookID: b.spec.Binding.BookID, Origin: identity.NodeID(g.plan.LocalNodeID), Path: path, Endpoint: endpoint, Service: "rendr", Checkpoint: cp.Digest, Descriptor: g.plan.OutboundDescriptors[tag], RequestID: req.RequestID, Nonce: req.Nonce, IssuedAt: uint64(now.Unix()), Deadline: uint64(now.Add(15 * time.Second).Unix())}
	limit, err := b.authority.RouteManifestDeadline(now)
	if err != nil {
		return nil, err
	}
	m.Deadline = uint64(limit.Unix())
	payload, err := m.Bytes()
	if err != nil {
		return nil, err
	}
	signed, err := b.authority.SignRouteManifest(payload, time.Unix(int64(m.Deadline), 0), now)
	if err != nil {
		return nil, err
	}
	digest := circuitDigest(signed)
	manifestBudget, cancelManifest := context.WithDeadline(budget, time.Unix(int64(m.Deadline), 0))
	defer cancelManifest()
	stopManifest := context.AfterFunc(manifestBudget, j.cancel)
	defer stopManifest()
	budget = manifestBudget
	raw, err := dial(budget)
	if err != nil {
		return nil, err
	}
	watch := watchRaw(j.ctx, raw)
	defer func() {
		if !transferred {
			_ = raw.Close()
			watch()
		}
	}()
	_ = raw.SetDeadline(time.Unix(int64(m.Deadline), 0))
	if err := writeControl(raw, circuit.Envelope{Mode: "relay-v1", Index: 0, Manifest: m, Signed: signed}); err != nil {
		return nil, err
	}
	first := path.Hops[0]
	cfg, err := b.authority.Prepare(circuitBinding(m, digest, m.Origin.String(), first.NodeID, first.InboundID, b.spec.ClientPrincipal, false), g.relay, g.ctx)
	if err != nil {
		return nil, err
	}
	cfg.RoutedViews = true
	hop, err := nodesession.Client(j.ctx, raw, cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !transferred {
			_ = hop.CloseContext(context.Background())
		}
	}()
	readyRaw, err := readControl(hop)
	if err != nil {
		return nil, err
	}
	var ready circuitReady
	if decodeControl(readyRaw, &ready) != nil || ready.Mode != "ready" || ready.Digest != digest || len(ready.Hops) != len(path.Hops) {
		return nil, circuit.ErrManifest
	}
	for i, h := range path.Hops {
		if ready.Hops[i] != h.NodeID {
			return nil, circuit.ErrManifest
		}
	}
	last := path.Hops[len(path.Hops)-1]
	cfg, err = b.authority.PrepareRendr(circuitBinding(m, digest, m.Origin.String(), last.NodeID, "", "", true), last.InboundID, g.terminal, g.ctx)
	if err != nil {
		return nil, err
	}
	cfg.RoutedViews = true
	terminal, err := nodesession.Client(j.ctx, hop, cfg)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !transferred {
			_ = terminal.CloseContext(context.Background())
		}
	}()
	if _, err := rendradapter.SecureCarrier(budget, terminal, expected); err != nil {
		return nil, err
	}
	end, err := terminal.TerminalProofDeadline()
	if err != nil {
		return nil, err
	}
	app.narrowExpiry(end)
	if !stopManifest() || !stop() || budget.Err() != nil || j.ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	transferred = true
	go func() { <-terminal.Done(); _ = hop.CloseContext(context.Background()); watch(); j.finish() }()
	return terminal, nil
}

func (g *Generation) acceptCircuit(parent context.Context, b binding, in ServerIngress, wire []byte, raw net.Conn, reserve func(*nodesession.Conn) (*rendradapter.TerminalIngress, error)) error {
	var envelope circuit.Envelope
	if decodeControl(wire, &envelope) != nil {
		return circuit.ErrManifest
	}
	m, digest, err := envelope.Verify(b.authority, identity.NodeID(g.plan.LocalNodeID), identity.NodeID(in.PeerNodeID), in.InboundID, time.Now().UTC())
	if err != nil {
		return err
	}
	budget, cancel := context.WithDeadline(parent, time.Unix(int64(m.Deadline), 0))
	defer cancel()
	lifetime, stopLifetime := context.WithCancel(parent)
	defer stopLifetime()
	stopBuild := context.AfterFunc(budget, stopLifetime)
	defer stopBuild()
	cfg, err := b.authority.Prepare(circuitBinding(m, digest, in.PeerNodeID, g.plan.LocalNodeID, in.InboundID, in.Account, false), g.relay, g.ctx)
	if err != nil {
		return err
	}
	cfg.RoutedViews = true
	hop, err := nodesession.Server(lifetime, raw, cfg)
	if err != nil {
		return err
	}
	defer hop.CloseContext(context.Background())
	if !in.Valid() {
		return ErrUnavailable
	}
	if err := g.replay.Consume(budget, m, envelope.Index); err != nil {
		return err
	}
	last := envelope.Index == len(m.Path.Hops)-1
	if !last {
		if !b.spec.Binding.AllowRelay || g.relayDial == nil {
			return ErrUnavailable
		}
		next := m.Path.Hops[envelope.Index+1]
		out, ok := g.bindings[next.NodeID]
		if !ok || !out.spec.Binding.Enabled || !out.spec.CanDial || out.authority == nil || out.spec.Binding.BookID != m.BookID || out.spec.Binding.RemoteInboundID != next.InboundID || out.spec.Locator != next.Locator || next.SourceIP != "" {
			return ErrUnavailable
		}
		forward, release, err := g.relayDial(budget, out.spec.OutboundTag)
		if err != nil {
			return err
		}
		defer release()
		defer forward.Close()
		watch := watchRaw(lifetime, forward)
		defer watch()
		envelope.Index++
		if err := writeControl(forward, envelope); err != nil {
			return err
		}
		cfg, err := out.authority.Prepare(circuitBinding(m, digest, g.plan.LocalNodeID, next.NodeID, next.InboundID, out.spec.ClientPrincipal, false), g.relay, g.ctx)
		if err != nil {
			return err
		}
		cfg.RoutedViews = true
		down, err := nodesession.Client(lifetime, forward, cfg)
		if err != nil {
			return err
		}
		defer down.CloseContext(context.Background())
		readyRaw, err := readControl(down)
		if err != nil {
			return err
		}
		var ready circuitReady
		if decodeControl(readyRaw, &ready) != nil || ready.Digest != digest || ready.Mode != "ready" || len(ready.Hops) != len(m.Path.Hops)-envelope.Index {
			return circuit.ErrManifest
		}
		for i, h := range ready.Hops {
			if h != m.Path.Hops[envelope.Index+i].NodeID {
				return circuit.ErrManifest
			}
		}
		ready.Hops = append([]string{g.plan.LocalNodeID}, ready.Hops...)
		if err := writeControl(hop, ready); err != nil {
			return err
		}
		if !stopBuild() || budget.Err() != nil {
			return ErrUnavailable
		}
		return relayCopy(lifetime, hop, down)
	}
	if m.Endpoint == "packet" && !in.PacketAllowed {
		return ErrUnavailable
	}
	proof, err := hop.Proof()
	if err != nil {
		return err
	}
	binding := circuitBinding(m, digest, m.Origin.String(), g.plan.LocalNodeID, "", "", true)
	cfg, err = b.authority.PrepareRendr(binding, in.InboundID, g.terminal, g.ctx)
	if err != nil {
		return err
	}
	cfg.RoutedViews = true
	ingress := nodesession.IngressContext{Mode: nodesession.IngressProtocolRelay, ImmediateNodeID: identity.NodeID(in.PeerNodeID), InboundID: in.InboundID, AccountHandle: in.Account, PrincipalClass: "node", ManifestDigest: digest}
	cfg.ServerIngress = &ingress
	cfg.ValidateIngress = func(ctx context.Context, want nodesession.ExpectedBinding, observed nodesession.IngressContext, _ nodesession.Phase) error {
		if ctx.Err() != nil || want != binding || observed != ingress || !in.Valid() {
			return nodesession.ErrIngress
		}
		return hop.VerifyProof(proof)
	}
	if err := writeControl(hop, circuitReady{Mode: "ready", Digest: digest, Hops: []string{g.plan.LocalNodeID}}); err != nil {
		return err
	}
	terminal, err := nodesession.Server(lifetime, hop, cfg)
	if err != nil {
		return err
	}
	defer terminal.CloseContext(context.Background())
	reservation, err := reserve(terminal)
	if err != nil {
		return err
	}
	defer reservation.Close()
	if err := reservation.Accept(budget); err != nil {
		return err
	}
	if !stopBuild() || budget.Err() != nil {
		return ErrUnavailable
	}
	select {
	case <-terminal.Done():
		return nil
	case <-lifetime.Done():
		return lifetime.Err()
	}
}
func relayCopy(ctx context.Context, a, b net.Conn) error {
	stopA := watchRaw(ctx, a)
	defer stopA()
	stopB := watchRaw(ctx, b)
	defer stopB()
	done := make(chan error, 2)
	copyOne := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				err = half.CloseWrite()
			} else {
				err = ErrIncomplete
			}
		}
		done <- err
	}
	go copyOne(a, b)
	go copyOne(b, a)
	first := <-done
	if first != nil {
		_ = a.Close()
		_ = b.Close()
	}
	second := <-done
	return errors.Join(first, second)
}
