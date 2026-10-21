package directsession

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodesession"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func testPlan(t *testing.T, enabled bool) *xrayconfig.NodeSecurityPlan {
	t.Helper()
	local, err := identity.NewNodeID(ed25519.PublicKey(bytes.Repeat([]byte{1}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := identity.NewNodeID(ed25519.PublicKey(bytes.Repeat([]byte{2}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	spec := xrayconfig.NodeSecurityPeer{ID: "required", PeerNodeID: peer.String(), CanDial: true, CanAccept: true, LocalInboundTag: "xtier-inbound/node/node-main", ClientPrincipal: "xp.client", ServerPrincipal: "xp.server", Binding: configstore.NodeSecurityBinding{Version: 1, Mode: configstore.NodeSecurityDirectV1, PeerName: "peer", BookID: strings.Repeat("a", 64), LocalInboundID: "node-main", RemoteInboundID: "remote-main", ExpectedRuntimeInstanceID: strings.Repeat("b", 32), Enabled: enabled}}
	return &xrayconfig.NodeSecurityPlan{LocalNodeID: local.String(), Revision: 1, Peers: map[string]xrayconfig.NodeSecurityPeer{peer.String(): spec}, Outbounds: map[string]string{"out": peer.String()}, OutboundDescriptors: map[string]string{"out": strings.Repeat("c", 64)}, Inbounds: map[string]bool{spec.LocalInboundTag: true}}
}
func testGeneration(t *testing.T, plan *xrayconfig.NodeSecurityPlan) *Generation {
	t.Helper()
	g, err := New(context.Background(), nil, plan)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := g.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return g
}

func TestRequiredBindingsDenyWithoutBookAndCannotMutatePlan(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "missing-book", false: "explicit-disabled"}[enabled], func(t *testing.T) {
			plan := testPlan(t, enabled)
			g := testGeneration(t, plan)
			delete(plan.Outbounds, "out")
			delete(plan.Peers, plan.Outbounds["out"])
			returned := g.Plan()
			delete(returned.Outbounds, "out")
			returned.LocalNodeID = "mutated"
			calls, releases := 0, 0
			raw := &rendradapter.CarrierBinding{Dial: func(context.Context) (net.Conn, error) { calls++; return nil, nil }, Release: func() error { releases++; return nil }}
			wrapped := g.Wrap(context.Background(), "out", "tcp", raw)
			if wrapped == raw {
				t.Fatal("required plan silently became unbound legacy")
			}
			if _, err := wrapped.Dial(context.Background()); !errors.Is(err, ErrUnavailable) || calls != 0 {
				t.Fatal("required unavailable binding fell back to bearer transport", err)
			}
			if err := wrapped.Release(); err != nil || releases != 1 {
				t.Fatal("deny wrapper lost pinned carrier ownership", err)
			}
			if g.Plan().LocalNodeID == "mutated" || g.Plan().Outbounds["out"] == "" {
				t.Fatal("plan accessor exposed mutable state")
			}
			if got := g.Status(); len(got) != 1 || got[0].State == "prepared" {
				t.Fatal("missing protected authority reported prepared", got)
			}
			if plain := g.Wrap(context.Background(), "unbound", "tcp", raw); plain != raw {
				t.Fatal("unbound legacy peer was changed")
			}
		})
	}
}

func TestGenerationQuotasAndIncompleteCloseRetainJobs(t *testing.T) {
	g := testGeneration(t, testPlan(t, false))
	jobs := []*job{}
	for i := 0; i < MaxCarriers; i++ {
		j, err := g.begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, j)
	}
	defer func() {
		for _, j := range jobs {
			j.finish()
		}
	}()
	if _, err := g.begin(context.Background()); !errors.Is(err, ErrCapacity) {
		t.Fatal("raw/session capacity exceeded", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := g.Close(ctx); !errors.Is(err, ErrIncomplete) {
		t.Fatal("Close released unfinished workers", err)
	}
	for _, j := range jobs {
		select {
		case <-j.ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("generation failed to cancel job")
		}
		j.finish()
	}
	if err := g.Close(context.Background()); err != nil {
		t.Fatal("later Close did not join retained jobs", err)
	}
	if _, err := g.begin(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("closed generation admitted work", err)
	}
}

func TestApplicationLeaseJoinsOnlyOnPinnedReleaseAndReportsPresenceExpiry(t *testing.T) {
	plan := testPlan(t, true)
	g := testGeneration(t, plan)
	peer := plan.Outbounds["out"]
	b := g.bindings[peer]
	b.dialReason = ""
	b.acceptReason = ""
	b.presenceUntil = time.Now().Add(time.Minute)
	g.bindings[peer] = b
	releases := 0
	raw := &rendradapter.CarrierBinding{Dial: func(context.Context) (net.Conn, error) {
		t.Fatal("test must not dial synthetic authority")
		return nil, nil
	}, Release: func() error { releases++; return nil }}
	wrapped := g.Wrap(context.Background(), "out", "tcp", raw)
	if wrapped.Authority == nil {
		t.Fatal("logical application has no authority generation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := g.Close(ctx); !errors.Is(err, ErrIncomplete) {
		t.Fatal("generation did not retain logical app lease", err)
	}
	select {
	case <-wrapped.Authority.Done():
	case <-time.After(time.Second):
		t.Fatal("book revoke did not cancel application authority")
	}
	if releases != 0 {
		t.Fatal("generation released pinned transport before adapter settlement")
	}
	_ = wrapped.Release()
	_ = wrapped.Release()
	if releases != 1 {
		t.Fatal("application release was not once-only")
	}
	if err := g.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := g.Status(); got[0].Reason != "generation_paused" {
		t.Fatal("closed generation still reported prepared", got)
	}
	g = testGeneration(t, plan)
	b = g.bindings[peer]
	b.dialReason = ""
	b.acceptReason = ""
	b.presenceUntil = time.Now().Add(-time.Second)
	g.bindings[peer] = b
	if got := g.Status(); got[0].Reason != "presence_expired" || got[0].DialState != "unavailable" || got[0].AcceptState != "prepared" {
		t.Fatal("outbound advert expiry disabled unrelated inbound readiness", got)
	}
}

func testDescriptor(t *testing.T) Descriptor {
	p := testPlan(t, true)
	peer := p.Outbounds["out"]
	now := uint64(time.Now().Unix())
	return Descriptor{Version: 1, Mode: configstore.NodeSecurityDirectV1, BookID: strings.Repeat("a", 64), Source: identity.NodeID(p.LocalNodeID), Target: identity.NodeID(peer), Inbound: "remote-main", Service: nodesession.Rendr, Endpoint: "stream", Runtime: strings.Repeat("b", 32), CarrierDigest: strings.Repeat("c", 64), Generation: 1, RequestID: strings.Repeat("d", 32), Nonce: strings.Repeat("e", 64), IssuedAt: now, Deadline: now + 15}
}
func TestDirectDescriptorExactCanonicalAndBoundedWire(t *testing.T) {
	d := testDescriptor(t)
	raw, digest, err := descriptorWire(d)
	if err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err := writeDescriptor(&wire, raw); err != nil {
		t.Fatal(err)
	}
	decoded, commit, err := readDescriptor(&wire)
	if err != nil || decoded != d || commit != digest {
		t.Fatal("descriptor did not round trip", err)
	}
	for _, mutate := range []func(*Descriptor){func(v *Descriptor) { v.CarrierDigest = strings.Repeat("f", 64) }, func(v *Descriptor) { v.Endpoint = "packet" }, func(v *Descriptor) { v.Runtime = strings.Repeat("9", 32) }} {
		changed := d
		mutate(&changed)
		_, got, err := descriptorWire(changed)
		if err != nil || got == digest {
			t.Fatal("frozen carrier/runtime/endpoint not committed", err)
		}
	}
	for _, invalid := range [][]byte{append([]byte(" "), raw...), []byte(strings.Replace(string(raw), "{", "{\"unknown\":true,", 1)), []byte(strings.Replace(string(raw), "{", "{\"version\":1,", 1))} {
		var framed bytes.Buffer
		_ = writeDescriptor(&framed, invalid)
		if _, _, err := readDescriptor(&framed); !errors.Is(err, ErrDescriptor) {
			t.Fatal("nonexact descriptor accepted", err)
		}
	}
	if _, _, err := readDescriptor(bytes.NewReader(binary.BigEndian.AppendUint32(nil, ^uint32(0)))); !errors.Is(err, ErrDescriptor) {
		t.Fatal("oversized frame allocated or accepted", err)
	}
	d.Deadline = d.IssuedAt + 300
	if _, _, err := descriptorWire(d); !errors.Is(err, ErrDescriptor) {
		t.Fatal("unbounded dial lease accepted", err)
	}
}

func TestApplicationProofLeaseCanOnlyShorten(t *testing.T) {
	g := testGeneration(t, testPlan(t, false))
	application, err := g.beginKind(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer application.finish()
	first := time.Now().Add(time.Minute)
	application.narrowExpiry(first)
	application.narrowExpiry(first.Add(time.Hour))
	application.expiryMu.Lock()
	saved := application.expires
	application.expiryMu.Unlock()
	if !saved.Equal(first) {
		t.Fatal("recovered carrier extended logical authorization lease")
	}
	application.narrowExpiry(time.Now().Add(-time.Second))
	select {
	case <-application.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("expired proof did not cancel complete application context")
	}
}
