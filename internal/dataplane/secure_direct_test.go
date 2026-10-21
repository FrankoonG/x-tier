package dataplane

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/directsession"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/core"
)

func secureHookPlan() *xrayconfig.NodeSecurityPlan {
	return &xrayconfig.NodeSecurityPlan{Revision: 4, Peers: map[string]xrayconfig.NodeSecurityPeer{"peer": {ID: "bound", PeerNodeID: "peer", CanDial: true, CanAccept: true, LocalInboundTag: "logical-node", ServerPrincipal: "account", Binding: configstore.NodeSecurityBinding{Enabled: true, LocalInboundID: "node-main"}}}, Outbounds: map[string]string{"out": "peer"}, Inbounds: map[string]bool{"logical-node": true}}
}

func TestSecureRequiredRoutesDenyWithoutGenerationAndDoNotLoseRelease(t *testing.T) {
	p := new(Plane)
	routes := &routeTable{nodeSecurity: secureHookPlan()}
	calls, released := 0, 0
	raw := &rendradapter.CarrierBinding{Dial: func(context.Context) (net.Conn, error) { calls++; return nil, nil }, Release: func() error { released++; return nil }}
	for _, network := range []string{"tcp", "udp"} {
		wrapped := p.wrapSecureCarrierLocked(context.Background(), routes, "out", network, raw)
		if _, err := wrapped.Dial(context.Background()); !errors.Is(err, directsession.ErrUnavailable) || calls != 0 {
			t.Fatal("required route fell back to raw Xray", network, err)
		}
		_ = wrapped.Release()
	}
	if released != 2 {
		t.Fatal("deny bindings lost caller-owned pin release")
	}
	if p.wrapSecureCarrierLocked(context.Background(), routes, "other", "tcp", raw) != raw {
		t.Fatal("unbound legacy carrier changed")
	}
}

func TestSecureEgressNeverAcceptsBearerClaimForBoundPeer(t *testing.T) {
	routes := &routeTable{nodeSecurity: secureHookPlan()}
	claim := rendradapter.OriginClaim{Assurance: rendradapter.OriginAssuranceXrayBearer, ClaimedPeerNodeID: "peer", InboundTag: "logical-node", PrincipalHandle: "account"}
	if _, allowed := secureEgressTag(routes, claim); allowed {
		t.Fatal("required peer used bearer-only egress")
	}
	claim.Assurance = rendradapter.OriginAssuranceNodeSession
	claim.InboundTag = "node-main"
	if tag, allowed := secureEgressTag(routes, claim); !allowed || tag != "logical-node" {
		t.Fatal("verified resource ID did not map to applied carrier tag")
	}
	// Claim.Validate still checks the opaque receipt in the real egress gate;
	// this test isolates tag mapping and must not imply public fields are proof.
	spec := routes.nodeSecurity.Peers["peer"]
	spec.Binding.Enabled = false
	routes.nodeSecurity.Peers["peer"] = spec
	if _, allowed := secureEgressTag(routes, claim); allowed {
		t.Fatal("disabled secure binding retained egress")
	}
}

func TestSecurePolicyChangeRevokesEvenWithoutInboundCarrierPeers(t *testing.T) {
	previous := &routeTable{carrierPeers: map[string]string{}}
	next := &routeTable{carrierPeers: map[string]string{}, nodeSecurity: secureHookPlan()}
	if !carrierRevocationRequired(previous, next) {
		t.Fatal("outbound-only legacy sessions survived security enable")
	}
	clone := secureHookPlan()
	clone.Revision++
	if securePolicyChanged(next, &routeTable{nodeSecurity: clone}) {
		t.Fatal("unrelated revision became a security policy change")
	}
	spec := clone.Peers["peer"]
	spec.Binding.ExpectedRuntimeInstanceID = "changed"
	clone.Peers["peer"] = spec
	if !securePolicyChanged(next, &routeTable{nodeSecurity: clone}) {
		t.Fatal("runtime expectation did not retire old security")
	}
}

func TestSecureNodeCarrierUsesActualXrayInstanceMode(t *testing.T) {
	plain := xrayconfig.Compiled{Routes: map[string]xrayconfig.InboundRoute{"logical-node": {Kind: xrayconfig.RouteCarrier}}}
	secure := plain
	secure.NodeSecurity = secureHookPlan()
	options := nativeInboundOptions(&secure, []*core.InboundHandlerConfig{{Tag: "logical-node"}})
	if len(options.InstanceTags) != 1 || options.InstanceTags[0] != "logical-node" {
		t.Fatal("secure node listener reused logical-only identity")
	}
	if sameManagedInboundMode(&plain, &secure, "logical-node") {
		t.Fatal("adding secure node ingress failed to replace concrete handler")
	}
}

func TestPlaneBookPauseSerializesGenerationPublication(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &Plane{ctx: ctx}
	if err := p.PauseBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	blocked, done := context.WithTimeout(ctx, 20*time.Millisecond)
	if err := p.lockSecureLifecycle(blocked); !errors.Is(err, context.DeadlineExceeded) {
		done()
		t.Fatal("configuration publication crossed book mutation lease", err)
	}
	done()
	if err := p.ResumeBookSecurity(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.ResumeBookSecurity(ctx); err == nil {
		t.Fatal("unbalanced Plane resume silently accepted")
	}
	if err := p.lockSecureLifecycle(ctx); err != nil {
		t.Fatal(err)
	}
	p.unlockSecureLifecycle()
}
