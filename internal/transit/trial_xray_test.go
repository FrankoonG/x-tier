package transit_test

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// byteRelay forwards every connection on a host address to target, as a
// transit node's port mapping does.
func byteRelay(t *testing.T, ip netip.Addr, target netip.AddrPort) netip.AddrPort {
	t.Helper()
	listener, err := net.Listen("tcp4", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %s", ip)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", target.String())
			if err != nil {
				_ = in.Close()
				continue
			}
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	return netip.MustParseAddrPort(listener.Addr().String())
}

// A trial dials the outbounds a lane would, over real Xray (13 §4.3): the
// target's own pinned inbound with this node's credential, directly or at
// a relay's mapped port. A wrong pin or a dead port fails it, and nothing
// reaches the target's service then.
func TestXrayTrialReachesTheTargetDirectlyAndThroughAMappedPort(t *testing.T) {
	ip := hostAddress(t)
	address := freePort(t, ip)
	self, target, relay := nodeID(t, 51), nodeID(t, 52), nodeID(t, 53)
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	keys := realmkey.NewKeyRing()
	if err := keys.Install(id, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	root, err := realmkey.DeriveRoot(key, id, realm.FirstEpoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: target, InboundID: "t-main", Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	var account string
	_ = credential.WithAccount(func(text string) error { account = text; return nil })
	certificatePEM, keyPEM, pin := selfSigned(t)
	var reached atomic.Int32
	startTarget(t, address, account, certificatePEM, keyPEM, &reached)
	mapped := byteRelay(t, ip, address)

	realms := func(pin string) *xrayconfig.RouteRealms {
		inbound := realmdir.InboundLocator{NodeID: target, InboundID: "t-main", Purpose: "node", Protocol: "vless",
			Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
			Locators: []realmdir.Locator{{Address: address.String()}},
			Security: realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: pin, TLSServerName: "t.xtier.test"}}
		var members []realmdir.Member
		for _, node := range []identity.NodeID{self, target, relay} {
			m := realmdir.Member{Node: node, Realm: id, ProfileEpoch: realm.FirstEpoch,
				Profile: &realmdir.MemberProfile{NodeID: node, DisplayName: "n", Software: realmdir.Software{Rendr: "2.0.0"},
					Transit: realmdir.TransitOffer{Serve: true, PortMapping: true}}}
			if node == target {
				m.Inbounds = []realmdir.InboundLocator{inbound}
			}
			members = append(members, m)
		}
		view := realmdir.View{Self: id, Tree: realm.TreeSnapshot{Tree: realm.TreeOf(id),
			Realms: []realm.TreeRealm{{ID: id, Epoch: realm.FirstEpoch, Members: []identity.NodeID{self, target, relay}}}},
			Realms: []realmdir.RealmView{{ID: id, Epoch: realm.FirstEpoch, Held: true, Members: members}}}
		return &xrayconfig.RouteRealms{Self: self, Trees: []realmdir.View{view}, Keys: keys}
	}
	trial, err := transit.NewXrayTrial(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = trial.Close() })
	tree := realm.TreeOf(id)
	decision := realm.Decision{Tier: realm.TierFullControl, SameRealm: true}
	direct := []route.HopPlan{{Node: route.NodeID(target), Realm: id, Decision: decision, InboundID: "t-main", Address: address.String(), Shape: route.ShapeDirect}}
	viaMapping := []route.HopPlan{
		{Node: route.NodeID(relay), Realm: id, Decision: decision, Address: mapped.String(), Shape: route.ShapeRelay},
		{Node: route.NodeID(target), Realm: id, Decision: decision, InboundID: "t-main", Address: address.String(), Shape: route.ShapeMapped},
	}
	try := func(pin string, hops []route.HopPlan) error {
		planning, err := xrayconfig.NewRoutePlanning(realms(pin))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), transit.TrialTimeout)
		defer cancel()
		return trial.Try(ctx, planning, tree, hops)
	}

	if err := try(strings.Repeat("00", 32), direct); err == nil || reached.Load() != 0 {
		t.Fatalf("a wrong pin passed the trial (reached %d)", reached.Load())
	}
	if err := try(pin, direct); err != nil || reached.Load() != 1 {
		t.Fatalf("direct trial: %v (reached %d)", err, reached.Load())
	}
	if err := try(pin, viaMapping); err != nil || reached.Load() != 2 {
		t.Fatalf("mapped trial: %v (reached %d)", err, reached.Load())
	}
	dead := freePort(t, ip)
	viaMapping[0].Address = dead.String()
	start := time.Now()
	if err := try(pin, viaMapping); err == nil || reached.Load() != 2 {
		t.Fatalf("a dead mapped port passed the trial (reached %d)", reached.Load())
	}
	// Xray retries a refused dial for longer; the trial stops at its timeout.
	if elapsed := time.Since(start); elapsed > transit.TrialTimeout+time.Second {
		t.Fatalf("the trial outlived its timeout: %s", elapsed)
	}
}
