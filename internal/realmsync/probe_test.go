package realmsync

import (
	"context"
	"net"
	"testing"

	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/transit"
)

// A relay proves a transit target by the sync service's own answer to its
// probe (transit.ChannelProber, 13 §5.4 rule 3): the answer this service
// gives must be exactly the one the prober takes, or no target would ever
// verify.
func TestTheSyncServiceAnswersATransitProbe(t *testing.T) {
	n := newNetwork(t)
	a, b := n.node("a"), n.node("b")
	id := create(t, a, "R")
	join(t, a, b, id)
	held, ok := a.store.KeyRing().Current(id)
	if !ok {
		t.Fatal("a holds no key")
	}
	root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
	if err != nil {
		t.Fatal(err)
	}
	credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: b.id(), InboundID: testInbound, Protocol: realmkey.ProtocolVLESS})
	if err != nil {
		t.Fatal(err)
	}
	prober := transit.ChannelProber(func(ctx context.Context, probe transit.Probe, service string) (net.Conn, error) {
		return n.DialService(ctx, Target{Node: probe.Node, Address: b.address, Credential: probe.Credential}, service)
	})
	ctx, cancel := context.WithTimeout(context.Background(), transit.ProbeTimeout)
	defer cancel()
	if err := prober.Probe(ctx, transit.Probe{Node: b.id(), Credential: credential}); err != nil {
		t.Fatalf("the sync service's answer does not prove the target: %v", err)
	}
}
