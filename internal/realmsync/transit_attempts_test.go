package realmsync

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// acceptingKernel stands in for the nftables driver: every mutation
// succeeds. The kernel backend still pins its listen and egress ports.
type acceptingKernel struct{}

func (acceptingKernel) Check(context.Context, forwarding.KernelLease) error   { return nil }
func (acceptingKernel) Install(context.Context, forwarding.KernelLease) error { return nil }
func (acceptingKernel) Renew(context.Context, forwarding.KernelLease) error   { return nil }
func (acceptingKernel) Remove(context.Context, forwarding.KernelLease) error  { return nil }

// With transit.kernel set, every TCP lease says which backends were tried
// and why the kernel backend was passed over (13 §5.1): an egress port a
// socket of this host held, or the one zone and mark another kernel lease
// holds. A lease that fell back to userspace holds no kernel reservation.
func TestTransitLeasesNameTheBackendsTheyTried(t *testing.T) {
	echo := echoServer(t)
	tn, a, r, tgt, _, _, verifier, id := transitRealm(t, echo)
	ctx := context.Background()
	transit, err := NewTransit(ctx, TransitOptions{Store: &memoryJournal{}, Kernel: acceptingKernel{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		closing, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = transit.Close(closing)
	})
	transit.listenOn = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("127.0.0.1")} }
	transit.Attach(r.svc, verifier)
	held, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := held.Addr().(*net.TCPAddr).AddrPort().Port()
	transit.SetSettings(TransitSettings{Serve: true, PortMapping: true, Kernel: &forwarding.KernelSpec{IngressInterface: "lo", EgressInterface: "lo",
		ConntrackZone: 61, FlowMark: 0x7861, EgressPorts: forwarding.PortRange{First: port, Last: port}}})
	tn.mu.Lock()
	tn.transits[r.address] = transit
	tn.mu.Unlock()

	request := func(source string) TransitLease {
		t.Helper()
		tn.setSource(a, netip.MustParseAddr(source))
		response, err := a.svc.RequestMapping(ctx, realm.TreeOf(id), r.id(), mapRequest(tgt))
		if err != nil {
			t.Fatal(err)
		}
		for _, lease := range leases(t, transit) {
			if lease.ID == response.LeaseID {
				return lease
			}
		}
		t.Fatalf("no lease %s", response.LeaseID)
		return TransitLease{}
	}
	userspace := forwarding.Attempt{Backend: forwarding.UserspaceStream, Selected: true}

	first := request("127.0.0.1")
	want := []forwarding.Attempt{{Backend: forwarding.KernelNFT, Reason: forwarding.ReasonEgressPortInUse}, userspace}
	if first.Backend != forwarding.UserspaceStream || !reflect.DeepEqual(first.Attempts, want) {
		t.Fatalf("first lease = %s %+v", first.Backend, first.Attempts)
	}
	_ = held.Close()

	second := request("127.0.0.2")
	if second.Backend != forwarding.KernelNFT || !reflect.DeepEqual(second.Attempts, []forwarding.Attempt{{Backend: forwarding.KernelNFT, Selected: true}}) {
		t.Fatalf("second lease = %s %+v", second.Backend, second.Attempts)
	}

	third := request("127.0.0.3")
	want = []forwarding.Attempt{{Backend: forwarding.KernelNFT, Reason: ReasonKernelReservationHeld}, userspace}
	if third.Backend != forwarding.UserspaceStream || !reflect.DeepEqual(third.Attempts, want) {
		t.Fatalf("third lease = %s %+v", third.Backend, third.Attempts)
	}
}

// Without transit.kernel a lease lists only the backend it runs on.
func TestTransitLeaseWithoutKernelListsItsBackend(t *testing.T) {
	echo := echoServer(t)
	_, a, r, tgt, transit, _, _, id := transitRealm(t, echo)
	if _, err := a.svc.RequestMapping(context.Background(), realm.TreeOf(id), r.id(), mapRequest(tgt)); err != nil {
		t.Fatal(err)
	}
	got := leases(t, transit)
	if len(got) != 1 || !reflect.DeepEqual(got[0].Attempts, []forwarding.Attempt{{Backend: forwarding.UserspaceStream, Selected: true}}) {
		t.Fatalf("leases = %+v", got)
	}
}
