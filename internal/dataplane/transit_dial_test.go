package dataplane

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmtest"
	"github.com/FrankoonG/x-tier/internal/transit"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// fakeTargets verifies one host:port to dial, and whatever still says.
type fakeTargets struct {
	mu      sync.Mutex
	allowed map[string]netip.AddrPort
	calls   []fakeVerifyCall
	still   atomic.Bool
}

type fakeVerifyCall struct {
	principal realm.Principal
	host      string
	port      uint16
	network   transit.Network
}

func newFakeTargets() *fakeTargets {
	f := &fakeTargets{allowed: map[string]netip.AddrPort{}}
	f.still.Store(true)
	return f
}

func (f *fakeTargets) VerifyAddress(_ context.Context, principal realm.Principal, host string, port uint16, network transit.Network) (transit.Verified, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, fakeVerifyCall{principal: principal, host: host, port: port, network: network})
	dial, ok := f.allowed[net.JoinHostPort(host, itoa(port))]
	if !ok {
		return transit.Verified{}, transit.ErrTargetUnverified
	}
	return transit.Verified{Node: "node-t", InboundID: "t-main", Address: net.JoinHostPort(host, itoa(port)), Dial: dial, Network: network, Digest: "d"}, nil
}

func (f *fakeTargets) Still(realm.Principal, transit.Verified) bool { return f.still.Load() }

func itoa(port uint16) string { return strconv.FormatUint(uint64(port), 10) }

// echoTarget stands in for the target's inbound: it echoes every stream
// and counts the streams it accepted.
type echoTarget struct {
	address  netip.AddrPort
	accepted atomic.Int32
}

func startEchoTarget(t *testing.T) *echoTarget {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	target := &echoTarget{address: netip.MustParseAddrPort(listener.Addr().String())}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			target.accepted.Add(1)
			go func() {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}()
		}
	}()
	return target
}

type openNest struct {
	peer net.Conn
	done chan error
}

func startNest(plane *Plane, handle, host string, port uint16) openNest {
	left, right := net.Pipe()
	done := make(chan error, 1)
	go func() {
		done <- plane.Nest(context.Background(), xraybridge.NestRequest{
			InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: handle, Host: host, Port: port, Source: testSource,
		}, left)
	}()
	return openNest{peer: right, done: done}
}

func (n openNest) echo(t *testing.T, payload string) {
	t.Helper()
	_ = n.peer.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(n.peer, payload+"\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	line, err := bufio.NewReader(n.peer).ReadString('\n')
	if err != nil || line != payload+"\n" {
		t.Fatalf("echo %q %v", line, err)
	}
}

func (n openNest) ended(within time.Duration) (error, bool) {
	select {
	case err := <-n.done:
		return err, true
	case <-time.After(within):
		return nil, false
	}
}

func refusedNest(t *testing.T, plane *Plane, handle, host string, port uint16) error {
	t.Helper()
	nest := startNest(plane, handle, host, port)
	defer nest.peer.Close()
	err, ended := nest.ended(5 * time.Second)
	if !ended {
		t.Fatal("a refused nesting request did not end")
	}
	return err
}

// A realm or grant principal's inner dial reaches exactly the verified
// address and carries bytes both ways; the target check sees the principal,
// the host and port as sent, and asks for TCP.
func TestNestDialsTheVerifiedAddressForRealmAndGrantPrincipals(t *testing.T) {
	member, grant := memberPrincipal(1), grantPrincipal(1, 1)
	plane, _, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant)})
	echo := startEchoTarget(t)
	targets := newFakeTargets()
	targets.allowed["t.example:443"] = echo.address
	plane.SetTransitTargets(targets)
	for _, principal := range []realm.Principal{member, grant} {
		nest := startNest(plane, mustHandle(t, principal), "t.example", 443)
		nest.echo(t, "inner-"+string(principal.Class))
		_ = nest.peer.Close()
		if err, ended := nest.ended(5 * time.Second); !ended || err != nil {
			t.Fatalf("nest for %s ended %v with %v", principal.Class, ended, err)
		}
	}
	if echo.accepted.Load() != 2 {
		t.Fatalf("target accepted %d streams, want 2", echo.accepted.Load())
	}
	targets.mu.Lock()
	calls := append([]fakeVerifyCall(nil), targets.calls...)
	targets.mu.Unlock()
	if len(calls) != 2 || calls[0] != (fakeVerifyCall{principal: member, host: "t.example", port: 443, network: transit.NetworkTCP}) || calls[1].principal != grant {
		t.Fatalf("verify calls = %+v", calls)
	}
	statuses := plane.NestStatuses()
	if len(statuses) != 2 {
		t.Fatalf("statuses = %+v", statuses)
	}
	for _, status := range statuses {
		if status.Dials != 1 || status.Active != 0 || status.ToTarget == 0 || status.FromTarget != status.ToTarget || status.Refused != 0 {
			t.Fatalf("status = %+v", status)
		}
	}
}

// Everything else is refused before any dial: a stale or unknown account,
// no target checker, a target the checker refuses.
func TestNestRefusesBeforeDialling(t *testing.T) {
	member, stale := memberPrincipal(2), staleOf(memberPrincipal(1))
	plane, _, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{1: principalTable(t, xrayconfig.NodeVLESSTag, member, stale)})
	echo := startEchoTarget(t)
	host, port := echo.address.Addr().String(), echo.address.Port()
	if err := refusedNest(t, plane, mustHandle(t, member), host, port); !errors.Is(err, xraybridge.ErrTargetRefused) {
		t.Fatalf("without a target checker = %v", err)
	}
	targets := newFakeTargets()
	targets.allowed[echo.address.String()] = echo.address
	plane.SetTransitTargets(targets)
	if err := refusedNest(t, plane, mustHandle(t, stale), host, port); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("stale principal = %v", err)
	}
	if err := refusedNest(t, plane, mustHandle(t, memberPrincipal(9)), host, port); !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
		t.Fatalf("unknown account = %v", err)
	}
	if err := refusedNest(t, plane, mustHandle(t, member), "10.9.9.9", 22); !errors.Is(err, xraybridge.ErrTargetRefused) {
		t.Fatalf("unverified target = %v", err)
	}
	if echo.accepted.Load() != 0 {
		t.Fatalf("a refused request reached the target %d times", echo.accepted.Load())
	}
	for _, status := range plane.NestStatuses() {
		if status.Principal == member && status.Refused != 2 {
			t.Fatalf("member status = %+v", status)
		}
	}
	// A verified address nothing listens on: the dial fails and is counted.
	closed := netip.MustParseAddrPort(reserveAddress(t))
	targets.allowed["dead.example:443"] = closed
	if err := refusedNest(t, plane, mustHandle(t, member), "dead.example", 443); !errors.Is(err, errNestDial) {
		t.Fatalf("dead target = %v", err)
	}
}

func TestNestRateIsPerPrincipal(t *testing.T) {
	member, grant := memberPrincipal(1), grantPrincipal(1, 1)
	plane, _, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant)})
	plane.SetTransitTargets(newFakeTargets())
	limited := 0
	for range nestOpenRate + 8 {
		if err := refusedNest(t, plane, mustHandle(t, member), "10.9.9.9", 22); errors.Is(err, xraybridge.ErrAdmissionLimit) {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("no request was limited by the open rate")
	}
	if err := refusedNest(t, plane, mustHandle(t, grant), "10.9.9.9", 22); errors.Is(err, xraybridge.ErrAdmissionLimit) {
		t.Fatal("one principal's rate limited another")
	}
}

// 12 §12.2: a new epoch ends the inner dials of every account whose class
// changed; a target that no longer holds ends its dials too; others keep
// going. Closing the plane ends them all.
func TestNestIsRevokedWithItsPrincipalOrTarget(t *testing.T) {
	member1, member2, grant := memberPrincipal(1), memberPrincipal(2), grantPrincipal(1, 1)
	plane, _, cfg := startUnclosedPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1, grant),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), member2, grant),
		3: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), member2, grant),
	})
	echo := startEchoTarget(t)
	targets := newFakeTargets()
	targets.allowed["t.example:443"] = echo.address
	plane.SetTransitTargets(targets)
	kicked := startNest(plane, mustHandle(t, member1), "t.example", 443)
	kept := startNest(plane, mustHandle(t, grant), "t.example", 443)
	kicked.echo(t, "before")
	kept.echo(t, "before")
	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if _, ended := kicked.ended(5 * time.Second); !ended {
		t.Fatal("the inner dial of a demoted account survived the new epoch")
	}
	kept.echo(t, "after")

	targets.still.Store(false)
	if err := applyRevision(plane, cfg, 3); err != nil {
		t.Fatal(err)
	}
	if _, ended := kept.ended(5 * time.Second); !ended {
		t.Fatal("an inner dial survived its target")
	}

	targets.still.Store(true)
	last := startNest(plane, mustHandle(t, member2), "t.example", 443)
	last.echo(t, "before close")
	closePlane(t, plane)
	if _, ended := last.ended(5 * time.Second); !ended {
		t.Fatal("an inner dial survived the plane")
	}
}

// On the real data plane: a member's VLESS account on the node listener
// names an ordinary host:port, Xray hands it to the bridge, and the plane
// dials the verified address; a target the checker refuses gets nothing
// back, and neither does the same request before a checker is installed.
func TestNestOverTheNodeListener(t *testing.T) {
	tree := realmtest.New(t, realmtest.At(time.Now().UTC()))
	tree.Realm("P", 2)
	node := tree.NodeConfig("p1")
	cfg := node.Config
	cfg.Revision = 1
	address := reserveAddress(t)
	cfg.Inbounds[0].Listen = address
	inboundID := configstore.EffectiveInboundID(cfg.Inbounds[0])
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	ring := node.Store.KeyRing()
	if err := plane.ApplyRealms(context.Background(), cfg, &xrayconfig.NodeRealms{Node: node.NodeID, Keys: ring, Realms: []realm.RealmID{node.Realm}},
		&xrayconfig.RouteRealms{Self: node.NodeID, Keys: ring}, node.Store.KeyGeneration()); err != nil {
		t.Fatal(err)
	}
	account, _ := derivedVLESSAccount(t, ring, node.Realm, node.NodeID, inboundID, 0)
	echo := startEchoTarget(t)
	if line, err := dialRealmChannel(t, address, account, "t.example:443"); err == nil {
		t.Fatalf("nesting without a target checker answered %q", line)
	}
	targets := newFakeTargets()
	targets.allowed["t.example:443"] = echo.address
	plane.SetTransitTargets(targets)
	if line, err := dialRealmChannel(t, address, account, "t.example:443"); err != nil || line != "hello" {
		t.Fatalf("nested dial = %q, %v", line, err)
	}
	if line, err := dialRealmChannel(t, address, account, "10.9.9.9:22"); err == nil {
		t.Fatalf("an unverified target answered %q", line)
	}
	if echo.accepted.Load() != 1 {
		t.Fatalf("target accepted %d streams, want 1", echo.accepted.Load())
	}
	refused := uint64(0)
	for _, rejection := range plane.NodeRejections() {
		if rejection.Reason == "target_refused" {
			refused += rejection.Count
		}
	}
	if refused != 2 {
		t.Fatalf("target refusals counted = %d, want 2", refused)
	}
}
