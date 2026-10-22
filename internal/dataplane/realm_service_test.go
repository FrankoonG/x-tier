package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

type servedRealmConn struct {
	service, handle, tag string
	source               netip.Addr
	principal            realm.Principal
	ok                   bool
}

func serveRealm(plane *Plane, handle, service string) error {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	return plane.ServeRealm(context.Background(), xraybridge.RealmRequest{
		InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: handle, Service: service, Source: testSource,
	}, left)
}

// 12 §10.2: which principal reaches which realm-channel service is decided
// here, at the receiving end.
func TestRealmChannelEnforcesTheServiceTable(t *testing.T) {
	member, grant, stale := memberPrincipal(2), grantPrincipal(2, 1), staleOf(memberPrincipal(1))
	plane, _, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member, grant, stale),
	})
	if err := serveRealm(plane, mustHandle(t, member), xraybridge.ServiceControl); !errors.Is(err, xraybridge.ErrServiceRefused) {
		t.Fatalf("realm channel without a handler = %v", err)
	}
	served := make(chan servedRealmConn, 1)
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		principal, ok := conn.Principal()
		served <- servedRealmConn{service: conn.Service(), handle: conn.Handle(), tag: conn.InboundTag(), source: conn.Source(), principal: principal, ok: ok}
		return nil
	})
	for _, test := range []struct {
		principal realm.Principal
		service   string
		allowed   bool
	}{
		{member, xraybridge.ServiceControl, true},
		{member, xraybridge.ServiceSync, true},
		{member, xraybridge.ServiceTransit, true},
		{grant, xraybridge.ServiceControl, false},
		{grant, xraybridge.ServiceSync, true},
		{grant, xraybridge.ServiceTransit, true},
		{stale, xraybridge.ServiceSync, true},
		{stale, xraybridge.ServiceControl, false},
		{stale, xraybridge.ServiceTransit, false},
		{member, "future", false},
		{member, xraybridge.ServiceCarrier, true},
	} {
		name := fmt.Sprintf("%s/%s", test.principal.Class, test.service)
		err := serveRealm(plane, mustHandle(t, test.principal), test.service)
		if !test.allowed {
			if !errors.Is(err, xraybridge.ErrServiceRefused) {
				t.Errorf("%s = %v, want refused", name, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s = %v", name, err)
			continue
		}
		got := <-served
		want := servedRealmConn{service: test.service, handle: mustHandle(t, test.principal), tag: xrayconfig.NodeVLESSTag, source: testSource, principal: test.principal, ok: true}
		if got != want {
			t.Errorf("%s served %+v, want %+v", name, got, want)
		}
	}
	if err := serveRealm(plane, mustHandle(t, memberPrincipal(9)), xraybridge.ServiceSync); !errors.Is(err, xraybridge.ErrUnknownPrincipal) {
		t.Fatalf("unknown account = %v", err)
	}
}

// One realm-channel connection carries many requests: the handler re-reads
// the principal per request, and a class change closes the connection with
// no exception for a catch-up in progress (12 §10.3, §12.2).
func TestRealmChannelClosesOnClassChangeAndRechecksPerRequest(t *testing.T) {
	member1, member2, grant := memberPrincipal(1), memberPrincipal(2), grantPrincipal(1, 1)
	plane, _, cfg := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1, grant),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), member2, grant),
	})
	type live struct {
		conn *RealmConn
		done chan error
	}
	started := make(chan *RealmConn, 4)
	plane.SetRealmHandler(func(_ context.Context, conn *RealmConn) error {
		started <- conn
		_, err := io.Copy(io.Discard, conn)
		return err
	})
	open := func(principal realm.Principal, service string) live {
		t.Helper()
		left, right := net.Pipe()
		t.Cleanup(func() { _ = right.Close() })
		done := make(chan error, 1)
		go func() {
			done <- plane.ServeRealm(context.Background(), xraybridge.RealmRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, principal), Service: service, Source: testSource,
			}, left)
		}()
		select {
		case conn := <-started:
			return live{conn: conn, done: done}
		case err := <-done:
			t.Fatalf("realm channel refused: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("realm channel did not start")
		}
		return live{}
	}
	control := open(member1, xraybridge.ServiceControl)
	catchup := open(member1, xraybridge.ServiceSync)
	kept := open(grant, xraybridge.ServiceSync)

	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	for name, conn := range map[string]live{"control": control, "catch-up": catchup} {
		select {
		case <-conn.done:
		case <-time.After(2 * time.Second):
			t.Fatalf("the demoted account's %s connection stayed open", name)
		}
	}
	if _, ok := control.conn.Principal(); ok {
		t.Fatal("a stale account still passes the control re-check")
	}
	if principal, ok := catchup.conn.Principal(); !ok || principal.Class != realm.ClassStale {
		t.Fatalf("catch-up re-check = %+v, %v; want the stale principal", principal, ok)
	}
	select {
	case err := <-kept.done:
		t.Fatalf("an unchanged principal's connection closed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	if principal, ok := kept.conn.Principal(); !ok || principal != grant {
		t.Fatal("an unchanged principal failed its per-request re-check")
	}
	plane.serviceMu.Lock()
	active := len(plane.services.active)
	plane.serviceMu.Unlock()
	if active != 1 {
		t.Fatalf("active realm connections = %d, want 1", active)
	}
}

func TestRealmChannelAdmissionLimits(t *testing.T) {
	member := memberPrincipal(1)
	for _, test := range []struct {
		name                       string
		active, principal, sources int
	}{
		{name: "global", active: maxActiveRealmConns},
		{name: "per principal", active: maxActiveRealmConnsPerPrincipal, principal: maxActiveRealmConnsPerPrincipal},
		{name: "per source", active: maxActiveRealmConnsPerSource, sources: maxActiveRealmConnsPerSource},
	} {
		t.Run(test.name, func(t *testing.T) {
			p := &Plane{}
			p.routes.Store(nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member)))
			p.SetRealmHandler(func(context.Context, *RealmConn) error {
				t.Error("a connection over the limit was served")
				return nil
			})
			for index := 0; index < test.active; index++ {
				admission := principalAdmission{handle: "other-" + strconv.Itoa(index), source: netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", index%250))}
				if index < test.principal {
					admission.handle = mustHandle(t, member)
				}
				if index < test.sources {
					admission.source = sourcePrefix(testSource)
				}
				p.services.admit(&closeObservedConn{}, admission, 1<<20, 1<<20, 1<<20)
			}
			err := serveRealm(p, mustHandle(t, member), xraybridge.ServiceSync)
			if !errors.Is(err, ErrRealmAdmissionLimit) || !errors.Is(err, xraybridge.ErrAdmissionLimit) {
				t.Fatalf("ServeRealm = %v, want the admission limit", err)
			}
		})
	}
}

// A kicked node derives every stale handle of the epochs it held. Stale
// principals together get a bounded share of the realm-channel pool, so
// they cannot lock current members out of sync and control.
func TestStalePrincipalsShareABoundedRealmChannelPool(t *testing.T) {
	member := memberPrincipal(maxActiveStaleRealmConns + 2)
	stale := make([]realm.Principal, 0, maxActiveStaleRealmConns+1)
	for epoch := realm.Epoch(1); epoch <= maxActiveStaleRealmConns+1; epoch++ {
		stale = append(stale, staleOf(memberPrincipal(epoch)))
	}
	plane, _, _ := startPrincipalPlane(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, append([]realm.Principal{member}, stale...)...),
	})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	started := make(chan struct{}, len(stale)+1)
	plane.SetRealmHandler(func(context.Context, *RealmConn) error {
		started <- struct{}{}
		<-release
		return nil
	})
	open := func(principal realm.Principal, index int) chan error {
		left, right := net.Pipe()
		t.Cleanup(func() { _ = left.Close(); _ = right.Close() })
		done := make(chan error, 1)
		source := netip.AddrFrom4([4]byte{198, 51, 100, byte(index)})
		go func() {
			done <- plane.ServeRealm(context.Background(), xraybridge.RealmRequest{
				InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: mustHandle(t, principal), Service: xraybridge.ServiceSync, Source: source,
			}, left)
		}()
		return done
	}
	for index, principal := range stale[:maxActiveStaleRealmConns] {
		done := open(principal, index)
		select {
		case <-started:
		case err := <-done:
			t.Fatalf("stale connection %d refused: %v", index, err)
		case <-time.After(2 * time.Second):
			t.Fatalf("stale connection %d did not start", index)
		}
	}
	select {
	case err := <-open(stale[maxActiveStaleRealmConns], 200):
		if !errors.Is(err, ErrRealmAdmissionLimit) {
			t.Fatalf("stale connection over the pool = %v, want the admission limit", err)
		}
	case <-started:
		t.Fatal("a stale connection over the pool was served")
	case <-time.After(2 * time.Second):
		t.Fatal("the stale connection over the pool was neither served nor refused")
	}
	done := open(member, 201)
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("a current member was refused once stale principals filled their share: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("the current member's connection did not start")
	}
}

// On a both inbound a managed user's handle is a user principal and a node
// handle is its node principal; a handle claimed by both is refused. A node
// inbound without managed users gives nobody a user egress.
func TestNodeInboundPrincipalResolution(t *testing.T) {
	member := memberPrincipal(1)
	routes := nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member))
	p := &Plane{}
	p.routes.Store(routes)
	// A node inbound without managed users gives nobody a user egress.
	if conn, err := p.Dial(context.Background(), xraybridge.UserRequest{InboundTag: xrayconfig.NodeVLESSTag}); !errors.Is(err, errNodeRouteHasNoUserEgress) || conn != nil {
		t.Fatalf("user egress on a node inbound = %v, %v", conn, err)
	}
	if _, ok := p.resolveNodePrincipal(xrayconfig.NodeVLESSTag, "xu.alice"); ok {
		t.Fatal("a user handle resolved on a node inbound without managed users")
	}
	routes.managed[xrayconfig.NodeVLESSTag] = managedUserInbound{Required: true, Principals: map[string]string{"xu.alice": "alice"}}
	routes.managed["user-in"] = managedUserInbound{Required: true, Principals: map[string]string{"xu.bob": "bob"}}
	if principal, ok := p.resolveNodePrincipal(xrayconfig.NodeVLESSTag, "xu.alice"); !ok || principal != (realm.Principal{Class: realm.ClassUser}) {
		t.Fatalf("managed user = %+v, %v", principal, ok)
	}
	if principal, ok := p.resolveNodePrincipal(xrayconfig.NodeVLESSTag, mustHandle(t, member)); !ok || principal != member {
		t.Fatalf("node account = %+v, %v", principal, ok)
	}
	for tag, handle := range map[string]string{
		xrayconfig.NodeVLESSTag: "xu.mallory",
		"user-in":               "xu.bob",
	} {
		if _, ok := p.resolveNodePrincipal(tag, handle); ok {
			t.Fatalf("%s on %s resolved", handle, tag)
		}
	}
	routes.managed[xrayconfig.NodeVLESSTag].Principals[mustHandle(t, member)] = "mallory"
	if _, ok := p.resolveNodePrincipal(xrayconfig.NodeVLESSTag, mustHandle(t, member)); ok {
		t.Fatal("a handle claimed by a node principal and a user resolved")
	}
}

// End to end through real rendr runtimes: a carrier dialled at the reserved
// target is admitted by principal, its flow exits through this node's
// egress, and an epoch change that demotes the account ends that flow, and
// only that flow, without rotating the runtime.
func TestEpochChangeEndsCarriedFlowsOfTheDemotedAccount(t *testing.T) {
	member1, member2, grant := memberPrincipal(1), memberPrincipal(2), grantPrincipal(1, 1)
	usePrincipalTables(t, map[int64]map[string]realm.Principal{
		1: principalTable(t, xrayconfig.NodeVLESSTag, member1, grant),
		2: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), grant),
		3: principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member1), member2, grant),
	})
	cfg := terminalConfig(reserveAddress(t))
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	origin, accepted, received := startObservedEchoOrigin(t)
	host, portText, _ := net.SplitHostPort(origin)
	port, _ := strconv.Atoi(portText)
	originAddress := netip.MustParseAddr(host)
	ports := []egresspolicy.PortRange{{From: uint16(port), To: uint16(port)}}
	allow, err := egresspolicy.NewPolicy(nil, []netip.Prefix{netip.PrefixFrom(originAddress, 32)}, nil, ports)
	if err != nil {
		allow, err = egresspolicy.NewPolicy([]netip.Prefix{netip.PrefixFrom(originAddress, 32)}, nil, nil, ports)
	}
	if err != nil {
		t.Fatal(err)
	}
	plane.forwardEgressOverride = &allow
	handoffCtx, cancelHandoffs := context.WithCancel(context.Background())
	t.Cleanup(cancelHandoffs)
	client := func(principal realm.Principal) *rendradapter.Runtime {
		t.Helper()
		runtime, err := rendradapter.NewRuntime(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = runtime.Close() })
		handle := mustHandle(t, principal)
		err = runtime.SetDialers(func(_ context.Context, _ string, target string) (net.Conn, error) {
			if target != xraybridge.CarrierTarget {
				return nil, fmt.Errorf("carrier dialled %q", target)
			}
			left, right := net.Pipe()
			go func() {
				_ = plane.Handoff(handoffCtx, xraybridge.CarrierRequest{
					InboundTag: xrayconfig.NodeVLESSTag, AuthenticatedUser: handle, Source: testSource,
				}, right)
				_ = right.Close()
			}()
			return left, nil
		}, func(context.Context, rendradapter.EgressRequest) (net.Conn, error) {
			return nil, errors.New("client egress must not be used")
		})
		if err != nil {
			t.Fatal(err)
		}
		return runtime
	}
	destination := rendradapter.Destination{Host: host, Port: uint16(port)}
	// The dial context bounds the session's life, so it stays open.
	dial := func(runtime *rendradapter.Runtime) (net.Conn, error) {
		return runtime.Dial(handoffCtx, "terminal", destination)
	}
	memberClient, grantClient := client(member1), client(grant)
	revokedConn, err := dial(memberClient)
	if err != nil {
		t.Fatal(err)
	}
	defer revokedConn.Close()
	keptConn, err := dial(grantClient)
	if err != nil {
		t.Fatal(err)
	}
	defer keptConn.Close()
	before := []byte("before-epoch-change")
	assertConnEcho(t, revokedConn, before)
	assertConnEcho(t, keptConn, []byte("grant-before"))
	for range 2 {
		select {
		case <-accepted:
		case <-time.After(2 * time.Second):
			t.Fatal("origin did not observe both flows")
		}
	}

	runtime := plane.currentRendr()
	deadline := time.Now().Add(2 * time.Second)
	if err := applyRevision(plane, cfg, 2); err != nil {
		t.Fatal(err)
	}
	if time.Now().After(deadline) {
		t.Fatal("the epoch change exceeded the two-second revocation budget")
	}
	if plane.currentRendr() != runtime {
		t.Fatal("the epoch change rotated the rendr runtime")
	}
	assertOriginClosedBefore(t, received, before, deadline)
	_ = revokedConn.SetDeadline(time.Now().Add(2 * time.Second))
	after := []byte("after-epoch-change")
	_, writeErr := revokedConn.Write(after)
	_, readErr := io.ReadFull(revokedConn, make([]byte, len(after)))
	if writeErr == nil && readErr == nil {
		t.Fatal("the demoted account's flow carried data after the epoch change")
	}
	assertConnEcho(t, keptConn, []byte("grant-after"))
	refusedCtx, cancelRefused := context.WithTimeout(handoffCtx, 2*time.Second)
	conn, err := memberClient.Dial(refusedCtx, "terminal", destination)
	cancelRefused()
	if err == nil {
		_ = conn.Close()
		t.Fatal("the stale account opened a new carried flow")
	}
	select {
	case <-accepted:
		t.Fatal("origin accepted a flow of the stale account")
	case <-time.After(250 * time.Millisecond):
	}

	if err := applyRevision(plane, cfg, 3); err != nil {
		t.Fatal(err)
	}
	renewed, err := dial(client(member2))
	if err != nil {
		t.Fatalf("the new epoch's account: %v", err)
	}
	defer renewed.Close()
	assertConnEcho(t, renewed, []byte("new-epoch"))
}
