package main

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

func outcomes(results []result) map[string]string {
	out := map[string]string{}
	for _, r := range results {
		out[r.Service] = r.Outcome
	}
	return out
}

func TestClassify(t *testing.T) {
	c := credential{label: "realm:x:1", class: "realm"}
	ok := answer{responded: true, status: http.StatusOK}
	forbidden := answer{responded: true, status: http.StatusForbidden}
	held := answer{responded: true}
	closed := answer{}
	cases := []struct {
		name    string
		answers map[string]answer
		want    map[string]string
	}{
		{"current member", map[string]answer{serviceCatchup: ok, "sync": ok, "control": ok, "carrier": held, "transit": closed},
			map[string]string{serviceCatchup: outcomeAccepted, "sync": outcomeAccepted, "control": outcomeAccepted, "carrier": outcomeAccepted, "transit": outcomeBridgeDeny}},
		{"stale", map[string]answer{serviceCatchup: ok, "sync": forbidden, "control": forbidden, "carrier": closed, "transit": closed},
			map[string]string{serviceCatchup: outcomeAccepted, "sync": outcomeStaleOnly, "control": outcomeStaleOnly, "carrier": outcomeStaleOnly, "transit": outcomeStaleOnly}},
		{"unknown account", map[string]answer{serviceCatchup: closed, "sync": closed, "control": closed, "carrier": closed, "transit": closed},
			map[string]string{serviceCatchup: outcomeXrayReject, "sync": outcomeXrayReject, "control": outcomeXrayReject, "carrier": outcomeXrayReject, "transit": outcomeXrayReject}},
		{"refused by every service", map[string]answer{serviceCatchup: forbidden, "sync": forbidden, "control": forbidden, "carrier": closed, "transit": closed},
			map[string]string{serviceCatchup: outcomeBridgeDeny, "sync": outcomeBridgeDeny, "control": outcomeBridgeDeny, "carrier": outcomeBridgeDeny, "transit": outcomeBridgeDeny}},
	}
	for _, tc := range cases {
		got := outcomes(classify(c, "node-in", "11.18.0.2:8443", tc.answers))
		for service, want := range tc.want {
			if got[service] != want {
				t.Errorf("%s: %s = %s, want %s", tc.name, service, got[service], want)
			}
		}
	}
}

// fakeDialer serves each service the way a current member's target does:
// sync and control answer HTTP, the carrier holds the stream open, transit
// closes it.
type fakeDialer struct{ dials int }

func (f *fakeDialer) DialService(_ context.Context, _ realmsync.Target, service string) (net.Conn, error) {
	f.dials++
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		switch service {
		case xraybridge.ServiceSync, xraybridge.ServiceControl:
			request, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			status := http.StatusOK
			if strings.HasSuffix(request.URL.Path, "/summary") {
				status = http.StatusNotFound
			}
			response := &http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Body: http.NoBody, Request: request}
			_ = response.Write(server)
		case xraybridge.ServiceCarrier:
			time.Sleep(heldOpen + time.Second)
		}
	}()
	return client, nil
}

// DialAddress is a nested dial: the fake target closes it, as a transit node
// refuses a target outside the tree.
func (f *fakeDialer) DialAddress(context.Context, realmsync.Target, string) (net.Conn, error) {
	f.dials++
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func TestProbeTriesEveryCredentialOnEveryInbound(t *testing.T) {
	ring := realmkey.NewKeyRing()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	key, err := realmkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ring.Install(id, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	seed, _ := identity.NewNodeSeed([]byte(strings.Repeat("t", 32)))
	target, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	locator := func(inbound, address string) realmsync.PublishedInbound {
		return realmsync.PublishedInbound{Realm: id, Locator: realmdir.InboundLocator{NodeID: target.NodeID(), InboundID: inbound, Protocol: "vless",
			Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
			Locators: []realmdir.Locator{{Address: address}}, Security: realmdir.LocatorSecurity{Kind: "reality"}}}
	}
	inbounds := []realmsync.PublishedInbound{locator("up", "11.18.0.2:8443"), locator("down", "11.18.0.3:8443"), locator("loopback", "127.0.0.1:8443")}
	reach := func(_ context.Context, address string) error {
		if address == "11.18.0.3:8443" {
			return errors.New("refused")
		}
		return nil
	}
	dialer := &fakeDialer{}
	results := probe(context.Background(), dialer, reach, target.NodeID(), credentialSources(ring), inbounds, extras{})
	if len(results) != 3*len(services) {
		t.Fatalf("%d results, want %d", len(results), 3*len(services))
	}
	if dialer.dials != len(services) {
		t.Fatalf("dialled %d times, want one per service of the reachable inbound", dialer.dials)
	}
	for _, r := range results {
		if r.Credential != "realm:"+string(id)+":1" || r.Class != "realm" {
			t.Fatalf("credential label %q class %q", r.Credential, r.Class)
		}
		switch r.Inbound {
		case "up":
			want := outcomeAccepted
			if r.Service == xraybridge.ServiceTransit {
				want = outcomeBridgeDeny
			}
			if r.Outcome != want {
				t.Errorf("up/%s = %s, want %s", r.Service, r.Outcome, want)
			}
		default:
			if r.Outcome != outcomeNoRoute {
				t.Errorf("%s/%s = %s, want unreachable", r.Inbound, r.Service, r.Outcome)
			}
		}
	}
}

// An inbound published on a private and a public address is reached at the
// first that answers, public first, not given up at the first listed (15
// transit/consent: a relay's site card first).
func TestProbeReachesTheFirstAnsweringAddress(t *testing.T) {
	locator := realmdir.InboundLocator{InboundID: "node-in", Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: "10.89.1.10:8443"}, {Address: "11.18.0.11:8443"}, {Address: "10.89.1.20:8443"}},
		Security: realmdir.LocatorSecurity{Kind: "reality"}}
	var tried []string
	reach := func(_ context.Context, address string) error {
		tried = append(tried, address)
		if address == "10.89.1.20:8443" {
			return nil
		}
		return errors.New("unreachable")
	}
	address, ok, _ := reachableAddress(context.Background(), reach, locator)
	if !ok || address != "10.89.1.20:8443" || strings.Join(tried, ",") != "11.18.0.11:8443,10.89.1.10:8443,10.89.1.20:8443" {
		t.Fatalf("address %q ok %v tried %v", address, ok, tried)
	}
	address, ok, detail := reachableAddress(context.Background(), func(context.Context, string) error { return errors.New("no") }, locator)
	if ok || address != "11.18.0.11:8443" || detail == "" {
		t.Fatalf("none answering: %q %v %q", address, ok, detail)
	}
}

// The optional services: a control request naming another node is accepted
// only when answered 2xx; a refused map names the refuser's code; a nested
// dial the target closes is refused above Xray when other services answered.
func TestClassifyOptionalServices(t *testing.T) {
	c := credential{label: "realm:x:1", class: "realm"}
	ok := answer{responded: true, status: http.StatusOK}
	answers := map[string]answer{serviceCatchup: ok, "sync": ok, "control": ok, "carrier": {responded: true}, "transit": ok,
		serviceControlRelay: {responded: true, status: http.StatusForbidden, detail: "HTTP 403 domain.remote_relay_forbidden"},
		serviceTransitMap:   {responded: true, status: http.StatusNotFound, detail: "HTTP 404 transit.target_unknown"},
		serviceNesting:      {detail: "closed without an answer"}}
	got := outcomes(classify(c, "node-in", "11.18.0.2:8443", answers))
	for service, want := range map[string]string{serviceControlRelay: outcomeBridgeDeny, serviceTransitMap: outcomeBridgeDeny, serviceNesting: outcomeBridgeDeny, "control": outcomeAccepted} {
		if got[service] != want {
			t.Errorf("%s = %s, want %s", service, got[service], want)
		}
	}
	answers[serviceControlRelay] = answer{responded: true, status: http.StatusConflict}
	if got := outcomes(classify(c, "node-in", "11.18.0.2:8443", answers)); got[serviceControlRelay] != outcomeBridgeDeny {
		t.Fatalf("a 409 relay answer counted as accepted: %s", got[serviceControlRelay])
	}
	if code := refusalCode([]byte(`{"ok":false,"error_code":"domain.remote_relay_forbidden"}`)); code != "domain.remote_relay_forbidden" {
		t.Fatalf("code %q", code)
	}
	if code := refusalCode([]byte(`{"error":"transit.target_unknown"}`)); code != "transit.target_unknown" {
		t.Fatalf("code %q", code)
	}
	if code := refusalCode([]byte(`{"error":"some free text, with spaces"}`)); code != "" {
		t.Fatalf("free text kept: %q", code)
	}
}

// With --transit-to the probe asks for a map and a nested dial on each
// reachable inbound; it names the transit node's inbound when it knows it.
func TestProbeAsksTransitServicesTowardsTheTransitNode(t *testing.T) {
	ring := realmkey.NewKeyRing()
	id, _ := realm.NewRealmID()
	key, _ := realmkey.GenerateKey()
	if err := ring.Install(id, realm.FirstEpoch, key, time.Now()); err != nil {
		t.Fatal(err)
	}
	seed, _ := identity.NewNodeSeed([]byte(strings.Repeat("m", 32)))
	target, _ := identity.FromSeed(seed)
	inbound := realmsync.PublishedInbound{Realm: id, Locator: realmdir.InboundLocator{NodeID: target.NodeID(), InboundID: "node-in", Protocol: "vless",
		Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: "11.18.0.20:8443"}}, Security: realmdir.LocatorSecurity{Kind: "reality"}}}
	y := identity.NodeID("xtier-v2-ed25519-y")
	extra := extras{relay: "xtier-v2-ed25519-d", transitTo: y, transitInbounds: []realmsync.PublishedInbound{{Locator: realmdir.InboundLocator{
		NodeID: y, InboundID: "node-y", Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
		Locators: []realmdir.Locator{{Address: "11.18.0.30:8443"}}, Security: realmdir.LocatorSecurity{Kind: "reality"}}}}}
	if inbound, address := extra.transitTarget(); inbound != "node-y" || address != "11.18.0.30:8443" {
		t.Fatalf("transit target %q %q", inbound, address)
	}
	results := probe(context.Background(), &fakeDialer{}, func(context.Context, string) error { return nil }, target.NodeID(), credentialSources(ring),
		[]realmsync.PublishedInbound{inbound}, extra)
	got := map[string]bool{}
	for _, r := range results {
		got[r.Service] = true
	}
	for _, service := range []string{serviceControlRelay, serviceTransitMap, serviceNesting} {
		if !got[service] {
			t.Fatalf("no %s row: %+v", service, results)
		}
	}
	if (extras{transitTo: y}).services()[len(services)] != serviceTransitMap {
		t.Fatal("services order")
	}
}

// --handoff-to: a hand-off the target answered is accepted; one it reset
// unanswered while the account passed Xray elsewhere was refused above
// Xray; an account Xray rejected gets nothing anywhere.
func TestClassifyHandoff(t *testing.T) {
	c := credential{label: "grant:p:1:c:1", class: "grant"}
	ok := answer{responded: true, status: http.StatusOK}
	answers := map[string]answer{serviceCatchup: ok, "sync": ok, "control": {responded: true, status: http.StatusForbidden}, "carrier": {responded: true}, "transit": ok,
		serviceHandoff: {responded: true, status: http.StatusOK, detail: "handed off"}}
	if got := outcomes(classify(c, "node-in", "11.18.0.2:8443", answers)); got[serviceHandoff] != outcomeAccepted {
		t.Fatalf("an answered hand-off = %s", got[serviceHandoff])
	}
	answers[serviceHandoff] = answer{detail: "reset unanswered"}
	if got := outcomes(classify(c, "node-in", "11.18.0.2:8443", answers)); got[serviceHandoff] != outcomeBridgeDeny {
		t.Fatalf("a reset hand-off = %s", got[serviceHandoff])
	}
	rejected := map[string]answer{}
	for _, service := range (extras{handoffTo: "n"}).services() {
		rejected[service] = answer{detail: "closed without an answer"}
	}
	if got := outcomes(classify(c, "node-in", "11.18.0.2:8443", rejected)); got[serviceHandoff] != outcomeXrayReject {
		t.Fatalf("a hand-off on a rejected account = %s", got[serviceHandoff])
	}
}
