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
	results := probe(context.Background(), dialer, reach, target.NodeID(), credentialSources(ring), inbounds)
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
