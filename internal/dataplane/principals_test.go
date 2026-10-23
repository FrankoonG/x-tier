package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

const (
	testRealm   realm.RealmID = "realm-aaaaaaaaaaaaaaaaaaaaaaaaaa"
	testGrantee realm.RealmID = "realm-baaaaaaaaaaaaaaaaaaaaaaaaa"
)

func memberPrincipal(epoch realm.Epoch) realm.Principal {
	return realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(testRealm), Realm: testRealm, Epoch: epoch, Tier: realm.TierFullControl}
}

func grantPrincipal(epoch, granteeEpoch realm.Epoch) realm.Principal {
	return realm.Principal{
		Class: realm.ClassGrant, Tree: realm.TreeOf(testRealm), Realm: testRealm, Epoch: epoch,
		Grantee: testGrantee, GranteeEpoch: granteeEpoch, Tier: realm.TierDirectForward,
	}
}

// staleOf demotes a principal the way an epoch change does: same handle,
// class stale, no tier.
func staleOf(principal realm.Principal) realm.Principal {
	principal.Class, principal.Tier = realm.ClassStale, ""
	return principal
}

func mustHandle(t testing.TB, principal realm.Principal) string {
	t.Helper()
	handle, err := principal.Handle()
	if err != nil {
		t.Fatal(err)
	}
	return handle
}

func principalTable(t testing.TB, tag string, principals ...realm.Principal) map[string]realm.Principal {
	t.Helper()
	table := make(map[string]realm.Principal, len(principals))
	for _, principal := range principals {
		table[xrayconfig.CarrierAccountKey(tag, mustHandle(t, principal))] = principal
	}
	return table
}

func testClaim(tag string, principal realm.Principal) rendradapter.OriginClaim {
	handle, _ := principal.Handle()
	return rendradapter.OriginClaim{
		Assurance: rendradapter.OriginAssuranceXrayBearer, Principal: principal,
		InboundTag: tag, PrincipalHandle: handle,
	}
}

// usePrincipalTables stands in for the inbound compiler: a configuration
// revision compiles to the given principal table.
func usePrincipalTables(t *testing.T, tables map[int64]map[string]realm.Principal) {
	t.Helper()
	previous := compiledNodePrincipals
	compiledNodePrincipals = func(compiled *xrayconfig.Compiled) map[string]realm.Principal {
		if compiled == nil || compiled.VPNConfig == nil {
			return nil
		}
		return tables[compiled.VPNConfig.Revision]
	}
	t.Cleanup(func() { compiledNodePrincipals = previous })
}

// nodeRoutes is a route table with one node inbound and one user inbound.
func nodeRoutes(t *testing.T, principals map[string]realm.Principal) *routeTable {
	t.Helper()
	usePrincipalTables(t, map[int64]map[string]realm.Principal{1: principals})
	routes, err := routesFrom(xrayconfig.Compiled{
		VPNConfig: &configstore.Config{Revision: 1},
		Routes: map[string]xrayconfig.InboundRoute{
			xrayconfig.NodeVLESSTag: {Kind: xrayconfig.RouteNode, InboundTag: xrayconfig.NodeVLESSTag},
			"user-in":               {Kind: xrayconfig.RouteUser, InboundTag: "user-in", PeerTag: "peer"},
		},
	}, 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return routes
}

// 12 §10.2: the receiving end's service table.
func TestServiceTableFollowsPrincipalClass(t *testing.T) {
	type row struct{ realm, grant, stale, user bool }
	for service, want := range map[string]row{
		xraybridge.ServiceCarrier: {realm: true, grant: true},
		xraybridge.ServiceControl: {realm: true},
		xraybridge.ServiceSync:    {realm: true, grant: true, stale: true},
		xraybridge.ServiceTransit: {realm: true, grant: true},
		"future":                  {},
		"":                        {},
	} {
		got := row{
			realm: serviceAllowed(service, realm.ClassRealm),
			grant: serviceAllowed(service, realm.ClassGrant),
			stale: serviceAllowed(service, realm.ClassStale),
			user:  serviceAllowed(service, realm.ClassUser),
		}
		if got != want {
			t.Errorf("service %q: got %+v, want %+v", service, got, want)
		}
	}
	if serviceAllowed(xraybridge.ServiceCarrier, "") {
		t.Error("the zero class may carry")
	}
}

// A table the data plane must not act on fails publication as a whole.
func TestPrincipalTableIsValidatedBeforePublication(t *testing.T) {
	member := memberPrincipal(1)
	for name, table := range map[string]map[string]realm.Principal{
		"account on a user inbound": {xrayconfig.CarrierAccountKey("user-in", mustHandle(t, member)): member},
		"account on an unknown tag": {xrayconfig.CarrierAccountKey("missing", mustHandle(t, member)): member},
		"handle of another epoch":   {xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, mustHandle(t, memberPrincipal(2))): member},
		"zero principal":            {xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, "r:x:m:1"): {}},
		"tier on a stale account": {xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, mustHandle(t, member)): func() realm.Principal {
			stale := staleOf(member)
			stale.Tier = realm.TierFullControl
			return stale
		}()},
		"empty handle": {xrayconfig.CarrierAccountKey(xrayconfig.NodeVLESSTag, ""): member},
	} {
		t.Run(name, func(t *testing.T) {
			usePrincipalTables(t, map[int64]map[string]realm.Principal{1: table})
			_, err := routesFrom(xrayconfig.Compiled{
				VPNConfig: &configstore.Config{Revision: 1},
				Routes: map[string]xrayconfig.InboundRoute{
					xrayconfig.NodeVLESSTag: {Kind: xrayconfig.RouteNode},
					"user-in":               {Kind: xrayconfig.RouteUser},
				},
			}, 1, nil)
			if err == nil {
				t.Fatal("invalid principal table was accepted")
			}
		})
	}

	routes := nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member, staleOf(grantPrincipal(1, 1)), grantPrincipal(1, 2)))
	if routes.forwardSources != 2 || routes.authorizationRevision != 1 {
		t.Fatalf("summary sources=%d revision=%d", routes.forwardSources, routes.authorizationRevision)
	}
	other := nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member, grantPrincipal(1, 1), grantPrincipal(1, 2)))
	if other.authorizationDigest == routes.authorizationDigest {
		t.Fatal("a class change kept the authorization digest")
	}
}

// Forwarding rights mean the node's normal egress: global unicast only,
// with egresspolicy's special ranges closed (owner decision 9).
func TestForwardEgressPolicyIsTheNormalEgress(t *testing.T) {
	for _, address := range []string{"8.8.8.8", "1.1.1.1", "2606:4700::1111"} {
		if _, err := egresspolicy.Resolve(context.Background(), nil, forwardEgressPolicy, address, 443); err != nil {
			t.Errorf("public %s refused: %v", address, err)
		}
	}
	for _, address := range []string{
		"10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"100.100.100.200", "0.0.0.0", "224.0.0.1", "fd00::1", "::1", "fe80::1",
	} {
		if _, err := egresspolicy.Resolve(context.Background(), nil, forwardEgressPolicy, address, 443); !errors.Is(err, egresspolicy.ErrAddressDenied) {
			t.Errorf("%s = %v, want denied", address, err)
		}
	}
}

func TestPrincipalRevocationRequired(t *testing.T) {
	member, grant := memberPrincipal(1), grantPrincipal(1, 1)
	base := nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member, grant))
	for name, test := range map[string]struct {
		next map[string]realm.Principal
		want bool
	}{
		"unchanged":            {principalTable(t, xrayconfig.NodeVLESSTag, member, grant), false},
		"added":                {principalTable(t, xrayconfig.NodeVLESSTag, member, grant, memberPrincipal(2)), false},
		"demoted to stale":     {principalTable(t, xrayconfig.NodeVLESSTag, staleOf(member), grant), true},
		"removed":              {principalTable(t, xrayconfig.NodeVLESSTag, grant), true},
		"grantee epoch change": {principalTable(t, xrayconfig.NodeVLESSTag, member, grantPrincipal(1, 2)), true},
	} {
		if got := principalRevocationRequired(base, nodeRoutes(t, test.next)); got != test.want {
			t.Errorf("%s: revocation=%v, want %v", name, got, test.want)
		}
	}
	if principalRevocationRequired(newEmptyRouteTable(), base) {
		t.Error("publishing after a fail-stop required revocation")
	}
}

func TestCarrierClaimMustBeTheCurrentPrincipal(t *testing.T) {
	member, grant := memberPrincipal(1), grantPrincipal(1, 1)
	routes := nodeRoutes(t, principalTable(t, xrayconfig.NodeVLESSTag, member, grant, staleOf(memberPrincipal(2))))
	if !routes.carrierClaimAllowed(testClaim(xrayconfig.NodeVLESSTag, member)) || !routes.carrierClaimAllowed(testClaim(xrayconfig.NodeVLESSTag, grant)) {
		t.Fatal("current realm and grant claims were refused")
	}
	stale := testClaim(xrayconfig.NodeVLESSTag, memberPrincipal(2))
	if routes.carrierClaimAllowed(stale) {
		t.Fatal("a claim for an account that is now stale may still egress")
	}
	if routes.carrierClaimAllowed(testClaim("user-in", member)) {
		t.Fatal("a claim on a user inbound may egress")
	}
	forged := testClaim(xrayconfig.NodeVLESSTag, member)
	forged.Principal = grant
	if routes.carrierClaimAllowed(forged) {
		t.Fatal("a claim pairing one account with another principal may egress")
	}
}

func TestSourcePrefixGroupsIPv6By64(t *testing.T) {
	a := sourcePrefix(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := sourcePrefix(netip.MustParseAddr("2001:db8:1:2:bbbb::9"))
	c := sourcePrefix(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c {
		t.Fatalf("IPv6 grouping %v %v %v", a, b, c)
	}
	if sourcePrefix(netip.MustParseAddr("::ffff:192.0.2.1")) != sourcePrefix(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("a mapped IPv4 source is grouped apart from its IPv4 form")
	}
	if sourcePrefix(netip.MustParseAddr("192.0.2.1")) == sourcePrefix(netip.MustParseAddr("192.0.2.2")) {
		t.Fatal("two IPv4 sources share a bucket")
	}
	if sourcePrefix(netip.Addr{}) != (netip.Prefix{}) {
		t.Fatal("an unknown source has its own prefix")
	}
}

// The data plane's carrier target is the bridge's: the dialling side names
// what the receiving side dispatches.
func TestCarrierTargetIsTheReservedTarget(t *testing.T) {
	if rendradapter.CarrierTarget != xraybridge.CarrierTarget {
		t.Fatalf("rendradapter carrier target %q, bridge %q", rendradapter.CarrierTarget, xraybridge.CarrierTarget)
	}
}
