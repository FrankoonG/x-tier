package controlapi

import (
	"net/http"
	"testing"
)

// The transit view is a plain read: no secret, no password, and full
// control may read it on another node (14 §11.1, 13 §12.3). There is no
// route that revokes a lease.
func TestTransitRouteExposure(t *testing.T) {
	route, ok := LookupDomainRoute(DomainTransitPath, http.MethodGet)
	if !ok || route.Mutating || route.Secret != SecretNone || route.Reauth != ReauthNone || !route.RemoteCallable() {
		t.Fatalf("transit route = %+v, %v", route, ok)
	}
	for _, other := range DomainRoutes() {
		if other.Path == DomainTransitPath && other.Method != http.MethodGet {
			t.Fatalf("transit has a %s route", other.Method)
		}
	}
}

// A remote caller controlling this node from one tree reads only that
// tree's part of the view.
func TestTransitViewInTreeKeepsOnlyThatTree(t *testing.T) {
	requester := func(tree string) TransitRequester {
		return TransitRequester{Tree: tree, Realm: "r-" + tree, Class: "realm", Tier: "full_control"}
	}
	view := TransitView{OK: true, Provided: TransitProvided{
		Available: true, Serve: true, PortMapping: true, MappingCapacity: 60,
		Leases:        []TransitLease{{ID: "l1", Requester: requester("t1")}, {ID: "l2", Requester: requester("t2")}},
		Nesting:       []TransitNesting{{Requester: requester("t2"), Dials: 3}, {Requester: requester("t1"), Dials: 1}},
		LeaseFailures: []TransitLeaseFailure{{ID: "l1", Reason: "uncertain"}, {ID: "l2", Reason: "uncertain"}, {ID: "gone", Reason: "uncertain"}},
		Revoked:       map[string]uint64{"idle": 4},
		LegacySwept:   []string{"xtier_fwd_00"},
	}, Used: TransitUsed{Available: true, Generation: 7,
		Targets:  []TransitTarget{{Tree: "t1", Target: TransitPeer{Node: "a"}}, {Tree: "t2", Target: TransitPeer{Node: "b"}}},
		Mappings: []TransitMapping{{Tree: "t2", Relay: TransitPeer{Node: "r"}}, {Tree: "t1", Relay: TransitPeer{Node: "s"}}},
	}}
	got := view.InTree("t1")
	if len(got.Provided.Leases) != 1 || got.Provided.Leases[0].ID != "l1" ||
		len(got.Provided.Nesting) != 1 || got.Provided.Nesting[0].Dials != 1 ||
		len(got.Provided.LeaseFailures) != 1 || got.Provided.LeaseFailures[0].ID != "l1" || got.Provided.Revoked != nil ||
		len(got.Used.Targets) != 1 || got.Used.Targets[0].Target.Node != "a" ||
		len(got.Used.Mappings) != 1 || got.Used.Mappings[0].Relay.Node != "s" {
		t.Fatalf("view in t1 = %+v", got)
	}
	if !got.OK || !got.Provided.Serve || got.Provided.MappingCapacity != 60 || len(got.Provided.LegacySwept) != 1 || got.Used.Generation != 7 {
		t.Fatalf("the node's offer was lost: %+v", got)
	}
	if len(view.Provided.Leases) != 2 || view.Provided.Revoked == nil {
		t.Fatal("InTree changed the view it was called on")
	}
	if empty := view.InTree("t3"); empty.Provided.Leases == nil || len(empty.Provided.Leases)+len(empty.Provided.Nesting)+len(empty.Used.Targets)+len(empty.Used.Mappings) != 0 {
		t.Fatalf("view in an unknown tree = %+v", empty)
	}
}
