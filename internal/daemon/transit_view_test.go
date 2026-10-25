package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/transit"
)

func transitTestRealm(t *testing.T) realm.RealmID {
	t.Helper()
	id, err := realm.NewRealmID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The view is built from the transit service, the nesting counters and the
// planner; accounts appear as realm, class and tier, never as a handle or
// an inbound tag, and the planner's nodes carry this node's tier over them.
func TestTransitViewNamesAccountsAndNodesWithoutSecrets(t *testing.T) {
	own, child := transitTestRealm(t), transitTestRealm(t)
	tree := realm.TreeOf(own)
	grant := realm.Principal{Class: realm.ClassGrant, Tree: tree, Realm: own, Grantee: child, Epoch: 3, GranteeEpoch: 2, Tier: realm.TierDirectForward}
	member := realm.Principal{Class: realm.ClassRealm, Tree: tree, Realm: own, Epoch: 3, Tier: realm.TierFullControl}
	created := time.Date(2026, 10, 24, 7, 0, 0, 0, time.FixedZone("x", 3600))
	const handle = "r:secret-looking-handle:m:9"
	in := transitViewInputs{
		now: time.Date(2026, 10, 24, 8, 0, 0, 0, time.UTC),
		provided: &realmsync.TransitStatus{Serve: true, PortMapping: true, Capacity: 61,
			Leases: []realmsync.TransitLease{
				{ID: "lease-b", Principal: grant, TargetNode: "node-t", TargetInboundID: "node-main", Target: "10.0.0.7:443",
					Protocol: forwarding.TCP, Listen: "198.51.100.4:41234", Backend: forwarding.UserspaceStream, State: "active",
					ActiveFlows: 2, Bytes: 9000, CountersKnown: true, CreatedAt: created, ExpiresAt: created.Add(10 * time.Minute),
					Attempts: []forwarding.Attempt{{Backend: forwarding.KernelNFT, Reason: forwarding.ReasonEgressPortsEphemeral},
						{Backend: forwarding.UserspaceStream, Selected: true}}},
				{ID: "lease-a", Principal: member, TargetNode: "node-u", Protocol: forwarding.UDP, Backend: forwarding.KernelNFT, Bytes: 1, State: "active"},
			},
			Failures: map[string]string{"lease-z": "uncertain", "lease-y": "recovery_required"},
			Revoked:  map[string]uint64{"idle": 2},
		},
		swept: []forwarding.LegacyKernelTable{{Family: "ip", Table: "xtier_fwd_0a", Ownership: "xtier-forward-0a"}},
		nesting: []dataplane.NestStatus{
			{InboundTag: "inbound-node-a", Handle: handle, Principal: grant, Active: 1, Dials: 4, Refused: 1, ToTarget: 10, FromTarget: 20},
			{InboundTag: "inbound-node-b", Handle: handle + "-2", Principal: grant, Active: 2, Dials: 6, Failed: 1, ToTarget: 5, FromTarget: 5},
			{InboundTag: "inbound-node-a", Handle: "r:other:m:1", Principal: member, Dials: 1},
		},
		plan: &transit.Status{Generation: 5,
			Targets: []transit.TargetStatus{
				{Tree: tree, Node: "node-p", Decided: false},
				{Tree: tree, Node: "node-t", Decided: true, Since: created, Realisation: route.Realisation{Shape: route.ShapeMapped, Relay: "node-r",
					Listen: "198.51.100.4:41234", Inbound: "node-main", Address: "10.0.0.7:443"}},
				{Tree: tree, Node: "node-u", Decided: true, Realisation: route.Realisation{Shape: route.ShapeNested, Relay: "node-gone",
					RelayInbound: "edge", RelayAddress: "198.51.100.9:8443", Inbound: "node-main", Address: "10.0.0.8:443"}},
				{Tree: tree, Node: "node-v", Decided: true, Realisation: route.Realisation{Shape: route.ShapeNone}},
				{Tree: tree, Node: "node-w", Decided: true, Realisation: route.Realisation{Shape: route.ShapeDirect, Inbound: "node-main", Address: "203.0.113.4:443"}},
			},
			Mappings: []transit.MappingStatus{{Tree: tree, Relay: "node-r", Node: "node-t", Inbound: "node-main", Address: "10.0.0.7:443",
				Listen: "198.51.100.4:41234", Granted: created, Carriers: 1}},
		},
		peers: localview.View{Self: "node-a", Nodes: []localview.Node{
			{ID: "node-r", Tree: tree, Realm: own, Decision: realm.Decision{Tier: realm.TierFullControl, SameRealm: true}},
			{ID: "node-t", Tree: tree, Realm: child, Decision: realm.Decision{Tier: realm.TierFullControl}},
		}},
	}
	view := buildTransitView(in)
	provided := view.Provided
	if !provided.Available || provided.Failure != "" || !provided.Serve || !provided.PortMapping || provided.MappingCapacity != 61 ||
		len(provided.Leases) != 2 || provided.Leases[0].ID != "lease-a" || provided.Leases[1].ID != "lease-b" {
		t.Fatalf("provided = %+v", provided)
	}
	lease := provided.Leases[1]
	if lease.Requester != (controlapi.TransitRequester{Tree: string(tree), Realm: string(child), Class: "grant", Tier: "direct_forward"}) ||
		lease.TargetNode != "node-t" || lease.TargetAddress != "10.0.0.7:443" || lease.Protocol != "tcp" || lease.Backend != "userspace_stream" ||
		lease.Bytes == nil || *lease.Bytes != 9000 || lease.Flows != 2 || lease.CreatedAt == nil || lease.CreatedAt.Location() != time.UTC {
		t.Fatalf("lease = %+v", lease)
	}
	// A lease names every backend tried for it, and why one was passed
	// over; the list is never null.
	if want := []controlapi.BackendAttempt{{Backend: "kernel_nftables", Reason: "kernel_egress_ports_ephemeral"}, {Backend: "userspace_stream", Selected: true}}; !reflect.DeepEqual(lease.Attempts, want) {
		t.Fatalf("attempts = %+v", lease.Attempts)
	}
	if first := provided.Leases[0]; first.Requester.Realm != string(own) || first.Requester.Tier != "full_control" || first.Bytes != nil || first.CreatedAt != nil ||
		first.Attempts == nil || len(first.Attempts) != 0 {
		t.Fatalf("lease without counters = %+v", first)
	}
	if len(provided.LeaseFailures) != 2 || provided.LeaseFailures[0].ID != "lease-y" || provided.Revoked["idle"] != 2 ||
		len(provided.LegacySwept) != 1 || provided.LegacySwept[0] != "xtier_fwd_0a" {
		t.Fatalf("failures %+v revoked %v swept %v", provided.LeaseFailures, provided.Revoked, provided.LegacySwept)
	}
	// One account compiled on two inbounds is one row.
	if len(provided.Nesting) != 2 {
		t.Fatalf("nesting = %+v", provided.Nesting)
	}
	for _, row := range provided.Nesting {
		if row.Requester.Class == "grant" && (row.Active != 3 || row.Dials != 10 || row.Refused != 1 || row.Failed != 1 ||
			row.BytesToTarget != 15 || row.BytesFromTarget != 25 || row.Requester.Realm != string(child)) {
			t.Fatalf("grant nesting = %+v", row)
		}
	}

	used := view.Used
	if !used.Available || used.Generation != 5 || len(used.Targets) != 5 || len(used.Mappings) != 1 {
		t.Fatalf("used = %+v", used)
	}
	methods := map[string]controlapi.TransitTarget{}
	for _, target := range used.Targets {
		methods[target.Target.Node] = target
	}
	if p := methods["node-p"]; p.Method != "pending" || p.Relay != nil || p.Address != "" {
		t.Fatalf("undecided = %+v", p)
	}
	mapped := methods["node-t"]
	if mapped.Method != "mapping" || mapped.Relay == nil || mapped.Relay.Node != "node-r" || mapped.Relay.Tier != "member" ||
		mapped.Relay.Realm != string(own) || mapped.Target.Tier != "full_control" || mapped.Target.Realm != string(child) ||
		mapped.Listen != "198.51.100.4:41234" || mapped.Address != "10.0.0.7:443" || mapped.Since == nil {
		t.Fatalf("mapped = %+v relay %+v", mapped, mapped.Relay)
	}
	nested := methods["node-u"]
	if nested.Method != "nesting" || nested.Relay == nil || nested.Relay.Node != "node-gone" || nested.Relay.Tier != "" ||
		nested.RelayInbound != "edge" || nested.RelayAddress != "198.51.100.9:8443" || nested.Listen != "" {
		t.Fatalf("nested = %+v", nested)
	}
	if methods["node-v"].Method != "none" || methods["node-w"].Method != "direct" || methods["node-w"].Relay != nil {
		t.Fatalf("none %+v direct %+v", methods["node-v"], methods["node-w"])
	}
	if m := used.Mappings[0]; m.Relay.Tier != "member" || m.TargetNode != "node-t" || m.Listen != "198.51.100.4:41234" || m.GrantedAt == nil || m.Carriers != 1 {
		t.Fatalf("mapping = %+v", m)
	}

	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	for _, hidden := range []string{"secret-looking-handle", "r:other", "inbound-node-a", "inbound-node-b", "ownership", "xtier-forward-0a", "epoch"} {
		if bytes.Contains(encoded, []byte(hidden)) {
			t.Fatalf("view shows %s: %s", hidden, encoded)
		}
	}
}

// Every list is present, even empty, when nothing runs.
func TestTransitViewWithNothingRunning(t *testing.T) {
	view := buildTransitView(transitViewInputs{failure: "journal_unavailable"})
	if view.Provided.Available || view.Provided.Failure != "journal_unavailable" || view.Used.Available ||
		view.Provided.Leases == nil || view.Provided.Nesting == nil || view.Provided.LeaseFailures == nil ||
		view.Used.Targets == nil || view.Used.Mappings == nil {
		t.Fatalf("view = %+v", view)
	}
	encoded, _ := json.Marshal(view)
	if bytes.Contains(encoded, []byte("null")) {
		t.Fatalf("an empty list encodes as null: %s", encoded)
	}
}

// The daemon answers the view from its running transit service and
// planner; a daemon whose transit journal failed still answers, and says
// why.
func TestDaemonTransitView(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	if err := d.startTransit(context.Background(), configstore.DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.stopTransit(context.Background()) })
	view, err := d.TransitView(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !view.Provided.Available || !view.Provided.Serve || !view.Used.Available || view.ObservedAt.IsZero() ||
		len(view.Provided.Leases) != 0 || len(view.Used.Targets) != 0 {
		t.Fatalf("view = %+v", view)
	}

	broken := &Daemon{ctx: context.Background()}
	if err := broken.startTransit(context.Background(), configstore.DefaultConfig()); err == nil {
		t.Fatal("a transit service started without a state store")
	}
	view, err = broken.TransitView(context.Background())
	if err != nil || view.Provided.Available || view.Provided.Failure != "journal_unavailable" || view.Used.Available {
		t.Fatalf("view = %+v, %v", view, err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := broken.TransitView(cancelled); err == nil {
		t.Fatal("a cancelled read answered")
	}
	var none *Daemon
	if _, err := none.TransitView(context.Background()); err == nil {
		t.Fatal("a nil daemon answered")
	}
}
