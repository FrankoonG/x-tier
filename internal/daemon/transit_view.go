package daemon

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/controlserver"
	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/transit"
)

// The transit view (13 §12.3, GET /v1/domain/transit, 14 WP4.4): what this
// node grants and carries as a transit node, and the transit it uses. It
// is assembled from the transit service, the data plane's nesting counters
// and the transit planner, each read once; none of them hands out a
// credential or an account handle, and the view names accounts only by
// their principal's tree, realm, class and tier.

var _ controlserver.TransitRuntime = (*Daemon)(nil)

// nestingPlane reports the protocol nesting the data plane carried.
type nestingPlane interface {
	NestStatuses() []dataplane.NestStatus
}

var _ nestingPlane = (*dataplane.Plane)(nil)

// transitViewInputs is everything the view is built from.
type transitViewInputs struct {
	now time.Time
	// provided is the transit service's status, nil while it is not
	// running; failure is why, when it failed.
	provided *realmsync.TransitStatus
	failure  string
	swept    []forwarding.LegacyKernelTable
	nesting  []dataplane.NestStatus
	// plan is the transit planner's status, nil without a planner.
	plan *transit.Status
	// peers is this node's view of every tree, for the realm and tier of
	// the nodes the planner names.
	peers localview.View
}

// errTransitViewUnavailable reports a daemon that cannot answer the view.
var errTransitViewUnavailable = errors.New("daemon: transit view is unavailable")

// TransitView answers GET /v1/domain/transit (controlserver.TransitRuntime).
func (d *Daemon) TransitView(ctx context.Context) (controlapi.TransitView, error) {
	if d == nil || ctx == nil {
		return controlapi.TransitView{}, errTransitViewUnavailable
	}
	if err := ctx.Err(); err != nil {
		return controlapi.TransitView{}, err
	}
	if err := d.beginOperation(); err != nil {
		return controlapi.TransitView{}, err
	}
	defer d.endOperation()
	in := transitViewInputs{now: time.Now().UTC()}
	d.transit.mu.Lock()
	service, failure, swept := d.transit.service, d.transit.failure, d.transit.swept
	d.transit.mu.Unlock()
	in.failure, in.swept = failure, swept
	if service != nil {
		if status, err := service.Status(ctx); err != nil {
			in.failure = "status_unavailable"
		} else {
			in.provided = &status
		}
	}
	if plane, ok := d.plane.(nestingPlane); ok {
		in.nesting = plane.NestStatuses()
	}
	if status, ok := d.TransitPlanStatus(); ok {
		in.plan = &status
	}
	if realms := d.Realms(); realms != nil {
		if routes := realms.RouteRealms(); routes != nil {
			if view, err := localview.Build(routes.Self, routes.Trees...); err == nil {
				in.peers = view
			}
		}
	}
	return buildTransitView(in), nil
}

// buildTransitView assembles the view. Every list is non-nil and sorted,
// so the same state reads the same.
func buildTransitView(in transitViewInputs) controlapi.TransitView {
	view := controlapi.TransitView{ObservedAt: in.now, Provided: controlapi.TransitProvided{
		Failure: in.failure, Leases: []controlapi.TransitLease{}, Nesting: []controlapi.TransitNesting{},
		LeaseFailures: []controlapi.TransitLeaseFailure{},
	}, Used: controlapi.TransitUsed{Targets: []controlapi.TransitTarget{}, Mappings: []controlapi.TransitMapping{}}}
	if status := in.provided; status != nil {
		provided := &view.Provided
		provided.Available, provided.Failure = true, ""
		provided.Serve, provided.PortMapping, provided.MappingCapacity = status.Serve, status.PortMapping, status.Capacity
		for _, lease := range status.Leases {
			provided.Leases = append(provided.Leases, transitLeaseView(lease))
		}
		slices.SortFunc(provided.Leases, func(a, b controlapi.TransitLease) int { return strings.Compare(a.ID, b.ID) })
		for _, id := range slices.Sorted(maps.Keys(status.Failures)) {
			provided.LeaseFailures = append(provided.LeaseFailures, controlapi.TransitLeaseFailure{ID: id, Reason: status.Failures[id]})
		}
		if len(status.Revoked) > 0 {
			provided.Revoked = maps.Clone(status.Revoked)
		}
	}
	for _, table := range in.swept {
		view.Provided.LegacySwept = append(view.Provided.LegacySwept, table.Table)
	}
	view.Provided.Nesting = transitNestingViews(in.nesting)
	if plan := in.plan; plan != nil {
		peers := transitPeers(in.peers)
		used := &view.Used
		used.Available, used.Generation = true, plan.Generation
		for _, target := range plan.Targets {
			used.Targets = append(used.Targets, transitTargetView(target, peers))
		}
		for _, mapping := range plan.Mappings {
			entry := controlapi.TransitMapping{Tree: string(mapping.Tree), Relay: peers.of(mapping.Tree, mapping.Relay),
				TargetNode: string(mapping.Node), TargetInbound: mapping.Inbound, TargetAddress: mapping.Address, Listen: mapping.Listen,
				GrantedAt: optionalTime(mapping.Granted), Carriers: mapping.Carriers, Lapsed: mapping.Lapsed}
			used.Mappings = append(used.Mappings, entry)
		}
	}
	return view
}

// transitRequester names the account a request came in on (13 §5.3): its
// tree, the requesting realm (the grantee of a forward grant), its class
// and tier. Never the account handle or a node: an inbound cannot tell
// members apart.
func transitRequester(p realm.Principal) controlapi.TransitRequester {
	requester := p.Realm
	if p.Grantee != "" {
		requester = p.Grantee
	}
	return controlapi.TransitRequester{Tree: string(p.Tree), Realm: string(requester), Class: string(p.Class), Tier: string(p.Tier)}
}

func transitLeaseView(lease realmsync.TransitLease) controlapi.TransitLease {
	out := controlapi.TransitLease{ID: lease.ID, Requester: transitRequester(lease.Principal), TargetNode: string(lease.TargetNode),
		TargetInbound: lease.TargetInboundID, TargetAddress: lease.Target, Protocol: string(lease.Protocol), Listen: lease.Listen,
		Backend: string(lease.Backend), State: lease.State, Flows: lease.ActiveFlows, CreatedAt: optionalTime(lease.CreatedAt),
		ExpiresAt: lease.ExpiresAt.UTC(), Attempts: backendAttempts(lease.Attempts)}
	if lease.CountersKnown {
		carried := lease.Bytes
		out.Bytes = &carried
	}
	return out
}

// backendAttempts words a lease's backend attempts for the control API;
// the list is never nil.
func backendAttempts(attempts []forwarding.Attempt) []controlapi.BackendAttempt {
	out := make([]controlapi.BackendAttempt, 0, len(attempts))
	for _, attempt := range attempts {
		out = append(out, controlapi.BackendAttempt{Backend: string(attempt.Backend), Reason: attempt.Reason, Selected: attempt.Selected})
	}
	return out
}

// transitNestingViews sums the nesting counters per requester: one account
// may be compiled on several inbounds, and the view does not name either.
func transitNestingViews(statuses []dataplane.NestStatus) []controlapi.TransitNesting {
	byRequester := map[controlapi.TransitRequester]*controlapi.TransitNesting{}
	for _, status := range statuses {
		requester := transitRequester(status.Principal)
		entry := byRequester[requester]
		if entry == nil {
			entry = &controlapi.TransitNesting{Requester: requester}
			byRequester[requester] = entry
		}
		entry.Active += status.Active
		entry.Dials += status.Dials
		entry.Refused += status.Refused
		entry.Failed += status.Failed
		entry.BytesToTarget += status.ToTarget
		entry.BytesFromTarget += status.FromTarget
	}
	out := make([]controlapi.TransitNesting, 0, len(byRequester))
	for _, entry := range byRequester {
		out = append(out, *entry)
	}
	slices.SortFunc(out, func(a, b controlapi.TransitNesting) int {
		return cmp.Or(strings.Compare(a.Requester.Tree, b.Requester.Tree), strings.Compare(a.Requester.Realm, b.Requester.Realm),
			strings.Compare(a.Requester.Class, b.Requester.Class), strings.Compare(a.Requester.Tier, b.Requester.Tier))
	})
	return out
}

// transitPeerIndex finds a node's realm and this node's tier over it, per
// tree.
type transitPeerIndex map[realm.TreeID]map[route.NodeID]localview.Node

func transitPeers(view localview.View) transitPeerIndex {
	index := transitPeerIndex{}
	for _, node := range view.Nodes {
		if index[node.Tree] == nil {
			index[node.Tree] = map[route.NodeID]localview.Node{}
		}
		index[node.Tree][route.NodeID(node.ID)] = node
	}
	return index
}

// of is the node as a peer; a node that left the directory keeps only its
// ID.
func (index transitPeerIndex) of(tree realm.TreeID, id route.NodeID) controlapi.TransitPeer {
	peer := controlapi.TransitPeer{Node: string(id)}
	if node, ok := index[tree][id]; ok {
		peer.Realm, peer.Tier = string(node.Realm), node.Decision.DisplayTier()
	}
	return peer
}

// transitTargetMethod words a realisation the way route explain words a
// segment (route.Method), plus none and pending.
func transitTargetMethod(target transit.TargetStatus) string {
	if !target.Decided {
		return "pending"
	}
	switch target.Realisation.Shape {
	case route.ShapeDirect:
		return string(route.MethodDirect)
	case route.ShapeMapped:
		return string(route.MethodMapping)
	case route.ShapeNested:
		return string(route.MethodNesting)
	}
	return string(route.ShapeNone)
}

func transitTargetView(target transit.TargetStatus, peers transitPeerIndex) controlapi.TransitTarget {
	choice := target.Realisation
	out := controlapi.TransitTarget{Tree: string(target.Tree), Target: peers.of(target.Tree, target.Node), Method: transitTargetMethod(target),
		Since: optionalTime(target.Since)}
	if !target.Decided {
		return out
	}
	out.Inbound, out.Address = choice.Inbound, choice.Address
	if choice.Relay != "" {
		relay := peers.of(target.Tree, choice.Relay)
		out.Relay = &relay
		out.Listen, out.RelayInbound, out.RelayAddress = choice.Listen, choice.RelayInbound, choice.RelayAddress
	}
	return out
}

func optionalTime(at time.Time) *time.Time {
	if at.IsZero() {
		return nil
	}
	utc := at.UTC()
	return &utc
}
