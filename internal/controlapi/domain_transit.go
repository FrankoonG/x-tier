package controlapi

import (
	"net/http"
	"time"
)

// DomainTransitPath is the transit view (13 §12.3, 14 §11.1): the port
// mappings this node grants as a transit node, the protocol nesting it
// carries, and the transit it uses itself. Transit is automatic, so the
// view is read-only: there is no revoke route, because a requester that
// may map would ask again at once; an operator who stops offering transit
// turns transit.serve off. Transit is not a realm operation, so the route
// is not under /v1/domain/realms and full control may read it remotely.
const DomainTransitPath = "/v1/domain/transit"

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainTransitPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteAllowed},
	)
}

// TransitView is the answer of GET /v1/domain/transit. It holds no secret:
// accounts appear only as the realm, class and tier of their principal
// (12 §9.4), never as a credential or an account handle, and a
// requester's source address is not shown.
type TransitView struct {
	OK         bool      `json:"ok"`
	APIVersion int       `json:"api_version"`
	ObservedAt time.Time `json:"observed_at"`
	// Provided is this node as a transit node.
	Provided TransitProvided `json:"provided"`
	// Used is the transit this node uses to reach other nodes.
	Used TransitUsed `json:"used"`
}

// TransitProvided is what this node offers and carries for others.
type TransitProvided struct {
	// Available is false while the transit service is not running;
	// Failure then says why when it failed (journal_unavailable,
	// status_unavailable).
	Available bool   `json:"available"`
	Failure   string `json:"failure,omitempty"`
	// Serve, PortMapping and MappingCapacity are this node's offer
	// (13 §5.9): whether it serves transit at all, whether it maps ports,
	// and how many more mappings it accepts.
	Serve           bool   `json:"serve"`
	PortMapping     bool   `json:"port_mapping"`
	MappingCapacity uint64 `json:"mapping_capacity"`
	// Leases are the port mappings this node grants.
	Leases []TransitLease `json:"leases"`
	// Nesting counts the protocol nesting this node carries, per account.
	Nesting []TransitNesting `json:"nesting"`
	// LeaseFailures are leases whose last operation failed.
	LeaseFailures []TransitLeaseFailure `json:"lease_failures"`
	// Revoked counts the leases revoked since start by reason
	// (transit_disabled, realm_unavailable, principal_changed,
	// target_changed, idle). It is read only on this node: it counts every
	// tree's leases together.
	Revoked map[string]uint64 `json:"revoked,omitempty"`
	// LegacySwept names the version 1 forwarding tables removed at start
	// (13 §5.7).
	LegacySwept []string `json:"legacy_swept,omitempty"`
}

// TransitRequester is the account a request came in on, as the transit
// node sees it (13 §5.3): a realm account (full control) or a forward
// grant of a descendant realm (direct forward). An inbound cannot tell the
// requesting node apart, so none is named.
type TransitRequester struct {
	Tree string `json:"tree"`
	// Realm is the requester's realm: this node's own realm for a realm
	// account, the granted descendant realm for a forward grant.
	Realm string `json:"realm"`
	// Class is realm, grant or stale.
	Class string `json:"class"`
	// Tier is full_control or direct_forward; empty for a stale account.
	Tier string `json:"tier,omitempty"`
}

// TransitLease is one port mapping this node grants (13 §5).
type TransitLease struct {
	ID        string           `json:"id"`
	Requester TransitRequester `json:"requester"`
	// TargetNode, TargetInbound and TargetAddress are the verified target
	// inbound address the mapping forwards to (13 §5.4).
	TargetNode    string `json:"target_node_id"`
	TargetInbound string `json:"target_inbound_id"`
	TargetAddress string `json:"target_address"`
	Protocol      string `json:"protocol"`
	// Listen is the port this node maps, on its own published address.
	Listen  string `json:"listen"`
	Backend string `json:"backend"`
	State   string `json:"state"`
	Flows   int    `json:"active_flows"`
	// Bytes is nil when the backend cannot count them.
	Bytes     *uint64    `json:"bytes"`
	CreatedAt *time.Time `json:"created_at,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	// Attempts are the backends tried for the mapping in order (13 §5.1):
	// a TCP mapping on userspace_stream while transit.kernel is set names
	// here why the kernel backend was passed over.
	Attempts []BackendAttempt `json:"attempts"`
}

// TransitNesting is the protocol nesting one account had this node carry
// (13 §6.2): inner dials open and made, refused and failed, and the bytes
// each way. It names no target (12 §9.4).
type TransitNesting struct {
	Requester       TransitRequester `json:"requester"`
	Active          int              `json:"active"`
	Dials           uint64           `json:"dials"`
	Refused         uint64           `json:"refused"`
	Failed          uint64           `json:"failed"`
	BytesToTarget   uint64           `json:"bytes_to_target"`
	BytesFromTarget uint64           `json:"bytes_from_target"`
}

// TransitLeaseFailure is a lease whose last operation failed.
type TransitLeaseFailure struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// TransitUsed is the transit this node uses: the transit planner's
// realisation of every node it reaches (13 §4) and the mappings it holds.
type TransitUsed struct {
	// Available is false while no transit planner runs (no realm).
	Available  bool             `json:"available"`
	Generation uint64           `json:"generation"`
	Targets    []TransitTarget  `json:"targets"`
	Mappings   []TransitMapping `json:"mappings"`
}

// TransitPeer is another node with this node's tier over it.
type TransitPeer struct {
	Node  string `json:"node_id"`
	Realm string `json:"realm,omitempty"`
	// Tier is this node's tier over the node: member, full_control,
	// direct_forward, via_forward or visible; empty when the node left the
	// directory.
	Tier string `json:"tier,omitempty"`
}

// TransitTarget is how this node currently reaches one node it routes to.
type TransitTarget struct {
	Tree   string      `json:"tree"`
	Target TransitPeer `json:"target"`
	// Method is direct, mapping, nesting, none (nothing reaches it) or
	// pending (not decided yet).
	Method string `json:"method"`
	// Relay is the transit node of a mapping or nesting.
	Relay *TransitPeer `json:"relay,omitempty"`
	// Listen is the port Relay maps for this node (mapping).
	Listen string `json:"listen,omitempty"`
	// RelayInbound and RelayAddress are where this node dials Relay
	// (nesting).
	RelayInbound string `json:"relay_inbound_id,omitempty"`
	RelayAddress string `json:"relay_address,omitempty"`
	// Inbound and Address are the target's inbound this node speaks to.
	Inbound string     `json:"inbound_id,omitempty"`
	Address string     `json:"address,omitempty"`
	Since   *time.Time `json:"since,omitempty"`
}

// TransitMapping is one port mapping this node holds on a transit node.
type TransitMapping struct {
	Tree          string      `json:"tree"`
	Relay         TransitPeer `json:"relay"`
	TargetNode    string      `json:"target_node_id"`
	TargetInbound string      `json:"target_inbound_id"`
	TargetAddress string      `json:"target_address"`
	Listen        string      `json:"listen,omitempty"`
	GrantedAt     *time.Time  `json:"granted_at,omitempty"`
	// Carriers counts the carriers open through the mapping.
	Carriers int `json:"carriers"`
	// Lapsed marks a mapping nothing used for its idle time: it is asked
	// for again when a session needs it.
	Lapsed bool `json:"lapsed,omitempty"`
}

// InTree is the view a remote full-control caller of tree reads: the
// node's offer, and only the leases, nesting, realisations and mappings of
// that tree (11 §14.2). A node in two trees keeps them apart, so the
// controller of one does not learn which nodes and realms of the other
// use or carry transit. Revocation counts, which mix every tree, are left
// out, and so is a lease failure without a lease of the tree.
func (v TransitView) InTree(tree string) TransitView {
	out := v
	out.Provided.Leases = []TransitLease{}
	visible := map[string]bool{}
	for _, lease := range v.Provided.Leases {
		if lease.Requester.Tree == tree {
			out.Provided.Leases = append(out.Provided.Leases, lease)
			visible[lease.ID] = true
		}
	}
	out.Provided.Nesting = []TransitNesting{}
	for _, nesting := range v.Provided.Nesting {
		if nesting.Requester.Tree == tree {
			out.Provided.Nesting = append(out.Provided.Nesting, nesting)
		}
	}
	out.Provided.LeaseFailures = []TransitLeaseFailure{}
	for _, failure := range v.Provided.LeaseFailures {
		if visible[failure.ID] {
			out.Provided.LeaseFailures = append(out.Provided.LeaseFailures, failure)
		}
	}
	out.Provided.Revoked = nil
	out.Used.Targets = []TransitTarget{}
	for _, target := range v.Used.Targets {
		if target.Tree == tree {
			out.Used.Targets = append(out.Used.Targets, target)
		}
	}
	out.Used.Mappings = []TransitMapping{}
	for _, mapping := range v.Used.Mappings {
		if mapping.Tree == tree {
			out.Used.Mappings = append(out.Used.Mappings, mapping)
		}
	}
	return out
}
