package dataplane

import (
	"crypto/sha256"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

// Inbounds tell realms and tiers apart, never source nodes (10 §4.5), so the
// data plane authorises, limits and revokes by principal: the realm.Principal
// a node account's handle resolves to in the applied principal table.

// compiledNodePrincipals returns the principal table compiled for the node
// and both inbounds, keyed by xrayconfig.CarrierAccountKey(tag, handle).
//
// It is the seam to the inbound compiler (WP2.4), which adds
// Compiled.NodePrincipals; this becomes `return compiled.NodePrincipals`.
// Until then no node account exists and every node request is refused.
var compiledNodePrincipals = func(*xrayconfig.Compiled) map[string]realm.Principal { return nil }

// Admission limits (12 §9.4, 13 §6.2; default and changeable). Inbounds
// cannot tell members of one realm apart, so one member can use its whole
// realm's quota; the per-source limit bounds what one address can take
// across principals.
const (
	// maxActiveCarriersPerPrincipal keeps a single principal to half of the
	// accepted carrier pool, and at least the certified stream load.
	maxActiveCarriersPerPrincipal = 256
	// maxActiveCarriersPerSource keeps one source prefix to half of the pool.
	maxActiveCarriersPerSource = 256
	// maxActiveRealmConns bounds realm-channel connections in total.
	maxActiveRealmConns = 256
	// maxActiveRealmConnsPerPrincipal fits every member of a full realm
	// (64) with two connections each.
	maxActiveRealmConnsPerPrincipal = 128
	// maxActiveRealmConnsPerSource bounds one source prefix.
	maxActiveRealmConnsPerSource = 64
)

// serviceAllowed is the receiving end's service table (12 §10.2). Nothing
// above Xray checks it again, so every service owner calls it.
//
//   - carrier (and its egress) and transit: realm and grant;
//   - control: realm only;
//   - sync: realm, grant and stale. A stale principal may only call
//     catchup; the sync service enforces that per call.
func serviceAllowed(service string, class realm.PrincipalClass) bool {
	switch service {
	case xraybridge.ServiceCarrier, xraybridge.ServiceTransit:
		return class == realm.ClassRealm || class == realm.ClassGrant
	case xraybridge.ServiceControl:
		return class == realm.ClassRealm
	case xraybridge.ServiceSync:
		return class == realm.ClassRealm || class == realm.ClassGrant || class == realm.ClassStale
	default:
		return false
	}
}

// forwardEgressPolicy is this node's normal egress for forwarded traffic: a
// principal with forwarding rights uses it, and per-source grants are gone
// (owner decision 9). Every port of every global unicast address is open;
// private, CGNAT and ULA space stay closed, and egresspolicy's special
// ranges (loopback, link-local, metadata, documentation...) can never open.
var forwardEgressPolicy = mustForwardEgressPolicy()

func mustForwardEgressPolicy() egresspolicy.Policy {
	policy, err := egresspolicy.NewPolicy(
		[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		nil, nil,
		[]egresspolicy.PortRange{{From: 1, To: 65535}},
	)
	if err != nil {
		panic("dataplane: forward egress policy: " + err.Error())
	}
	return policy
}

// accountKeyParts splits a principal-table key into its inbound tag and
// handle. Keys are xrayconfig.CarrierAccountKey(tag, handle); a key without
// a separator is the legacy form of xrayconfig.NodeVLESSTag.
func accountKeyParts(key string) (tag, handle string) {
	if tag, handle, found := strings.Cut(key, "\x00"); found {
		return tag, handle
	}
	return xrayconfig.NodeVLESSTag, key
}

// validatePrincipalTable refuses a table the data plane must not act on:
// a key that is not the account key of a node route, a principal that fails
// Validate, or a node principal whose handle is not its own Handle(), which
// would let one account act as another account's principal.
func validatePrincipalTable(principals map[string]realm.Principal, kinds map[string]xrayconfig.RouteKind) error {
	for key, principal := range principals {
		tag, handle := accountKeyParts(key)
		if handle == "" || xrayconfig.CarrierAccountKey(tag, handle) != key || kinds[tag] != xrayconfig.RouteCarrier {
			return publicerr.Errorf("dataplane.principal_table_invalid", "a node principal is bound to an unknown account")
		}
		if err := principal.Validate(); err != nil {
			return publicerr.Errorf("dataplane.principal_table_invalid", "a node principal is invalid")
		}
		if principal.Class == realm.ClassUser {
			continue
		}
		if own, err := principal.Handle(); err != nil || own != handle {
			return publicerr.Errorf("dataplane.principal_table_invalid", "a node principal is bound to another account")
		}
	}
	return nil
}

// principalTableSummary is the authorisation summary published in status:
// a digest over the whole table and the number of principals that may
// forward. It carries handles and realm IDs only, which are not secret.
func principalTableSummary(principals map[string]realm.Principal) ([sha256.Size]byte, int) {
	keys := make([]string, 0, len(principals))
	sources := 0
	for key, principal := range principals {
		keys = append(keys, key)
		if serviceAllowed(xraybridge.ServiceCarrier, principal.Class) {
			sources++
		}
	}
	slices.Sort(keys)
	digest := sha256.New()
	digest.Write([]byte("xtier:node-principals:v1\n"))
	for _, key := range keys {
		principal := principals[key]
		for _, field := range []string{
			key, string(principal.Class), string(principal.Tree), string(principal.Realm),
			string(principal.Grantee), strconv.FormatUint(uint64(principal.Epoch), 10),
			strconv.FormatUint(uint64(principal.GranteeEpoch), 10), string(principal.Tier),
		} {
			digest.Write([]byte(strconv.Itoa(len(field))))
			digest.Write([]byte{':'})
			digest.Write([]byte(field))
		}
		digest.Write([]byte{'\n'})
	}
	var sum [sha256.Size]byte
	copy(sum[:], digest.Sum(nil))
	return sum, sources
}

// failStopAuthorizationDigest is the summary digest of a fail-stopped plane.
var failStopAuthorizationDigest = sha256.Sum256([]byte("xtier:egress-authorization:fail-stop:v1"))

// nodePrincipal resolves an account on a node route to its current
// principal. tag must already be the logical inbound tag.
func (r *routeTable) nodePrincipal(tag, handle string) (realm.Principal, bool) {
	if r == nil || handle == "" || !isNodeRoute(r, tag) {
		return realm.Principal{}, false
	}
	principal, ok := r.nodePrincipals[xrayconfig.CarrierAccountKey(tag, handle)]
	return principal, ok
}

// principalAllows reports whether the account still resolves to exactly
// principal and that principal may use service. An admission or claim
// whose principal changed in any field, including its epoch or class, is
// no longer authorised.
func (r *routeTable) principalAllows(tag, handle string, principal realm.Principal, service string) bool {
	current, ok := r.nodePrincipal(tag, handle)
	return ok && current == principal && serviceAllowed(service, current.Class)
}

// carrierClaimAllowed is the egress check for a flow admitted under claim.
func (r *routeTable) carrierClaimAllowed(claim rendradapter.OriginClaim) bool {
	return claim.Validate() == nil &&
		r.principalAllows(claim.InboundTag, claim.PrincipalHandle, claim.Principal, xraybridge.ServiceCarrier)
}

// principalRevocationRequired reports whether publishing next takes
// authority from any account of previous: removed, or resolving to a
// different principal (a new class such as stale, or other epochs).
func principalRevocationRequired(previous, next *routeTable) bool {
	if previous == nil || len(previous.nodePrincipals) == 0 {
		return false
	}
	if next == nil {
		return true
	}
	for key, principal := range previous.nodePrincipals {
		if current, ok := next.nodePrincipals[key]; !ok || current != principal {
			return true
		}
	}
	return false
}

// sourcePrefix groups source addresses for per-source limits: an IPv4
// address alone, an IPv6 address by its /64 (temporary addresses rotate
// within it). An unknown source is the zero Prefix, one shared bucket.
func sourcePrefix(address netip.Addr) netip.Prefix {
	if !address.IsValid() {
		return netip.Prefix{}
	}
	address = address.Unmap()
	bits := 32
	if address.Is6() {
		bits = 64
	}
	prefix, err := address.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return prefix
}

// PrincipalStatus is one applied node account and what it uses now. Usage
// is attributed to a realm and tier, never a node (12 §9.4); the handle is
// not secret (11 §13.3) and no credential appears.
type PrincipalStatus struct {
	InboundTag string
	Handle     string
	Principal  realm.Principal
	// Carriers and RealmConns count admitted carrier streams and
	// realm-channel connections of this account.
	Carriers   int
	RealmConns int
}

// NodePrincipals lists the applied principal table with current usage,
// sorted by inbound tag and handle.
func (p *Plane) NodePrincipals() []PrincipalStatus {
	if p == nil {
		return nil
	}
	p.applyMu.RLock()
	routes := p.routes.Load()
	result := make([]PrincipalStatus, 0, len(routes.nodePrincipals))
	index := make(map[string]int, len(routes.nodePrincipals))
	for key, principal := range routes.nodePrincipals {
		tag, handle := accountKeyParts(key)
		index[key] = len(result)
		result = append(result, PrincipalStatus{InboundTag: tag, Handle: handle, Principal: principal})
	}
	count := func(table *admissionTable, add func(*PrincipalStatus)) {
		for _, admission := range table.active {
			key := xrayconfig.CarrierAccountKey(admission.inboundTag, admission.handle)
			if position, ok := index[key]; ok && result[position].Principal == admission.principal {
				add(&result[position])
			}
		}
	}
	p.carrierMu.Lock()
	count(&p.carriers, func(status *PrincipalStatus) { status.Carriers++ })
	p.carrierMu.Unlock()
	p.serviceMu.Lock()
	count(&p.services, func(status *PrincipalStatus) { status.RealmConns++ })
	p.serviceMu.Unlock()
	p.applyMu.RUnlock()
	slices.SortFunc(result, func(a, b PrincipalStatus) int {
		if c := strings.Compare(a.InboundTag, b.InboundTag); c != 0 {
			return c
		}
		return strings.Compare(a.Handle, b.Handle)
	})
	return result
}
