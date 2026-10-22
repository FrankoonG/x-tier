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
// Tests replace it to apply a table without realm keys.
var compiledNodePrincipals = func(compiled *xrayconfig.Compiled) map[string]realm.Principal {
	if compiled == nil {
		return nil
	}
	return compiled.NodePrincipals
}

// compiledNodeFingerprints returns the key fingerprint of every account in
// the principal table (xrayconfig.Compiled.NodeAccountFingerprints). Tests
// replace it together with compiledNodePrincipals.
var compiledNodeFingerprints = func(compiled *xrayconfig.Compiled) map[string]string {
	if compiled == nil {
		return nil
	}
	return compiled.NodeAccountFingerprints
}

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
	// maxActiveStaleRealmConns bounds stale principals together. A kicked
	// node still derives every stale handle of the epochs it held (up to
	// realmkey.CatchupEpochs of them), so per-principal limits alone would
	// let it fill the whole realm-channel pool from a few addresses and
	// lock current members out of sync and control. Catch-up needs one
	// short connection per lagging node.
	maxActiveStaleRealmConns = maxActiveRealmConns / 8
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
// handle. Keys are xrayconfig.CarrierAccountKey(tag, handle), which has no
// unscoped form; a key without a separator yields an empty handle.
func accountKeyParts(key string) (tag, handle string) {
	tag, handle, _ = strings.Cut(key, "\x00")
	return tag, handle
}

// validatePrincipalTable refuses a table the data plane must not act on:
// a key that is not the account key of a node route, a principal that fails
// Validate, or a node principal whose handle is not its own Handle(), which
// would let one account act as another account's principal. A key
// fingerprint must belong to an account of the table.
func validatePrincipalTable(principals map[string]realm.Principal, fingerprints map[string]string, kinds map[string]xrayconfig.RouteKind) error {
	for key := range fingerprints {
		if _, ok := principals[key]; !ok {
			return publicerr.Errorf("dataplane.principal_table_invalid", "a key fingerprint is bound to an unknown account")
		}
	}
	for key, principal := range principals {
		tag, handle := accountKeyParts(key)
		if handle == "" || xrayconfig.CarrierAccountKey(tag, handle) != key || kinds[tag] != xrayconfig.RouteNode {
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
// forward. It carries handles, realm IDs and public key fingerprints only,
// which are not secret.
func principalTableSummary(principals map[string]realm.Principal, fingerprints map[string]string) ([sha256.Size]byte, int) {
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
			strconv.FormatUint(uint64(principal.GranteeEpoch), 10), string(principal.Tier), fingerprints[key],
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
	principal, _, ok := r.nodeAccount(tag, handle)
	return principal, ok
}

// nodeAccount is nodePrincipal with the public fingerprint of the realm key
// the account was derived from. Admissions record both: a handle names
// realm and epoch only, so the fingerprint is what changes when the key of
// an epoch is replaced (11 §10.5 rule 6).
func (r *routeTable) nodeAccount(tag, handle string) (realm.Principal, string, bool) {
	if r == nil || handle == "" || !isNodeRoute(r, tag) {
		return realm.Principal{}, "", false
	}
	key := xrayconfig.CarrierAccountKey(tag, handle)
	principal, ok := r.nodePrincipals[key]
	return principal, r.nodeFingerprints[key], ok
}

// principalAllows reports whether the account still resolves to exactly
// principal, derived from the key with fingerprint, and that principal may
// use service. An admission or claim whose principal changed in any field,
// including its epoch or class, or whose epoch key was replaced, is no
// longer authorised.
func (r *routeTable) principalAllows(tag, handle string, principal realm.Principal, fingerprint, service string) bool {
	current, currentFingerprint, ok := r.nodeAccount(tag, handle)
	return ok && current == principal && currentFingerprint == fingerprint && serviceAllowed(service, current.Class)
}

// carrierClaimAllowed is the egress check for a flow admitted under claim.
func (r *routeTable) carrierClaimAllowed(claim rendradapter.OriginClaim) bool {
	return claim.Validate() == nil &&
		r.principalAllows(claim.InboundTag, claim.PrincipalHandle, claim.Principal, claim.KeyFingerprint, xraybridge.ServiceCarrier)
}

// principalRevocationRequired reports whether publishing next takes
// authority from any account of previous: removed, resolving to a different
// principal (a new class such as stale, or other epochs), or derived from a
// replaced key.
func principalRevocationRequired(previous, next *routeTable) bool {
	if previous == nil || len(previous.nodePrincipals) == 0 {
		return false
	}
	if next == nil {
		return true
	}
	for key, principal := range previous.nodePrincipals {
		if current, ok := next.nodePrincipals[key]; !ok || current != principal || next.nodeFingerprints[key] != previous.nodeFingerprints[key] {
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
			if position, ok := index[key]; ok && result[position].Principal == admission.principal && routes.nodeFingerprints[key] == admission.fingerprint {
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
