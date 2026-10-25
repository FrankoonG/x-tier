// Package transit decides how this node reaches a target through an
// intermediate node, and what an intermediate node agrees to forward
// (13 §4-§6). The verify files hold the target rule that port mapping and
// protocol nesting share (13 §5.4): a relay only sends bytes to an inbound
// address it found in its own directory and proved, with its own
// credential and the target's pinned server key, to be that inbound.
package transit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/egresspolicy"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/localview"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Public codes of a refused transit target (13 §5.2). A relay answers a
// mapping request with them; a nesting dial is closed without a reason
// (12 §10.3).
const (
	// CodeTargetUnknown: the target is not an inbound address of another
	// node in the requester's tree, as this node's directory has it.
	CodeTargetUnknown = "transit.target_unknown"
	// CodeTargetUnverified: the target is listed, but this node may not
	// forward to it: the address is one it always refuses, it holds no
	// credential for the target, or its own probe did not prove the
	// address to be the target's inbound.
	CodeTargetUnverified = "transit.target_unverified"
)

var (
	// ErrTargetUnknown reports CodeTargetUnknown.
	ErrTargetUnknown = &TargetError{code: CodeTargetUnknown, reason: "target is not in the directory"}
	// ErrTargetRefused reports an address that is always refused: loopback,
	// link-local, multicast, unspecified and the other special ranges, this
	// node's own addresses, or a port it forwards itself. Its code is
	// CodeTargetUnverified.
	ErrTargetRefused = &TargetError{code: CodeTargetUnverified, reason: "target address is refused"}
	// ErrTargetUnverified reports CodeTargetUnverified for a target this
	// node could not prove: no credential, no pin, or a failed probe.
	ErrTargetUnverified = &TargetError{code: CodeTargetUnverified, reason: "target is not verified"}
	// ErrTargetTier reports a target the requester's own tier does not
	// reach (14 WP5.2: the tier holds on every segment): a grant principal
	// asking for a node its grantee realm may not use directly, such as a
	// sibling branch below this node or an ancestor beyond a last layer.
	// Its code is CodeTargetUnverified: this node may not forward to it.
	ErrTargetTier = &TargetError{code: CodeTargetUnverified, reason: "requester's tier does not reach the target"}
	// ErrPrincipal reports a requester that may not use transit: only
	// realm and grant principals may (12 §10.2).
	ErrPrincipal = errors.New("transit: principal may not use transit")
)

// TargetError is a refused target. It names no address, node or account,
// so it can be logged and returned as is.
type TargetError struct {
	code   string
	reason string
}

func (e *TargetError) Error() string { return "transit: " + e.reason }

// PublicErrorCode is the public code (publicerr).
func (e *TargetError) PublicErrorCode() string { return e.code }

// Network is what a verified target carries.
type Network string

const (
	// NetworkTCP is a stream inbound over TCP (VLESS, VMess, Trojan over
	// TCP-based transports). Protocol nesting and TCP mappings use it.
	NetworkTCP Network = "tcp"
	// NetworkUDP is a QUIC inbound (Hysteria2). Only UDP mappings use it;
	// nesting carries TCP only in the first milestone (13 §6.3).
	NetworkUDP Network = "udp"
)

// Defaults (13 §4.4, §5.4; default and changeable).
const (
	// ProbeTimeout bounds one verification dial and its exchange.
	ProbeTimeout = 3 * time.Second
	// MaxConcurrentProbes bounds verification dials in flight.
	MaxConcurrentProbes = 8
	// VerifiedTTL is how long a proven address stays proven.
	VerifiedTTL = 5 * time.Minute
	// FailedTTL is how long a failed proof is remembered, so requests for
	// an address that is not the target's inbound do not dial it again.
	FailedTTL = time.Minute
	// maxCacheEntries bounds the verification cache.
	maxCacheEntries = 4096
	// localAddressTTL is how long the interface addresses are reused.
	localAddressTTL = 30 * time.Second
)

// Snapshot is the realm state verification reads (13 §3): this node's
// NodeID, the directory view of every tree it belongs to and its keyring.
// It is the input routes compile against (xrayconfig.RouteRealms). The
// Verifier indexes a snapshot once per pointer, so callers hand out a new
// pointer when the directories change and the same one otherwise.
type Snapshot struct {
	Self  identity.NodeID
	Trees []realmdir.View
	Keys  *realmkey.KeyRing
}

// Target names one published inbound address of a target node.
type Target struct {
	Node      identity.NodeID
	InboundID string
	// Address is one address of the inbound's locator list, host:port.
	Address string
}

// Verified is a target this node proved. Dial is the exact address to send
// the bytes to: for a published DNS name, the resolved address that was
// probed, so a later answer cannot move the forward elsewhere.
type Verified struct {
	Tree      realm.TreeID
	Node      identity.NodeID
	InboundID string
	// Address is the published address, in canonical form.
	Address string
	Dial    netip.AddrPort
	Network Network
	// Digest identifies the inbound record that was verified; Still
	// compares it with the current one.
	Digest string
}

// Config configures a Verifier.
type Config struct {
	// Snapshot returns the current realm state; nil while there is none.
	Snapshot func() *Snapshot
	// Probe proves one target inbound (ChannelProber).
	Probe Prober
	// LocalAddresses lists every address of this host, loopback included.
	// Nil uses the interface addresses.
	LocalAddresses func() []netip.Addr
	// Reserved reports an address this node forwards itself, such as the
	// listen address of a mapping lease. Nil reserves nothing.
	Reserved func(netip.AddrPort) bool
	// Lookup resolves a published DNS name. Nil uses the system resolver.
	Lookup egresspolicy.LookupNetIP
	// Now is the clock; nil uses time.Now.
	Now func() time.Time
}

// Verifier applies the target rule of 13 §5.4. It is safe for concurrent
// use.
type Verifier struct {
	snapshot func() *Snapshot
	probe    Prober
	locals   func() []netip.Addr
	reserved func(netip.AddrPort) bool
	lookup   egresspolicy.LookupNetIP
	now      func() time.Time
	slots    chan struct{}

	mu        sync.Mutex
	indexed   *Snapshot
	index     *index
	cache     map[cacheKey]cacheEntry
	inflight  map[cacheKey]*flight
	localAt   time.Time
	localList []netip.Addr
}

type cacheKey struct {
	tree    realm.TreeID
	node    identity.NodeID
	inbound string
	address string
	dial    netip.AddrPort
	digest  string
}

type cacheEntry struct {
	ok      bool
	expires time.Time
}

type flight struct {
	done chan struct{}
	ok   bool
}

// NewVerifier returns a Verifier.
func NewVerifier(config Config) (*Verifier, error) {
	if config.Snapshot == nil || config.Probe == nil {
		return nil, errors.New("transit: a verifier needs a snapshot and a prober")
	}
	v := &Verifier{snapshot: config.Snapshot, probe: config.Probe, locals: config.LocalAddresses,
		reserved: config.Reserved, lookup: config.Lookup, now: config.Now,
		slots: make(chan struct{}, MaxConcurrentProbes), cache: map[cacheKey]cacheEntry{}, inflight: map[cacheKey]*flight{}}
	if v.locals == nil {
		v.locals = interfaceAddresses
	}
	if v.lookup == nil {
		v.lookup = net.DefaultResolver.LookupNetIP
	}
	if v.now == nil {
		v.now = time.Now
	}
	return v, nil
}

// VerifyAddress checks the target of a protocol-nesting dial (13 §6.2): the
// host and port a node principal asked this node to dial. The address must
// be an inbound address another node of the principal's tree published,
// and one of those inbounds must verify.
func (v *Verifier) VerifyAddress(ctx context.Context, principal realm.Principal, host string, port uint16, network Network) (Verified, error) {
	tree, idx, err := v.treeFor(principal)
	if err != nil {
		return Verified{}, err
	}
	address, hostKey, ok := canonicalAddress(net.JoinHostPort(host, strconv.FormatUint(uint64(port), 10)))
	if !ok {
		return Verified{}, ErrTargetUnknown
	}
	candidates := tree.byAddress[address]
	if len(candidates) == 0 {
		return Verified{}, ErrTargetUnknown
	}
	if idx.selfHosts[hostKey] {
		return Verified{}, ErrTargetRefused
	}
	var last error = ErrTargetUnverified
	for _, candidate := range candidates {
		verified, err := v.verify(ctx, idx, tree, principal, candidate, address, network)
		if err == nil {
			return verified, nil
		}
		if errors.Is(err, ErrTargetRefused) || ctx.Err() != nil {
			return Verified{}, err
		}
		last = err
	}
	return Verified{}, last
}

// VerifyLocator checks the target of a mapping request (13 §5.2): the
// named inbound of the named node must be in the principal's tree with the
// named address, and verify.
func (v *Verifier) VerifyLocator(ctx context.Context, principal realm.Principal, target Target, network Network) (Verified, error) {
	tree, idx, err := v.treeFor(principal)
	if err != nil {
		return Verified{}, err
	}
	candidate, ok := tree.byInbound[inboundKey{node: target.Node, inbound: target.InboundID}]
	if !ok {
		return Verified{}, ErrTargetUnknown
	}
	address, hostKey, ok := canonicalAddress(target.Address)
	if !ok || !slices.Contains(candidate.addresses, address) {
		return Verified{}, ErrTargetUnknown
	}
	if idx.selfHosts[hostKey] {
		return Verified{}, ErrTargetRefused
	}
	return v.verify(ctx, idx, tree, principal, candidate, address, network)
}

// Still reports whether a verified target still holds in the current realm
// state, without dialling: the principal's tree still lists the same
// inbound record with the address, this node still holds a tier over the
// target that lets it verify, the principal's own tier still reaches the
// target, and the target is not this node. A mapping lease is revoked once
// it does not (13 §5.5, §5.7).
func (v *Verifier) Still(principal realm.Principal, verified Verified) bool {
	tree, idx, err := v.treeFor(principal)
	if err != nil || tree.id != verified.Tree {
		return false
	}
	candidate, ok := tree.byInbound[inboundKey{node: verified.Node, inbound: verified.InboundID}]
	if !ok || candidate.digest != verified.Digest || !slices.Contains(candidate.addresses, verified.Address) {
		return false
	}
	if !tree.reaches(principal, candidate) {
		return false
	}
	if _, ok := tree.credentialSource(idx.keys, candidate); !ok {
		return false
	}
	_, hostKey, _ := canonicalAddress(verified.Address)
	return !idx.selfHosts[hostKey] && v.refusal(idx, verified.Dial) == nil
}

// treeFor returns the index of the tree a realm or grant principal belongs
// to: the tree in which this node's own realm is the principal's realm.
func (v *Verifier) treeFor(principal realm.Principal) (*treeIndex, *index, error) {
	if (principal.Class != realm.ClassRealm && principal.Class != realm.ClassGrant) || principal.Validate() != nil {
		return nil, nil, ErrPrincipal
	}
	idx := v.current()
	if idx == nil {
		return nil, nil, ErrTargetUnknown
	}
	tree, ok := idx.trees[principal.Tree]
	if !ok || tree.self != principal.Realm {
		return nil, nil, ErrTargetUnknown
	}
	if !tree.current(idx.keys, principal) {
		return nil, nil, ErrPrincipal
	}
	return tree, idx, nil
}

// current reports whether principal is an account this node serves now, as
// the inbound compiler derives it (12 §9.1): this node holds its realm's key
// at the principal's epoch and, for a forward grant, the grantee's key at
// the grantee epoch, and its realm still recognises the grantee. The data
// plane re-classes a replaced account only when it applies the next realm
// generation; until then the account still resolves as realm or grant, and
// neither a mapping nor a nesting dial may be had on it (12 §12.2, no grace
// period), nor may one made on it still hold.
func (tree *treeIndex) current(keys *realmkey.KeyRing, principal realm.Principal) bool {
	if keys == nil {
		return false
	}
	held, ok := keys.Current(principal.Realm)
	if !ok || held.Epoch != principal.Epoch {
		return false
	}
	if principal.Class != realm.ClassGrant {
		return true
	}
	grantee, ok := keys.Current(principal.Grantee)
	return ok && grantee.Epoch == principal.GranteeEpoch &&
		realm.Evaluate(principal.Grantee, principal.Realm, tree.snapshot).Tier == realm.TierDirectForward
}

// actingRealm is the realm a principal's tier over another node is taken
// from (12 §9.1): this node's realm for a realm account, whose holders are
// its members and the ancestors that recognise it, and the grantee for a
// forward grant.
func actingRealm(principal realm.Principal) realm.RealmID {
	if principal.Class == realm.ClassGrant {
		return principal.Grantee
	}
	return principal.Realm
}

// reaches reports whether principal's own tier over the candidate's realm is
// full control or direct forward, evaluated on this node's view of the tree
// (10 §4.2, the one evaluator). A realm principal's tier is this node's, so
// only a grant can fall short: a descendant that may use this node may still
// not use a node beside it (a sibling branch, an ancestor beyond a last
// layer); the target's inbound would refuse it, and this node does not send
// it there (14 WP5.2, 15 transit/tree-relay).
func (tree *treeIndex) reaches(principal realm.Principal, c candidate) bool {
	return usable(tree.tiers.Evaluate(actingRealm(principal), c.realm))
}

// verify proves one candidate inbound at one published address for
// principal. Both segments of the forward must hold a tier before anything
// is dialled (14 WP5.2): this node over the target, so it can prove the
// address with its own credential (13 §5.4 rule 3), and the principal over
// the target, so the bytes it sends are ones the target's inbound may take.
func (v *Verifier) verify(ctx context.Context, idx *index, tree *treeIndex, principal realm.Principal, candidate candidate, address string, network Network) (Verified, error) {
	if candidate.node == idx.self || !usable(candidate.decision) {
		return Verified{}, ErrTargetUnverified
	}
	if !tree.reaches(principal, candidate) {
		return Verified{}, ErrTargetTier
	}
	if !carries(candidate.locator, network) || !pinned(candidate.locator.Security) {
		return Verified{}, ErrTargetUnverified
	}
	dials, err := v.resolve(ctx, address)
	if err != nil {
		return Verified{}, err
	}
	for _, dial := range dials {
		if err := v.refusal(idx, dial); err != nil {
			return Verified{}, err
		}
	}
	source, ok := tree.credentialSource(idx.keys, candidate)
	if !ok {
		return Verified{}, ErrTargetUnverified
	}
	for _, dial := range dials {
		key := cacheKey{tree: tree.id, node: candidate.node, inbound: candidate.locator.InboundID, address: address, dial: dial, digest: candidate.digest}
		if v.proven(ctx, key, func(ctx context.Context) error {
			credential, err := realmkey.DeriveInboundCredential(source, realmkey.InboundTarget{Node: candidate.node,
				InboundID: candidate.locator.InboundID, Protocol: realmkey.Protocol(candidate.locator.Protocol)})
			if err != nil {
				return err
			}
			return v.probe.Probe(ctx, probeOf(candidate, address, dial, credential))
		}) {
			return Verified{Tree: tree.id, Node: candidate.node, InboundID: candidate.locator.InboundID, Address: address,
				Dial: dial, Network: network, Digest: candidate.digest}, nil
		}
		if ctx.Err() != nil {
			return Verified{}, ctx.Err()
		}
	}
	return Verified{}, ErrTargetUnverified
}

// proven returns the cached result for key, or runs probe once for all
// concurrent callers, at most MaxConcurrentProbes at a time, and caches it.
func (v *Verifier) proven(ctx context.Context, key cacheKey, probe func(context.Context) error) bool {
	for {
		v.mu.Lock()
		now := v.now()
		if entry, ok := v.cache[key]; ok && now.Before(entry.expires) {
			v.mu.Unlock()
			return entry.ok
		}
		if running, ok := v.inflight[key]; ok {
			v.mu.Unlock()
			select {
			case <-running.done:
				if running.ok {
					return true
				}
				// A failed flight may have been cut short by its caller's
				// context; look at the cache again rather than at it.
				v.mu.Lock()
				entry, cached := v.cache[key]
				v.mu.Unlock()
				if cached || ctx.Err() != nil {
					return cached && entry.ok
				}
				continue
			case <-ctx.Done():
				return false
			}
		}
		current := &flight{done: make(chan struct{})}
		v.inflight[key] = current
		v.mu.Unlock()

		ok, conclusive := v.runProbe(ctx, probe)
		v.mu.Lock()
		delete(v.inflight, key)
		if conclusive {
			ttl := FailedTTL
			if ok {
				ttl = VerifiedTTL
			}
			v.store(key, cacheEntry{ok: ok, expires: v.now().Add(ttl)})
		}
		current.ok = ok
		close(current.done)
		v.mu.Unlock()
		return ok
	}
}

// runProbe waits for a probe slot and probes. A probe the caller abandoned
// is inconclusive and not cached.
func (v *Verifier) runProbe(ctx context.Context, probe func(context.Context) error) (ok, conclusive bool) {
	select {
	case v.slots <- struct{}{}:
	case <-ctx.Done():
		return false, false
	}
	defer func() { <-v.slots }()
	probeCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	err := probe(probeCtx)
	if err != nil && ctx.Err() != nil {
		return false, false
	}
	return err == nil, true
}

// store caches an entry, dropping expired ones and, when still full, any
// one entry.
func (v *Verifier) store(key cacheKey, entry cacheEntry) {
	if len(v.cache) >= maxCacheEntries {
		now := v.now()
		for known, cached := range v.cache {
			if !now.Before(cached.expires) {
				delete(v.cache, known)
			}
		}
		for known := range v.cache {
			if len(v.cache) < maxCacheEntries {
				break
			}
			delete(v.cache, known)
		}
	}
	v.cache[key] = entry
}

// resolve returns the addresses to probe for a canonical published
// address: the address itself, or every answer for a DNS name, sorted.
func (v *Verifier) resolve(ctx context.Context, address string) ([]netip.AddrPort, error) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, ErrTargetUnknown
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, ErrTargetUnknown
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.AddrPort{netip.AddrPortFrom(ip.Unmap(), uint16(port))}, nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, ProbeTimeout)
	defer cancel()
	answers, err := v.lookup(lookupCtx, "ip", host)
	if err != nil || len(answers) == 0 || len(answers) > egresspolicy.MaxResolverAnswers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrTargetUnverified
	}
	out := make([]netip.AddrPort, 0, len(answers))
	for _, answer := range answers {
		dial := netip.AddrPortFrom(answer.Unmap(), uint16(port))
		if !slices.Contains(out, dial) {
			out = append(out, dial)
		}
	}
	if len(out) > egresspolicy.MaxCandidates {
		return nil, ErrTargetUnverified
	}
	slices.SortFunc(out, func(a, b netip.AddrPort) int { return a.Compare(b) })
	return out, nil
}

// refusal applies the addresses that are always refused (13 §5.4 rule 2):
// the special ranges egress never reaches (loopback, link-local, multicast,
// unspecified, cloud metadata and the like), this host's own addresses on
// any port, the addresses this node publishes, and what it forwards itself.
// Private addresses are not refused here: a verified exact address in the
// relay's network is what transit is for.
func (v *Verifier) refusal(idx *index, dial netip.AddrPort) error {
	ip := dial.Addr().Unmap()
	if !dial.IsValid() || !targetPolicy.Allows(ip, dial.Port()) || idx.selfIPs[ip] {
		return ErrTargetRefused
	}
	if slices.Contains(v.localAddresses(), ip) {
		return ErrTargetRefused
	}
	if v.reserved != nil && v.reserved(netip.AddrPortFrom(ip, dial.Port())) {
		return ErrTargetRefused
	}
	return nil
}

// targetPolicy admits every unicast address, private ones included, and
// leaves egresspolicy's non-overridable special ranges refused.
var targetPolicy = func() egresspolicy.Policy {
	policy, err := egresspolicy.NewPolicy(
		[]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
		[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7")},
		nil, []egresspolicy.PortRange{{From: 1, To: 65535}})
	if err != nil {
		panic("transit: target policy: " + err.Error())
	}
	return policy
}()

func (v *Verifier) localAddresses() []netip.Addr {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.now()
	if v.localList == nil || now.Sub(v.localAt) >= localAddressTTL || now.Before(v.localAt) {
		list := v.locals()
		v.localList = make([]netip.Addr, 0, len(list))
		for _, address := range list {
			v.localList = append(v.localList, address.Unmap())
		}
		v.localAt = now
	}
	return v.localList
}

// interfaceAddresses lists every address of every interface.
func interfaceAddresses() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if prefix, err := netip.ParsePrefix(addr.String()); err == nil {
			out = append(out, prefix.Addr().Unmap())
		}
	}
	return out
}

// usable reports a tier from which this node holds a credential for the
// target (12 §9.1): full control or direct forward (13 §5.4 rule 3).
func usable(decision realm.Decision) bool {
	return decision.Tier == realm.TierFullControl || decision.Tier == realm.TierDirectForward
}

// carries reports whether an inbound carries network: TCP-based transports
// for TCP, QUIC for UDP.
func carries(locator realmdir.InboundLocator, network Network) bool {
	quic := locator.Transport.Type == "quic"
	switch network {
	case NetworkTCP:
		return locator.Network.Stream && !quic
	case NetworkUDP:
		return quic
	}
	return false
}

// pinned reports a server this node can pin: a TLS leaf certificate hash
// or a REALITY public key, signed into the target's own record. Without a
// pin a successful dial proves nothing about who answered.
func pinned(security realmdir.LocatorSecurity) bool {
	switch security.Kind {
	case "tls":
		return len(security.TLSCertSHA256) == 64
	case "reality":
		return security.RealityPublicKey != "" && security.RealityServerName != ""
	}
	return false
}

// probeOf describes the dial that proves candidate at dial: the inbound as
// published, narrowed to the exact address being dialled. When that
// address was resolved from a DNS name, a TLS client keeps sending the name.
func probeOf(candidate candidate, address string, dial netip.AddrPort, credential realmkey.InboundCredential) Probe {
	locator := candidate.locator
	locator.Locators = []realmdir.Locator{{Address: dial.String()}}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if _, err := netip.ParseAddr(host); err != nil && locator.Security.Kind == "tls" && locator.Security.TLSServerName == "" {
			locator.Security.TLSServerName = host
		}
	}
	return Probe{Node: candidate.node, Locator: locator, Address: dial.String(), Credential: credential}
}

// canonicalAddress normalises host:port: an IP literal in its canonical
// form, a DNS name in lower case without a trailing dot. hostKey is the
// canonical host alone.
func canonicalAddress(address string) (canonical, hostKey string, ok bool) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil || host == "" {
		return "", "", false
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return "", "", false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", "", false
		}
		ip = ip.Unmap()
		return netip.AddrPortFrom(ip, uint16(port)).String(), ip.String(), true
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" || strings.ContainsAny(host, " /\\@\x00") {
		return "", "", false
	}
	return net.JoinHostPort(host, strconv.FormatUint(port, 10)), host, true
}

// The index of one snapshot.

type index struct {
	self      identity.NodeID
	keys      *realmkey.KeyRing
	trees     map[realm.TreeID]*treeIndex
	selfHosts map[string]bool
	selfIPs   map[netip.Addr]bool
}

type treeIndex struct {
	id       realm.TreeID
	self     realm.RealmID
	snapshot realm.TreeSnapshot
	// tiers evaluates the snapshot; it fails closed when the snapshot is
	// malformed.
	tiers     *realm.Evaluator
	epochs    map[realm.RealmID]realm.Epoch
	byAddress map[string][]candidate
	byInbound map[inboundKey]candidate
}

type inboundKey struct {
	node    identity.NodeID
	inbound string
}

type candidate struct {
	node      identity.NodeID
	realm     realm.RealmID
	decision  realm.Decision
	locator   realmdir.InboundLocator
	addresses []string
	digest    string
}

// current returns the index of the current snapshot, building it when the
// snapshot pointer changed.
func (v *Verifier) current() *index {
	snapshot := v.snapshot()
	v.mu.Lock()
	defer v.mu.Unlock()
	if snapshot == nil {
		v.indexed, v.index = nil, nil
		return nil
	}
	if snapshot != v.indexed || v.index == nil {
		v.indexed, v.index = snapshot, buildIndex(snapshot)
	}
	return v.index
}

func buildIndex(snapshot *Snapshot) *index {
	idx := &index{self: snapshot.Self, keys: snapshot.Keys, trees: map[realm.TreeID]*treeIndex{},
		selfHosts: map[string]bool{}, selfIPs: map[netip.Addr]bool{}}
	for _, view := range snapshot.Trees {
		// Every node of the tree, with this node's tier over it; nodes
		// this node may not see are left out by localview.
		nodes, err := localview.Build(snapshot.Self, view)
		if err != nil {
			continue
		}
		tiers, _ := realm.NewEvaluator(view.Tree)
		tree := &treeIndex{id: view.Tree.Tree, self: view.Self, snapshot: view.Tree, tiers: tiers, epochs: map[realm.RealmID]realm.Epoch{},
			byAddress: map[string][]candidate{}, byInbound: map[inboundKey]candidate{}}
		for _, r := range view.Tree.Realms {
			tree.epochs[r.ID] = r.Epoch
		}
		for _, node := range nodes.Nodes {
			for _, locator := range node.Inbounds {
				if node.ID == snapshot.Self {
					for _, l := range locator.Locators {
						if _, host, ok := canonicalAddress(l.Address); ok {
							idx.selfHosts[host] = true
							if ip, err := netip.ParseAddr(host); err == nil {
								idx.selfIPs[ip] = true
							}
						}
					}
					continue
				}
				if node.Behind || locator.NodeID != node.ID || locator.InboundID == "" {
					continue
				}
				c := candidate{node: node.ID, realm: node.Realm, decision: node.Decision, locator: locator, digest: locatorDigest(locator)}
				for _, l := range locator.Locators {
					if address, _, ok := canonicalAddress(l.Address); ok && !slices.Contains(c.addresses, address) {
						c.addresses = append(c.addresses, address)
					}
				}
				tree.byInbound[inboundKey{node: node.ID, inbound: locator.InboundID}] = c
				for _, address := range c.addresses {
					tree.byAddress[address] = append(tree.byAddress[address], c)
				}
			}
		}
		for address, list := range tree.byAddress {
			slices.SortFunc(list, func(a, b candidate) int {
				if c := strings.Compare(string(a.node), string(b.node)); c != 0 {
					return c
				}
				return strings.Compare(a.locator.InboundID, b.locator.InboundID)
			})
			tree.byAddress[address] = list
		}
		idx.trees[tree.id] = tree
	}
	return idx
}

// locatorDigest identifies an inbound record: any change to its protocol,
// transport, addresses or pins is a new record (13 §5.4: the result is kept
// per record version).
func locatorDigest(locator realmdir.InboundLocator) string {
	encoded, err := json.Marshal(locator)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("xtier/transit-target/v1\x00"), encoded...))
	return hex.EncodeToString(sum[:])
}
