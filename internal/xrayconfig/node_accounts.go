package xrayconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
	"github.com/FrankoonG/x-tier/internal/xraynative"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/core"
)

// ErrNodeRealms reports a realm input the compiler cannot derive accounts
// from. It never carries key material.
var ErrNodeRealms = errors.New("xrayconfig: invalid realm input")

// NodeRealms is the realm input of a compile: what the node accounts of every
// node and both inbound are derived from (12 §9.1). Only the daemon builds
// it, from the realm store, and it never leaves the process.
type NodeRealms struct {
	// Node is this node's NodeID, the target T of every derivation.
	Node identity.NodeID
	// Keys is the live keyring of the realm store (realmstate.Store.KeyRing).
	// The compiler only reads it.
	Keys *realmkey.KeyRing
	// Realms names this node's realm in each tree it is a current member of,
	// one per tree. A realm this node left, was kicked from or is still
	// leaving must not be listed; its keys are forgotten anyway.
	Realms []realm.RealmID
	// Removed names the realms a rotation removed this node from while it
	// still holds their keys (the fork window, 11 §10.5). Their realm
	// accounts are compiled stale only, so they reach catchup and nothing
	// else: a member that missed the rotation takes the chain from two
	// former members, and the removed node is one of them (11 §10.5 "离线
	// 回来的成员"); a member behind a NAT that reaches only this node and one
	// other would otherwise stay behind. A realm also listed in Realms, or
	// of a tree a listed realm is in, is not served here.
	Removed []realm.RealmID
	// Trees holds the snapshot of each listed realm's tree, keyed by
	// TreeSnapshot.Tree == realm.TreeOf(realm), as the directory views
	// carry them (realmdir.View.Tree). realm.Evaluate over it decides which
	// descendants a realm recognises, and so which grant accounts it serves
	// (12 §9.1). A realm whose tree has no snapshot, or more than one, or an
	// invalid one, serves no grant account: it fails closed to its realm
	// accounts.
	Trees []realm.TreeSnapshot
}

// WithTreesFrom returns r with Trees taken from the directory views of
// routes when r carries none. Both inputs come from the realm service at
// the same realm generation, so the trees the routes plan over are the
// trees the inbounds grant on. r itself is never modified.
func (r *NodeRealms) WithTreesFrom(routes *RouteRealms) *NodeRealms {
	if r == nil || r.Trees != nil || routes == nil || len(routes.Trees) == 0 {
		return r
	}
	next := *r
	next.Trees = make([]realm.TreeSnapshot, 0, len(routes.Trees))
	for _, view := range routes.Trees {
		next.Trees = append(next.Trees, view.Tree)
	}
	return &next
}

// NodeInbound describes the node side of one enabled node or both inbound,
// without any credential: what the credentials view and the inbound detail
// show (16 §3.6). Accounts lists the node account handles compiled on it.
type NodeInbound struct {
	InboundID string
	Purpose   string
	Protocol  string
	// AccountsInPlace is false when a realm rotation must restart the
	// listener, because its protocol has no editable account list.
	AccountsInPlace bool
	// WaitingForRealm is true when the inbound has no account at all yet:
	// this node is in no realm and, for both, has no eligible user. No
	// listener is opened.
	WaitingForRealm bool
	Accounts        []string
}

// nodeAccount is one derived node account of one inbound. The credential
// stays inside its redacting carrier until the listener is built.
type nodeAccount struct {
	handle     string
	principal  realm.Principal
	credential realmkey.InboundCredential
	// fingerprint is the public fingerprint of the realm key the account
	// was derived from (11 §3.4).
	fingerprint string
}

// nodeProtocol maps the configured protocol of a node inbound to the
// canonical name that enters derivation (11 §8.1). Configuration spells
// Hysteria 2 "hysteria".
func nodeProtocol(protocol string) (realmkey.Protocol, bool) {
	switch protocol {
	case "vless":
		return realmkey.ProtocolVLESS, true
	case "vmess":
		return realmkey.ProtocolVMess, true
	case "trojan":
		return realmkey.ProtocolTrojan, true
	case "hysteria":
		return realmkey.ProtocolHysteria2, true
	}
	return "", false
}

// deriveNodeAccounts derives every node account of one inbound (12 §9.1). Per
// tree, for this node's realm X:
//
//   - the realm account of X at its current epoch, and the realm accounts of
//     the superseded epochs still in the catch-up window, re-classed stale
//     (11 §10.6);
//   - for every descendant Z that X recognises (realm.Evaluate(X, Z) is
//     full_control and Z is not X) and whose key this node holds, the grant
//     account cred_grant over G(X→Z) at both current epochs, and the grant
//     accounts of earlier epoch pairs still in the window, re-classed stale
//     (12 §9.1, §12.1; see grantEpochPairs).
//
// For every realm in Removed, outside the trees above: the realm accounts of
// every epoch still held, all stale (catchup only).
//
// A stale account keeps the handle it had while current; only its principal
// changes, so there is no grace period: the moment a rotation is compiled
// the old handle can reach catchup only. A descendant behind a last layer is
// not recognised and gets no account at all, so Xray itself refuses it
// (owner decision 5, 11 §12). Siblings and ancestors get none either.
func deriveNodeAccounts(realms *NodeRealms, inboundID string, protocol realmkey.Protocol, now time.Time) ([]nodeAccount, error) {
	if realms == nil || len(realms.Realms)+len(realms.Removed) == 0 {
		return nil, nil
	}
	if realms.Keys == nil {
		return nil, fmt.Errorf("%w: no keyring", ErrNodeRealms)
	}
	ids := slices.Clone(realms.Realms)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	target := realmkey.InboundTarget{Node: realms.Node, InboundID: inboundID, Protocol: protocol}
	var accounts []nodeAccount
	add := func(credential realmkey.InboundCredential, stale bool, fingerprint string) error {
		principal := credential.Principal()
		handle, err := principal.Handle()
		if err != nil {
			return err
		}
		if stale {
			principal.Class, principal.Tier = realm.ClassStale, ""
		}
		if err := principal.Validate(); err != nil {
			return err
		}
		if !xrayrt.NodeAccountHandle(handle) {
			return fmt.Errorf("%w: handle form", ErrNodeRealms)
		}
		accounts = append(accounts, nodeAccount{handle: handle, principal: principal, credential: credential, fingerprint: fingerprint})
		return nil
	}
	for _, id := range ids {
		if !id.Valid() {
			return nil, fmt.Errorf("%w: realm ID", ErrNodeRealms)
		}
		epochs := realms.Keys.Epochs(id)
		roots := make([]realmkey.Root, len(epochs))
		prints := make([]string, len(epochs))
		for index, held := range epochs {
			if !retainedEpoch(epochs, index, now) {
				continue
			}
			root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
			if err != nil {
				return nil, fmt.Errorf("%w: realm root", ErrNodeRealms)
			}
			fingerprint, err := root.Fingerprint()
			if err != nil {
				return nil, fmt.Errorf("%w: realm key fingerprint", ErrNodeRealms)
			}
			roots[index], prints[index] = root, fingerprint.String()
			credential, err := realmkey.DeriveInboundCredential(root, target)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrNodeRealms, err)
			}
			if err := add(credential, index > 0, prints[index]); err != nil {
				return nil, err
			}
		}
		for _, grantee := range recognisedDescendants(realms, id, ids) {
			granteeEpochs := realms.Keys.Epochs(grantee)
			for _, pair := range grantEpochPairs(epochs, granteeEpochs, now) {
				grant, err := roots[pair.own].ForwardGrant(grantee, granteeEpochs[pair.grantee].Epoch)
				if err != nil {
					return nil, fmt.Errorf("%w: forward grant", ErrNodeRealms)
				}
				credential, err := realmkey.DeriveInboundCredential(grant, target)
				if err != nil {
					return nil, fmt.Errorf("%w: %w", ErrNodeRealms, err)
				}
				// A grant is a function of the granting realm's key, so its
				// accounts end with that key (11 §10.5 rule 6).
				if err := add(credential, pair.own > 0 || pair.grantee > 0, prints[pair.own]); err != nil {
					return nil, err
				}
			}
		}
	}
	trees := map[realm.TreeID]bool{}
	for _, id := range ids {
		trees[realm.TreeOf(id)] = true
	}
	removed := slices.Clone(realms.Removed)
	slices.Sort(removed)
	for _, id := range slices.Compact(removed) {
		if !id.Valid() {
			return nil, fmt.Errorf("%w: realm ID", ErrNodeRealms)
		}
		if trees[realm.TreeOf(id)] {
			continue
		}
		// Every epoch held, the last one included, is stale: this node is no
		// member of any of them now. No grant account: a removed member
		// grants nothing.
		epochs := realms.Keys.Epochs(id)
		for index, held := range epochs {
			if !retainedEpoch(epochs, index, now) {
				continue
			}
			root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
			if err != nil {
				return nil, fmt.Errorf("%w: realm root", ErrNodeRealms)
			}
			fingerprint, err := root.Fingerprint()
			if err != nil {
				return nil, fmt.Errorf("%w: realm key fingerprint", ErrNodeRealms)
			}
			credential, err := realmkey.DeriveInboundCredential(root, target)
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrNodeRealms, err)
			}
			if err := add(credential, true, fingerprint.String()); err != nil {
				return nil, err
			}
		}
	}
	return accounts, nil
}

// recognisedDescendants returns, sorted, the realms of own's tree snapshot
// that own recognises (realm.Evaluate is full_control, not same-realm),
// other than this node's own realms and other than any realm another tree's
// snapshot lists too. It is the single tier rule (10 §4.2); nothing here
// re-implements it. A missing, duplicated or invalid snapshot yields none.
//
// Each tree has its own accounts and nothing bridges two trees (10 §3.6).
// The keyring is one per node and keyed by realm, not by tree, so a realm
// that two of this node's trees both claim would be served in both: its
// members would hold forward grants into a tree that never adopted them.
// A realm has one parent, so honest views only disagree for the moment a
// release and a new adoption take to reach this node; until they agree the
// realm gets no grant account in either tree.
func recognisedDescendants(realms *NodeRealms, own realm.RealmID, mine []realm.RealmID) []realm.RealmID {
	var snapshot *realm.TreeSnapshot
	elsewhere := map[realm.RealmID]bool{}
	for index := range realms.Trees {
		if realms.Trees[index].Tree != realm.TreeOf(own) {
			for _, entry := range realms.Trees[index].Realms {
				elsewhere[entry.ID] = true
			}
			continue
		}
		if snapshot != nil {
			return nil
		}
		snapshot = &realms.Trees[index]
	}
	if snapshot == nil {
		return nil
	}
	evaluator, err := realm.NewEvaluator(*snapshot)
	if err != nil {
		return nil
	}
	var out []realm.RealmID
	for _, entry := range snapshot.Realms {
		// A node is in one realm per tree (10 §3.3): a snapshot listing
		// another realm of this node as a descendant does not get that realm
		// served, and a realm another tree claims is not served either.
		if slices.Contains(mine, entry.ID) || elsewhere[entry.ID] {
			continue
		}
		decision := evaluator.Evaluate(own, entry.ID)
		if decision.Tier == realm.TierFullControl && !decision.SameRealm {
			out = append(out, entry.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// epochPair indexes one granting-realm epoch and one grantee epoch into
// their KeyRing.Epochs lists (0 = current).
type epochPair struct{ own, grantee int }

// grantEpochPairs lists the epoch pairs whose grant account this node
// serves: the current pair, and every earlier pair that was current here at
// some moment (the two epochs' tenures in this keyring overlap) and whose
// superseded epochs are both still in the catch-up window. Those are exactly
// the grant accounts this node compiled before, each demoted to stale when
// either realm rotated (12 §12.1): a lagging grantee member holds the grant
// of one such pair and reaches the grantee's chain through it (12 §9.1,
// 11 §10.6). The overlap of two tenures is a staircase, so there are at
// most len(own)+len(grantee)-1 pairs. Nothing is served when this node
// holds no key of the grantee.
//
// A tenure runs from the moment the previous epoch was superseded to the
// moment its own epoch was; the oldest epoch held has no known start and the
// current one no end.
func grantEpochPairs(own, grantee []realmkey.EpochKey, now time.Time) []epochPair {
	var pairs []epochPair
	for i := range own {
		if !retainedEpoch(own, i, now) {
			continue
		}
		for j := range grantee {
			if !retainedEpoch(grantee, j, now) {
				continue
			}
			if tenuresOverlap(own, i, grantee, j) {
				pairs = append(pairs, epochPair{own: i, grantee: j})
			}
		}
	}
	return pairs
}

// tenuresOverlap reports whether epoch a[i] and epoch b[j] were current
// together. Equal instants do not overlap: two realms that rotated at the
// same moment never had the old epoch of one beside the new epoch of the
// other.
func tenuresOverlap(a []realmkey.EpochKey, i int, b []realmkey.EpochKey, j int) bool {
	startA, endA := tenure(a, i)
	startB, endB := tenure(b, j)
	return before(startA, endB) && before(startB, endA)
}

// tenure returns the start and end of epochs[index]; a zero time is
// unbounded (no start known, or still current).
func tenure(epochs []realmkey.EpochKey, index int) (start, end time.Time) {
	if index > 0 {
		end = epochs[index].SupersededAt
	}
	if index+1 < len(epochs) {
		start = epochs[index+1].SupersededAt
	}
	return start, end
}

// before reports start < end where a zero start is minus infinity and a zero
// end plus infinity.
func before(start, end time.Time) bool {
	return start.IsZero() || end.IsZero() || start.Before(end)
}

// retainedEpoch reports whether the key at index of a KeyRing.Epochs list
// still yields accounts: the current one always, a superseded one while it
// is in the catch-up window.
func retainedEpoch(epochs []realmkey.EpochKey, index int, now time.Time) bool {
	return index == 0 || withinCatchupWindow(index-1, epochs[index].SupersededAt, now)
}

// withinCatchupWindow mirrors realmkey.KeyRing.Prune for the superseded epoch
// at position (0 = the newest superseded one): the compiler drops stale
// accounts on time even if the ring has not been pruned yet.
func withinCatchupWindow(position int, supersededAt, now time.Time) bool {
	return position < realmkey.CatchupEpochs && !supersededAt.IsZero() && now.Sub(supersededAt) <= realmkey.CatchupWindow
}

// compileNodeInbound builds one node or both inbound: the user accounts of a
// both inbound, then every node account derived for it, all checked against
// each other with Xray's own account matching (xraycredential.CollisionSet)
// so a collision fails the compile and names both owners instead of Xray
// silently serving one of them (12 §11). It returns a nil config when the
// inbound has no account at all; then no listener is opened.
//
// fingerprints maps each node account handle to the public fingerprint of
// the realm key it was derived from. A handle names realm and epoch only, so
// when concurrent-rotation resolution replaces the key of the current epoch
// (11 §10.5 rule 6) the handle and principal stay the same while the
// credential changes; the fingerprint is what tells the data plane to end
// everything admitted under the losing key.
//
// Node credentials go from their redacting carrier straight into the Xray
// config, which stays in memory. Nothing derived reaches config.json, the
// Compiled metadata, errors or logs: only handles and principals do.
func compileNodeInbound(cfg configstore.Config, in configstore.InboundConfig, tag string, certificates CertificateSource, realms *NodeRealms, now time.Time) (built *core.InboundHandlerConfig, principals map[string]realm.Principal, fingerprints map[string]string, userPrincipals map[string]string, status NodeInbound, err error) {
	inboundID := configstore.EffectiveInboundID(in)
	protocol := configstore.EffectiveInboundProtocol(in)
	status = NodeInbound{InboundID: inboundID, Purpose: in.Purpose, Protocol: protocol}
	fail := func(err error) (*core.InboundHandlerConfig, map[string]realm.Principal, map[string]string, map[string]string, NodeInbound, error) {
		return nil, nil, nil, nil, NodeInbound{}, fmt.Errorf("xrayconfig: inbound %s: %w", inboundID, err)
	}
	canonical, ok := nodeProtocol(protocol)
	if !ok || !xraycarrierprofile.NodeProtocol(protocol) {
		return fail(xraycarrierprofile.ErrNodeProtocol)
	}
	native := configstore.NativeInbound{}
	if in.Native != nil {
		native = *in.Native
	}
	settings := map[string]json.RawMessage{}
	if len(native.Settings) > 0 && json.Unmarshal(native.Settings, &settings) != nil {
		return fail(errors.New("invalid settings"))
	}
	collisions, err := xraycredential.NewCollisionSet(protocol)
	if err != nil {
		return fail(err)
	}

	var users []managedAccount
	if in.Purpose == "both" {
		if users, err = managedAccounts(cfg, in, protocol, now); err != nil {
			return fail(err)
		}
	}
	userPrincipals = make(map[string]string, len(users))
	userEntries := make([]json.RawMessage, 0, len(users))
	for _, user := range users {
		if err := collisions.Add(user.principal, user.secret); err != nil {
			return fail(err)
		}
		userPrincipals[user.principal] = user.userID
		userEntries = append(userEntries, user.entry)
	}
	defer func() {
		for _, entry := range userEntries {
			clear(entry)
		}
	}()

	accounts, err := deriveNodeAccounts(realms, inboundID, canonical, now)
	if err != nil {
		return fail(err)
	}
	if len(accounts) == 0 && len(users) == 0 {
		status.WaitingForRealm = true
		return nil, nil, nil, userPrincipals, status, nil
	}
	principals = make(map[string]realm.Principal, len(accounts))
	fingerprints = make(map[string]string, len(accounts))
	entries := make([]json.RawMessage, 0, len(accounts))
	defer func() {
		for _, entry := range entries {
			clear(entry)
		}
	}()
	kind := xraycarrierprofile.CredentialKind(protocol)
	for _, account := range accounts {
		if _, duplicate := principals[account.handle]; duplicate {
			return fail(fmt.Errorf("%w: duplicate handle", ErrNodeRealms))
		}
		var entry json.RawMessage
		err := account.credential.WithAccount(func(secret string) error {
			if err := collisions.Add(account.handle, secret); err != nil {
				return err
			}
			var encodeErr error
			entry, encodeErr = xraycarrierprofile.NodeAccountSettings(protocol, xraycarrierprofile.Account{Handle: account.handle, Kind: kind, Secret: secret})
			return encodeErr
		})
		if err != nil {
			return fail(err)
		}
		entries = append(entries, entry)
		principals[account.handle] = account.principal
		fingerprints[account.handle] = account.fingerprint
		status.Accounts = append(status.Accounts, account.handle)
	}
	slices.Sort(status.Accounts)

	if len(userEntries) > 0 {
		field := "clients"
		if protocol == "hysteria" {
			field = "users"
		}
		list, err := json.Marshal(userEntries)
		if err != nil {
			return fail(errors.New("managed-user account encoding failed"))
		}
		defer clear(list)
		settings[field] = list
	}
	base, err := json.Marshal(settings)
	if err != nil {
		return fail(errors.New("settings encoding failed"))
	}
	defer clear(base)
	config := xraynative.Config{
		Protocol: protocol, Listen: in.Listen, Tag: tag,
		Settings: base, StreamSettings: native.StreamSettings, Sniffing: native.Sniffing,
		Node:          true,
		NodePlaintext: configstore.ValidateIsolatedPlaintextEndpoint(in.Listen) == nil,
		NodeAccounts:  entries,
	}
	if in.CertificateID != "" {
		if certificates == nil {
			return fail(errors.New("certificate source is unavailable"))
		}
		config.TLSCertificate, config.TLSPrivateKey, err = certificates.LoadCertificate(in.CertificateID)
		if err != nil {
			return fail(errors.New("inbound certificate is unavailable"))
		}
		defer clear(config.TLSPrivateKey)
	}
	built, err = xraynative.Build(config)
	if err != nil {
		return fail(fmt.Errorf("configuration is invalid: %w", err))
	}
	status.AccountsInPlace = xrayrt.AccountsInPlace(built)
	return built, principals, fingerprints, userPrincipals, status, nil
}
