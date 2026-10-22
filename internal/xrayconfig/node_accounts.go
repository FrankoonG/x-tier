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

// deriveNodeAccounts derives every node account of one inbound (12 §9.1): per
// tree, the realm account of this node's realm at its current epoch, and the
// realm accounts of the superseded epochs still in the catch-up window,
// re-classed stale (11 §10.6). A stale account keeps the handle it had while
// current; only its principal changes, so there is no grace period: the
// moment a rotation is compiled the old handle can reach catchup only.
//
// Grant accounts for recognised descendants (one per descendant, from
// realmkey.Root.ForwardGrant) join here in M3 (14 WP3.2); a single-level
// realm has none.
func deriveNodeAccounts(realms *NodeRealms, inboundID string, protocol realmkey.Protocol, now time.Time) ([]nodeAccount, error) {
	if realms == nil || len(realms.Realms) == 0 {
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
	for _, id := range ids {
		if !id.Valid() {
			return nil, fmt.Errorf("%w: realm ID", ErrNodeRealms)
		}
		for index, held := range realms.Keys.Epochs(id) {
			if index > 0 && !withinCatchupWindow(index-1, held.SupersededAt, now) {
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
			principal := credential.Principal()
			handle, err := principal.Handle()
			if err != nil {
				return nil, err
			}
			if index > 0 {
				principal.Class, principal.Tier = realm.ClassStale, ""
			}
			if err := principal.Validate(); err != nil {
				return nil, err
			}
			if !xrayrt.NodeAccountHandle(handle) {
				return nil, fmt.Errorf("%w: handle form", ErrNodeRealms)
			}
			accounts = append(accounts, nodeAccount{handle: handle, principal: principal, credential: credential, fingerprint: fingerprint.String()})
		}
	}
	return accounts, nil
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
