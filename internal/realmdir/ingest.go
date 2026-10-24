package realmdir

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// BundleFormat names the sync batch format.
const BundleFormat = "realm-directory-bundle-v1"

// Bundle is one sync batch (12 §5.2): signed records, each the canonical
// envelope bytes, at most MaxBundleBytes in total.
type Bundle struct {
	Format  string            `json:"format"`
	Records []json.RawMessage `json:"records"`
}

// SkipReason is the fixed vocabulary for a skipped record. It never carries
// bytes from the record.
type SkipReason string

const (
	SkipEncoding  SkipReason = "encoding"
	SkipSchema    SkipReason = "schema"
	SkipSignature SkipReason = "signature"
	SkipAuthority SkipReason = "authority"
	SkipBinding   SkipReason = "binding"
	SkipLifetime  SkipReason = "lifetime"
	SkipStale     SkipReason = "stale"
	SkipSequence  SkipReason = "sequence"
	SkipLimit     SkipReason = "limit"
)

// Skip reports one record that was not applied. A bad record never fails
// the batch (12 §5.2). Realm, Node and Kind are set only when the record
// names syntactically valid values.
type Skip struct {
	Index  int              `json:"index"`
	Realm  realm.RealmID    `json:"realm,omitempty"`
	Node   identity.NodeID  `json:"node_id,omitempty"`
	Kind   addressbook.Kind `json:"kind,omitempty"`
	Reason SkipReason       `json:"reason"`
}

// IngestResult counts what one batch did.
type IngestResult struct {
	Applied   int             `json:"applied"`
	Duplicate int             `json:"duplicate"`
	Retained  int             `json:"retained"`
	Forks     int             `json:"forks"`
	Skipped   []Skip          `json:"skipped"`
	Pruned    []realm.RealmID `json:"pruned,omitempty"`
}

type peekedHeader struct {
	RealmID      realm.RealmID    `json:"realm_id"`
	Kind         addressbook.Kind `json:"kind"`
	SignerNodeID identity.NodeID  `json:"signer_node_id"`
}

// Profiles first, so authors are known when their other records arrive;
// links before everything that depends on the tree.
func kindRank(kind addressbook.Kind) int {
	switch kind {
	case addressbook.MemberProfile:
		return 0
	case addressbook.ChildLink:
		return 1
	case addressbook.RealmInfo:
		return 2
	case addressbook.MemberPresence:
		return 3
	case addressbook.InboundLocator:
		return 4
	}
	return 5
}

// Ingest applies a batch received from source (or written locally with
// Local), then drops the realms that are no longer in view. Every record
// goes through the engine with this directory's authorizer: signature by
// the author's identity, MAC under the home realm's current key when this
// node holds it, otherwise a vouching source (12 §3.2). Which records take
// effect is decided again by View.
func (d Directory) Ingest(ctx context.Context, env Env, source Source, bundle Bundle) (Directory, IngestResult, error) {
	result := IngestResult{Skipped: []Skip{}}
	if ctx == nil || !d.valid() || !env.valid() || bundle.Format != BundleFormat {
		return d, result, ErrInvalid
	}
	total := 0
	for _, raw := range bundle.Records {
		total += len(raw)
	}
	if total > MaxBundleBytes {
		return d, result, ErrLimit
	}
	headers := make([]peekedHeader, len(bundle.Records))
	order := make([]int, len(bundle.Records))
	for index, raw := range bundle.Records {
		order[index] = index
		_ = json.Unmarshal(raw, &headers[index])
	}
	slices.SortStableFunc(order, func(x, y int) int { return kindRank(headers[x].Kind) - kindRank(headers[y].Kind) })

	before := d.analyze(env, analyzeOptions{})
	work := d.clone()
	limits := addressbook.DefaultLimits()
	for _, index := range order {
		if err := ctx.Err(); err != nil {
			return d, IngestResult{Skipped: []Skip{}}, err
		}
		h := headers[index]
		skip := Skip{Index: index}
		if addressbook.ValidRealmID(h.RealmID) {
			skip.Realm = h.RealmID
		}
		if _, err := identity.ParseNodeID(string(h.SignerNodeID)); err == nil {
			skip.Node = h.SignerNodeID
		}
		if slices.Contains(addressbook.Kinds(), h.Kind) {
			skip.Kind = h.Kind
		}
		if skip.Realm == "" {
			skip.Reason = SkipEncoding
			result.Skipped = append(result.Skipped, skip)
			continue
		}
		state, exists := work.realms[h.RealmID]
		if !exists {
			if len(work.realms) >= realm.MaxTreeRealms {
				skip.Reason = SkipLimit
				result.Skipped = append(result.Skipped, skip)
				continue
			}
			state, _ = addressbook.NewState(h.RealmID)
		}
		next, outcome, err := addressbook.Apply(ctx, state, bundle.Records[index], work.authorizer(env, source), validator(), env.Now, limits)
		if err != nil {
			if ctx.Err() != nil {
				return d, IngestResult{Skipped: []Skip{}}, ctx.Err()
			}
			skip.Reason = skipReason(err)
			result.Skipped = append(result.Skipped, skip)
			continue
		}
		switch outcome.Outcome {
		case addressbook.Applied:
			result.Applied++
			work.realms[h.RealmID] = next
		case addressbook.Duplicate:
			result.Duplicate++
		case addressbook.Retained:
			result.Retained++
		}
		if outcome.Fork {
			result.Forks++
			work.appendEvent(Event{Realm: h.RealmID, Kind: EventRecordFork, Node: h.SignerNodeID}, env.Now)
		}
	}
	after := work.analyze(env, analyzeOptions{})
	work.deriveEvents(before, after, env)
	work, result.Pruned = work.prune(after, env)
	return work, result, nil
}

func skipReason(err error) SkipReason {
	switch {
	case errors.Is(err, addressbook.ErrEncoding):
		return SkipEncoding
	case errors.Is(err, addressbook.ErrSchema):
		return SkipSchema
	case errors.Is(err, addressbook.ErrSignature):
		return SkipSignature
	case errors.Is(err, addressbook.ErrBinding):
		return SkipBinding
	case errors.Is(err, addressbook.ErrLifetime):
		return SkipLifetime
	case errors.Is(err, addressbook.ErrStale):
		return SkipStale
	case errors.Is(err, addressbook.ErrSequenceJump):
		return SkipSequence
	case errors.Is(err, addressbook.ErrLimit):
		return SkipLimit
	}
	return SkipAuthority
}

func validator() addressbook.PayloadValidator {
	return addressbook.PayloadValidatorFunc(func(ctx context.Context, scope addressbook.SigningScope, raw json.RawMessage, tombstone bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := decodePayload(scope, raw, tombstone)
		return err
	})
}

// authorizer implements 12 §3.2 for one batch. The binding comes first: a
// realm whose key this node holds always needs a MAC under its current
// epoch, whatever the source; only realms whose key it lacks may be vouched
// for, and never the node's own realm or a forward grant. The signing key
// comes from the author's profile (or, for a profile, from the record
// itself, whose NodeID must fingerprint it), so nobody signs for another
// node. Membership of the author is checked again on every View.
func (d *Directory) authorizer(env Env, source Source) addressbook.Authorizer {
	return addressbook.AuthorizerFunc(func(_ context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		h := request.Header
		payload, err := decodePayload(request.Scope, request.Payload, request.Tombstone)
		if err != nil {
			return addressbook.AuthorizedKey{}, addressbook.ErrSchema
		}
		key := addressbook.AuthorizedKey{Scope: request.Scope, MaxSequenceAdvance: addressbook.DefaultLimits().MaxSequenceAdvance,
			AllowTombstone: h.Kind == addressbook.InboundLocator}
		if binding, held := env.Keys.DirectoryKey(h.RealmID); held {
			if binding.Realm() != h.RealmID || binding.Epoch() != h.RealmEpoch {
				return addressbook.AuthorizedKey{}, addressbook.ErrBinding
			}
			key.Binding = binding
		} else if h.RealmID != d.self && h.Kind != addressbook.ForwardGrant && source.vouchesFor(d.self, d.heldEpoch(env)) {
			key.SourceAttested = true
		} else {
			return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
		}
		signer := identity.NodeID(h.SignerNodeID)
		var public ed25519.PublicKey
		var ok bool
		switch p := payload.(type) {
		case MemberProfile:
			public, err = profilePublicKey(p)
			ok = err == nil
		case MemberPresence, InboundLocator, LocatorRemoval:
			public, ok = d.profileKey(h.RealmID, signer, env)
		case RealmInfo:
			public, ok = d.profileKey(h.RealmID, signer, env)
			for _, id := range d.Realms() {
				if !ok {
					public, ok = d.profileKey(id, signer, env)
				}
			}
		case ChildLink:
			public, ok = d.profileKey(p.ParentRealmID, signer, env)
		case ForwardGrant:
			public, ok = d.profileKey(p.Ancestor, signer, env)
		}
		if !ok {
			return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
		}
		if err := d.admitNewStream(request, env); err != nil {
			return addressbook.AuthorizedKey{}, err
		}
		key.PublicKey = public
		return key, nil
	})
}

// heldEpoch returns the epoch at which this node holds its own realm's key,
// or 0 when it holds none.
func (d *Directory) heldEpoch(env Env) realm.Epoch {
	if key, ok := env.Keys.DirectoryKey(d.self); ok && key.Realm() == d.self {
		return key.Epoch()
	}
	return 0
}

// admitNewStream enforces the 12 §6.2 limits on new streams: at most
// MaxLocatorsPerNode live inbounds per node, and no new card once the realm
// has realm.MaxRealmMembers cards under the record's epoch. Updates of an
// existing stream always pass.
func (d *Directory) admitNewStream(request addressbook.AuthorizationRequest, env Env) error {
	h := request.Header
	state, ok := d.realms[h.RealmID]
	if !ok {
		return nil
	}
	if _, exists := state.Lookup(h.StreamID, env.Now); exists {
		return nil
	}
	count := 0
	for _, view := range state.Records(env.Now) {
		switch h.Kind {
		case addressbook.InboundLocator:
			if view.Header.Kind == addressbook.InboundLocator && view.Header.SignerNodeID == h.SignerNodeID && !view.Tombstone {
				count++
			}
		case addressbook.MemberProfile:
			if view.Header.Kind == addressbook.MemberProfile && view.Header.RealmEpoch == h.RealmEpoch {
				count++
			}
		}
	}
	switch {
	case h.Kind == addressbook.InboundLocator && !request.Tombstone && count >= MaxLocatorsPerNode,
		h.Kind == addressbook.MemberProfile && count >= realm.MaxRealmMembers:
		return addressbook.ErrLimit
	}
	return nil
}

// profileKey returns the identity key of node's profile in realm id.
func (d *Directory) profileKey(id realm.RealmID, node identity.NodeID, env Env) (ed25519.PublicKey, bool) {
	state, ok := d.realms[id]
	if !ok {
		return nil, false
	}
	stream, err := addressbook.StreamID(id, addressbook.MemberProfile, string(node), "")
	if err != nil {
		return nil, false
	}
	view, ok := state.Lookup(stream, env.Now)
	if !ok || view.Tombstone {
		return nil, false
	}
	payload, err := decodeStored(view)
	if err != nil {
		return nil, false
	}
	profile, ok := payload.(MemberProfile)
	if !ok || profile.NodeID != node {
		return nil, false
	}
	public, err := profilePublicKey(profile)
	return public, err == nil
}

// deriveEvents records what changed in the view (12 §2.1): new members,
// parent and last-layer changes, and nodes left out for appearing in two
// realms.
func (d *Directory) deriveEvents(before, after *analysis, env Env) {
	for _, id := range sortedKeys(after.facts) {
		if !after.inView[id] {
			continue
		}
		f := after.facts[id]
		old := before.facts[id]
		for _, node := range sortedNodes(f.roster) {
			if old == nil || !old.roster[node] {
				d.appendEvent(Event{Realm: id, Kind: EventMemberJoined, Node: node}, env.Now)
			}
		}
		if old == nil {
			continue
		}
		if before.parent[id] != after.parent[id] {
			d.appendEvent(Event{Realm: id, Kind: EventParentChanged, Other: after.parent[id]}, env.Now)
		}
		wasLast := before.link[id] != nil && before.link[id].LastLayer
		isLast := after.link[id] != nil && after.link[id].LastLayer
		if wasLast != isLast && before.parent[id] == after.parent[id] {
			d.appendEvent(Event{Realm: id, Kind: EventLastLayerChanged, Other: after.parent[id], LastLayer: isLast}, env.Now)
		}
	}
	for _, node := range sortedNodes(after.duplicates) {
		if !before.duplicates[node] {
			d.appendEvent(Event{Realm: d.self, Kind: EventDuplicateMembership, Node: node}, env.Now)
		}
	}
}

// prune drops every realm that left the view, with its carried values and
// events (12 §4.3: "P deletes the records whose home it no longer
// recognises").
//
// A realm out of view only because a voided link no longer places it keeps
// its records, out of view: the ancestor a rotation showed cut may be above
// a last-layer mark this node has not received yet, and the mark is signed
// by a member of that ancestor, whose profile must still be here to verify
// it (ApplyRotations).
func (d Directory) prune(a *analysis, env Env) (Directory, []realm.RealmID) {
	kept := a.inView
	if len(d.voided) > 0 {
		whole := d.analyze(env, analyzeOptions{ignoreVoid: true})
		kept = map[realm.RealmID]bool{}
		for id := range a.inView {
			kept[id] = true
		}
		for id := range whole.inView {
			kept[id] = true
		}
	}
	var pruned []realm.RealmID
	for _, id := range d.Realms() {
		if id != d.self && !kept[id] {
			pruned = append(pruned, id)
		}
	}
	for id := range d.carry {
		if id != d.self && !kept[id] && !slices.Contains(pruned, id) {
			pruned = append(pruned, id)
		}
	}
	if len(pruned) == 0 {
		return d, nil
	}
	next := d.clone()
	for _, id := range pruned {
		delete(next.realms, id)
		delete(next.carry, id)
		delete(next.events, id)
		delete(next.voided, id)
	}
	slices.Sort(pruned)
	return next, pruned
}

// Prune drops the realms that are no longer in view, for callers that change
// the tree outside Ingest (a keyring change, a last-layer mark).
func (d Directory) Prune(env Env) (Directory, []realm.RealmID, error) {
	if !d.valid() || !env.valid() {
		return d, nil, ErrInvalid
	}
	next, pruned := d.prune(d.analyze(env, analyzeOptions{}), env)
	return next, pruned, nil
}
