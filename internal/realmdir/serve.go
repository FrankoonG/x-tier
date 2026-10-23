package realmdir

import (
	"encoding/json"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Head names one stream head offered by summary (12 §5.2).
type Head struct {
	Stream   addressbook.Digest `json:"stream_id"`
	Realm    realm.RealmID      `json:"realm_id"`
	Epoch    realm.Epoch        `json:"epoch"`
	Sequence uint64             `json:"sequence"`
	Digest   addressbook.Digest `json:"digest"`
}

// audience is what one peer may receive from this directory.
type audience struct {
	// holder is the realm whose key the peer holds; forward grants go only
	// to holders of their home realm's key (12 §2.1).
	holder realm.RealmID
	// verifier, when set, limits records to home realms whose key that realm
	// holds: a peer that cannot vouch for this node only takes what it can
	// verify by MAC (12 §5.3, child to parent).
	verifier realm.RealmID
	// skip lists authors whose records the peer already has: a parent
	// pushing down leaves out what the child's own subtree wrote (DownSet).
	skip map[identity.NodeID]bool
}

// servedAudience applies 12 §5.4 to a peer that connected to this node's
// inbound: a realm account of this node's realm pulls the whole view, a
// grant account of a recognised descendant pulls the view as well (it
// merges it into its own), every other principal and every principal of
// another tree gets nothing.
//
// The account must be of the epochs this node holds now. An account of an
// older epoch is stale whatever class the inbound's table still gives it
// (between a rotation and the reconcile that re-classes it): it may only
// catch up (11 §10.6), never pull the view.
func (d Directory) servedAudience(a *analysis, p realm.Principal) (audience, error) {
	switch p.Class {
	case realm.ClassRealm:
		if p.Realm == d.self && p.Tree == realm.TreeOf(p.Realm) && a.heldAt(d.self, p.Epoch) {
			return audience{holder: d.self}, nil
		}
	case realm.ClassGrant:
		if p.Realm == d.self && p.Tree == realm.TreeOf(p.Realm) && p.Grantee != d.self && a.heldAt(d.self, p.Epoch) &&
			a.heldAt(p.Grantee, p.GranteeEpoch) && a.fullControl(d.self, p.Grantee) {
			return audience{holder: p.Grantee}, nil
		}
	}
	return audience{}, ErrForbidden
}

// heldAt reports whether this node holds id's key and its current epoch is
// epoch.
func (a *analysis) heldAt(id realm.RealmID, epoch realm.Epoch) bool {
	f, ok := a.facts[id]
	return ok && f.held && epoch >= realm.FirstEpoch && f.epoch == epoch
}

// dialedAudience applies 12 §5.3 to a peer this node dialled, authenticating
// as p on the peer's inbound: its own realm's members, or a recognised
// descendant dialled with the descendant's key, take the whole view; an
// ancestor's node dialled with a forward grant takes only what the ancestor
// can verify.
func (d Directory) dialedAudience(a *analysis, p realm.Principal) (audience, error) {
	switch p.Class {
	case realm.ClassRealm:
		if p.Realm == d.self || a.fullControl(d.self, p.Realm) {
			return audience{holder: p.Realm}, nil
		}
	case realm.ClassGrant:
		if p.Grantee == d.self && p.Realm != d.self && a.inView[p.Realm] &&
			a.env.evaluate()(d.self, p.Realm, a.tree).Tier == realm.TierDirectForward {
			return audience{holder: p.Realm, verifier: p.Realm}, nil
		}
	}
	return audience{}, ErrForbidden
}

func (a *analysis) fullControl(from, to realm.RealmID) bool {
	if from == to {
		return true
	}
	if _, ok := a.facts[to]; !ok {
		return false
	}
	return a.env.evaluate()(from, to, a.tree).Tier == realm.TierFullControl
}

// shareable lists the eligible, unexpired heads of the realms in view that
// the audience may receive, ordered by realm and stream.
func (d Directory) shareable(a *analysis, to audience) []Head {
	var out []Head
	for _, id := range sortedKeys(a.facts) {
		if !a.inView[id] {
			continue
		}
		if to.verifier != "" && !a.fullControl(to.verifier, id) {
			continue
		}
		grantsAllowed := a.fullControl(to.holder, id)
		for _, r := range a.facts[id].records {
			h := r.view.Header
			if !a.eligible[h.StreamID] || r.view.Stale || h.Kind == addressbook.ForwardGrant && !grantsAllowed || to.skip[signerOf(r)] {
				continue
			}
			out = append(out, Head{Stream: h.StreamID, Realm: id, Epoch: h.RealmEpoch, Sequence: h.Sequence, Digest: r.view.Digest})
		}
	}
	return out
}

// Summary answers a peer's summary call (12 §5.2, §5.4).
func (d Directory) Summary(env Env, p realm.Principal) ([]Head, error) {
	if !d.valid() || !env.valid() {
		return nil, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	to, err := d.servedAudience(a, p)
	if err != nil {
		return nil, err
	}
	return d.shareable(a, to), nil
}

// Fetch answers a peer's fetch call: the requested heads the peer may
// receive, in request order, up to MaxBundleBytes. Streams left out (not
// permitted, unknown or over the size budget) are simply absent; the peer
// asks again for what it still lacks.
func (d Directory) Fetch(env Env, p realm.Principal, streams []addressbook.Digest) (Bundle, error) {
	if !d.valid() || !env.valid() {
		return Bundle{}, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	to, err := d.servedAudience(a, p)
	if err != nil {
		return Bundle{}, err
	}
	return d.bundle(d.shareable(a, to), streams), nil
}

// PushSet lists the heads this node may push to a peer it dialled as p
// (12 §5.3): to its own realm and down to descendants, the whole view; up to
// an ancestor, only the records the ancestor can verify.
func (d Directory) PushSet(env Env, p realm.Principal) ([]Head, error) {
	if !d.valid() || !env.valid() {
		return nil, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	to, err := d.dialedAudience(a, p)
	if err != nil {
		return nil, err
	}
	return d.shareable(a, to), nil
}

// PushBundle packs the requested heads from PushSet(env, p), in request
// order, up to MaxBundleBytes.
func (d Directory) PushBundle(env Env, p realm.Principal, streams []addressbook.Digest) (Bundle, error) {
	if !d.valid() || !env.valid() {
		return Bundle{}, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{})
	to, err := d.dialedAudience(a, p)
	if err != nil {
		return Bundle{}, err
	}
	return d.bundle(d.shareable(a, to), streams), nil
}

func (d Directory) bundle(allowed []Head, streams []addressbook.Digest) Bundle {
	permitted := map[addressbook.Digest]Head{}
	for _, head := range allowed {
		permitted[head.Stream] = head
	}
	out := Bundle{Format: BundleFormat, Records: []json.RawMessage{}}
	total := 0
	seen := map[addressbook.Digest]bool{}
	for _, stream := range streams {
		head, ok := permitted[stream]
		if !ok || seen[stream] {
			continue
		}
		seen[stream] = true
		state, ok := d.realms[head.Realm]
		if !ok {
			continue
		}
		wire, ok := state.HeadWire(stream)
		if !ok || total+len(wire) > MaxBundleBytes {
			continue
		}
		total += len(wire)
		out.Records = append(out.Records, wire)
	}
	return out
}
