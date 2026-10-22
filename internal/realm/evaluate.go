package realm

import "github.com/FrankoonG/x-tier/internal/identity"

// TreeSnapshot is an immutable view of one realm tree as this node knows it:
// each realm's parent, last-layer mark and roster. It is built from the
// directory and keyring; the evaluator reads nothing else.
type TreeSnapshot struct {
	// Tree is the key of the tree this snapshot describes.
	Tree TreeID `json:"tree"`
	// Realms lists every realm in the view, in no particular order.
	Realms []TreeRealm `json:"realms"`
}

// TreeRealm is one realm inside a TreeSnapshot.
type TreeRealm struct {
	// ID names the realm.
	ID RealmID `json:"id"`
	// Parent is the parent realm, or empty for a top-level realm.
	Parent RealmID `json:"parent,omitempty"`
	// LastLayer is the parent's last-layer mark on this realm (child_link):
	// realms above the parent do not recognise this realm's descendants.
	LastLayer bool `json:"last_layer,omitempty"`
	// Epoch is the realm's current epoch as known to this node.
	Epoch Epoch `json:"epoch"`
	// Members is the realm's current roster.
	Members []identity.NodeID `json:"members"`
}

// RealmOf returns the realm whose roster lists node. It reports false when the
// node is unknown or, fail-closed, listed in more than one realm.
func (t TreeSnapshot) RealmOf(node identity.NodeID) (RealmID, bool) { return "", false }

// Decision is the evaluator's verdict for one (self, target) pair: the tier,
// whether both sides share a realm, the first-hop realm for via_forward, and
// the reason chain the panel shows (16 §1.4).
type Decision struct {
	Tier Tier `json:"tier"`
	// SameRealm marks a same-realm member; the API shows it as "member".
	SameRealm bool `json:"same_realm,omitempty"`
	// FirstHopRealm is set only for TierViaForward: the last-layer realm
	// nearest to self between self and target (10 §4.2 rule 4).
	FirstHopRealm RealmID `json:"first_hop_realm,omitempty"`
	// Reasons explains the verdict step by step, self side first.
	Reasons []Reason `json:"reasons,omitempty"`
}

// DisplayTier returns the tier word for API and panel output: DisplayMember
// for a same-realm target, otherwise the tier itself.
func (d Decision) DisplayTier() string {
	if d.SameRealm {
		return DisplayMember
	}
	return string(d.Tier)
}

// ReasonCode names one step of a tier decision.
type ReasonCode string

const (
	// ReasonSameRealm: target is in self's realm (rule 1).
	ReasonSameRealm ReasonCode = "same_realm"
	// ReasonRecognisedDescendant: target's realm is a descendant self's realm
	// recognises (rule 2).
	ReasonRecognisedDescendant ReasonCode = "recognised_descendant"
	// ReasonRecognisingAncestor: target's realm is an ancestor that recognises
	// self's realm (rule 3).
	ReasonRecognisingAncestor ReasonCode = "recognising_ancestor"
	// ReasonLastLayerBetween: a last-layer realm lies between self and an
	// ancestor target; Reason.Realm names it (rule 4).
	ReasonLastLayerBetween ReasonCode = "last_layer_between"
	// ReasonUnrecognisedDescendant: target is a descendant cut off by a
	// last-layer mark; Reason.Realm names the marked realm (rule 5).
	ReasonUnrecognisedDescendant ReasonCode = "unrecognised_descendant"
	// ReasonNoLineage: target is neither ancestor nor descendant, e.g. a
	// sibling or cousin (rule 5).
	ReasonNoLineage ReasonCode = "no_lineage"
	// ReasonNotInView: target's realm is outside self's view (10 §5).
	ReasonNotInView ReasonCode = "not_in_view"
	// ReasonInvalidTree: the snapshot is malformed (cycle, duplicate realm or
	// member, unknown self); the verdict fails closed to TierInvisible.
	ReasonInvalidTree ReasonCode = "invalid_tree"
)

// Reason is one step of a decision, optionally naming the realm it is about.
type Reason struct {
	Code  ReasonCode `json:"code"`
	Realm RealmID    `json:"realm,omitempty"`
}

// Evaluate is the only tier decision in the system (10 §4.2): the panel,
// route compilation, inbound account compilation and transit consent all call
// it. self is this node's realm in tree, target the target node's realm.
// Malformed input fails closed to TierInvisible with ReasonInvalidTree.
func Evaluate(self, target RealmID, tree TreeSnapshot) Decision {
	return Decision{Tier: TierInvisible, Reasons: []Reason{{Code: ReasonInvalidTree}}}
}
