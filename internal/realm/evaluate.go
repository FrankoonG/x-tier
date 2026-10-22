package realm

import (
	"encoding/json"
	"errors"

	"github.com/FrankoonG/x-tier/internal/identity"
)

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

// Decision is the evaluator's verdict for one (self, target) pair: the tier,
// whether both sides share a realm, the first-hop realm for via_forward, and
// the reason chain the panel shows (16 §1.4).
//
// Its JSON form is the API form (14 §11.1): "tier" carries DisplayTier, so a
// same-realm target reads "member" and no separate flag is sent. Marshaling a
// decision that must not be listed (TierInvisible or no tier) fails with
// ErrUnlistedDecision instead of telling a client about a node it cannot see.
type Decision struct {
	Tier Tier
	// SameRealm marks a same-realm member; the API shows it as "member".
	SameRealm bool
	// FirstHopRealm is set only for TierViaForward: the last-layer realm
	// nearest to self between self and target (10 §4.2 rule 4).
	FirstHopRealm RealmID
	// Reasons explains the verdict step by step, self side first.
	Reasons []Reason
}

// ErrUnlistedDecision reports an attempt to serialize a decision for a target
// that must not appear in API output: TierInvisible, or no valid tier.
var ErrUnlistedDecision = errors.New("realm: decision is not listable")

// DisplayTier returns the tier word for API and panel output: DisplayMember
// for a same-realm target, otherwise the tier itself.
func (d Decision) DisplayTier() string {
	if d.SameRealm {
		return DisplayMember
	}
	return string(d.Tier)
}

type decisionWire struct {
	Tier          string   `json:"tier"`
	FirstHopRealm RealmID  `json:"first_hop_realm,omitempty"`
	Reasons       []Reason `json:"reasons,omitempty"`
}

// MarshalJSON writes the API form described on Decision.
func (d Decision) MarshalJSON() ([]byte, error) {
	if !d.Tier.Valid() || d.Tier == TierInvisible || (d.SameRealm && d.Tier != TierFullControl) {
		return nil, ErrUnlistedDecision
	}
	return json.Marshal(decisionWire{Tier: d.DisplayTier(), FirstHopRealm: d.FirstHopRealm, Reasons: d.Reasons})
}

// UnmarshalJSON reads the API form back, mapping "member" to a same-realm
// full_control decision. Unknown tier words are rejected.
func (d *Decision) UnmarshalJSON(data []byte) error {
	var wire decisionWire
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	next := Decision{Tier: Tier(wire.Tier), FirstHopRealm: wire.FirstHopRealm, Reasons: wire.Reasons}
	if wire.Tier == DisplayMember {
		next.Tier, next.SameRealm = TierFullControl, true
	}
	if !next.Tier.Valid() || next.Tier == TierInvisible {
		return ErrUnlistedDecision
	}
	*d = next
	return nil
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
// route compilation, inbound account compilation, key hand-over recipients,
// the via-forward hand-off check and transit consent all call it.
//
// self is usually this node's realm in tree, but any realm in the snapshot
// may be passed: the hand-off rule (12 §10.2) evaluates from a grantee's
// realm. visible versus invisible follows the view formula of 12 §4.1
// computed from the tree itself (a target is visible from self when self or
// one of its ancestors recognises it), not merely from membership of the
// snapshot. Ancestor walks are bounded by the snapshot size, so a cycle,
// duplicate realm or node, unknown self or target fails closed to
// TierInvisible with ReasonInvalidTree or ReasonNotInView.
func Evaluate(self, target RealmID, tree TreeSnapshot) Decision {
	index, err := tree.index()
	if err != nil {
		return invalidDecision()
	}
	return index.evaluate(self, target)
}

// Evaluator answers Evaluate for many pairs of one snapshot, validating the
// snapshot once. It is the same rule, not a second one: Evaluate delegates to
// it. An Evaluator built from an invalid snapshot fails closed on every call.
type Evaluator struct {
	index *treeIndex
}

// NewEvaluator validates tree once. The snapshot must not be modified while
// the Evaluator is in use. A malformed snapshot yields ErrInvalidTree and an
// Evaluator that answers every pair with the invalid-tree decision.
func NewEvaluator(tree TreeSnapshot) (*Evaluator, error) {
	index, err := tree.index()
	return &Evaluator{index: index}, err
}

// Evaluate is Evaluate(self, target, tree) for the snapshot e was built from.
func (e *Evaluator) Evaluate(self, target RealmID) Decision {
	if e == nil || e.index == nil {
		return invalidDecision()
	}
	return e.index.evaluate(self, target)
}

func (index *treeIndex) evaluate(self, target RealmID) Decision {
	if _, known := index.realms[self]; !known {
		return invalidDecision()
	}
	if _, known := index.realms[target]; !known {
		return Decision{Tier: TierInvisible, Reasons: []Reason{{Code: ReasonNotInView, Realm: target}}}
	}
	// Rule 1: same realm.
	if self == target {
		return Decision{Tier: TierFullControl, SameRealm: true, Reasons: []Reason{{Code: ReasonSameRealm, Realm: target}}}
	}
	// Rules 3 and 4: target is an ancestor of self.
	if between, ancestor := index.between(self, target); ancestor {
		var marks []RealmID
		for _, realm := range between {
			if index.marked(realm) {
				marks = append(marks, realm)
			}
		}
		if len(marks) == 0 {
			return Decision{Tier: TierDirectForward, Reasons: []Reason{{Code: ReasonRecognisingAncestor, Realm: target}}}
		}
		reasons := make([]Reason, 0, len(marks))
		for _, mark := range marks {
			reasons = append(reasons, Reason{Code: ReasonLastLayerBetween, Realm: mark})
		}
		return Decision{Tier: TierViaForward, FirstHopRealm: marks[0], Reasons: reasons}
	}
	// Rule 2, and rule 5 for a descendant behind a last layer.
	var reasons []Reason
	if between, descendant := index.between(target, self); descendant {
		cut := RealmID("")
		for _, realm := range between {
			if index.marked(realm) {
				cut = realm // walking upwards, so the last hit is nearest self
			}
		}
		if cut == "" {
			return Decision{Tier: TierFullControl, Reasons: []Reason{{Code: ReasonRecognisedDescendant, Realm: target}}}
		}
		reasons = append(reasons, Reason{Code: ReasonUnrecognisedDescendant, Realm: cut})
	} else {
		reasons = append(reasons, Reason{Code: ReasonNoLineage, Realm: target})
	}
	// Rule 5: no rights; listed only when the view formula reaches target.
	if index.visible(self, target) {
		return Decision{Tier: TierVisible, Reasons: reasons}
	}
	return Decision{Tier: TierInvisible, Reasons: append(reasons, Reason{Code: ReasonNotInView, Realm: target})}
}

func invalidDecision() Decision {
	return Decision{Tier: TierInvisible, Reasons: []Reason{{Code: ReasonInvalidTree}}}
}
