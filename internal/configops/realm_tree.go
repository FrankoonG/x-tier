package configops

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Tree operations (14 WP3.5, §11.1): adopt, release, detach and last-layer
// marks. Like the other realm operations they validate here, preview from
// the realm state and the directory, and leave to the runtime only what
// needs the realm channel. Which realms a change touches is read from the
// directory's tree with realm.Evaluate; nothing here decides a tier.

// RealmTreeRuntime is the part of the realm service that changes the tree
// (14 WP3.1 implements it on the realm channel). A runtime without it
// answers every tree operation with realm.unavailable.
type RealmTreeRuntime interface {
	// PreviewAdopt syncs with a seed member of the token's realm and checks
	// adopting it under parent without changing anything.
	PreviewAdopt(ctx context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.AdoptPreview, error)
	// AdoptRealm syncs with a seed member, checks again, takes the key as
	// an ancestor, links the realm under parent and hands the key on. It
	// returns the adopted realm.
	AdoptRealm(ctx context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.RealmInfo, error)
	// ReleaseRealm asks a member of child to rotate it with parent and the
	// realms above cut, then drops child and what this node holds below
	// it. With no member of child reachable it changes nothing and wraps
	// ErrNoMemberReachable.
	ReleaseRealm(ctx context.Context, parent, child realm.RealmID) error
	// DetachRealm rotates id with every ancestor cut.
	DetachRealm(ctx context.Context, id realm.RealmID) (RotationOutcome, error)
	// SetLastLayer writes parent's last-layer mark on each child; children
	// already marked as asked are left alone.
	SetLastLayer(ctx context.Context, parent realm.RealmID, children []realm.RealmID, lastLayer bool) error
}

// Adoption checks, in the order the realm store runs them (16 §3.8).
const (
	// CheckNotHeld: this node does not hold the realm's key yet.
	CheckNotHeld = "not_held"
	// CheckTokenCurrent: the token is of the realm's current epoch.
	CheckTokenCurrent = "token_current"
	// CheckTopLevel: the realm has no parent (10 §3.2).
	CheckTopLevel = "top_level"
	// CheckNoCycle: neither tree contains a realm of the other (10 §3.3).
	CheckNoCycle = "no_cycle"
	// CheckOneRealmPerNode: no node would be in two realms of the tree
	// (10 §3.3); the check names the nodes.
	CheckOneRealmPerNode = "one_realm_per_node"
	// CheckTreeLimit: the merged tree stays within realm.MaxTreeRealms.
	CheckTreeLimit = "tree_limit"
)

// Check states.
const (
	CheckPass      = "pass"
	CheckBlocked   = "blocked"
	CheckUnchecked = "unchecked"
)

var adoptChecks = []struct {
	check string
	err   error
}{
	{CheckNotHeld, realmstate.ErrAlreadyMember},
	{CheckTokenCurrent, realmstate.ErrTokenSuperseded},
	{CheckTopLevel, realmstate.ErrNotTopLevel},
	{CheckNoCycle, realmstate.ErrTreeCycle},
	{CheckOneRealmPerNode, realmstate.ErrTreeConflict},
	{CheckTreeLimit, realmstate.ErrRealmFull},
}

// RealmCheck is one condition of an adoption. A blocked check carries the
// realm error code the apply would answer with, and for
// one_realm_per_node the nodes in conflict. The checks after a blocked one
// were not run and read unchecked: the store stops at the first failure.
// The ones before it passed, except before a one_realm_per_node block,
// which the realm channel may find before the store checks anything.
type RealmCheck struct {
	Check     string            `json:"check"`
	State     string            `json:"state"`
	ErrorCode string            `json:"error_code,omitempty"`
	Nodes     []identity.NodeID `json:"nodes,omitempty"`
}

// adoptCheckList answers the checks of a preview: all passed when err is
// nil; with err one of the check failures, that check blocked; otherwise
// false.
func adoptCheckList(err error) ([]RealmCheck, bool) {
	blocked := -1
	if err != nil {
		blocked = slices.IndexFunc(adoptChecks, func(c struct {
			check string
			err   error
		}) bool {
			return errors.Is(err, c.err)
		})
		if blocked < 0 {
			return nil, false
		}
	}
	out := make([]RealmCheck, 0, len(adoptChecks))
	for index, c := range adoptChecks {
		check := RealmCheck{Check: c.check, State: CheckPass}
		switch {
		case blocked < 0:
		case index == blocked:
			check.State, check.ErrorCode = CheckBlocked, RealmErrorCode(err)
			var conflict *realmstate.TreeConflictError
			if errors.As(err, &conflict) {
				check.Nodes = slices.Clone(conflict.Nodes)
			}
		case index > blocked || adoptChecks[blocked].check == CheckOneRealmPerNode:
			// The store stops at its first failure; a check it did not
			// reach is not claimed to pass. A node in two realms is also
			// found before the store's checks run, against this node's
			// other trees (realmsync), so the ones before it are not
			// claimed either.
			check.State = CheckUnchecked
		}
		out = append(out, check)
	}
	return out, true
}

// heldActive reports a realm whose key this node holds now: current, or
// behind and catching up.
func heldActive(info realmstate.RealmInfo) bool {
	return info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind
}

// treeRuntime returns the runtime's tree operations.
func treeRuntime(runtime RealmRuntime) (RealmTreeRuntime, error) {
	if err := requireRuntime(runtime); err != nil {
		return nil, err
	}
	ops, ok := runtime.(RealmTreeRuntime)
	if !ok {
		return nil, realmError(CodeRealmUnavailable, ErrRealmUnavailable)
	}
	return ops, nil
}

// AdoptRealm adopts the token's realm, a top-level realm, as a child of
// parent, a realm this node is a member of (10 §3.2, 11 §11.2), or previews
// it. A preview whose check fails answers with the checks and Blocked set,
// so the panel can list what passed and what blocks (16 §3.8); the apply
// answers the same failure as an error.
//
// Like JoinRealm the apply does not preview first: the seed serves one
// principal's summaries at a limited rate, and the runtime's adoption runs
// the preview's checks on the directory it has just synced.
func AdoptRealm(ctx context.Context, runtime RealmRuntime, parent realm.RealmID, token realmkey.JoinToken, dryRun bool) (RealmChange, error) {
	ops, err := treeRuntime(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	if _, err := actingRealm(runtime.RealmState(), parent, true); err != nil {
		return RealmChange{}, err
	}
	if token.RealmID == parent {
		return RealmChange{}, realmError(CodeRealmRequestInvalid, errors.New("a realm cannot adopt itself"))
	}
	change := RealmChange{Action: "realm-adopt", DryRun: dryRun, RealmID: token.RealmID, Name: token.RealmName, Parent: parent,
		ToEpoch: token.Epoch, Effects: []string{EffectParentControlsChild, EffectChildForwardsUp, EffectTokenGrantsMembership}}
	if held, ok := runtime.RealmState().Realm(token.RealmID); ok && heldActive(held) {
		err = realmstate.ErrAlreadyMember
	}
	if err == nil && !dryRun {
		adopted, err := ops.AdoptRealm(ctx, parent, token)
		if err != nil {
			return RealmChange{}, classify(err)
		}
		change.Name, change.ToEpoch = cmp.Or(adopted.Name, change.Name), adopted.Epoch
		change.Realm = summaryAfter(runtime, adopted.ID)
		return change, nil
	}
	if err == nil {
		var preview realmstate.AdoptPreview
		preview, err = ops.PreviewAdopt(ctx, parent, token)
		if err == nil {
			change.Adopt, change.Name, change.ToEpoch = &preview, cmp.Or(preview.Name, change.Name), preview.Epoch
		}
	}
	if !dryRun {
		return RealmChange{}, classify(err)
	}
	checks, ok := adoptCheckList(err)
	if !ok {
		return RealmChange{}, classify(err)
	}
	change.Checks, change.Blocked = checks, err != nil
	return change, nil
}

// ReleaseRealm releases child from parent, a realm this node is a member
// of (11 §11.3), or previews it: a member of child rotates it and its
// subtree with parent and the realms above cut, and this node deletes the
// keys it held of child and below.
func ReleaseRealm(ctx context.Context, runtime RealmRuntime, parent, child realm.RealmID, dryRun bool) (RealmChange, error) {
	ops, err := treeRuntime(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	if parent == child {
		return RealmChange{}, realmError(CodeRealmRequestInvalid, errors.New("a realm is not its own child"))
	}
	info, err := actingRealm(runtime.RealmState(), parent, true)
	if err != nil {
		return RealmChange{}, err
	}
	r, err := newRealmReader(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	held, ok := r.held[child]
	if !ok || held.Role != realmstate.RoleAncestor || held.Tree != info.Tree || !heldActive(held) {
		return RealmChange{}, realmError(CodeRealmNotChild, realmstate.ErrNotChild)
	}
	view, hasView := r.views[info.Tree]
	listedParent := held.Parent
	if hasView {
		listed, inView := view.Tree.Realm(child)
		if !inView {
			return RealmChange{}, realmError(CodeRealmNotChild, realmstate.ErrNotChild)
		}
		listedParent = listed.Parent
	}
	if listedParent != parent {
		return RealmChange{}, realmError(CodeRealmNotChild, realmstate.ErrNotChild)
	}
	change := RealmChange{Action: "realm-release", DryRun: dryRun, RealmID: parent, Name: info.Name, Children: []realm.RealmID{child},
		Effects: []string{EffectKeysDeleted, EffectChildRotates, EffectForwardGrantsEnd}}
	change.Rotates = []realm.RealmID{child}
	change.Deletes = []realm.RealmID{child}
	if hasView {
		below := descendantsIn(view.Tree, child)
		change.Rotates = append(change.Rotates, below...)
		for _, id := range below {
			if other, ok := r.held[id]; ok && other.Role == realmstate.RoleAncestor && other.Tree == info.Tree {
				change.Deletes = append(change.Deletes, id)
			}
		}
	}
	change.Cut = append([]realm.RealmID{parent}, ancestorsOf(r, info.Tree, parent)...)
	slices.Sort(change.Cut)
	if dryRun {
		return change, nil
	}
	if err := ops.ReleaseRealm(ctx, parent, child); err != nil {
		return RealmChange{}, classify(err)
	}
	change.Realm = summaryAfter(runtime, parent)
	return change, nil
}

// DetachRealm detaches id, a realm this node is a member of, from its
// parent (11 §11.3), or previews it: id rotates with every ancestor cut,
// and so does every realm below id that a cut ancestor recognised.
func DetachRealm(ctx context.Context, runtime RealmRuntime, id realm.RealmID, dryRun bool) (RealmChange, error) {
	ops, err := treeRuntime(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	info, err := actingRealm(runtime.RealmState(), id, true)
	if err != nil {
		return RealmChange{}, err
	}
	r, err := newRealmReader(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	view, hasView := r.views[info.Tree]
	parent := info.Parent
	if hasView {
		listed, _ := view.Tree.Realm(id)
		parent = listed.Parent
	}
	if parent == "" {
		return RealmChange{}, realmError(CodeRealmNoParent, realmstate.ErrTopLevel)
	}
	change := rotationChange("realm-detach", dryRun, info)
	change.Parent = parent
	change.Cut = append([]realm.RealmID{parent}, ancestorsOf(r, info.Tree, parent)...)
	slices.Sort(change.Cut)
	change.Effects = []string{EffectRotation, EffectAncestorsCut, EffectForwardGrantsEnd, EffectMembersReconnect}
	if hasView {
		evaluator, _ := realm.NewEvaluator(view.Tree)
		for _, below := range descendantsIn(view.Tree, id) {
			if held, ok := r.held[below]; !ok || held.Tree != info.Tree || !heldActive(held) {
				continue
			}
			for _, cut := range change.Cut {
				if d := evaluator.Evaluate(cut, below); d.Tier == realm.TierFullControl && !d.SameRealm {
					change.Rotates = append(change.Rotates, below)
					break
				}
			}
		}
	}
	if dryRun {
		return change, nil
	}
	outcome, err := ops.DetachRealm(ctx, id)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	return appliedRotation(runtime, change, outcome), nil
}

// parseChildren reads, deduplicates and bounds the children of a
// last-layer change.
func parseChildren(parent realm.RealmID, children []string) ([]realm.RealmID, error) {
	if len(children) == 0 || len(children) > realm.MaxTreeRealms {
		return nil, realmError(CodeRealmRequestInvalid, fmt.Errorf("a last-layer change names 1 to %d children", realm.MaxTreeRealms))
	}
	out := make([]realm.RealmID, 0, len(children))
	for _, text := range children {
		id, err := ParseRealmID(text)
		if err != nil {
			return nil, err
		}
		if id == parent {
			return nil, realmError(CodeRealmRequestInvalid, errors.New("a realm is not its own child"))
		}
		out = append(out, id)
	}
	slices.Sort(out)
	if len(slices.Compact(slices.Clone(out))) != len(out) {
		return nil, realmError(CodeRealmRequestInvalid, errors.New("a last-layer change names each child once"))
	}
	return out, nil
}

// SetLastLayer marks or unmarks children of parent, a realm this node is a
// member of, as last layers (10 §6; D6: any member of the parent), or
// previews it. A mark hides the realms below each child from parent and
// above: this node deletes their keys and records, the child's members
// rotate them, and they reach parent only through a first hop in the
// child. An unmark hands them up again.
func SetLastLayer(ctx context.Context, runtime RealmRuntime, parent realm.RealmID, children []string, lastLayer, dryRun bool) (RealmChange, error) {
	ops, err := treeRuntime(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	ids, err := parseChildren(parent, children)
	if err != nil {
		return RealmChange{}, err
	}
	info, err := actingRealm(runtime.RealmState(), parent, true)
	if err != nil {
		return RealmChange{}, err
	}
	r, err := newRealmReader(runtime)
	if err != nil {
		return RealmChange{}, err
	}
	view, ok := r.views[info.Tree]
	if !ok {
		// The mark is a child link in the directory; without a view there
		// is nothing to write it against yet.
		return RealmChange{}, realmError(CodeRealmUnavailable, fmt.Errorf("%w: no directory view of the tree yet", ErrRealmUnavailable))
	}
	action := "realm-unmark-last-layer"
	if lastLayer {
		action = "realm-mark-last-layer"
	}
	mark := lastLayer
	change := RealmChange{Action: action, DryRun: dryRun, RealmID: parent, Name: info.Name, LastLayer: &mark}
	evaluator, _ := realm.NewEvaluator(view.Tree)
	for _, child := range ids {
		listed, ok := view.Realm(child)
		if !ok || listed.Parent != parent || !listed.Held {
			return RealmChange{}, realmError(CodeRealmNotChild, realmstate.ErrNotChild)
		}
		if listed.LastLayer == lastLayer {
			change.Unchanged = append(change.Unchanged, child)
			continue
		}
		change.Children = append(change.Children, child)
		if !lastLayer {
			continue
		}
		for _, below := range descendantsIn(view.Tree, child) {
			if d := evaluator.Evaluate(parent, below); d.Tier == realm.TierFullControl && !d.SameRealm {
				change.Deletes = append(change.Deletes, below)
			}
		}
	}
	slices.Sort(change.Deletes)
	change.Rotates = slices.Clone(change.Deletes)
	switch {
	case len(change.Children) == 0:
	case lastLayer && len(change.Deletes) > 0:
		change.Effects = []string{EffectDescendantsUnrecognised, EffectKeysDeleted, EffectDescendantsRotate, EffectDescendantsViaForward, EffectPolicyLineOnly}
	case lastLayer:
		change.Effects = []string{EffectDescendantsViaForward, EffectPolicyLineOnly}
	default:
		change.Effects = []string{EffectDescendantsRecognised}
	}
	if dryRun {
		return change, nil
	}
	if len(change.Children) > 0 {
		if err := ops.SetLastLayer(ctx, parent, change.Children, lastLayer); err != nil {
			return RealmChange{}, classify(err)
		}
	}
	change.Realm = summaryAfter(runtime, parent)
	return change, nil
}

// ancestorsOf lists id's ancestors in tree, nearest first: from the
// directory view, or from the parents the realm store records without one.
func ancestorsOf(r *realmReader, tree realm.TreeID, id realm.RealmID) []realm.RealmID {
	if view, ok := r.views[tree]; ok {
		return ancestorsIn(view.Tree, id)
	}
	var out []realm.RealmID
	seen := map[realm.RealmID]bool{id: true}
	current := id
	for range realm.MaxTreeRealms {
		info, ok := r.held[current]
		if !ok || info.Parent == "" || seen[info.Parent] {
			break
		}
		out = append(out, info.Parent)
		seen[info.Parent] = true
		current = info.Parent
	}
	return out
}

// ancestorsIn lists id's ancestors in tree, nearest first. The walk is
// bounded and stops at a repeat, so a malformed snapshot cannot loop.
func ancestorsIn(tree realm.TreeSnapshot, id realm.RealmID) []realm.RealmID {
	var out []realm.RealmID
	seen := map[realm.RealmID]bool{id: true}
	current := id
	for range realm.MaxTreeRealms {
		listed, ok := tree.Realm(current)
		if !ok || listed.Parent == "" || seen[listed.Parent] {
			break
		}
		out = append(out, listed.Parent)
		seen[listed.Parent] = true
		current = listed.Parent
	}
	return out
}

// descendantsIn lists the realms of tree below id, by ID.
func descendantsIn(tree realm.TreeSnapshot, id realm.RealmID) []realm.RealmID {
	var out []realm.RealmID
	for _, listed := range tree.Realms {
		if listed.ID != id && slices.Contains(ancestorsIn(tree, listed.ID), id) {
			out = append(out, listed.ID)
		}
	}
	slices.Sort(out)
	return out
}
