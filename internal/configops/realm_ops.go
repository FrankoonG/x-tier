package configops

import (
	"context"
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// RealmChange is the preview (dry_run) or result of a realm operation. The
// panel's MutationDialog renders a preview from Effects (16 §3.3, §3.9); the
// codes are stable and carry no text.
type RealmChange struct {
	Action  string        `json:"action"`
	DryRun  bool          `json:"dry_run"`
	RealmID realm.RealmID `json:"realm_id,omitempty"`
	Name    string        `json:"name,omitempty"`
	// Realm is the realm after the change, when it still exists here.
	Realm *RealmSummary `json:"realm,omitempty"`
	// Join is the preview of a join: the realm the token names.
	Join *realmstate.JoinPreview `json:"join,omitempty"`
	// Nodes are the nodes a kick removes.
	Nodes     []identity.NodeID `json:"nodes,omitempty"`
	FromEpoch realm.Epoch       `json:"from_epoch,omitempty"`
	ToEpoch   realm.Epoch       `json:"to_epoch,omitempty"`
	// Rotates lists every realm whose key the change rotates: the realm and,
	// from M3, the descendants it holds keys for (10 §3.5).
	Rotates []realm.RealmID `json:"rotates,omitempty"`
	// Parent is the parent realm of an adoption or a detach.
	Parent realm.RealmID `json:"parent,omitempty"`
	// Children are the children a release or a last-layer change acts on
	// (RealmID is then their parent); Unchanged the ones of a last-layer
	// change already marked as asked.
	Children  []realm.RealmID `json:"children,omitempty"`
	Unchanged []realm.RealmID `json:"unchanged,omitempty"`
	// LastLayer is the mark a last-layer change sets.
	LastLayer *bool `json:"last_layer,omitempty"`
	// Cut lists the ancestors that stop holding a realm's next key (11
	// §11.3): the parent and every realm above it.
	Cut []realm.RealmID `json:"cut,omitempty"`
	// Deletes lists the realms whose keys, records, grants and accounts this
	// node deletes: a released child and what it held below it, or the
	// descendants a new last-layer mark hides from the parent (10 §6).
	Deletes []realm.RealmID `json:"deletes,omitempty"`
	// Adopt is the preview of an adoption: the realm the token names.
	Adopt *realmstate.AdoptPreview `json:"adopt,omitempty"`
	// Checks are the conditions of an adoption (10 §3.2, §3.3), for the
	// preview's pass / blocked list (16 §3.8); Blocked is set when one
	// fails, and the preview then answers instead of an error.
	Checks  []RealmCheck `json:"checks,omitempty"`
	Blocked bool         `json:"blocked,omitempty"`
	// Leave says how a leave proceeds (LeaveRemoveRecord, LeaveDissolve,
	// LeaveLocalOnly or LeaveRequestRotation).
	Leave string `json:"leave,omitempty"`
	// Delivered and Pending count the key holders a rotation reached at once
	// and the ones that will catch up; set on an applied rotation.
	Delivered *int `json:"delivered,omitempty"`
	Pending   *int `json:"pending,omitempty"`
	// RequestDelivered: an applied leave reached a member that rotates.
	RequestDelivered bool     `json:"request_delivered,omitempty"`
	Effects          []string `json:"effects,omitempty"`
}

// Leave modes.
const (
	// LeaveRemoveRecord: this node is no longer a member (kicked or left);
	// only the local record goes, nothing rotates (16 §3.9).
	LeaveRemoveRecord = "remove_local_record"
	// LeaveDissolve: this node is the last member; the realm is gone.
	LeaveDissolve = "dissolve"
	// LeaveLocalOnly: forced; keys and records go here, the other members
	// still have to kick this node to rotate (11 K5).
	LeaveLocalOnly = "local_only"
	// LeaveRequestRotation: a reachable member rotates this node out; this
	// node never generates the next key itself (11 §10.2).
	LeaveRequestRotation = "request_rotation"
)

// Effect codes of a preview.
const (
	// EffectRotation: the realm key changes and every inbound account of
	// the realm with it.
	EffectRotation = "rotation"
	// EffectRemovedConnectionsClose: connections of removed nodes close
	// when the new epoch takes effect; there is no grace period (11 §10.7).
	EffectRemovedConnectionsClose = "removed_connections_close"
	// EffectMembersReconnect: remaining members reconnect once.
	EffectMembersReconnect = "members_reconnect"
	// EffectRemovedKeepOldView: what removed nodes already learned (old
	// directory, configuration) cannot be taken back (10 §2.7).
	EffectRemovedKeepOldView = "removed_keep_old_view"
	// EffectTokenGrantsMembership: whoever holds the token is a member
	// until the next rotation (11 §11.1).
	EffectTokenGrantsMembership = "token_grants_membership"
	// EffectTrustEveryMember: joining trusts every member of the realm and
	// of the tree above it (10 §2.3).
	EffectTrustEveryMember = "trust_every_member"
	// EffectKeysDeleted: this node deletes the realm key and directory.
	EffectKeysDeleted = "keys_deleted"
	// EffectOthersMustKick: the remaining members still hold the old key and
	// must kick this node to complete the rotation (11 K5).
	EffectOthersMustKick = "others_must_kick"
	// EffectParentControlsChild: the parent realm, and every ancestor that
	// recognises it, gets full control of the adopted realm and its
	// subtree (10 §3.2).
	EffectParentControlsChild = "parent_controls_child"
	// EffectChildForwardsUp: the adopted realm's members may use the
	// parent and its recognising ancestors as egress and transit (10 §3.1).
	EffectChildForwardsUp = "child_forwards_up"
	// EffectChildRotates: the released realm's members rotate it and its
	// subtree; the new keys no longer go up (11 §11.3).
	EffectChildRotates = "child_rotates"
	// EffectAncestorsCut: the parent and every realm above it stop holding
	// the realm's key and lose control of it (11 §11.3).
	EffectAncestorsCut = "ancestors_cut"
	// EffectForwardGrantsEnd: the forward grants towards the cut ancestors
	// end; their nodes are no longer egress or transit (10 §3.4).
	EffectForwardGrantsEnd = "forward_grants_end"
	// EffectDescendantsUnrecognised: the parent and the realms above it
	// stop recognising the realms below the mark and delete their keys and
	// records (10 §6).
	EffectDescendantsUnrecognised = "descendants_unrecognised"
	// EffectDescendantsRotate: the marked realm's members rotate the realms
	// below it without handing the keys up (11 §12).
	EffectDescendantsRotate = "descendants_rotate"
	// EffectDescendantsViaForward: the realms below the mark reach the
	// parent and above only through a first hop in the marked realm.
	EffectDescendantsViaForward = "descendants_via_forward"
	// EffectPolicyLineOnly: a last layer is a policy line, not isolation
	// from the parent (10 §6, honest boundary).
	EffectPolicyLineOnly = "policy_line_only"
	// EffectDescendantsRecognised: an unmark hands the keys and records of
	// the realms below up again; they regain direct forwarding (11 §12).
	EffectDescendantsRecognised = "descendants_recognised"
)

// CreateRealm creates a realm, or previews it.
func CreateRealm(ctx context.Context, runtime RealmRuntime, name string, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	if err := ValidRealmName(name); err != nil {
		return RealmChange{}, err
	}
	change := RealmChange{Action: "realm-create", DryRun: dryRun, Name: name, ToEpoch: realm.FirstEpoch}
	if dryRun {
		return change, nil
	}
	info, err := runtime.CreateRealm(ctx, name)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	change.RealmID = info.ID
	change.Realm = summaryAfter(runtime, info.ID)
	return change, nil
}

// RenameRealm renames a realm, or previews it.
func RenameRealm(ctx context.Context, runtime RealmRuntime, id realm.RealmID, name string, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	if err := ValidRealmName(name); err != nil {
		return RealmChange{}, err
	}
	if _, err := actingRealm(runtime.RealmState(), id, false); err != nil {
		return RealmChange{}, err
	}
	change := RealmChange{Action: "realm-rename", DryRun: dryRun, RealmID: id, Name: name}
	if dryRun {
		return change, nil
	}
	if err := runtime.RenameRealm(ctx, id, name); err != nil {
		return RealmChange{}, classify(err)
	}
	change.Realm = summaryAfter(runtime, id)
	return change, nil
}

// ExportToken returns the realm's join token. The text is the realm key: the
// caller writes it only to the token route's response or the CLI's stdout or
// 0600 file, and clears it afterwards.
func ExportToken(ctx context.Context, runtime RealmRuntime, id realm.RealmID) (realmkey.TokenText, RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return realmkey.TokenText{}, RealmChange{}, err
	}
	info, err := actingRealm(runtime.RealmState(), id, true)
	if err != nil {
		return realmkey.TokenText{}, RealmChange{}, err
	}
	token, err := runtime.ExportToken(ctx, id)
	if err != nil {
		return realmkey.TokenText{}, RealmChange{}, classify(err)
	}
	return token, RealmChange{Action: "realm-token", RealmID: id, Name: info.Name, ToEpoch: info.Epoch,
		Effects: []string{EffectTokenGrantsMembership}}, nil
}

// ParseToken reads a join token from a request body, stdin or a file. The
// error names a field at most, never the text (11 §13.3).
func ParseToken(text []byte) (realmkey.JoinToken, error) {
	token, err := realmkey.ParseJoinToken(text)
	if err != nil {
		return realmkey.JoinToken{}, realmError(CodeRealmTokenInvalid, err)
	}
	return token, nil
}

// JoinRealm joins the token's realm, or previews the join (16 §3.8).
//
// One call syncs with a seed member once. Both PreviewJoin and JoinRealm
// sync, and the seed serves one principal's summaries from one address at a
// limited rate (12 §6.2, realmsync.SummaryBurst), so the apply does not
// preview first: the runtime's join runs the same check the preview does
// (realmstate.Store.PrepareJoin) on the directory it has just synced, and
// refuses what the preview would.
func JoinRealm(ctx context.Context, runtime RealmRuntime, token realmkey.JoinToken, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	if info, ok := runtime.RealmState().Realm(token.RealmID); ok && info.Status != realmstate.StatusKicked && info.Status != realmstate.StatusLeft {
		return RealmChange{}, realmError(CodeRealmAlreadyMember, realmstate.ErrAlreadyMember)
	}
	if dryRun {
		preview, err := runtime.PreviewJoin(ctx, token)
		if err != nil {
			return RealmChange{}, classify(err)
		}
		return RealmChange{Action: "realm-join", DryRun: true, RealmID: preview.Realm, Name: preview.Name, ToEpoch: preview.Epoch,
			Join: &preview, Effects: []string{EffectTrustEveryMember}}, nil
	}
	info, err := runtime.JoinRealm(ctx, token)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	return RealmChange{Action: "realm-join", RealmID: info.ID, Name: info.Name, ToEpoch: info.Epoch,
		Effects: []string{EffectTrustEveryMember}, Realm: summaryAfter(runtime, info.ID)}, nil
}

// LeaveRealm leaves a realm or removes the record of one this node is no
// longer in, or previews it (16 §3.9).
func LeaveRealm(ctx context.Context, runtime RealmRuntime, id realm.RealmID, force, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	info, ok := runtime.RealmState().Realm(id)
	if !ok {
		return RealmChange{}, realmError(CodeRealmUnknown, realmstate.ErrUnknownRealm)
	}
	change := RealmChange{Action: "realm-leave", DryRun: dryRun, RealmID: id, Name: info.Name, FromEpoch: info.Epoch}
	switch {
	case info.Status == realmstate.StatusKicked || info.Status == realmstate.StatusLeft:
		change.Leave = LeaveRemoveRecord
	case info.Role != realmstate.RoleMember:
		return RealmChange{}, realmError(CodeRealmNotMember, errors.New("only a member leaves a realm"))
	case info.Members == 1:
		change.Leave, change.Effects = LeaveDissolve, []string{EffectKeysDeleted}
	case force:
		change.Leave, change.Effects = LeaveLocalOnly, []string{EffectKeysDeleted, EffectOthersMustKick}
	case info.Status == realmstate.StatusBehind:
		return RealmChange{}, realmError(CodeRealmEpochBehind, realmstate.ErrBehind)
	case info.Leaving:
		return RealmChange{}, realmError(CodeRealmLeavePending, errors.New("a leave request is already pending"))
	default:
		change.Leave, change.Effects = LeaveRequestRotation, []string{EffectKeysDeleted, EffectRotation}
	}
	if dryRun {
		return change, nil
	}
	outcome, err := runtime.LeaveRealm(ctx, id, force)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	change.RequestDelivered = outcome.RequestDelivered
	if !outcome.Removed {
		change.Realm = summaryAfter(runtime, id)
	}
	return change, nil
}

// KickMembers removes nodes from a realm with one rotation, or previews it
// (16 §3.3: several nodes, one rotation).
func KickMembers(ctx context.Context, runtime RealmRuntime, id realm.RealmID, nodes []string, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	targets, err := parseKickTargets(nodes)
	if err != nil {
		return RealmChange{}, err
	}
	info, err := actingRealm(runtime.RealmState(), id, false)
	if err != nil {
		return RealmChange{}, err
	}
	roster, err := runtime.RealmState().Members(id)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	for _, node := range targets {
		index := slices.IndexFunc(roster, func(m realmstate.MemberInfo) bool { return m.Node == node })
		switch {
		case index < 0:
			return RealmChange{}, realmError(CodeRealmMemberUnknown, realmstate.ErrUnknownMember)
		case roster[index].Self:
			return RealmChange{}, realmError(CodeRealmRequestInvalid, errors.New("use leave to remove this node"))
		}
	}
	change := rotationChange("realm-kick", dryRun, info)
	change.Nodes = targets
	change.Effects = []string{EffectRotation, EffectRemovedConnectionsClose, EffectMembersReconnect, EffectRemovedKeepOldView}
	if dryRun {
		return change, nil
	}
	outcome, err := runtime.KickMembers(ctx, id, targets)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	return appliedRotation(runtime, change, outcome), nil
}

// RotateRealm resets the realm key, or previews it (10 T1).
func RotateRealm(ctx context.Context, runtime RealmRuntime, id realm.RealmID, dryRun bool) (RealmChange, error) {
	if err := requireRuntime(runtime); err != nil {
		return RealmChange{}, err
	}
	info, err := actingRealm(runtime.RealmState(), id, false)
	if err != nil {
		return RealmChange{}, err
	}
	change := rotationChange("realm-rotate", dryRun, info)
	change.Effects = []string{EffectRotation, EffectMembersReconnect}
	if dryRun {
		return change, nil
	}
	outcome, err := runtime.RotateRealm(ctx, id)
	if err != nil {
		return RealmChange{}, classify(err)
	}
	return appliedRotation(runtime, change, outcome), nil
}

func rotationChange(action string, dryRun bool, info realmstate.RealmInfo) RealmChange {
	return RealmChange{Action: action, DryRun: dryRun, RealmID: info.ID, Name: info.Name,
		FromEpoch: info.Epoch, ToEpoch: info.Epoch + 1, Rotates: []realm.RealmID{info.ID}}
}

func appliedRotation(runtime RealmRuntime, change RealmChange, outcome RotationOutcome) RealmChange {
	if outcome.ToEpoch != 0 {
		change.FromEpoch, change.ToEpoch = outcome.FromEpoch, outcome.ToEpoch
	}
	delivered, pending := outcome.Delivered, outcome.Pending
	change.Delivered, change.Pending = &delivered, &pending
	change.Realm = summaryAfter(runtime, change.RealmID)
	return change
}

// summaryAfter reads the realm back after a change; nil when it is gone.
func summaryAfter(runtime RealmRuntime, id realm.RealmID) *RealmSummary {
	r, err := newRealmReader(runtime)
	if err != nil {
		return nil
	}
	summary, err := r.find(id)
	if err != nil {
		return nil
	}
	return &summary
}
