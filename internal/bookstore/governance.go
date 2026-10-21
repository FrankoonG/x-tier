package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

var (
	ErrGovernanceMissing = errors.New("bookstore: initialize governance first")
	ErrGovernanceExists  = errors.New("bookstore: governance is already initialized")
)

type GovernanceSLA struct {
	Immediate    bool  `json:"immediate"`
	DrainSeconds int64 `json:"drain_seconds"`
}

// These choices are supplied explicitly by the operator. Storage limits come
// from the existing book; absence of a privacy or offline-budget choice is not
// interpreted as consent to a default.
type GovernanceOptions struct {
	Rules                     membership.Rules                    `json:"rules"`
	AuthorityLifetimeSeconds  int64                               `json:"authority_lifetime_seconds"`
	PolicyLifetimeSeconds     int64                               `json:"policy_lifetime_seconds"`
	CheckpointLifetimeSeconds int64                               `json:"checkpoint_lifetime_seconds"`
	GrantLifetimeSeconds      int64                               `json:"grant_lifetime_seconds"`
	SessionLifetimeSeconds    int64                               `json:"session_lifetime_seconds"`
	RevocationSLA             map[membership.Action]GovernanceSLA `json:"revocation_sla"`
	ExpirySLA                 map[membership.Action]GovernanceSLA `json:"expiry_sla"`
}

type governanceEntry struct {
	Anchor       membership.GenesisAnchor      `json:"anchor"`
	Parameters   membership.Parameters         `json:"parameters"`
	Options      GovernanceOptions             `json:"options"`
	Snapshot     []byte                        `json:"snapshot"`
	Fence        membership.LocalSnapshotFence `json:"fence"`
	TrustBinding json.RawMessage               `json:"genesis_binding,omitempty"`
}

type GovernanceView struct {
	BookID            string             `json:"book_id"`
	InventoryRevision int64              `json:"inventory_revision"`
	RevisionScope     string             `json:"revision_scope"`
	Initialized       bool               `json:"initialized"`
	StateRevision     uint64             `json:"state_revision"`
	Options           *GovernanceOptions `json:"governance_policy,omitempty"`
	Heads             []membership.Head  `json:"heads"`
	Checkpoint        *membership.Head   `json:"checkpoint,omitempty"`
	TrustBinding      json.RawMessage    `json:"genesis_binding,omitempty"`
}

type GovernanceResult struct {
	Action         string             `json:"action"`
	BookID         string             `json:"book_id"`
	RevisionScope  string             `json:"revision_scope"`
	BeforeRevision int64              `json:"before_revision"`
	AfterRevision  int64              `json:"after_revision"`
	DryRun         bool               `json:"dry_run"`
	Changed        bool               `json:"changed"`
	Change         *membership.Change `json:"change,omitempty"`
	StateRevision  uint64             `json:"state_revision"`
}

type GovernanceExport struct {
	Format                    string               `json:"format"`
	BookID                    string               `json:"book_id"`
	InventoryRevision         int64                `json:"inventory_revision"`
	Records                   []PublicRecordExport `json:"records"`
	History                   []PublicRecordExport `json:"history,omitempty"`
	TrustBinding              json.RawMessage      `json:"genesis_binding,omitempty"`
	TrustBindingWireBase64URL string               `json:"genesis_binding_wire_base64url,omitempty"`
}

func governanceParameters(policy Policy, o GovernanceOptions) (membership.Parameters, error) {
	for _, seconds := range []int64{o.AuthorityLifetimeSeconds, o.PolicyLifetimeSeconds, o.CheckpointLifetimeSeconds, o.GrantLifetimeSeconds, o.SessionLifetimeSeconds} {
		if seconds < 1 || seconds > maxPolicySeconds {
			return membership.Parameters{}, ErrInvalid
		}
	}
	if o.PolicyLifetimeSeconds > o.AuthorityLifetimeSeconds || o.PolicyLifetimeSeconds > policy.MaxRecordLifetimeSeconds || o.CheckpointLifetimeSeconds > o.PolicyLifetimeSeconds || o.GrantLifetimeSeconds > policy.MaxRecordLifetimeSeconds {
		return membership.Parameters{}, ErrInvalid
	}
	p := membership.Parameters{Records: limitsFor(policy), MaxCheckpointAge: time.Duration(policy.CheckpointMaxAgeSeconds) * time.Second, MaxCheckpointLifetime: time.Duration(o.CheckpointLifetimeSeconds) * time.Second, MaxGrantLifetime: time.Duration(o.GrantLifetimeSeconds) * time.Second, MaxSessionLifetime: time.Duration(o.SessionLifetimeSeconds) * time.Second, MaxControlHeads: MaxStreamsPerBook, MaxRevocations: 128, MaxDependencies: 256, RevocationSLA: map[membership.Action]membership.SLA{}, ExpirySLA: map[membership.Action]membership.SLA{}}
	for _, pair := range []struct {
		from map[membership.Action]GovernanceSLA
		to   map[membership.Action]membership.SLA
	}{{o.RevocationSLA, p.RevocationSLA}, {o.ExpirySLA, p.ExpirySLA}} {
		for action, sla := range pair.from {
			if sla.DrainSeconds < 0 || sla.DrainSeconds > maxPolicySeconds {
				return membership.Parameters{}, ErrInvalid
			}
			pair.to[action] = membership.SLA{Immediate: sla.Immediate, Drain: time.Duration(sla.DrainSeconds) * time.Second}
		}
	}
	return p, nil
}

func restoreGovernance(entry bookEntry) (membership.State, error) {
	if entry.Governance == nil {
		return membership.State{}, ErrGovernanceMissing
	}
	g := entry.Governance
	if g.Anchor.BookID != addressbook.BookID(entry.Genesis.Genesis.BookID) || g.Anchor.Admin.Identity != entry.Genesis.Genesis.AdminRoot || len(g.Snapshot) > MaxSnapshotBytes {
		return membership.State{}, ErrIntegrity
	}
	p, err := governanceParameters(entry.Genesis.Genesis.Policy, g.Options)
	if err != nil {
		return membership.State{}, ErrIntegrity
	}
	a, _ := json.Marshal(p)
	b, _ := json.Marshal(g.Parameters)
	if !bytes.Equal(a, b) {
		return membership.State{}, ErrIntegrity
	}
	state, err := membership.RestoreLocalSnapshot(g.Snapshot, g.Fence, g.Anchor, g.Parameters)
	if err != nil {
		return membership.State{}, ErrIntegrity
	}
	if err := validateStoredGovernanceTrust(entry); err != nil {
		return membership.State{}, err
	}
	return state, nil
}

func saveGovernance(entry *bookEntry, state membership.State) error {
	if entry.Governance == nil {
		return ErrGovernanceMissing
	}
	raw, fence, err := membership.EncodeLocalSnapshot(state)
	if err != nil {
		return err
	}
	if len(raw) > MaxSnapshotBytes {
		return ErrLimit
	}
	next := *entry.Governance
	next.Snapshot, next.Fence = raw, fence
	entry.Governance = &next
	return nil
}

func governanceView(current inventory, entry bookEntry) (GovernanceView, error) {
	v := GovernanceView{BookID: entry.Genesis.Genesis.BookID, InventoryRevision: current.Revision, RevisionScope: RevisionScope, Heads: []membership.Head{}}
	if entry.Governance == nil {
		return v, nil
	}
	s, err := restoreGovernance(entry)
	if err != nil {
		return GovernanceView{}, err
	}
	v.Initialized = true
	v.TrustBinding = append(json.RawMessage(nil), entry.Governance.TrustBinding...)
	v.StateRevision = s.Revision()
	v.Heads = s.ControlHeads()
	// Options contain mutable maps/slices; copy them for callers.
	raw, _ := json.Marshal(entry.Governance.Options)
	var options GovernanceOptions
	_ = json.Unmarshal(raw, &options)
	v.Options = &options
	if head, ok := s.Head(addressbook.BookCheckpoint, v.BookID, ""); ok {
		v.Checkpoint = &head
	}
	return v, nil
}

func (manager *Manager) Governance(ctx context.Context, id string) (GovernanceView, error) {
	if !validDigest(id) {
		return GovernanceView{}, ErrInvalid
	}
	var view GovernanceView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		view, err = governanceView(current, entry)
		return err
	})
	return view, err
}

func (manager *Manager) changeGovernance(ctx context.Context, expected int64, id, action string, now time.Time, dryRun bool, change func(*bookEntry) (membership.State, *membership.Change, error)) (GovernanceResult, error) {
	if !validDigest(id) || !validTime(now) || change == nil {
		return GovernanceResult{}, ErrInvalid
	}
	var result GovernanceResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		entry, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		before := uint64(0)
		if entry.Governance != nil {
			before = entry.Governance.Fence.Revision
		}
		state, effect, err := change(&entry)
		if err != nil {
			return err
		}
		if err = saveGovernance(&entry, state); err != nil {
			return err
		}
		changed := state.Revision() != before
		result = GovernanceResult{Action: action, BookID: id, RevisionScope: RevisionScope, BeforeRevision: current.Revision, AfterRevision: current.Revision, DryRun: dryRun, Changed: changed, Change: effect, StateRevision: state.Revision()}
		if !changed {
			return nil
		}
		result.AfterRevision++
		next := advancedInventory(current)
		next.Books[id] = entry
		if err = manager.validateInventory(next); err != nil {
			return err
		}
		if dryRun {
			return nil
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		return manager.commitLocked(current, next)
	})
	if err != nil {
		return GovernanceResult{}, err
	}
	return result, nil
}

func governanceHead(r addressbook.SignedRecord) membership.Head {
	h := r.Header()
	return membership.Head{StreamID: h.StreamID, Kind: h.Kind, Owner: h.LogicalOwner, KeyEpoch: h.KeyEpoch, Sequence: h.Sequence, Digest: r.Digest()}
}

func (manager *Manager) signGovernance(state membership.State, anchor membership.GenesisAnchor, p membership.Parameters, kind addressbook.Kind, owner, resource string, payload membership.Payload, now time.Time, lifetime int64, admin membership.Authority) (addressbook.SignedRecord, error) {
	if lifetime < 1 || lifetime > maxPolicySeconds || admin.Identity != manager.root.Public() {
		return addressbook.SignedRecord{}, ErrInvalid
	}
	stream, err := addressbook.StreamID(anchor.BookID, kind, owner, resource)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: anchor.BookID, Kind: kind, LogicalOwner: owner, SignerNodeID: manager.root.NodeID().String(), SignerKeyID: admin.KeyID, KeyEpoch: admin.Generation, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(time.Duration(lifetime) * time.Second).Unix())}
	if previous, ok := state.Head(kind, owner, resource); ok {
		h.PreviousDigest = previous.Digest
		if previous.KeyEpoch == h.KeyEpoch {
			h.Sequence = previous.Sequence + 1
		}
	}
	signer, err := addressbook.NewIdentitySigner(manager.root)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	return membership.Sign(h, payload, signer, p)
}

func (manager *Manager) InitGovernance(ctx context.Context, expected int64, id string, o GovernanceOptions, now time.Time, dryRun bool) (GovernanceResult, error) {
	return manager.changeGovernance(ctx, expected, id, "governance-init", now, dryRun, func(entry *bookEntry) (membership.State, *membership.Change, error) {
		if entry.Governance != nil {
			return membership.State{}, nil, ErrGovernanceExists
		}
		p, err := governanceParameters(entry.Genesis.Genesis.Policy, o)
		if err != nil {
			return membership.State{}, nil, err
		}
		admin := membership.Authority{Identity: manager.root.Public(), KeyID: "governance-root", Generation: 1, NotBefore: entry.Genesis.Genesis.CreatedAt, ExpiresAt: uint64(now.Add(time.Duration(o.AuthorityLifetimeSeconds) * time.Second).Unix())}
		policy := membership.Policy{Version: membership.Version, BookID: addressbook.BookID(id), Epoch: 1, Admin: admin, Rules: o.Rules}
		commit, err := membership.PolicyCommitment(policy)
		if err != nil {
			return membership.State{}, nil, err
		}
		anchor := membership.GenesisAnchor{BookID: addressbook.BookID(id), Admin: admin, PolicyCommitment: commit}
		state, err := membership.New(anchor, p)
		if err != nil {
			return state, nil, err
		}
		pr, err := manager.signGovernance(state, anchor, p, addressbook.BookPolicy, id, "", policy, now, o.PolicyLifetimeSeconds, admin)
		if err != nil {
			return state, nil, err
		}
		state, _, err = membership.Apply(ctx, state, pr.Bytes(), now)
		if err != nil {
			return state, nil, err
		}
		keys, err := manager.verifiedKeys(*entry, now)
		if err != nil {
			return state, nil, err
		}
		local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return state, nil, err
		}
		stream, _ := addressbook.StreamID(anchor.BookID, addressbook.NodeKeySet, manager.root.NodeID().String(), "")
		head, found := local.Lookup(stream, now)
		wire, hasWire := local.HeadWire(stream)
		if !found || !hasWire || head.Quarantined || head.Stale {
			return state, nil, ErrIntegrity
		}
		kh := membership.Head{StreamID: stream, Kind: addressbook.NodeKeySet, Owner: manager.root.NodeID().String(), KeyEpoch: head.Header.KeyEpoch, Sequence: head.Header.Sequence, Digest: head.Digest}
		heads := []membership.Head{governanceHead(pr), kh}
		slices.SortFunc(heads, func(a, b membership.Head) int { return strings.Compare(string(a.StreamID), string(b.StreamID)) })
		controlRoot, err := membership.ControlRoot(heads)
		if err != nil {
			return state, nil, err
		}
		cp := membership.Checkpoint{Version: membership.Version, BookID: anchor.BookID, Sequence: 1, PolicyEpoch: 1, PolicyDigest: pr.Digest(), ControlRoot: controlRoot, Heads: heads, RevocationFrontier: []membership.Frontier{}}
		cr, err := manager.signGovernance(state, anchor, p, addressbook.BookCheckpoint, id, "", cp, now, o.CheckpointLifetimeSeconds, admin)
		if err != nil {
			return state, nil, err
		}
		// Trust derives from this local protected inventory and the local root,
		// never from a received bundle. Exact-head bootstrap also handles a book
		// whose operational keys were already rotated before governance setup.
		state, err = membership.Bootstrap(ctx, membership.BootstrapAnchor{Genesis: anchor, PolicyHead: governanceHead(pr), PolicySigner: admin, CurrentAdmin: admin, CheckpointHead: governanceHead(cr), ControlRoot: controlRoot, OperationalKeys: []nodekeys.VerifiedKeySet{keys}}, p, [][]byte{pr.Bytes(), wire, cr.Bytes()}, now)
		if err != nil {
			return state, nil, err
		}
		entry.Governance = &governanceEntry{Anchor: anchor, Parameters: p, Options: o}
		if err := attachGovernanceTrust(manager, entry, now); err != nil {
			return state, nil, err
		}
		return state, nil, nil
	})
}

func currentGovernancePolicy(state membership.State) (membership.Policy, error) {
	head, ok := state.Head(addressbook.BookPolicy, string(state.BookID()), "")
	if !ok {
		return membership.Policy{}, ErrIntegrity
	}
	wire, ok := state.Record(head)
	if !ok {
		return membership.Policy{}, ErrIntegrity
	}
	var record struct {
		Payload membership.Policy `json:"canonical_payload"`
	}
	if json.Unmarshal(wire, &record) != nil {
		return membership.Policy{}, ErrIntegrity
	}
	return record.Payload, nil
}

func (manager *Manager) ApplyGovernance(ctx context.Context, expected int64, id string, wire []byte, now time.Time, dryRun bool) (GovernanceResult, error) {
	return manager.changeGovernance(ctx, expected, id, "governance-apply", now, dryRun, func(entry *bookEntry) (membership.State, *membership.Change, error) {
		state, err := restoreGovernance(*entry)
		if err != nil {
			return state, nil, err
		}
		// A received public record cannot replace private material owned by this
		// node. Its own key rotation is one inventory transaction, below.
		var envelope struct{ addressbook.Header }
		if len(wire) > entry.Governance.Parameters.Records.MaxEnvelopeBytes || json.Unmarshal(wire, &envelope) != nil {
			return state, nil, ErrInvalid
		}
		ownKeySetMismatch := false
		if envelope.Kind == addressbook.NodeKeySet && envelope.LogicalOwner == manager.root.NodeID().String() {
			local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
			if err != nil {
				return state, nil, err
			}
			stream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeKeySet, manager.root.NodeID().String(), "")
			current, ok := local.HeadWire(stream)
			if !ok {
				return state, nil, ErrIntegrity
			}
			ownKeySetMismatch = !bytes.Equal(current, wire)
		}
		next, change, err := membership.Apply(ctx, state, wire, now)
		// Valid same-version equivocation is still durable evidence. Let the
		// shared verifier quarantine it; only a new public head is forbidden.
		if err == nil && ownKeySetMismatch && change.Outcome != addressbook.ForkDetected {
			return state, nil, ErrInvalid
		}
		return next, &change, err
	})
}

func (manager *Manager) PublishGovernance(ctx context.Context, expected int64, id string, kind addressbook.Kind, payload json.RawMessage, lifetime int64, now time.Time, dryRun bool) (GovernanceResult, error) {
	return manager.changeGovernance(ctx, expected, id, "governance-publish", now, dryRun, func(entry *bookEntry) (membership.State, *membership.Change, error) {
		state, err := restoreGovernance(*entry)
		if err != nil {
			return state, nil, err
		}
		policy, err := currentGovernancePolicy(state)
		if err != nil {
			return state, nil, err
		}
		owner, resource := manager.root.NodeID().String(), ""
		recordLifetime := lifetime
		var value membership.Payload
		switch kind {
		case addressbook.BookCheckpoint:
			if len(payload) != 0 {
				return state, nil, ErrInvalid
			}
			cp, e := membership.CheckpointCandidate(state)
			if e != nil {
				return state, nil, e
			}
			value = cp
			owner = id
		case addressbook.BookPolicy:
			value = &membership.Policy{}
			owner = id
		case addressbook.MembershipGrant:
			value = &membership.MembershipGrant{}
		case addressbook.CapabilityGrant:
			value = &membership.CapabilityGrant{}
		case addressbook.Revocation:
			value = &membership.Revocation{}
		default:
			return state, nil, ErrInvalid
		}
		if kind != addressbook.BookCheckpoint {
			if err = DecodeGovernanceJSON(payload, value); err != nil {
				return state, nil, err
			}
			switch p := value.(type) {
			case *membership.MembershipGrant:
				resource = p.ID
				recordLifetime, err = grantPublicationWindow(&p.NotBefore, &p.ExpiresAt, now, lifetime)
			case *membership.CapabilityGrant:
				resource = p.ID
				recordLifetime, err = grantPublicationWindow(&p.NotBefore, &p.ExpiresAt, now, lifetime)
			case *membership.Revocation:
				resource = p.ResourceID
			}
			if err != nil {
				return state, nil, err
			}
		}
		r, err := manager.signGovernance(state, entry.Governance.Anchor, entry.Governance.Parameters, kind, owner, resource, value, now, recordLifetime, policy.Admin)
		if err != nil {
			return state, nil, err
		}
		next, change, err := membership.Apply(ctx, state, r.Bytes(), now)
		return next, &change, err
	})
}

// An unsigned local grant draft may omit both timestamps. The daemon fixes
// them at publication using --lifetime; clients need not race its wall clock.
// Explicit windows are never silently extended or shifted.
func grantPublicationWindow(start, end *uint64, now time.Time, lifetime int64) (int64, error) {
	if lifetime < 1 || lifetime > maxPolicySeconds {
		return 0, ErrInvalid
	}
	stamp := uint64(now.Unix())
	if *start == 0 && *end == 0 {
		*start = stamp
		*end = stamp + uint64(lifetime)
	}
	if *start < stamp || *end <= *start || *end-*start != uint64(lifetime) || *end-stamp > maxPolicySeconds {
		return 0, ErrInvalid
	}
	return int64(*end - stamp), nil
}

func DecodeGovernanceJSON(raw []byte, target any) error {
	if len(raw) == 0 || len(raw) > 128<<10 {
		return ErrInvalid
	}
	canonical, err := addressbook.CanonicalPayload(raw)
	if err != nil {
		return ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(canonical))
	d.DisallowUnknownFields()
	if d.Decode(target) != nil || d.Decode(new(any)) != io.EOF {
		return ErrInvalid
	}
	return nil
}

func (manager *Manager) EvaluateGovernance(ctx context.Context, id string, request membership.Request, now time.Time) (membership.Decision, error) {
	if !validDigest(id) || !validTime(now) {
		return membership.Decision{}, ErrInvalid
	}
	var decision membership.Decision
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		if entry.Admission != nil {
			_, decision = membership.AuthorizeUntil(state, request, now, time.Unix(int64(entry.Admission.Result.ValidUntil), 0))
		} else {
			decision = membership.Evaluate(state, request, now)
		}
		return nil
	})
	return decision, err
}

func (manager *Manager) ExportGovernance(ctx context.Context, id string) (GovernanceExport, error) {
	if !validDigest(id) {
		return GovernanceExport{}, ErrInvalid
	}
	var result GovernanceExport
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.Books[id]
		if !ok {
			return ErrUnknownBook
		}
		result, err = exportGovernanceEntry(entry, current.Revision)
		return err
	})
	return result, err
}

func exportGovernanceEntry(entry bookEntry, revision int64) (GovernanceExport, error) {
	id := entry.Genesis.Genesis.BookID
	state, err := restoreGovernance(entry)
	if err != nil {
		return GovernanceExport{}, err
	}
	// This is a set of current public facts, not a closed bootstrap bundle.
	// A checkpoint may still commit earlier retained heads. Quarantined facts
	// require an evidence-bearing export format, which this endpoint lacks.
	if state.HasQuarantine() {
		return GovernanceExport{}, addressbook.ErrQuarantined
	}
	if _, err = membership.CheckpointCandidate(state); err != nil {
		return GovernanceExport{}, err
	}
	heads := state.ControlHeads()
	if cp, ok := state.Head(addressbook.BookCheckpoint, id, ""); ok {
		heads = append(heads, cp)
	}
	result := GovernanceExport{Format: "current-control-facts-v1", BookID: id, InventoryRevision: revision, Records: []PublicRecordExport{}, TrustBinding: append(json.RawMessage(nil), entry.Governance.TrustBinding...)}
	if len(entry.Governance.TrustBinding) != 0 {
		result.TrustBindingWireBase64URL = base64.RawURLEncoding.EncodeToString(entry.Governance.TrustBinding)
	}
	for _, head := range heads {
		wire, ok := state.Record(head)
		if !ok {
			return GovernanceExport{}, ErrIntegrity
		}
		result.Records = append(result.Records, PublicRecordExport{Kind: head.Kind, Digest: head.Digest, WireBase64URL: base64.RawURLEncoding.EncodeToString(wire)})
	}
	for _, fact := range state.AcceptedHistory() {
		result.History = append(result.History, PublicRecordExport{Kind: fact.Head.Kind, Digest: fact.Head.Digest, WireBase64URL: base64.RawURLEncoding.EncodeToString(fact.Wire)})
	}

	return result, nil
}

func syncGovernanceKeys(ctx context.Context, entry *bookEntry, now time.Time) error {
	if entry.Governance == nil {
		return nil
	}
	state, err := restoreGovernance(*entry)
	if err != nil {
		return err
	}
	records, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil {
		return err
	}
	// The local operational owner may be an admitted member of a foreign book;
	// its keyset is not the remote genesis administrator's keyset.
	var metadata struct {
		KeySet nodekeys.PublicKeySet `json:"key_set"`
	}
	if json.Unmarshal(entry.KeySet, &metadata) != nil {
		return ErrIntegrity
	}
	stream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeKeySet, metadata.KeySet.NodeID.String(), "")
	wire, ok := records.HeadWire(stream)
	if !ok {
		return ErrIntegrity
	}
	next, _, err := membership.Apply(ctx, state, wire, now)
	if err != nil {
		return err
	}
	return saveGovernance(entry, next)
}
