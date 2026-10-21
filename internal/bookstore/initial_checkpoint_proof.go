package bookstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const InitialCheckpointProofVersion = 1
const MaxInitialCheckpointProofBytes = 2 << 20

var (
	ErrInitialCheckpointProof       = errors.New("bookstore: initial checkpoint proof is invalid")
	ErrInitialCheckpointUnsupported = errors.New("bookstore: initial checkpoint proof supports only the original policy and administrator")
	ErrInitialCheckpointIncomplete  = errors.New("bookstore: publish a checkpoint covering all current control heads before exporting this proof")
)

// InitialCheckpointKeyHead is unsigned transport metadata. Verification may use
// it only after its complete outer NodeKeySet wire matches a head committed by
// an independently verified, fresh governance checkpoint. It supplies no trust
// by itself. Digest uses the existing nodekeys codec, not the outer record hash.
type InitialCheckpointKeyHead struct {
	NodeID identity.NodeID         `json:"node_id"`
	Root   identity.PublicIdentity `json:"root"`
	Epoch  uint64                  `json:"epoch"`
	Digest string                  `json:"digest"`
}

// InitialCheckpointProof is a public first-contact artifact. Every signed wire
// is exact base64url so CLI formatting cannot rewrite its canonical bytes.
// Records contains every checkpoint leaf except the separately named policy.
// This format does not carry policy transitions, historical signing-key closure
// or fork evidence. It must never replace an already accepted local state.
type InitialCheckpointProof struct {
	Version                     uint32                     `json:"version"`
	BookID                      string                     `json:"book_id"`
	Genesis                     SignedGenesis              `json:"genesis"`
	GenesisBindingWireBase64URL string                     `json:"genesis_binding_wire_base64url"`
	PolicyWireBase64URL         string                     `json:"policy_wire_base64url"`
	CheckpointWireBase64URL     string                     `json:"checkpoint_wire_base64url"`
	Records                     []PublicRecordExport       `json:"records"`
	KeyHeads                    []InitialCheckpointKeyHead `json:"key_heads"`
}

// Bytes uses this container's fixed-field JSON representation. The signed inner
// artifacts keep their own existing canonical codecs and signature purposes.
func (p InitialCheckpointProof) Bytes() ([]byte, error) {
	if p.Version != InitialCheckpointProofVersion || !validDigest(p.BookID) || p.Records == nil || p.KeyHeads == nil || len(p.Records) > MaxStreamsPerBook || len(p.KeyHeads) > MaxStreamsPerBook {
		return nil, ErrInitialCheckpointProof
	}
	raw, err := json.Marshal(p)
	if err != nil || len(raw) > MaxInitialCheckpointProofBytes {
		return nil, ErrInitialCheckpointProof
	}
	return raw, nil
}

// VerifiedInitialCheckpoint captures one complete first-contact view. It is not
// a membership grant for the caller and is never an update/rollback mechanism.
// The underlying state cannot be exported as a reusable authorization source.
// Authorize/Evaluate use the current clock and intersect every permission with
// this temporary view's signed trust-binding lease. Public heads and keys are
// detached facts; they do not independently confer admission.
type VerifiedInitialCheckpoint struct {
	trustBindingDigest addressbook.Digest
	state              membership.State
	book               addressbook.BookID
	checkpoint         membership.Head
	validUntil         time.Time
}

func (v VerifiedInitialCheckpoint) BookID() addressbook.BookID      { return v.book }
func (v VerifiedInitialCheckpoint) CheckpointHead() membership.Head { return v.checkpoint }
func (v VerifiedInitialCheckpoint) ValidUntil() time.Time           { return v.validUntil }
func (v VerifiedInitialCheckpoint) KeySet(node identity.NodeID) (nodekeys.VerifiedKeySet, bool) {
	return v.state.KeySet(node)
}
func (v VerifiedInitialCheckpoint) ControlHeads() []membership.Head { return v.state.ControlHeads() }
func (v VerifiedInitialCheckpoint) Authorize(request membership.Request, now time.Time) (membership.Authorization, membership.Decision) {
	return membership.AuthorizeUntil(v.state, request, now, v.validUntil)
}
func (v VerifiedInitialCheckpoint) Evaluate(request membership.Request, now time.Time) membership.Decision {
	_, decision := v.Authorize(request, now)
	return decision
}
func (VerifiedInitialCheckpoint) MarshalJSON() ([]byte, error) { return nil, ErrInitialCheckpointProof }
func (*VerifiedInitialCheckpoint) UnmarshalJSON([]byte) error  { return ErrInitialCheckpointProof }

func proofWire(encoded string, limit int) ([]byte, error) {
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(limit) {
		return nil, ErrInitialCheckpointProof
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) > limit || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrInitialCheckpointProof
	}
	return raw, nil
}

func proofRootPublic(root identity.PublicIdentity) (ed25519.PublicKey, error) {
	if root.Validate() != nil {
		return nil, ErrInitialCheckpointProof
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(root.PublicKey))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrInitialCheckpointProof
	}
	return ed25519.PublicKey(raw), nil
}

func proofHead(record addressbook.VerifiedRecord) membership.Head {
	h, scope := record.Header(), record.SigningScope()
	return membership.Head{StreamID: h.StreamID, Kind: h.Kind, Owner: h.LogicalOwner, ResourceID: scope.ResourceID, KeyEpoch: h.KeyEpoch, Sequence: h.Sequence, Digest: record.Digest()}
}

func proofGovernanceRecord(ctx context.Context, raw []byte, kind addressbook.Kind, trust VerifiedGovernanceTrust, validator addressbook.PayloadValidator, now time.Time) (addressbook.VerifiedRecord, error) {
	anchor, params := trust.Anchor(), trust.Parameters()
	admin := anchor.Admin
	public, err := proofRootPublic(admin.Identity)
	if err != nil {
		return addressbook.VerifiedRecord{}, err
	}
	expected := addressbook.SigningScope{BookID: anchor.BookID, Kind: kind, LogicalOwner: string(anchor.BookID), SignerNodeID: admin.Identity.NodeID.String(), SignerKeyID: admin.KeyID, KeyEpoch: admin.Generation, Purpose: addressbook.Purpose}
	authorizer := addressbook.AuthorizerFunc(func(_ context.Context, r addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		if r.Scope != expected || r.Tombstone {
			return addressbook.AuthorizedKey{}, ErrInitialCheckpointProof
		}
		return addressbook.AuthorizedKey{Scope: expected, PublicKey: public, NotBefore: admin.NotBefore, ExpiresAt: admin.ExpiresAt, MaxSequenceAdvance: params.Records.MaxSequenceAdvance}, nil
	})
	return addressbook.VerifyRecord(ctx, anchor.BookID, raw, authorizer, validator, now, params.Records)
}

// VerifyInitialCheckpointProof starts from an independently known BookID.
// Neither proof metadata nor a checkpoint's own claimed digest is used as an
// AcceptedSnapshot before the original governance root has verified that head.
func VerifyInitialCheckpointProof(ctx context.Context, expectedBookID string, proofBytes []byte, now time.Time) (VerifiedInitialCheckpoint, error) {
	fail := func(err error) (VerifiedInitialCheckpoint, error) {
		return VerifiedInitialCheckpoint{}, errors.Join(ErrInitialCheckpointProof, err)
	}
	if ctx == nil || !validDigest(expectedBookID) || !validTime(now) || len(proofBytes) == 0 || len(proofBytes) > MaxInitialCheckpointProofBytes {
		return fail(ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	var proof InitialCheckpointProof
	decoder := json.NewDecoder(bytes.NewReader(proofBytes))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&proof) != nil || decoder.Decode(new(any)) != io.EOF {
		return fail(ErrInvalid)
	}
	round, err := proof.Bytes()
	if err != nil || !bytes.Equal(round, proofBytes) || proof.BookID != expectedBookID {
		return fail(ErrInvalid)
	}
	trustWire, err := proofWire(proof.GenesisBindingWireBase64URL, MaxGovernanceTrustBytes)
	if err != nil {
		return fail(err)
	}
	trust, err := VerifyGovernanceTrust(expectedBookID, proof.Genesis, trustWire, now)
	if err != nil {
		return fail(err)
	}
	anchor, params := trust.Anchor(), trust.Parameters()
	if len(proof.Records)+1 > params.MaxControlHeads || len(proof.KeyHeads) > params.MaxControlHeads {
		return fail(ErrLimit)
	}
	policyWire, err := proofWire(proof.PolicyWireBase64URL, params.Records.MaxEnvelopeBytes)
	if err != nil {
		return fail(err)
	}
	var policy membership.Policy
	policyValidator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, payload json.RawMessage, tombstone bool) error {
		if tombstone || DecodeGovernanceJSON(payload, &policy) != nil {
			return ErrInitialCheckpointProof
		}
		commit, e := membership.PolicyCommitment(policy)
		if e != nil || commit != anchor.PolicyCommitment || policy.Epoch != 1 || policy.Admin != anchor.Admin {
			return ErrInitialCheckpointUnsupported
		}
		return nil
	})
	policyRecord, err := proofGovernanceRecord(ctx, policyWire, addressbook.BookPolicy, trust, policyValidator, now)
	if err != nil {
		return fail(err)
	}
	if policyRecord.Header().Sequence != 1 || policyRecord.Header().PreviousDigest != "" || policyRecord.Header().IssuedAt > uint64(now.Unix()) {
		return fail(ErrInitialCheckpointUnsupported)
	}
	policyHead := proofHead(policyRecord)
	cpWire, err := proofWire(proof.CheckpointWireBase64URL, params.Records.MaxEnvelopeBytes)
	if err != nil {
		return fail(err)
	}
	var cp membership.Checkpoint
	cpValidator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, payload json.RawMessage, tombstone bool) error {
		if tombstone || DecodeGovernanceJSON(payload, &cp) != nil {
			return ErrInitialCheckpointProof
		}
		if cp.Version != membership.Version || cp.BookID != anchor.BookID || cp.PolicyEpoch != 1 || cp.PolicyDigest != policyHead.Digest || cp.Sequence == 0 || cp.Sequence >= 1<<53 || cp.Heads == nil || len(cp.Heads) == 0 || len(cp.Heads) > params.MaxControlHeads || cp.RevocationFrontier == nil {
			return ErrInitialCheckpointProof
		}
		if cp.Sequence == 1 && cp.Previous != "" || cp.Sequence > 1 && !validDigest(string(cp.Previous)) {
			return ErrInitialCheckpointProof
		}
		for index, head := range cp.Heads {
			stream, e := addressbook.StreamID(anchor.BookID, head.Kind, head.Owner, head.ResourceID)
			if e != nil || stream != head.StreamID || head.Kind == addressbook.BookCheckpoint || !validDigest(string(head.Digest)) || head.KeyEpoch == 0 || head.KeyEpoch >= 1<<53 || head.Sequence == 0 || head.Sequence >= 1<<53 || index > 0 && cp.Heads[index-1].StreamID >= head.StreamID {
				return ErrInitialCheckpointProof
			}
		}
		root, e := membership.ControlRoot(cp.Heads)
		if e != nil || root != cp.ControlRoot || !slices.Contains(cp.Heads, policyHead) {
			return ErrInitialCheckpointProof
		}
		return nil
	})
	cpRecord, err := proofGovernanceRecord(ctx, cpWire, addressbook.BookCheckpoint, trust, cpValidator, now)
	if err != nil {
		return fail(err)
	}
	h := cpRecord.Header()
	stamp := uint64(now.Unix())
	if h.Sequence != cp.Sequence || h.PreviousDigest != cp.Previous || h.IssuedAt > stamp || stamp-h.IssuedAt >= uint64(params.MaxCheckpointAge/time.Second) || h.ValidUntil-h.IssuedAt > uint64(params.MaxCheckpointLifetime/time.Second) {
		return fail(&membership.Error{Reason: membership.CheckpointStale})
	}
	if len(proof.Records) != len(cp.Heads)-1 {
		return fail(ErrInitialCheckpointIncomplete)
	}
	heads := make(map[addressbook.Digest]membership.Head, len(cp.Heads))
	for _, head := range cp.Heads {
		heads[head.StreamID] = head
	}
	delete(heads, policyHead.StreamID)
	wires := [][]byte{policyWire, cpWire}
	keyWires := make(map[identity.NodeID][]byte)
	keyHeads := make(map[identity.NodeID]membership.Head)
	// This pass matches exactly one supplied wire to each authenticated head.
	// Non-key records are fully signature/schema/authority verified by Bootstrap.
	for _, item := range proof.Records {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		wire, e := proofWire(item.WireBase64URL, params.Records.MaxEnvelopeBytes)
		if e != nil {
			return fail(e)
		}
		var preview struct {
			addressbook.Header
			Payload json.RawMessage `json:"canonical_payload"`
		}
		if json.Unmarshal(wire, &preview) != nil {
			return fail(ErrInvalid)
		}
		head, exists := heads[preview.StreamID]
		if !exists || preview.BookID != anchor.BookID || preview.Kind != head.Kind || preview.LogicalOwner != head.Owner || preview.KeyEpoch != head.KeyEpoch || preview.Sequence != head.Sequence || item.Kind != head.Kind || item.Digest != head.Digest {
			return fail(ErrInitialCheckpointIncomplete)
		}
		delete(heads, preview.StreamID)
		wires = append(wires, wire)
		if head.Kind == addressbook.NodeKeySet {
			node := identity.NodeID(head.Owner)
			if _, duplicate := keyWires[node]; duplicate {
				return fail(ErrInvalid)
			}
			keyWires[node], keyHeads[node] = wire, head
		}
	}
	if len(heads) != 0 || len(keyWires) != len(proof.KeyHeads) {
		return fail(ErrInitialCheckpointIncomplete)
	}
	verifiedKeys := make([]nodekeys.VerifiedKeySet, 0, len(proof.KeyHeads))
	seen := make(map[identity.NodeID]bool, len(proof.KeyHeads))
	for _, meta := range proof.KeyHeads {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		wire, exists := keyWires[meta.NodeID]
		head := keyHeads[meta.NodeID]
		if !exists || seen[meta.NodeID] || meta.Root.NodeID != meta.NodeID || meta.Root.Validate() != nil || meta.Epoch != head.KeyEpoch || !validDigest(meta.Digest) {
			return fail(ErrInvalid)
		}
		seen[meta.NodeID] = true
		keys, e := verifyProofKeySet(ctx, wire, head, meta, anchor, params)
		if e != nil {
			return fail(e)
		}
		verifiedKeys = append(verifiedKeys, keys)
	}
	// Only now do the independently verified policy/checkpoint and exact
	// checkpoint-committed keysets become trusted Bootstrap inputs.
	state, err := membership.Bootstrap(ctx, membership.BootstrapAnchor{Genesis: anchor, PolicyHead: policyHead, PolicySigner: anchor.Admin, CurrentAdmin: anchor.Admin, CheckpointHead: proofHead(cpRecord), ControlRoot: cp.ControlRoot, OperationalKeys: verifiedKeys}, params, wires, now)
	if err != nil {
		return fail(err)
	}
	if state.HasQuarantine() || !slices.Equal(state.ControlHeads(), cp.Heads) {
		return fail(ErrInitialCheckpointIncomplete)
	}
	return VerifiedInitialCheckpoint{state: state, book: anchor.BookID, checkpoint: proofHead(cpRecord), validUntil: trust.ValidUntil(), trustBindingDigest: trust.BindingDigest()}, nil
}

func verifyProofKeySet(ctx context.Context, wire []byte, head membership.Head, meta InitialCheckpointKeyHead, anchor membership.GenesisAnchor, params membership.Parameters) (nodekeys.VerifiedKeySet, error) {
	public, err := proofRootPublic(meta.Root)
	if err != nil {
		return nodekeys.VerifiedKeySet{}, err
	}
	var preview addressbook.Header
	if json.Unmarshal(wire, &preview) != nil || preview.IssuedAt < anchor.Admin.NotBefore || preview.IssuedAt >= 253402300799 {
		return nodekeys.VerifiedKeySet{}, ErrInvalid
	}
	expected := addressbook.SigningScope{BookID: anchor.BookID, Kind: addressbook.NodeKeySet, LogicalOwner: meta.NodeID.String(), SignerNodeID: meta.NodeID.String(), SignerKeyID: rootRecordKeyID, KeyEpoch: head.KeyEpoch, Purpose: addressbook.Purpose}
	verifyRoot := addressbook.AuthorizerFunc(func(_ context.Context, r addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		if r.Scope != expected || r.Tombstone {
			return addressbook.AuthorizedKey{}, ErrInitialCheckpointProof
		}
		return addressbook.AuthorizedKey{Scope: expected, PublicKey: public, NotBefore: anchor.Admin.NotBefore, ExpiresAt: 253402300799, MaxSequenceAdvance: params.Records.MaxSequenceAdvance}, nil
	})
	validator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, payload json.RawMessage, tombstone bool) error {
		if tombstone {
			return ErrInvalid
		}
		_, e := membership.NewKeySetPayload(payload)
		return e
	})
	record, err := addressbook.VerifyRecord(ctx, anchor.BookID, wire, verifyRoot, validator, time.Unix(int64(preview.IssuedAt), 0), params.Records)
	if err != nil || proofHead(record) != head {
		return nodekeys.VerifiedKeySet{}, errors.Join(ErrInitialCheckpointProof, err)
	}
	// The outer signature and fresh governance head now authenticate the entire
	// payload. Meta cannot select a different epoch/digest: nodekeys recomputes
	// its own canonical digest and root signature before accepting the context.
	var inner struct {
		KeySet nodekeys.PublicKeySet `json:"key_set"`
	}
	if json.Unmarshal(record.Payload(), &inner) != nil {
		return nodekeys.VerifiedKeySet{}, ErrInvalid
	}
	at := inner.KeySet.NotBefore
	for _, key := range inner.KeySet.Keys {
		at = max(at, key.NotBefore)
	}
	if at == 0 || at >= 253402300799 {
		return nodekeys.VerifiedKeySet{}, ErrInvalid
	}
	return nodekeys.Verify(record.Payload(), nodekeys.VerificationContext{TrustedRoot: meta.Root, ExpectedBookID: string(anchor.BookID), ExpectedNodeID: meta.NodeID, AcceptedEpoch: meta.Epoch, AcceptedDigest: meta.Digest, Now: time.Unix(int64(at), 0)})
}

func (manager *Manager) ExportInitialCheckpointProof(ctx context.Context, id string, now time.Time) (InitialCheckpointProof, error) {
	if !validDigest(id) || !validTime(now) {
		return InitialCheckpointProof{}, ErrInvalid
	}
	var result InitialCheckpointProof
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, exists := current.Books[id]
		if !exists {
			return ErrUnknownBook
		}
		result, err = initialProofForEntry(ctx, entry, now)
		return err
	})
	if err != nil {
		return InitialCheckpointProof{}, err
	}
	return result, nil
}

// initialProofForEntry builds and verifies a public proof from an immutable
// candidate. It performs no store access and is safe inside ConfigLock.
func initialProofForEntry(ctx context.Context, entry bookEntry, now time.Time) (InitialCheckpointProof, error) {
	id := entry.Genesis.Genesis.BookID
	if ctx == nil || !validDigest(id) || !validTime(now) {
		return InitialCheckpointProof{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return InitialCheckpointProof{}, err
	}
	state, err := restoreGovernance(entry)
	if err != nil {
		return InitialCheckpointProof{}, err
	}
	if state.HasQuarantine() {
		return InitialCheckpointProof{}, addressbook.ErrQuarantined
	}
	policy, err := currentGovernancePolicy(state)
	if err != nil {
		return InitialCheckpointProof{}, err
	}
	if policy.Epoch != 1 || policy.Admin != entry.Governance.Anchor.Admin {
		return InitialCheckpointProof{}, ErrInitialCheckpointUnsupported
	}
	policyHead, exists := state.Head(addressbook.BookPolicy, id, "")
	if !exists {
		return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
	}
	cpHead, exists := state.Head(addressbook.BookCheckpoint, id, "")
	if !exists {
		return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
	}
	policyWire, exists := state.Record(policyHead)
	if !exists {
		return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
	}
	cpWire, exists := state.Record(cpHead)
	if !exists {
		return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
	}
	var envelope struct {
		Payload membership.Checkpoint `json:"canonical_payload"`
	}
	if json.Unmarshal(cpWire, &envelope) != nil || !slices.Equal(envelope.Payload.Heads, state.ControlHeads()) {
		return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
	}
	result := InitialCheckpointProof{Version: InitialCheckpointProofVersion, BookID: id, Genesis: entry.Genesis, GenesisBindingWireBase64URL: base64.RawURLEncoding.EncodeToString(entry.Governance.TrustBinding), PolicyWireBase64URL: base64.RawURLEncoding.EncodeToString(policyWire), CheckpointWireBase64URL: base64.RawURLEncoding.EncodeToString(cpWire), Records: []PublicRecordExport{}, KeyHeads: []InitialCheckpointKeyHead{}}
	for _, head := range state.ControlHeads() {
		if head == policyHead {
			continue
		}
		wire, exists := state.Record(head)
		if !exists {
			return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
		}
		result.Records = append(result.Records, PublicRecordExport{Kind: head.Kind, Digest: head.Digest, WireBase64URL: base64.RawURLEncoding.EncodeToString(wire)})
		if head.Kind == addressbook.NodeKeySet {
			keys, exists := state.KeySet(identity.NodeID(head.Owner))
			if !exists {
				return InitialCheckpointProof{}, ErrInitialCheckpointIncomplete
			}
			result.KeyHeads = append(result.KeyHeads, InitialCheckpointKeyHead{NodeID: keys.Public().NodeID, Root: keys.Root(), Epoch: keys.Public().Epoch, Digest: keys.Digest()})
		}
	}
	slices.SortFunc(result.KeyHeads, func(a, b InitialCheckpointKeyHead) int { return strings.Compare(a.NodeID.String(), b.NodeID.String()) })
	wire, err := result.Bytes()
	if err != nil {
		return InitialCheckpointProof{}, err
	}
	if _, err = VerifyInitialCheckpointProof(ctx, id, wire, now); err != nil {
		return InitialCheckpointProof{}, err
	}
	return result, nil
}
