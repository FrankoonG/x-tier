package membership

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// LocalSnapshotFence must be stored in the caller's protected monotonic
// inventory/fence transaction. A fence supplied by the snapshot sender or
// read only from the same replaceable data does not establish local trust.
type LocalSnapshotFence struct {
	BookID   addressbook.BookID `json:"book_id"`
	Revision uint64             `json:"revision"`
	Digest   addressbook.Digest `json:"digest"`
}
type savedWitness struct {
	Scope              addressbook.SigningScope `json:"scope"`
	PublicKey          []byte                   `json:"public_key"`
	NotBefore          uint64                   `json:"not_before"`
	ExpiresAt          uint64                   `json:"expires_at"`
	MaxSequenceAdvance uint64                   `json:"max_sequence_advance"`
	VerifiedAt         uint64                   `json:"verified_at"`
}
type savedFact struct {
	Head    Head         `json:"head"`
	Wire    []byte       `json:"wire"`
	Witness savedWitness `json:"witness"`
}
type savedKeyHead struct {
	Node   identity.NodeID `json:"node_id"`
	Epoch  uint64          `json:"epoch"`
	Digest string          `json:"digest"`
}
type localDocument struct {
	Version          uint32                    `json:"version"`
	BookID           addressbook.BookID        `json:"book_id"`
	Revision         uint64                    `json:"revision"`
	AnchorDigest     addressbook.Digest        `json:"anchor_digest"`
	ParametersDigest addressbook.Digest        `json:"parameters_digest"`
	Records          addressbook.Snapshot      `json:"records"`
	Facts            []savedFact               `json:"facts"`
	History          []savedFact               `json:"history,omitempty"`
	Roots            []identity.PublicIdentity `json:"roots"`
	Keys             []savedKeyHead            `json:"key_heads"`
	Authorities      []PolicyAuthority         `json:"authorities"`
	Policy           addressbook.Digest        `json:"policy_digest"`
	Checkpoint       addressbook.Digest        `json:"checkpoint_digest"`
	PolicySigner     Authority                 `json:"policy_signer"`
	Revocations      []RevocationTarget        `json:"revocations"`
	TaintedGrants    []GrantRef                `json:"tainted_grants"`
	TaintedNodes     []identity.NodeID         `json:"tainted_nodes"`
	Quarantined      bool                      `json:"quarantined"`
}

func localDigest(raw []byte) addressbook.Digest {
	h := sha256.New()
	_, _ = h.Write([]byte("xtier/membership/local-snapshot/v1\x00"))
	_, _ = h.Write(raw)
	return addressbook.Digest(hex.EncodeToString(h.Sum(nil)))
}
func snapshotError() error { return reject(InsufficientProof) }

func EncodeLocalSnapshot(state State) ([]byte, LocalSnapshotFence, error) {
	if !state.initialized || state.revision == 0 || !state.parameters.valid() {
		return nil, LocalSnapshotFence{}, snapshotError()
	}
	records, err := addressbook.EncodeSnapshot(state.records, state.parameters.Records)
	if err != nil {
		return nil, LocalSnapshotFence{}, err
	}
	anchorDigest, err := commitment("xtier/membership/local-anchor/v1", state.anchor)
	if err != nil {
		return nil, LocalSnapshotFence{}, err
	}
	parametersDigest, err := commitment("xtier/membership/local-parameters/v1", state.parameters)
	if err != nil {
		return nil, LocalSnapshotFence{}, err
	}
	doc := localDocument{Version: 1, BookID: state.anchor.BookID, Revision: state.revision, AnchorDigest: anchorDigest, ParametersDigest: parametersDigest, Records: records, Policy: state.policyDigest, Checkpoint: state.checkpointDigest, PolicySigner: state.policySigner, Quarantined: state.quarantined,
		Facts: []savedFact{}, Roots: []identity.PublicIdentity{}, Keys: []savedKeyHead{}, Authorities: []PolicyAuthority{}, Revocations: []RevocationTarget{}, TaintedGrants: []GrantRef{}, TaintedNodes: []identity.NodeID{}}
	for _, f := range state.facts {
		w := f.witness
		doc.Facts = append(doc.Facts, savedFact{Head: f.head, Wire: append([]byte(nil), f.wire...), Witness: savedWitness{Scope: w.Scope, PublicKey: append([]byte(nil), w.PublicKey...), NotBefore: w.NotBefore, ExpiresAt: w.ExpiresAt, MaxSequenceAdvance: w.MaxSequenceAdvance, VerifiedAt: f.verifiedAt}})
	}
	for _, f := range state.history {
		w := f.witness
		doc.History = append(doc.History, savedFact{Head: f.head, Wire: bytes.Clone(f.wire), Witness: savedWitness{Scope: w.Scope, PublicKey: bytes.Clone(w.PublicKey), NotBefore: w.NotBefore, ExpiresAt: w.ExpiresAt, MaxSequenceAdvance: w.MaxSequenceAdvance, VerifiedAt: f.verifiedAt}})
	}
	slices.SortFunc(doc.Facts, func(a, b savedFact) int { return strings.Compare(string(a.Head.Digest), string(b.Head.Digest)) })
	for _, root := range state.roots {
		doc.Roots = append(doc.Roots, root)
	}
	slices.SortFunc(doc.Roots, func(a, b identity.PublicIdentity) int { return strings.Compare(string(a.NodeID), string(b.NodeID)) })
	for node, key := range state.keys {
		doc.Keys = append(doc.Keys, savedKeyHead{node, key.Public().Epoch, key.Digest()})
	}
	slices.SortFunc(doc.Keys, func(a, b savedKeyHead) int { return strings.Compare(string(a.Node), string(b.Node)) })
	for epoch, authority := range state.authorities {
		doc.Authorities = append(doc.Authorities, PolicyAuthority{epoch, authority})
	}
	slices.SortFunc(doc.Authorities, func(a, b PolicyAuthority) int {
		if a.Epoch < b.Epoch {
			return -1
		}
		if a.Epoch > b.Epoch {
			return 1
		}
		return 0
	})
	for _, target := range state.revocations {
		doc.Revocations = append(doc.Revocations, target)
	}
	sortTargets(doc.Revocations)
	for ref := range state.taintedGrants {
		doc.TaintedGrants = append(doc.TaintedGrants, ref)
	}
	sortRefs(doc.TaintedGrants)
	for node := range state.taintedNodes {
		doc.TaintedNodes = append(doc.TaintedNodes, node)
	}
	slices.Sort(doc.TaintedNodes)
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, LocalSnapshotFence{}, snapshotError()
	}
	// Reserve enough space to persist a contradictory signed branch and its
	// base64-wrapped shared snapshot witness. Full storage cannot drop taint.
	reserve := 0
	for stream := range state.heads {
		if _, _, fork := state.records.ForkEvidence(stream); !fork {
			reserve += 2 * (state.parameters.Records.MaxEnvelopeBytes + 1024)
		}
	}
	if len(raw)+reserve > state.parameters.Records.MaxSnapshotBytes {
		return nil, LocalSnapshotFence{}, reject(LimitExceeded)
	}
	return raw, LocalSnapshotFence{BookID: state.anchor.BookID, Revision: state.revision, Digest: localDigest(raw)}, nil
}
func sortTargets(targets []RevocationTarget) {
	slices.SortFunc(targets, func(a, b RevocationTarget) int { return strings.Compare(revocationID(a), revocationID(b)) })
}

// RestoreLocalSnapshot consumes an externally authenticated fence, never a
// peer-supplied bootstrap assertion. Historical verification is for recovered
// facts only; Evaluate always requires the real current operation clock.
func RestoreLocalSnapshot(raw []byte, fence LocalSnapshotFence, anchor GenesisAnchor, parameters Parameters) (State, error) {
	if !parameters.valid() || fence.Revision == 0 || fence.Revision > maxInteger || fence.BookID != anchor.BookID || !validDigest(fence.Digest) || len(raw) == 0 || len(raw) > parameters.Records.MaxSnapshotBytes || localDigest(raw) != fence.Digest {
		return State{}, snapshotError()
	}
	state, err := New(anchor, parameters)
	if err != nil {
		return State{}, err
	}
	var doc localDocument
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&doc) != nil || decoder.Decode(new(any)) != io.EOF {
		return State{}, snapshotError()
	}
	round, err := json.Marshal(doc)
	if err != nil || !bytes.Equal(raw, round) {
		return State{}, snapshotError()
	}
	a, _ := commitment("xtier/membership/local-anchor/v1", anchor)
	p, _ := commitment("xtier/membership/local-parameters/v1", parameters)
	if doc.Version != 1 || doc.BookID != anchor.BookID || doc.Revision != fence.Revision || doc.AnchorDigest != a || doc.ParametersDigest != p || doc.Records.Fence.BookID != doc.BookID || doc.Records.Fence.Revision != doc.Revision || !validDigest(doc.Policy) || doc.Checkpoint != "" && !validDigest(doc.Checkpoint) || !validAuthority(doc.PolicySigner) {
		return State{}, snapshotError()
	}
	if doc.Facts == nil || len(doc.Facts) > parameters.MaxDependencies || doc.Roots == nil || len(doc.Roots) > parameters.MaxDependencies || doc.Keys == nil || len(doc.Keys) > parameters.MaxControlHeads || doc.Authorities == nil || len(doc.Authorities) > parameters.MaxDependencies || doc.Revocations == nil || len(doc.Revocations) > parameters.MaxRevocations || doc.TaintedNodes == nil || doc.TaintedGrants == nil {
		return State{}, reject(LimitExceeded)
	}
	state.records, err = addressbook.RestoreSnapshot(doc.Records, parameters.Records)
	if err != nil {
		return State{}, snapshotError()
	}
	state.revision = doc.Revision
	state.policyDigest = doc.Policy
	state.checkpointDigest = doc.Checkpoint
	state.policySigner = doc.PolicySigner
	if len(doc.History) > MaxControlHistoryRecords {
		return State{}, snapshotError()
	}
	historyBytes := 0
	seenHistory := map[addressbook.Digest]bool{}
	for _, saved := range doc.History {
		historyBytes += len(saved.Wire) + 512
		if historyBytes > MaxControlHistoryBytes || seenHistory[saved.Head.Digest] {
			return State{}, snapshotError()
		}
		f, err := restoreFact(saved, anchor.BookID, parameters)
		if err != nil {
			return State{}, err
		}
		seenHistory[f.head.Digest] = true
		state.history = append(state.history, f)
	}
	state.roots = map[identity.NodeID]identity.PublicIdentity{}
	for _, root := range doc.Roots {
		if root.Validate() != nil {
			return State{}, snapshotError()
		}
		if _, duplicate := state.roots[root.NodeID]; duplicate {
			return State{}, snapshotError()
		}
		state.roots[root.NodeID] = root
	}
	if state.roots[anchor.Admin.Identity.NodeID] != anchor.Admin.Identity {
		return State{}, snapshotError()
	}
	state.authorities = map[uint64]Authority{}
	for _, item := range doc.Authorities {
		if item.Epoch == 0 || item.Epoch > maxInteger || !validAuthority(item.Authority) {
			return State{}, snapshotError()
		}
		if _, duplicate := state.authorities[item.Epoch]; duplicate {
			return State{}, snapshotError()
		}
		state.authorities[item.Epoch] = item.Authority
	}
	if state.authorities[1] != anchor.Admin {
		return State{}, snapshotError()
	}
	for _, saved := range doc.Facts {
		if _, duplicate := state.facts[saved.Head.Digest]; duplicate {
			return State{}, snapshotError()
		}
		f, err := restoreFact(saved, anchor.BookID, parameters)
		if err != nil {
			return State{}, err
		}
		// Reject snapshots produced by an older role-confused verifier: a
		// protected fence cannot upgrade an operational key to governance.
		authority := state.authorities[payloadEpoch(f.payload)]
		governanceKey := governanceSigned(f.header, authority) && bytes.Equal(f.witness.PublicKey, authorityPublic(authority))
		switch p := f.payload.(type) {
		case *MembershipGrant:
			if emptyRef(p.Parent) && !governanceKey {
				return State{}, snapshotError()
			}
		case *CapabilityGrant, *Checkpoint:
			if !governanceKey {
				return State{}, snapshotError()
			}
		case *Revocation:
			if !governanceKey {
				for _, target := range p.Targets {
					if target.Kind != RevokeGrant || target.Grant.Issuer != p.Issuer {
						return State{}, snapshotError()
					}
				}
			}
		}
		state.facts[f.head.Digest] = f
		current, found := state.records.Lookup(f.head.StreamID, time.Unix(int64(f.verifiedAt), 0))
		if found && current.Digest == f.head.Digest {
			if current.Header != f.header {
				return State{}, snapshotError()
			}
			state.heads[f.head.StreamID] = f.head.Digest
			switch value := f.payload.(type) {
			case *CapabilityGrant:
				ref := GrantRef{value.Issuer, value.ID}
				if _, collision := state.memberships[ref]; collision {
					return State{}, snapshotError()
				}
				state.capabilities[ref] = f.head.Digest
			case *MembershipGrant:
				ref := GrantRef{value.Issuer, value.ID}
				if _, collision := state.capabilities[ref]; collision {
					return State{}, snapshotError()
				}
				state.memberships[ref] = f.head.Digest
				if state.roots[value.Subject.NodeID] != value.Subject {
					return State{}, snapshotError()
				}
			case *Revocation:
				state.frontiers[f.head.StreamID] = value
				for _, target := range value.Targets {
					id := revocationID(target)
					prior := state.revocations[id]
					target.Emergency = target.Emergency || prior.Emergency
					state.revocations[id] = target
				}
			}
		}
	}
	if len(state.heads) != state.records.Len() || len(state.heads) > parameters.MaxControlHeads+1 {
		return State{}, snapshotError()
	}
	for _, f := range state.facts {
		if rev, ok := f.payload.(*Revocation); ok {
			if err := state.validateRevoker(f.header, rev); err != nil {
				return State{}, snapshotError()
			}
		}
	}
	policy, ok := state.policy()
	if !ok || state.heads[state.facts[doc.Policy].head.StreamID] != doc.Policy || state.authorities[policy.Epoch] != policy.Admin || state.roots[policy.Admin.Identity.NodeID] != policy.Admin.Identity {
		return State{}, snapshotError()
	}
	policyFact := state.facts[doc.Policy]
	if policyFact.header.SignerNodeID != string(doc.PolicySigner.Identity.NodeID) || policyFact.header.SignerKeyID != doc.PolicySigner.KeyID || policyFact.header.KeyEpoch != doc.PolicySigner.Generation || !bytes.Equal(policyFact.witness.PublicKey, authorityPublic(doc.PolicySigner)) {
		return State{}, snapshotError()
	}
	if doc.Checkpoint != "" {
		cp, ok := state.checkpoint()
		if !ok || state.heads[state.facts[doc.Checkpoint].head.StreamID] != doc.Checkpoint {
			return State{}, snapshotError()
		}
		root, _ := ControlRoot(cp.Heads)
		if root != cp.ControlRoot {
			return State{}, snapshotError()
		}
	}
	keep := map[addressbook.Digest]bool{}
	for _, digest := range state.heads {
		keep[digest] = true
	}
	if cp, ok := state.checkpoint(); ok {
		for _, head := range cp.Heads {
			keep[head.Digest] = true
		}
	}
	for digest := range state.facts {
		if !keep[digest] {
			return State{}, snapshotError()
		}
	}
	for _, saved := range doc.Keys {
		if _, duplicate := state.keys[saved.Node]; duplicate {
			return State{}, snapshotError()
		}
		head, found := state.Head(addressbook.NodeKeySet, string(saved.Node), "")
		if !found {
			return State{}, snapshotError()
		}
		f := state.facts[head.Digest]
		payload, ok := f.payload.(*KeySet)
		if !ok || head.KeyEpoch != saved.Epoch {
			return State{}, snapshotError()
		}
		root, exists := state.roots[saved.Node]
		if !exists || !bytes.Equal(f.witness.PublicKey, authorityPublic(Authority{Identity: root})) {
			return State{}, snapshotError()
		}
		at := payload.claims.NotBefore
		for _, key := range payload.claims.Keys {
			at = max(at, key.NotBefore)
		}
		verified, err := nodekeys.Verify(payload.raw, nodekeys.VerificationContext{TrustedRoot: root, ExpectedBookID: string(anchor.BookID), ExpectedNodeID: saved.Node, AcceptedEpoch: saved.Epoch, AcceptedDigest: saved.Digest, Now: time.Unix(int64(at), 0)})
		if err != nil {
			return State{}, snapshotError()
		}
		state.keys[saved.Node] = verified
	}
	for _, digest := range state.heads {
		f := state.facts[digest]
		if f.head.Kind == addressbook.NodeKeySet {
			if _, exists := state.keys[identity.NodeID(f.head.Owner)]; !exists {
				return State{}, snapshotError()
			}
		}
	}
	if err := restoreTaint(&state); err != nil {
		return State{}, err
	}
	if state.quarantined != doc.Quarantined || len(state.taintedGrants) != len(doc.TaintedGrants) || len(state.taintedNodes) != len(doc.TaintedNodes) {
		return State{}, snapshotError()
	}
	for _, ref := range doc.TaintedGrants {
		if !state.taintedGrants[ref] {
			return State{}, snapshotError()
		}
	}
	for _, node := range doc.TaintedNodes {
		if !state.taintedNodes[node] {
			return State{}, snapshotError()
		}
	}
	if len(state.revocations) != len(doc.Revocations) {
		return State{}, snapshotError()
	}
	for _, target := range doc.Revocations {
		if state.revocations[revocationID(target)] != target {
			return State{}, snapshotError()
		}
	}
	encoded, restoredFence, err := EncodeLocalSnapshot(state)
	if err != nil || restoredFence != fence || !bytes.Equal(encoded, raw) {
		return State{}, snapshotError()
	}
	return state, nil
}

func restoreFact(saved savedFact, book addressbook.BookID, parameters Parameters) (fact, error) {
	w := saved.Witness
	if !validHead(book, saved.Head) || len(saved.Wire) == 0 || len(saved.Wire) > parameters.Records.MaxEnvelopeBytes || len(w.PublicKey) != ed25519.PublicKeySize || w.NotBefore == 0 || w.ExpiresAt <= w.NotBefore || w.VerifiedAt == 0 || w.VerifiedAt >= maxUnix || w.MaxSequenceAdvance != parameters.Records.MaxSequenceAdvance {
		return fact{}, snapshotError()
	}
	var input previewEnvelope
	if json.Unmarshal(saved.Wire, &input) != nil || input.BookID != book {
		return fact{}, snapshotError()
	}
	payload, err := decodePayload(input.Kind, input.Payload)
	if err != nil {
		return fact{}, snapshotError()
	}
	authority := addressbook.AuthorizedKey{Scope: w.Scope, PublicKey: append(ed25519.PublicKey(nil), w.PublicKey...), NotBefore: w.NotBefore, ExpiresAt: w.ExpiresAt, MaxSequenceAdvance: w.MaxSequenceAdvance, AcceptedSnapshot: &addressbook.HeadAuthorization{KeyEpoch: saved.Head.KeyEpoch, Sequence: saved.Head.Sequence, Digest: saved.Head.Digest}}
	validator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, _ json.RawMessage, tombstone bool) error {
		if tombstone {
			return snapshotError()
		}
		return validateStatic(input.Header, payload, parameters)
	})
	empty, _ := addressbook.NewState(book)
	_, result, err := addressbook.Apply(context.Background(), empty, saved.Wire, addressbook.AuthorizerFunc(func(context.Context, addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		return authority, nil
	}), validator, time.Unix(int64(w.VerifiedAt), 0), parameters.Records)
	if err != nil {
		return fact{}, snapshotError()
	}
	resource := ""
	switch p := payload.(type) {
	case *CapabilityGrant:
		resource = p.ID
	case *MembershipGrant:
		resource = p.ID
	case *Revocation:
		resource = p.ResourceID
	}
	head := Head{StreamID: input.StreamID, Kind: input.Kind, Owner: input.LogicalOwner, ResourceID: resource, KeyEpoch: input.KeyEpoch, Sequence: input.Sequence, Digest: result.Digest}
	if head != saved.Head {
		return fact{}, snapshotError()
	}
	authority.AcceptedSnapshot = nil
	return fact{head: head, header: input.Header, payload: payload, wire: append([]byte(nil), saved.Wire...), witness: authority, verifiedAt: w.VerifiedAt}, nil
}
func restoreTaint(state *State) error {
	for stream := range state.heads {
		first, second, fork := state.records.ForkEvidence(stream)
		if !fork {
			continue
		}
		for _, wire := range [][]byte{first, second} {
			var preview previewEnvelope
			if json.Unmarshal(wire, &preview) != nil {
				return snapshotError()
			}
			payload, err := decodePayload(preview.Kind, preview.Payload)
			if err != nil || validateStatic(preview.Header, payload, state.parameters) != nil {
				return snapshotError()
			}
		}
		f := state.facts[state.heads[stream]]
		switch p := f.payload.(type) {
		case *Policy, *Checkpoint:
			state.quarantined = true
		case *Revocation:
			if p.ResourceID == GovernanceRevocations {
				state.quarantined = true
			} else {
				state.taintedNodes[p.Issuer] = true
			}
		case *KeySet:
			state.taintedNodes[p.claims.NodeID] = true
		case *CapabilityGrant:
			state.taintedGrants[GrantRef{p.Issuer, p.ID}] = true
		case *MembershipGrant:
			state.taintedGrants[GrantRef{p.Issuer, p.ID}] = true
		default:
			return snapshotError()
		}
	}
	return nil
}
