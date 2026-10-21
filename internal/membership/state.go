package membership

import (
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type fact struct {
	head       Head
	header     addressbook.Header
	payload    Payload
	wire       []byte
	witness    addressbook.AuthorizedKey
	verifiedAt uint64
}
type State struct {
	anchor                         GenesisAnchor
	parameters                     Parameters
	records                        addressbook.State
	revision                       uint64
	facts                          map[addressbook.Digest]fact
	history                        []fact
	heads                          map[addressbook.Digest]addressbook.Digest
	roots                          map[identity.NodeID]identity.PublicIdentity
	keys                           map[identity.NodeID]nodekeys.VerifiedKeySet
	authorities                    map[uint64]Authority
	capabilities                   map[GrantRef]addressbook.Digest
	memberships                    map[GrantRef]addressbook.Digest
	revocations                    map[string]RevocationTarget
	frontiers                      map[addressbook.Digest]*Revocation
	taintedGrants                  map[GrantRef]bool
	taintedNodes                   map[identity.NodeID]bool
	policyDigest, checkpointDigest addressbook.Digest
	policySigner                   Authority
	quarantined                    bool
	initialized                    bool
}

func New(anchor GenesisAnchor, parameters Parameters) (State, error) {
	if !validDigest(addressbook.Digest(anchor.BookID)) || !validDigest(anchor.PolicyCommitment) || !validAuthority(anchor.Admin) || anchor.Admin.Generation != 1 || !parameters.valid() {
		return State{}, reject(UntrustedGenesis)
	}
	records, err := addressbook.NewState(anchor.BookID)
	if err != nil {
		return State{}, reject(UntrustedGenesis)
	}
	return State{anchor: anchor, parameters: cloneParameters(parameters), records: records, facts: map[addressbook.Digest]fact{}, heads: map[addressbook.Digest]addressbook.Digest{}, roots: map[identity.NodeID]identity.PublicIdentity{anchor.Admin.Identity.NodeID: anchor.Admin.Identity}, keys: map[identity.NodeID]nodekeys.VerifiedKeySet{}, authorities: map[uint64]Authority{1: anchor.Admin}, capabilities: map[GrantRef]addressbook.Digest{}, memberships: map[GrantRef]addressbook.Digest{}, revocations: map[string]RevocationTarget{}, frontiers: map[addressbook.Digest]*Revocation{}, taintedGrants: map[GrantRef]bool{}, taintedNodes: map[identity.NodeID]bool{}, initialized: true}, nil
}
func cloneMap[K comparable, V any](old map[K]V) map[K]V {
	next := make(map[K]V, len(old))
	for k, v := range old {
		next[k] = v
	}
	return next
}
func (s State) clone() State {
	s.facts = cloneMap(s.facts)
	s.heads = cloneMap(s.heads)
	s.roots = cloneMap(s.roots)
	s.keys = cloneMap(s.keys)
	s.authorities = cloneMap(s.authorities)
	s.capabilities = cloneMap(s.capabilities)
	s.memberships = cloneMap(s.memberships)
	s.revocations = cloneMap(s.revocations)
	s.frontiers = cloneMap(s.frontiers)
	s.taintedGrants = cloneMap(s.taintedGrants)
	s.taintedNodes = cloneMap(s.taintedNodes)
	return s
}
func (s State) Revision() uint64           { return s.revision }
func (s State) BookID() addressbook.BookID { return s.anchor.BookID }
func (s State) HasQuarantine() bool {
	if s.quarantined || len(s.taintedGrants) > 0 || len(s.taintedNodes) > 0 {
		return true
	}
	for stream := range s.heads {
		if _, _, found := s.records.ForkEvidence(stream); found {
			return true
		}
	}
	return false
}
func (s State) Head(kind addressbook.Kind, owner, resource string) (Head, bool) {
	stream, err := addressbook.StreamID(s.anchor.BookID, kind, owner, resource)
	if err != nil {
		return Head{}, false
	}
	digest, ok := s.heads[stream]
	if !ok {
		return Head{}, false
	}
	return s.facts[digest].head, true
}
func (s State) ControlHeads() []Head {
	heads := make([]Head, 0, len(s.heads))
	for _, d := range s.heads {
		f := s.facts[d]
		if f.head.Kind != addressbook.BookCheckpoint {
			heads = append(heads, f.head)
		}
	}
	slices.SortFunc(heads, func(a, b Head) int { return strings.Compare(string(a.StreamID), string(b.StreamID)) })
	return heads
}
func (s State) Record(head Head) ([]byte, bool) {
	f, ok := s.facts[head.Digest]
	if !ok || f.head != head {
		return nil, false
	}
	return append([]byte(nil), f.wire...), true
}
func (s State) policy() (*Policy, bool) {
	f, ok := s.facts[s.policyDigest]
	if !ok {
		return nil, false
	}
	p, ok := f.payload.(*Policy)
	return p, ok
}
func (s State) checkpoint() (*Checkpoint, bool) {
	f, ok := s.facts[s.checkpointDigest]
	if !ok {
		return nil, false
	}
	p, ok := f.payload.(*Checkpoint)
	return p, ok
}
func (s State) admin() Authority {
	if p, ok := s.policy(); ok {
		return p.Admin
	}
	return s.anchor.Admin
}
func (s State) revokedNode(node identity.NodeID) bool {
	_, ok := s.revocations["node/"+string(node)]
	return ok
}
func (s State) revokedKey(node identity.NodeID, key string) bool {
	_, ok := s.revocations["key/"+string(node)+"/"+key]
	return ok || s.revokedNode(node) || s.taintedNodes[node]
}
func (s State) revokedGrant(ref GrantRef) bool {
	_, ok := s.revocations["grant/"+string(ref.Issuer)+"/"+ref.ID]
	return ok || s.taintedGrants[ref]
}

type previewEnvelope struct {
	addressbook.Header
	Payload   json.RawMessage `json:"canonical_payload"`
	Signature string          `json:"signature"`
}
type snapshotAdmission struct {
	policySigner               Authority
	policyHead, checkpointHead Head
	currentAdmin               Authority
	heads                      map[addressbook.Digest]Head
	authorities                map[uint64]Authority
	keys                       []nodekeys.VerifiedKeySet
	bootstrap                  bool
}

func Apply(ctx context.Context, state State, wire []byte, now time.Time) (State, Change, error) {
	return apply(ctx, state, wire, now, nil)
}
func apply(ctx context.Context, state State, wire []byte, now time.Time, snapshot *snapshotAdmission) (State, Change, error) {
	fail := func(reason error) (State, Change, error) { return state, Change{}, reason }
	if ctx == nil || !state.initialized || !validStamp(now) {
		return fail(reject(Invalid))
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if state.quarantined {
		return fail(reject(Quarantined))
	}
	if len(wire) > state.parameters.Records.MaxEnvelopeBytes {
		return fail(reject(LimitExceeded))
	}
	var input previewEnvelope
	if json.Unmarshal(wire, &input) != nil {
		return fail(reject(Invalid))
	}
	if input.BookID != state.anchor.BookID {
		return fail(reject(WrongBook))
	}
	value, err := decodePayload(input.Kind, input.Payload)
	if err != nil {
		return fail(err)
	}
	if err := validateStatic(input.Header, value, state.parameters); err != nil {
		return fail(err)
	}
	previous, knownSlot := state.facts[state.heads[input.StreamID]]
	sameSlot := snapshot == nil && knownSlot && previous.header.KeyEpoch == input.KeyEpoch && previous.header.Sequence == input.Sequence
	var accepted *addressbook.HeadAuthorization
	if snapshot != nil {
		wanted, ok := snapshot.heads[input.StreamID]
		if input.Kind == addressbook.BookPolicy {
			wanted, ok = snapshot.policyHead, true
		}
		if input.Kind == addressbook.BookCheckpoint {
			wanted, ok = snapshot.checkpointHead, true
		}
		if !ok || wanted.Kind != input.Kind || wanted.Owner != input.LogicalOwner || wanted.KeyEpoch != input.KeyEpoch || wanted.Sequence != input.Sequence {
			return fail(reject(InsufficientProof))
		}
		accepted = &addressbook.HeadAuthorization{KeyEpoch: wanted.KeyEpoch, Sequence: wanted.Sequence, Digest: wanted.Digest}
	}
	validationTime := now
	if sameSlot {
		validationTime = time.Unix(int64(previous.verifiedAt), 0)
	}
	// A trusted checkpoint may commit expired facts. They must be verified to
	// distinguish expiration from missing proof, never treated as current rights.
	if accepted != nil && input.ValidUntil > input.IssuedAt && input.ValidUntil <= uint64(now.Unix()) {
		validationTime = time.Unix(int64(input.ValidUntil-1), 0)
	}
	if accepted != nil {
		if keys, ok := value.(*KeySet); ok {
			// A keyset envelope's identity-root signature can outlive its
			// operational keys. Audit an exact committed historical leaf inside
			// both windows; Evaluate still uses the actual caller clock.
			expiry := keys.claims.NotAfter
			for _, key := range keys.claims.Keys {
				expiry = min(expiry, key.ExpiresAt)
			}
			if expiry > 0 && expiry <= uint64(validationTime.Unix()) {
				validationTime = time.Unix(int64(expiry-1), 0)
			}
		}
	}
	var verifiedKeys nodekeys.VerifiedKeySet
	var verifiedWitness addressbook.AuthorizedKey
	var authorityErr error
	authorizer := addressbook.AuthorizerFunc(func(_ context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		key, err := state.recordAuthority(request, value, validationTime, snapshot)
		if sameSlot {
			key = previous.witness
			err = nil
		}
		if err != nil {
			authorityErr = err
			return addressbook.AuthorizedKey{}, err
		}
		key.AcceptedSnapshot = accepted
		verifiedWitness = key
		verifiedWitness.PublicKey = append(ed25519.PublicKey(nil), key.PublicKey...)
		verifiedWitness.AcceptedSnapshot = nil
		return key, nil
	})
	var validationErr error
	validator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, _ json.RawMessage, tombstone bool) error {
		if tombstone {
			validationErr = reject(Unsupported)
			return validationErr
		}
		if sameSlot {
			// Evidence under the exact previously verified writer scope must
			// reach the shared fork detector before successor-only constraints.
			if keys, ok := value.(*KeySet); ok {
				oldKeys := previous.payload.(*KeySet)
				view := nodekeys.VerificationContext{TrustedRoot: state.roots[keys.claims.NodeID], ExpectedBookID: string(state.anchor.BookID), ExpectedNodeID: keys.claims.NodeID, Now: validationTime}
				if oldKeys.claims.Epoch > 1 {
					view.AcceptedEpoch = oldKeys.claims.Epoch - 1
					view.AcceptedDigest = oldKeys.claims.PreviousDigest
				}
				verifiedKeys, validationErr = nodekeys.Verify(keys.raw, view)
				if validationErr != nil {
					validationErr = reject(InvalidTransition)
				}
				return validationErr
			}
			if rev, ok := value.(*Revocation); ok {
				validationErr = state.validateRevoker(input.Header, rev)
				return validationErr
			}
			return nil
		}
		verifiedKeys, validationErr = state.validateTransition(input.Header, value, validationTime, snapshot)
		return validationErr
	})
	nextRecords, result, err := addressbook.Apply(ctx, state.records, wire, authorizer, validator, validationTime, state.parameters.Records)
	if err != nil {
		if authorityErr != nil {
			return fail(authorityErr)
		}
		if validationErr != nil {
			return fail(validationErr)
		}
		return fail(mapRecordError(err))
	}
	if result.Outcome == addressbook.Duplicate {
		return state, Change{Outcome: result.Outcome, Revision: state.revision}, nil
	}
	if state.revision == maxInteger {
		return fail(reject(LimitExceeded))
	}
	next := state.clone()
	next.records = nextRecords
	next.revision++
	change := Change{Outcome: result.Outcome, Revision: next.revision}
	if result.Outcome == addressbook.ForkDetected {
		switch p := value.(type) {
		case *Policy, *Checkpoint:
			next.quarantined = true
			change.BookWide = true
		case *KeySet:
			next.taintedNodes[p.claims.NodeID] = true
		case *CapabilityGrant:
			next.taintedGrants[GrantRef{p.Issuer, p.ID}] = true
		case *MembershipGrant:
			next.taintedGrants[GrantRef{p.Issuer, p.ID}] = true
		case *Revocation:
			if p.ResourceID == GovernanceRevocations {
				next.quarantined = true
				change.BookWide = true
			} else {
				next.taintedNodes[p.Issuer] = true
			}
		}
		if _, _, err := EncodeLocalSnapshot(next); err != nil {
			return next, next.effects(state, change, now, true), err
		}
		return next, next.effects(state, change, now, true), nil
	}
	resource := ""
	switch p := value.(type) {
	case *CapabilityGrant:
		resource = p.ID
	case *MembershipGrant:
		resource = p.ID
	case *Revocation:
		resource = p.ResourceID
	}
	head := Head{StreamID: input.StreamID, Kind: input.Kind, Owner: input.LogicalOwner, ResourceID: resource, KeyEpoch: input.KeyEpoch, Sequence: input.Sequence, Digest: result.Digest}
	next.facts[result.Digest] = fact{head: head, header: input.Header, payload: value, wire: append([]byte(nil), wire...), witness: verifiedWitness, verifiedAt: uint64(validationTime.Unix())}
	next.retainHistory(next.facts[result.Digest])
	next.heads[input.StreamID] = result.Digest
	switch p := value.(type) {
	case *Policy:
		next.policySigner = state.admin()
		if snapshot != nil {
			next.policySigner = snapshot.policySigner
		}
		next.policyDigest = result.Digest
		next.authorities[p.Epoch] = p.Admin
		next.roots[p.Admin.Identity.NodeID] = p.Admin.Identity
		change.BookWide = state.policyDigest != ""
	case *CapabilityGrant:
		next.capabilities[GrantRef{p.Issuer, p.ID}] = result.Digest
	case *MembershipGrant:
		next.memberships[GrantRef{p.Issuer, p.ID}] = result.Digest
		next.roots[p.Subject.NodeID] = p.Subject
	case *KeySet:
		next.keys[p.claims.NodeID] = verifiedKeys
	case *Revocation:
		next.frontiers[input.StreamID] = p
		for _, target := range p.Targets {
			id := revocationID(target)
			old := next.revocations[id]
			target.Emergency = target.Emergency || old.Emergency
			next.revocations[id] = target
		}
	case *Checkpoint:
		next.checkpointDigest = result.Digest
	}
	next.pruneFacts()
	if snapshot == nil {
		next.pruneDependencies()
	}
	if len(next.facts) > next.parameters.MaxDependencies || len(next.roots) > next.parameters.MaxDependencies || len(next.authorities) > next.parameters.MaxDependencies || len(next.heads) > next.parameters.MaxControlHeads+1 || len(next.revocations) > next.parameters.MaxRevocations {
		return fail(reject(LimitExceeded))
	}
	if _, _, err := EncodeLocalSnapshot(next); err != nil {
		return fail(err)
	}
	return next, next.effects(state, change, now, false), nil
}
func (s *State) pruneFacts() {
	keep := map[addressbook.Digest]bool{}
	for _, digest := range s.heads {
		keep[digest] = true
	}
	if cp, ok := s.checkpoint(); ok {
		for _, head := range cp.Heads {
			keep[head.Digest] = true
		}
	}
	for digest := range s.facts {
		if !keep[digest] {
			delete(s.facts, digest)
		}
	}
}
func (s *State) pruneDependencies() {
	epochs := map[uint64]bool{1: true}
	roots := map[identity.NodeID]bool{s.anchor.Admin.Identity.NodeID: true}
	for _, f := range s.facts {
		roots[identity.NodeID(f.header.SignerNodeID)] = true
		if epoch := payloadEpoch(f.payload); epoch > 0 {
			epochs[epoch] = true
		}
		switch p := f.payload.(type) {
		case *Policy:
			roots[p.Admin.Identity.NodeID] = true
		case *MembershipGrant:
			roots[p.Subject.NodeID] = true
		case *CapabilityGrant:
			roots[p.Subject] = true
		case *KeySet:
			roots[p.claims.NodeID] = true
		}
	}
	for epoch := range s.authorities {
		if !epochs[epoch] {
			delete(s.authorities, epoch)
		}
	}
	for node := range s.roots {
		if !roots[node] {
			delete(s.roots, node)
		}
	}
}
func mapRecordError(err error) error {
	switch {
	case errors.Is(err, addressbook.ErrSignature):
		return reject(InvalidSignature)
	case errors.Is(err, addressbook.ErrAuthority):
		return reject(UnknownAuthority)
	case errors.Is(err, addressbook.ErrStale):
		return reject(Stale)
	case errors.Is(err, addressbook.ErrPredecessor), errors.Is(err, addressbook.ErrSequenceJump):
		return reject(InvalidTransition)
	case errors.Is(err, addressbook.ErrLifetime):
		return reject(Expired)
	case errors.Is(err, addressbook.ErrQuarantined):
		return reject(Quarantined)
	case errors.Is(err, addressbook.ErrLimit):
		return reject(LimitExceeded)
	default:
		return reject(Invalid)
	}
}

func authorityPublic(authority Authority) ed25519.PublicKey {
	raw, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(authority.Identity.PublicKey))
	return ed25519.PublicKey(raw)
}
func (s State) recordAuthority(request addressbook.AuthorizationRequest, value Payload, now time.Time, snapshot *snapshotAdmission) (addressbook.AuthorizedKey, error) {
	scope := request.Scope
	node := identity.NodeID(scope.SignerNodeID)
	if snapshot == nil && s.revokedKey(node, scope.SignerKeyID) {
		return addressbook.AuthorizedKey{}, reject(Revoked)
	}
	key := addressbook.AuthorizedKey{Scope: scope, MaxSequenceAdvance: s.parameters.Records.MaxSequenceAdvance}
	admin := s.admin()
	if snapshot != nil {
		if epoch := payloadEpoch(value); epoch > 0 {
			if old, ok := snapshot.authorities[epoch]; ok {
				admin = old
			}
		}
	}
	if snapshot != nil && scope.Kind == addressbook.BookPolicy {
		admin = snapshot.policySigner
	}
	if scope.Kind == addressbook.BookPolicy && snapshot == nil && s.policyDigest != "" {
		f := s.facts[s.policyDigest]
		if request.Header.KeyEpoch == f.header.KeyEpoch && request.Header.Sequence == f.header.Sequence {
			admin = s.policySigner
		}
	}
	governanceSigner := governanceSigned(request.Header, admin)
	if scope.Kind == addressbook.BookPolicy || scope.Kind == addressbook.BookCheckpoint || scope.Kind == addressbook.CapabilityGrant {
		if !governanceSigner {
			return key, reject(UnknownAuthority)
		}
		key.PublicKey = authorityPublic(admin)
		key.NotBefore = admin.NotBefore
		key.ExpiresAt = admin.ExpiresAt
		return key, nil
	}
	if scope.Kind == addressbook.NodeKeySet {
		root, ok := s.roots[node]
		if !ok {
			return key, reject(DependencyMissing)
		}
		if scope.SignerKeyID != "identity-root" {
			return key, reject(UnknownAuthority)
		}
		key.PublicKey = authorityPublic(Authority{Identity: root})
		key.NotBefore = s.anchor.Admin.NotBefore
		key.ExpiresAt = maxUnix
		return key, nil
	}
	if governanceSigner {
		key.PublicKey = authorityPublic(admin)
		key.NotBefore = admin.NotBefore
		key.ExpiresAt = admin.ExpiresAt
		return key, nil
	}
	verified, ok := s.keys[node]
	if snapshot != nil {
		for _, historical := range snapshot.keys {
			recordKey, _ := historical.Key(nodekeys.PurposeRecordSigning)
			if historical.Public().NodeID == node && historical.Public().Epoch == scope.KeyEpoch && recordKey.KeyID == scope.SignerKeyID {
				verified, ok = historical, true
				break
			}
		}
	}
	if !ok {
		return key, reject(DependencyMissing)
	}
	public := verified.Public()
	recordKey, _ := verified.Key(nodekeys.PurposeRecordSigning)
	if scope.KeyEpoch != public.Epoch || scope.SignerKeyID != recordKey.KeyID {
		return key, reject(UnknownAuthority)
	}
	if snapshot == nil && verified.ValidAt(now) != nil {
		return key, reject(Expired)
	}
	key.PublicKey, _ = verified.PublicKeyBytes(nodekeys.PurposeRecordSigning)
	key.NotBefore = recordKey.NotBefore
	key.ExpiresAt = recordKey.ExpiresAt
	return key, nil
}
