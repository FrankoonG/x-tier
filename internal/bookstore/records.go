package bookstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const genesisPurpose identity.SignaturePurpose = "book-genesis/v1"
const rootRecordKeyID = "identity-root"
const maxPolicySeconds = 365 * 24 * 60 * 60

func validName(value string) bool {
	if value == "" || strings.TrimSpace(value) != value || !utf8.ValidString(value) || utf8.RuneCountInString(value) > 128 {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validPolicy(policy Policy) bool {
	return policy.Governance == GovernanceSingleAdmin && policy.CheckpointMaxAgeSeconds > 0 && policy.CheckpointMaxAgeSeconds <= maxPolicySeconds && policy.MaxRecordLifetimeSeconds > 0 && policy.MaxRecordLifetimeSeconds <= maxPolicySeconds && policy.KeyLifetimeSeconds > 0 && policy.KeyLifetimeSeconds <= maxPolicySeconds && policy.MaxFutureSkewSeconds >= 0 && policy.MaxFutureSkewSeconds <= 300
}
func validTime(now time.Time) bool {
	return !now.IsZero() && now.Unix() > 0 && now.Unix() < 253402300799-maxPolicySeconds
}
func policyFrom(options CreateOptions) Policy {
	return Policy{Governance: options.Governance, CheckpointMaxAgeSeconds: options.CheckpointMaxAgeSeconds, MaxRecordLifetimeSeconds: options.MaxRecordLifetimeSeconds, MaxFutureSkewSeconds: options.MaxFutureSkewSeconds, KeyLifetimeSeconds: options.KeyLifetimeSeconds}
}
func limitsFor(policy Policy) addressbook.Limits {
	return addressbook.Limits{MaxEnvelopeBytes: 16 << 10, MaxPayloadBytes: 8 << 10, MaxSnapshotBytes: MaxSnapshotBytes, MaxStreams: MaxStreamsPerBook, MaxStreamsPerOwner: MaxStreamsPerBook, MaxStreamsPerSigner: MaxStreamsPerBook, MaxSequenceAdvance: 1, MaxRecordLifetime: time.Duration(policy.MaxRecordLifetimeSeconds) * time.Second, MaxFutureSkew: time.Duration(policy.MaxFutureSkewSeconds) * time.Second}
}
func canonicalPublic(value any) (json.RawMessage, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrInvalid
	}
	return addressbook.CanonicalPayload(raw)
}

func genesisID(genesis Genesis) (string, error) {
	genesis.BookID = ""
	raw, err := canonicalPublic(genesis)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("xtier/book-genesis-id/v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}
func (manager *Manager) createGenesis(options CreateOptions, now time.Time) (SignedGenesis, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return SignedGenesis{}, ErrUnavailable
	}
	genesis := Genesis{Version: GenesisVersion, Suite: GenesisSuite, Name: options.Name, CreatedAt: uint64(now.Unix()), Nonce: hex.EncodeToString(nonce[:]), AdminRoot: manager.root.Public(), Policy: policyFrom(options)}
	var err error
	genesis.BookID, err = genesisID(genesis)
	if err != nil {
		return SignedGenesis{}, err
	}
	body, err := canonicalPublic(genesis)
	if err != nil {
		return SignedGenesis{}, err
	}
	signature, err := manager.root.Sign(genesisPurpose, body)
	if err != nil {
		return SignedGenesis{}, ErrUnavailable
	}
	return SignedGenesis{Genesis: genesis, RootSignature: base64.RawURLEncoding.EncodeToString(signature)}, nil
}
func (manager *Manager) validateGenesis(signed SignedGenesis) error {
	genesis := signed.Genesis
	if genesis.Version != GenesisVersion || genesis.Suite != GenesisSuite || !validName(genesis.Name) || genesis.CreatedAt == 0 || genesis.CreatedAt >= 253402300799 || genesis.AdminRoot != manager.root.Public() || !validPolicy(genesis.Policy) || len(genesis.Nonce) != 32 || strings.ToLower(genesis.Nonce) != genesis.Nonce {
		return ErrIntegrity
	}
	if _, err := hex.DecodeString(genesis.Nonce); err != nil {
		return ErrIntegrity
	}
	id, err := genesisID(genesis)
	if err != nil || id != genesis.BookID {
		return ErrIntegrity
	}
	body, err := canonicalPublic(genesis)
	if err != nil {
		return ErrIntegrity
	}
	signature, err := base64.RawURLEncoding.DecodeString(signed.RootSignature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != signed.RootSignature || !manager.root.Public().Verify(genesisPurpose, body, signature) {
		return ErrIntegrity
	}
	return nil
}

func (manager *Manager) verifiedKeys(entry bookEntry, now time.Time) (nodekeys.VerifiedKeySet, error) {
	return nodekeys.Verify(entry.KeySet, nodekeys.VerificationContext{TrustedRoot: manager.root.Public(), ExpectedBookID: entry.Genesis.Genesis.BookID, ExpectedNodeID: manager.root.NodeID(), AcceptedEpoch: entry.KeyEpoch, AcceptedDigest: entry.KeySetDigest, Now: now})
}
func (manager *Manager) historicalKeys(entry bookEntry) (nodekeys.VerifiedKeySet, error) {
	var metadata struct {
		KeySet nodekeys.PublicKeySet `json:"key_set"`
	}
	if json.Unmarshal(entry.KeySet, &metadata) != nil || metadata.KeySet.NotBefore == 0 || metadata.KeySet.NotBefore >= 253402300799 {
		return nodekeys.VerifiedKeySet{}, ErrIntegrity
	}
	// The inventory's external fence anchors this accepted head. Historical
	// verification establishes stored integrity, never fresh online authority.
	return manager.verifiedKeys(entry, time.Unix(int64(metadata.KeySet.NotBefore), 0))
}

func (manager *Manager) validateInventory(value inventory) error {
	if value.Version != 1 || value.StoreKey != manager.store.ConfigKey() || value.StoreID != manager.storeID || value.RootNodeID != manager.root.NodeID() || value.Revision < 0 || value.Revision >= 1<<53 || value.Books == nil || len(value.Books) > MaxBooks {
		return ErrIntegrity
	}
	if value.Revision == 0 {
		if len(value.Books) != 0 || len(value.JoinRequests) != 0 || value.PreviousDigest != "" {
			return ErrIntegrity
		}
	} else if !validDigest(value.PreviousDigest) {
		return ErrIntegrity
	}
	for id, entry := range value.Books {
		if id != entry.Genesis.Genesis.BookID || manager.validateEntry(entry) != nil {
			return ErrIntegrity
		}
		if entry.Admission != nil {
			pending, ok := value.JoinRequests[entry.Admission.RequestID]
			if !ok || pending.Completed == nil || pending.Operational == nil || pending.BookID != id || !sameCompletion(*pending.Completed, entry.Admission.Result) || !bytes.Equal(pending.Wire, entry.Admission.Join) || !bytes.Equal(pending.Operational.Proof, entry.Admission.Baseline) {
				return ErrIntegrity
			}
		}
	}
	if len(value.JoinRequests) > MaxJoinRequests {
		return ErrLimit
	}
	for id, entry := range value.JoinRequests {
		if err := manager.validateJoinEntry(id, entry); err != nil {
			return ErrIntegrity
		}
		if entry.Completed != nil {
			book, ok := value.Books[entry.BookID]
			if !ok || book.Admission == nil || book.Admission.RequestID != id || !sameCompletion(*entry.Completed, book.Admission.Result) {
				return ErrIntegrity
			}
		}
	}
	return nil
}
func (manager *Manager) validateEntry(entry bookEntry) error {
	if manager.validateBookOrigin(entry) != nil || !validName(entry.Profile.DisplayName) || entry.KeyEpoch == 0 || !validDigest(entry.KeySetDigest) || len(entry.KeySet) > 8192 || len(entry.Material) > 4096 || len(entry.Snapshot.Data) > MaxSnapshotBytes {
		return ErrIntegrity
	}
	verified, err := manager.historicalKeys(entry)
	if err != nil {
		return ErrIntegrity
	}
	if _, err := nodekeys.ImportFromSecretStore(entry.Material, verified); err != nil {
		return ErrIntegrity
	}
	state, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil || state.BookID() != addressbook.BookID(entry.Genesis.Genesis.BookID) || state.Len() != 2 {
		return ErrIntegrity
	}
	operational, _ := verified.Key(nodekeys.PurposeRecordSigning)
	for _, kind := range []addressbook.Kind{addressbook.NodeKeySet, addressbook.NodeProfile} {
		stream, _ := addressbook.StreamID(state.BookID(), kind, manager.root.NodeID().String(), "")
		view, found := state.Lookup(stream, time.Unix(int64(verified.Public().NotBefore), 0))
		if !found || view.Tombstone || view.Header.SignerNodeID != manager.root.NodeID().String() || view.Header.LogicalOwner != manager.root.NodeID().String() || view.Header.KeyEpoch != entry.KeyEpoch {
			return ErrIntegrity
		}
		if kind == addressbook.NodeKeySet {
			if view.Header.SignerKeyID != rootRecordKeyID || !bytes.Equal(view.Payload, entry.KeySet) {
				return ErrIntegrity
			}
		} else {
			expected, _ := canonicalPublic(entry.Profile)
			if view.Header.SignerKeyID != operational.KeyID || !bytes.Equal(view.Payload, expected) {
				return ErrIntegrity
			}
		}
	}
	if entry.Governance != nil {
		if _, err := restoreGovernance(entry); err != nil {
			return ErrIntegrity
		}
	}
	if err := validateDirectoryEntry(entry); err != nil {
		return err
	}
	if err := validateAdmissionRenewal(entry); err != nil {
		return err
	}
	if err := manager.validateInviteEntries(entry); err != nil {
		return err
	}
	return nil
}

func (manager *Manager) recordAuthority(entry bookEntry, verified nodekeys.VerifiedKeySet, kind addressbook.Kind) addressbook.Authorizer {
	return addressbook.AuthorizerFunc(func(ctx context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		if err := ctx.Err(); err != nil {
			return addressbook.AuthorizedKey{}, err
		}
		scope := request.Scope
		set := verified.Public()
		if scope.Kind != kind || scope.BookID != addressbook.BookID(set.BookID) || scope.LogicalOwner != set.NodeID.String() || scope.SignerNodeID != set.NodeID.String() || scope.ResourceID != "" || scope.KeyEpoch != set.Epoch || scope.Purpose != addressbook.Purpose || request.Tombstone {
			return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
		}
		var public ed25519.PublicKey
		notBefore, expiresAt := set.NotBefore, set.NotAfter
		if kind == addressbook.NodeKeySet {
			if scope.SignerKeyID != rootRecordKeyID {
				return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
			}
			signer, err := addressbook.NewIdentitySigner(manager.root)
			if err != nil {
				return addressbook.AuthorizedKey{}, err
			}
			public = signer.PublicKey()
		} else if kind == addressbook.NodeProfile {
			key, ok := verified.Key(nodekeys.PurposeRecordSigning)
			if !ok || scope.SignerKeyID != key.KeyID {
				return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
			}
			decoded, err := verified.PublicKeyBytes(nodekeys.PurposeRecordSigning)
			if err != nil {
				return addressbook.AuthorizedKey{}, err
			}
			public = ed25519.PublicKey(decoded)
			notBefore, expiresAt = key.NotBefore, key.ExpiresAt
		} else {
			return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
		}
		return addressbook.AuthorizedKey{Scope: scope, PublicKey: public, NotBefore: notBefore, ExpiresAt: expiresAt, MaxSequenceAdvance: 1}, nil
	})
}

func recordValidator(entry bookEntry) addressbook.PayloadValidator {
	return addressbook.PayloadValidatorFunc(func(_ context.Context, scope addressbook.SigningScope, payload json.RawMessage, tombstone bool) error {
		if tombstone {
			return addressbook.ErrSchema
		}
		switch scope.Kind {
		case addressbook.NodeKeySet:
			if !bytes.Equal(payload, entry.KeySet) {
				return addressbook.ErrSchema
			}
		case addressbook.NodeProfile:
			expected, err := canonicalPublic(entry.Profile)
			if err != nil || !bytes.Equal(payload, expected) {
				return addressbook.ErrSchema
			}
		default:
			return addressbook.ErrSchema
		}
		return nil
	})
}

func (manager *Manager) signRecord(entry bookEntry, verified nodekeys.VerifiedKeySet, state addressbook.State, kind addressbook.Kind, material *nodekeys.KeyMaterial, now time.Time) (addressbook.SignedRecord, error) {
	set := verified.Public()
	stream, err := addressbook.StreamID(addressbook.BookID(set.BookID), kind, set.NodeID.String(), "")
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: addressbook.BookID(set.BookID), Kind: kind, LogicalOwner: set.NodeID.String(), SignerNodeID: set.NodeID.String(), KeyEpoch: set.Epoch, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: min(set.NotAfter, uint64(now.Unix()+entry.Genesis.Genesis.Policy.MaxRecordLifetimeSeconds))}
	if head, found := state.Lookup(stream, now); found {
		header.PreviousDigest = head.Digest
		if head.Header.KeyEpoch == set.Epoch {
			if head.Header.Sequence == ^uint64(0) {
				return addressbook.SignedRecord{}, ErrLimit
			}
			header.Sequence = head.Header.Sequence + 1
		}
	}
	var signer addressbook.RecordSigner
	var payload json.RawMessage
	if kind == addressbook.NodeKeySet {
		header.SignerKeyID = rootRecordKeyID
		signer, err = addressbook.NewIdentitySigner(manager.root)
		payload = entry.KeySet
	} else {
		key, ok := verified.Key(nodekeys.PurposeRecordSigning)
		if !ok {
			return addressbook.SignedRecord{}, ErrIntegrity
		}
		header.SignerKeyID = key.KeyID
		operational, signErr := material.Signer(nodekeys.PurposeRecordSigning, verified, now)
		if signErr != nil {
			return addressbook.SignedRecord{}, signErr
		}
		signer, err = addressbook.NewOperationalSigner(operational)
		payload, _ = canonicalPublic(entry.Profile)
	}
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	return addressbook.Sign(header, payload, signer, limitsFor(entry.Genesis.Genesis.Policy))
}

func (manager *Manager) initializeRecords(ctx context.Context, entry bookEntry, verified nodekeys.VerifiedKeySet, material *nodekeys.KeyMaterial, prior *addressbook.Snapshot, now time.Time) (addressbook.Snapshot, error) {
	state, err := addressbook.NewState(addressbook.BookID(entry.Genesis.Genesis.BookID))
	if err != nil {
		return addressbook.Snapshot{}, err
	}
	if prior != nil {
		state, err = addressbook.RestoreSnapshot(*prior, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return addressbook.Snapshot{}, err
		}
	}
	for _, kind := range []addressbook.Kind{addressbook.NodeKeySet, addressbook.NodeProfile} {
		signed, err := manager.signRecord(entry, verified, state, kind, material, now)
		if err != nil {
			return addressbook.Snapshot{}, err
		}
		state, _, err = addressbook.Apply(ctx, state, signed.Bytes(), manager.recordAuthority(entry, verified, kind), recordValidator(entry), now, limitsFor(entry.Genesis.Genesis.Policy))
		if err != nil {
			return addressbook.Snapshot{}, err
		}
	}
	return addressbook.EncodeSnapshot(state, limitsFor(entry.Genesis.Genesis.Policy))
}
