package addressbook

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

const Version = 1
const Suite = "ed25519-sha256-xtier-json-v1"
const Purpose = "addressbook-record"
const signatureDomain = "xtier/addressbook/signed-envelope/v1"
const streamDomain = "xtier/addressbook/stream-id/v1"

type Kind string

const (
	NodeProfile                     Kind = "node_profile"
	NodeKeySet                      Kind = "node_key_set"
	NodePresence                    Kind = "node_presence"
	BookPolicy                      Kind = "book_policy"
	BookCheckpoint                  Kind = "book_checkpoint"
	CapabilityGrant                 Kind = "capability_grant"
	MembershipGrant                 Kind = "membership_grant"
	Revocation                      Kind = "revocation"
	RelayOffer                      Kind = "relay_offer"
	ForwardOffer                    Kind = "forward_offer"
	EgressOffer                     Kind = "egress_offer"
	InboundAdvertisement            Kind = "inbound_advertisement"
	NetworkAttachmentAdvertisement  Kind = "network_attachment_advertisement"
	EndpointCandidateSet            Kind = "endpoint_candidate_set"
	ConnectivityHelperAdvertisement Kind = "connectivity_helper_advertisement"
	EndpointAttestation             Kind = "endpoint_attestation"
)

func ownerSnapshotKind(kind Kind) bool {
	return kind == NodeProfile || kind == NodePresence || kind == InboundAdvertisement
}

func kindShape(kind Kind) (singleton, known bool) {
	switch kind {
	case NodeProfile, NodeKeySet, NodePresence, BookPolicy, BookCheckpoint:
		return true, true
	case Revocation, CapabilityGrant, MembershipGrant, RelayOffer, ForwardOffer, EgressOffer, InboundAdvertisement, NetworkAttachmentAdvertisement,
		EndpointCandidateSet, ConnectivityHelperAdvertisement, EndpointAttestation:
		return false, true
	default:
		return false, false
	}
}

type Digest string

// Header is the signed envelope header of one directory record (12 §3.1).
type Header struct {
	Version uint32 `json:"version"`
	Suite   string `json:"suite"`
	Purpose string `json:"purpose"`
	// RealmID is the record's home realm. The syntax check still expects the
	// old digest form; the realm directory rework (WP2.3) replaces it with
	// realm ID syntax and the epoch-bound MAC.
	RealmID      realm.RealmID `json:"realm_id"`
	Kind         Kind          `json:"kind"`
	LogicalOwner string        `json:"logical_owner"`
	SignerNodeID string        `json:"signer_node_id"`
	SignerKeyID  string        `json:"signer_key_id"`
	// RealmEpoch is the home realm's epoch when the record was written.
	RealmEpoch     realm.Epoch `json:"realm_epoch"`
	StreamID       Digest      `json:"stream_id"`
	Sequence       uint64      `json:"per_epoch_sequence"`
	PreviousDigest Digest      `json:"previous_digest"`
	IssuedAt       uint64      `json:"issued_at"`
	ValidUntil     uint64      `json:"valid_until"`
}

type envelope struct {
	Header
	Payload   json.RawMessage `json:"canonical_payload"`
	Signature string          `json:"signature"`
}
type unsignedEnvelope struct {
	Header
	Payload json.RawMessage `json:"canonical_payload"`
}

// SigningScope must be granted by an accepted policy/keyset view, not filled
// from an untrusted record as an "allow all" shortcut.
type SigningScope struct {
	RealmID                                             realm.RealmID
	Kind                                                Kind
	LogicalOwner, ResourceID, SignerNodeID, SignerKeyID string
	RealmEpoch                                          realm.Epoch
	Purpose                                             string
}
type AuthorizationRequest struct {
	Scope     SigningScope
	Header    Header
	Tombstone bool
}
type AuthorizedKey struct {
	Scope                SigningScope
	PublicKey            ed25519.PublicKey
	NotBefore, ExpiresAt uint64
	MaxSequenceAdvance   uint64
	AllowTombstone       bool
	AcceptedSnapshot     *HeadAuthorization
	// AllowOwnerSnapshots applies only to complete NodeProfile/NodePresence
	// and resource-scoped InboundAdvertisement owner records.
	// values from a currently authorized owner key. It permits bounded missing
	// revisions, not a checkpoint, key transition, or governance authorization.
	AllowOwnerSnapshots bool
}

const OwnerSnapshotMaxAdvance uint64 = 1 << 20

// HeadAuthorization is supplied only after the caller verifies a current
// checkpoint/control-map closure for this exact stream head. It permits a
// late join or bounded history compaction without an append-only history.
// Scope and current key epoch remain bound by AuthorizedKey.Scope. It must
// never be populated from the record merely because its signature is valid.
type HeadAuthorization struct {
	RealmEpoch realm.Epoch
	Sequence   uint64
	Digest     Digest
}

// Authorizer is the trusted integration boundary. The caller must validate
// membership, key purpose, accepted current epoch/transition, revocations and
// scope first. It must hold a consistent authorization view for the enclosing
// storage transaction. This package cannot turn a signature into membership.
type Authorizer interface {
	Authorize(context.Context, AuthorizationRequest) (AuthorizedKey, error)
}
type AuthorizerFunc func(context.Context, AuthorizationRequest) (AuthorizedKey, error)

func (f AuthorizerFunc) Authorize(ctx context.Context, request AuthorizationRequest) (AuthorizedKey, error) {
	if f == nil {
		return AuthorizedKey{}, ErrAuthority
	}
	return f(ctx, request)
}

// PayloadValidator must reject unknown/invalid business fields for this kind.
// No permissive production validator is provided; NodeKeySet/governance and
// advertisement payload schemas are deliberately not invented by this layer.
type PayloadValidator interface {
	ValidatePayload(context.Context, SigningScope, json.RawMessage, bool) error
}
type PayloadValidatorFunc func(context.Context, SigningScope, json.RawMessage, bool) error

func (f PayloadValidatorFunc) ValidatePayload(ctx context.Context, scope SigningScope, payload json.RawMessage, tombstone bool) error {
	if f == nil {
		return ErrSchema
	}
	return f(ctx, scope, payload, tombstone)
}

type SignedRecord struct {
	wire   []byte
	digest Digest
	header Header
}

func (s SignedRecord) Bytes() []byte  { return append([]byte(nil), s.wire...) }
func (s SignedRecord) Digest() Digest { return s.digest }
func (s SignedRecord) Header() Header { return s.header }

type verifiedRecord struct {
	envelope         envelope
	wire             []byte
	digest           Digest
	publicKey        ed25519.PublicKey
	scope            SigningScope
	tombstone        bool
	maxAdvance       uint64
	acceptedSnapshot bool
	ownerSnapshot    bool
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func validToken(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:/-", c) {
			continue
		}
		return false
	}
	return true
}

func StreamID(book realm.RealmID, kind Kind, owner, resource string) (Digest, error) {
	if kind == Revocation && resource != "governance" && resource != "sponsor" {
		return "", ErrSchema
	}
	singleton, known := kindShape(kind)
	if !known || !validDigest(string(book)) || !validToken(owner) ||
		(singleton && resource != "") || (!singleton && !validToken(resource)) {
		return "", ErrSchema
	}
	parts := []string{string(book), string(kind), owner, "singleton"}
	if !singleton {
		parts[3] = "resource"
		parts = append(parts, resource)
	}
	hash := sha256.New()
	_, _ = hash.Write([]byte(streamDomain + "\x00"))
	for _, part := range parts {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(part)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write([]byte(part))
	}
	return Digest(hex.EncodeToString(hash.Sum(nil))), nil
}

func canonicalUnsigned(e envelope, limits Limits) ([]byte, error) {
	raw, err := json.Marshal(unsignedEnvelope{Header: e.Header, Payload: e.Payload})
	if err != nil {
		return nil, ErrEncoding
	}
	return canonicalJSON(raw, limits.MaxEnvelopeBytes, false)
}
func signingFrame(canonical []byte) []byte {
	frame := append([]byte(signatureDomain+"\x00"), canonical...)
	return frame
}
func digestUnsigned(body []byte) Digest {
	digest := sha256.Sum256(signingFrame(body))
	return Digest(hex.EncodeToString(digest[:]))
}

// Sign creates a canonical record with a fixed-purpose Ed25519 RecordSigner. It
// does not authorize the key, apply the record, or access any local seed.
func Sign(header Header, payload json.RawMessage, signer RecordSigner, limits Limits) (SignedRecord, error) {
	if !limits.valid() || signer == nil {
		return SignedRecord{}, ErrSchema
	}
	key := signer.PublicKey()
	if len(key) != ed25519.PublicKeySize {
		return SignedRecord{}, ErrSignature
	}
	e := envelope{Header: header, Payload: append(json.RawMessage(nil), payload...)}
	if _, _, err := validateEnvelope(e, limits); err != nil {
		return SignedRecord{}, err
	}
	body, err := canonicalUnsigned(e, limits)
	if err != nil {
		return SignedRecord{}, err
	}
	frame := signingFrame(body)
	signature, err := signer.SignRecord(frame)
	framed, frameErr := identity.AddressBookRecordSigningPayload(frame)
	if err != nil || frameErr != nil || !ed25519.Verify(key, framed, signature) {
		return SignedRecord{}, ErrSignature
	}
	e.Signature = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(e)
	if err != nil {
		return SignedRecord{}, ErrEncoding
	}
	wire, err := canonicalJSON(raw, limits.MaxEnvelopeBytes, false)
	if err != nil {
		return SignedRecord{}, err
	}
	return SignedRecord{wire: wire, digest: digestUnsigned(body), header: header}, nil
}

func decodeEnvelope(wire []byte, limits Limits) (envelope, SigningScope, bool, error) {
	if !limits.valid() {
		return envelope{}, SigningScope{}, false, ErrLimit
	}
	canonical, err := canonicalJSON(wire, limits.MaxEnvelopeBytes, true)
	if err != nil {
		return envelope{}, SigningScope{}, false, err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(canonical, &fields) != nil || len(fields) != 16 {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	var e envelope
	if strictDecode(canonical, &e) != nil {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	// Disallow typed-decoder normalizations such as null -> empty string on
	// previous_digest. Every required field has exactly one representation.
	roundTrip, err := json.Marshal(e)
	if err != nil {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	roundTrip, err = canonicalJSON(roundTrip, limits.MaxEnvelopeBytes, false)
	if err != nil || !bytes.Equal(roundTrip, canonical) {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	scope, tombstone, err := validateEnvelope(e, limits)
	return e, scope, tombstone, err
}

func validateEnvelope(e envelope, limits Limits) (SigningScope, bool, error) {
	h := e.Header
	singleton, known := kindShape(h.Kind)
	if h.Version != Version || h.Suite != Suite || h.Purpose != Purpose || !known ||
		!validDigest(string(h.RealmID)) || !validToken(h.LogicalOwner) || !validToken(h.SignerKeyID) ||
		h.RealmEpoch == 0 || h.Sequence == 0 || !validDigest(string(h.StreamID)) ||
		(h.PreviousDigest != "" && !validDigest(string(h.PreviousDigest))) ||
		h.IssuedAt == 0 || h.ValidUntil <= h.IssuedAt || h.ValidUntil > 253402300799 ||
		h.ValidUntil-h.IssuedAt > uint64(limits.MaxRecordLifetime/time.Second) {
		return SigningScope{}, false, ErrSchema
	}
	if _, err := identity.ParseNodeID(h.SignerNodeID); err != nil {
		return SigningScope{}, false, ErrSchema
	}
	if h.Kind == BookPolicy || h.Kind == BookCheckpoint {
		if h.LogicalOwner != string(h.RealmID) {
			return SigningScope{}, false, ErrSchema
		}
	} else if _, err := identity.ParseNodeID(h.LogicalOwner); err != nil || h.LogicalOwner != h.SignerNodeID {
		return SigningScope{}, false, ErrSchema
	}
	if _, err := canonicalJSON(e.Payload, limits.MaxPayloadBytes, true); err != nil {
		return SigningScope{}, false, err
	}
	var payload map[string]json.RawMessage
	if json.Unmarshal(e.Payload, &payload) != nil {
		return SigningScope{}, false, ErrSchema
	}
	resource := ""
	if raw, ok := payload["resource_id"]; ok {
		if json.Unmarshal(raw, &resource) != nil || singleton || !validToken(resource) {
			return SigningScope{}, false, ErrSchema
		}
	}
	if !singleton && resource == "" {
		return SigningScope{}, false, ErrSchema
	}
	tombstone := false
	if raw, ok := payload["tombstone"]; ok {
		if json.Unmarshal(raw, &tombstone) != nil || !tombstone {
			return SigningScope{}, false, ErrSchema
		}
		expected := 1
		if !singleton {
			expected = 2
		}
		if len(payload) != expected {
			return SigningScope{}, false, ErrSchema
		}
	}
	scope := SigningScope{RealmID: h.RealmID, Kind: h.Kind, LogicalOwner: h.LogicalOwner, ResourceID: resource,
		SignerNodeID: h.SignerNodeID, SignerKeyID: h.SignerKeyID, RealmEpoch: h.RealmEpoch, Purpose: h.Purpose}
	// The stream commitment is checked after signature verification at ingest.
	return scope, tombstone, nil
}

func verifySignature(e envelope, key ed25519.PublicKey, limits Limits) (Digest, error) {
	if len(key) != ed25519.PublicKeySize {
		return "", ErrSignature
	}
	signature, err := base64.RawURLEncoding.DecodeString(e.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != e.Signature {
		return "", ErrSignature
	}
	body, err := canonicalUnsigned(e, limits)
	if err != nil {
		return "", err
	}
	framed, err := identity.AddressBookRecordSigningPayload(signingFrame(body))
	if err != nil || !ed25519.Verify(key, framed, signature) {
		return "", ErrSignature
	}
	return digestUnsigned(body), nil
}

func verify(ctx context.Context, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (verifiedRecord, error) {
	if ctx == nil || authorizer == nil || validator == nil {
		return verifiedRecord{}, ErrAuthority
	}
	if err := ctx.Err(); err != nil {
		return verifiedRecord{}, err
	}
	e, scope, tombstone, err := decodeEnvelope(wire, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	key, err := authorizer.Authorize(ctx, AuthorizationRequest{Scope: scope, Header: e.Header, Tombstone: tombstone})
	if err != nil || key.Scope != scope || key.NotBefore == 0 || key.ExpiresAt <= key.NotBefore ||
		key.MaxSequenceAdvance == 0 || (tombstone && !key.AllowTombstone) || now.Unix() < 0 ||
		uint64(now.Unix()) < key.NotBefore || uint64(now.Unix()) >= key.ExpiresAt ||
		e.IssuedAt < key.NotBefore || e.ValidUntil > key.ExpiresAt {
		return verifiedRecord{}, ErrAuthority
	}
	public := append(ed25519.PublicKey(nil), key.PublicKey...)
	if key.AllowOwnerSnapshots && (!ownerSnapshotKind(e.Kind) || scope.LogicalOwner != scope.SignerNodeID) {
		return verifiedRecord{}, ErrAuthority
	}
	if e.Kind == NodeKeySet && !identity.NodeID(e.SignerNodeID).MatchesPublicKey(public) {
		return verifiedRecord{}, ErrAuthority
	}
	digest, err := verifySignature(e, public, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	acceptedSnapshot := false
	if key.AcceptedSnapshot != nil {
		accepted := *key.AcceptedSnapshot
		if accepted.RealmEpoch != e.RealmEpoch || accepted.Sequence != e.Sequence || accepted.Digest != digest {
			return verifiedRecord{}, ErrAuthority
		}
		acceptedSnapshot = true
	}
	expected, err := StreamID(scope.RealmID, scope.Kind, scope.LogicalOwner, scope.ResourceID)
	if err != nil || expected != e.StreamID {
		return verifiedRecord{}, ErrSchema
	}
	if validator.ValidatePayload(ctx, scope, append(json.RawMessage(nil), e.Payload...), tombstone) != nil {
		return verifiedRecord{}, ErrSchema
	}
	if err := ctx.Err(); err != nil {
		return verifiedRecord{}, err
	}
	advance := min(limits.MaxSequenceAdvance, key.MaxSequenceAdvance)
	if key.AllowOwnerSnapshots {
		advance = min(advance, OwnerSnapshotMaxAdvance)
	}
	return verifiedRecord{envelope: e, wire: append([]byte(nil), wire...), digest: digest, publicKey: public, scope: scope, tombstone: tombstone,
		maxAdvance: advance, acceptedSnapshot: acceptedSnapshot, ownerSnapshot: key.AllowOwnerSnapshots}, nil
}
