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
	"errors"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Version 2 is the realm directory envelope (12 §3.1): RealmID and RealmEpoch
// name the home realm and its epoch, the signer is the node identity, and a
// MAC under directory_key(home, epoch) binds the record to the realm key.
const Version = 2
const Suite = "ed25519-hmac-sha256-xtier-json-v2"
const Purpose = "realm-directory-record"
const signatureDomain = "xtier/realm-directory/signed-envelope/v2"
const macDomain = "xtier/realm-directory/record-mac/v2"
const streamDomain = "xtier/realm-directory/stream-id/v2"

// MACSize is the byte length of the record MAC (HMAC-SHA256).
const MACSize = sha256.Size

// Kind is one of the six directory record kinds of 12 §2.1. Key-class
// records of 11 (rotation chain, key hand-over, release) never enter the
// engine.
type Kind string

const (
	// MemberProfile is a node's card in its realm; one per node per tree.
	MemberProfile Kind = "member_profile"
	// MemberPresence is a node's liveness heartbeat.
	MemberPresence Kind = "member_presence"
	// InboundLocator describes one node or both inbound; the resource is the
	// inbound ID.
	InboundLocator Kind = "inbound_locator"
	// RealmInfo carries a realm's display name; one stream per writer.
	RealmInfo Kind = "realm_info"
	// ChildLink is the parent link and last-layer mark, stored in the child
	// realm; one stream per writer.
	ChildLink Kind = "child_link"
	// ForwardGrant is an ancestor's wrapped forward grant, stored in the
	// grantee realm; the resource is the ancestor realm ID.
	ForwardGrant Kind = "forward_grant"
)

// Kinds lists every record kind the engine accepts.
func Kinds() []Kind {
	return []Kind{MemberProfile, MemberPresence, InboundLocator, RealmInfo, ChildLink, ForwardGrant}
}

func kindShape(kind Kind) (singleton, known bool) {
	switch kind {
	case MemberProfile, MemberPresence, RealmInfo, ChildLink:
		return true, true
	case InboundLocator, ForwardGrant:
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
	// RealmID is the record's home realm.
	RealmID realm.RealmID `json:"realm_id"`
	Kind    Kind          `json:"kind"`
	// LogicalOwner names the stream's single writer and equals SignerNodeID.
	LogicalOwner string `json:"logical_owner"`
	SignerNodeID string `json:"signer_node_id"`
	// RealmEpoch is the home realm's epoch when the record was written; the
	// MAC is computed with that epoch's directory key.
	RealmEpoch     realm.Epoch `json:"realm_epoch"`
	StreamID       Digest      `json:"stream_id"`
	Sequence       uint64      `json:"per_epoch_sequence"`
	PreviousDigest Digest      `json:"previous_digest"`
	IssuedAt       uint64      `json:"issued_at"`
	ValidUntil     uint64      `json:"valid_until"`
}

// envelope is the wire form. The MAC covers the header and payload; the
// signature covers the header, payload and MAC, so a holder of a newer key
// cannot move an author's record to another epoch.
type envelope struct {
	Header
	Payload   json.RawMessage `json:"canonical_payload"`
	MAC       string          `json:"mac"`
	Signature string          `json:"signature"`
}
type boundEnvelope struct {
	Header
	Payload json.RawMessage `json:"canonical_payload"`
	MAC     string          `json:"mac"`
}
type unboundEnvelope struct {
	Header
	Payload json.RawMessage `json:"canonical_payload"`
}

// MACKey is directory_key(R,e) of 11 §4.2: the HMAC-SHA256 key binding
// records to one realm epoch. realmkey.DirectoryKey implements it; the engine
// never sees raw key bytes.
type MACKey interface {
	Realm() realm.RealmID
	Epoch() realm.Epoch
	MAC(message []byte) ([]byte, error)
	Verify(message, mac []byte) bool
}

// SigningScope is the writer scope parsed from an envelope.
type SigningScope struct {
	RealmID                                realm.RealmID
	Kind                                   Kind
	LogicalOwner, ResourceID, SignerNodeID string
	RealmEpoch                             realm.Epoch
	Purpose                                string
}

// AuthorizationRequest describes one decoded, not yet verified record. The
// payload is canonical JSON but its schema is unchecked: an authorizer must
// decode it strictly before relying on any field.
type AuthorizationRequest struct {
	Scope     SigningScope
	Header    Header
	Payload   json.RawMessage
	Tombstone bool
}

// AuthorizedKey is the authorizer's verdict for one record.
//
// PublicKey must fingerprint the signer's NodeID; the engine checks this for
// every kind. Exactly one of Binding and SourceAttested must be set:
//
//   - Binding is the home realm's directory key at its current epoch, held
//     by this node. The record's MAC must verify under it (12 §3.2 rule 2).
//   - SourceAttested accepts the record on its signature alone because it
//     arrived from a peer holding this node's realm key (12 §3.2 rule 3).
//     It is never valid for a realm whose key this node holds.
type AuthorizedKey struct {
	Scope              SigningScope
	PublicKey          ed25519.PublicKey
	MaxSequenceAdvance uint64
	AllowTombstone     bool
	Binding            MACKey
	SourceAttested     bool
}

// Authorizer is the trusted integration boundary. It decides who may write
// the record and how it is bound; it must hold a consistent view for the
// enclosing transaction. Returning an error wrapping ErrBinding reports a
// record bound to the wrong epoch, ErrSchema a payload it could not parse
// and ErrLimit a record over a caller limit; any other error is reported as
// ErrAuthority.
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

// PayloadValidator must reject unknown or invalid business fields for the
// kind. No permissive validator is provided.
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
	envelope   envelope
	wire       []byte
	digest     Digest
	publicKey  ed25519.PublicKey
	scope      SigningScope
	tombstone  bool
	maxAdvance uint64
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

// ValidResourceID reports whether value can name a resource stream.
func ValidResourceID(value string) bool { return validToken(value) }

// StreamID commits to (home realm, kind, writer, resource). Singleton kinds
// take an empty resource.
func StreamID(home realm.RealmID, kind Kind, owner, resource string) (Digest, error) {
	singleton, known := kindShape(kind)
	if !known || !ValidRealmID(home) || (singleton && resource != "") || (!singleton && !validToken(resource)) {
		return "", ErrSchema
	}
	if _, err := identity.ParseNodeID(owner); err != nil {
		return "", ErrSchema
	}
	parts := []string{string(home), string(kind), owner, "singleton"}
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

func canonicalOf(value any, limits Limits) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, ErrEncoding
	}
	return canonicalJSON(raw, limits.MaxEnvelopeBytes, false)
}
func macFrame(e envelope, limits Limits) ([]byte, error) {
	body, err := canonicalOf(unboundEnvelope{Header: e.Header, Payload: e.Payload}, limits)
	if err != nil {
		return nil, err
	}
	return append([]byte(macDomain+"\x00"), body...), nil
}
func signedBody(e envelope, limits Limits) ([]byte, error) {
	return canonicalOf(boundEnvelope{Header: e.Header, Payload: e.Payload, MAC: e.MAC}, limits)
}
func signingFrame(canonical []byte) []byte {
	return append([]byte(signatureDomain+"\x00"), canonical...)
}
func digestOf(body []byte) Digest {
	digest := sha256.Sum256(signingFrame(body))
	return Digest(hex.EncodeToString(digest[:]))
}

func bindingMatches(binding MACKey, h Header) bool {
	return binding != nil && binding.Realm() == h.RealmID && binding.Epoch() == h.RealmEpoch
}

// Sign creates a canonical record: it binds header and payload with the home
// realm's directory key, then signs header, payload and MAC with the node
// identity. The signer must be the header's SignerNodeID and the binding key
// must be for the header's realm and epoch. Sign does not authorize, apply or
// persist the record.
func Sign(header Header, payload json.RawMessage, signer RecordSigner, binding MACKey, limits Limits) (SignedRecord, error) {
	if !limits.valid() || signer == nil {
		return SignedRecord{}, ErrSchema
	}
	key := signer.PublicKey()
	if len(key) != ed25519.PublicKeySize || !identity.NodeID(header.SignerNodeID).MatchesPublicKey(key) {
		return SignedRecord{}, ErrSignature
	}
	if !bindingMatches(binding, header) {
		return SignedRecord{}, ErrBinding
	}
	e := envelope{Header: header, Payload: append(json.RawMessage(nil), payload...)}
	if _, _, err := validateEnvelope(e, limits); err != nil {
		return SignedRecord{}, err
	}
	frame, err := macFrame(e, limits)
	if err != nil {
		return SignedRecord{}, err
	}
	mac, err := binding.MAC(frame)
	if err != nil || len(mac) != MACSize {
		return SignedRecord{}, ErrBinding
	}
	e.MAC = base64.RawURLEncoding.EncodeToString(mac)
	body, err := signedBody(e, limits)
	if err != nil {
		return SignedRecord{}, err
	}
	signature, err := signer.SignRecord(signingFrame(body))
	framed, frameErr := identity.AddressBookRecordSigningPayload(signingFrame(body))
	if err != nil || frameErr != nil || !ed25519.Verify(key, framed, signature) {
		return SignedRecord{}, ErrSignature
	}
	e.Signature = base64.RawURLEncoding.EncodeToString(signature)
	wire, err := canonicalOf(e, limits)
	if err != nil {
		return SignedRecord{}, err
	}
	return SignedRecord{wire: wire, digest: digestOf(body), header: header}, nil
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
	roundTrip, err := canonicalOf(e, limits)
	if err != nil || !bytes.Equal(roundTrip, canonical) {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	mac, err := base64.RawURLEncoding.DecodeString(e.MAC)
	if err != nil || len(mac) != MACSize || base64.RawURLEncoding.EncodeToString(mac) != e.MAC {
		return envelope{}, SigningScope{}, false, ErrSchema
	}
	scope, tombstone, err := validateEnvelope(e, limits)
	return e, scope, tombstone, err
}

func validateEnvelope(e envelope, limits Limits) (SigningScope, bool, error) {
	h := e.Header
	singleton, known := kindShape(h.Kind)
	if h.Version != Version || h.Suite != Suite || h.Purpose != Purpose || !known ||
		!ValidRealmID(h.RealmID) || h.LogicalOwner != h.SignerNodeID ||
		h.RealmEpoch < realm.FirstEpoch || h.Sequence == 0 || !validDigest(string(h.StreamID)) ||
		(h.PreviousDigest != "" && !validDigest(string(h.PreviousDigest))) ||
		h.IssuedAt == 0 || h.ValidUntil <= h.IssuedAt || h.ValidUntil > 253402300799 ||
		h.ValidUntil-h.IssuedAt > uint64(limits.MaxRecordLifetime/time.Second) {
		return SigningScope{}, false, ErrSchema
	}
	if _, err := identity.ParseNodeID(h.SignerNodeID); err != nil {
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
		SignerNodeID: h.SignerNodeID, RealmEpoch: h.RealmEpoch, Purpose: h.Purpose}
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
	body, err := signedBody(e, limits)
	if err != nil {
		return "", err
	}
	framed, err := identity.AddressBookRecordSigningPayload(signingFrame(body))
	if err != nil || !ed25519.Verify(key, framed, signature) {
		return "", ErrSignature
	}
	return digestOf(body), nil
}

func verifyBinding(e envelope, binding MACKey, limits Limits) error {
	if !bindingMatches(binding, e.Header) {
		return ErrBinding
	}
	mac, err := base64.RawURLEncoding.DecodeString(e.MAC)
	if err != nil || len(mac) != MACSize {
		return ErrBinding
	}
	frame, err := macFrame(e, limits)
	if err != nil || !binding.Verify(frame, mac) {
		return ErrBinding
	}
	return nil
}

func verify(ctx context.Context, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (verifiedRecord, error) {
	if ctx == nil || authorizer == nil || validator == nil {
		return verifiedRecord{}, ErrAuthority
	}
	if err := ctx.Err(); err != nil {
		return verifiedRecord{}, err
	}
	if now.Unix() <= 0 {
		return verifiedRecord{}, ErrLifetime
	}
	e, scope, tombstone, err := decodeEnvelope(wire, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	key, err := authorizer.Authorize(ctx, AuthorizationRequest{Scope: scope, Header: e.Header,
		Payload: append(json.RawMessage(nil), e.Payload...), Tombstone: tombstone})
	if err != nil {
		switch {
		case errors.Is(err, ErrBinding):
			return verifiedRecord{}, ErrBinding
		case errors.Is(err, ErrSchema):
			return verifiedRecord{}, ErrSchema
		case errors.Is(err, ErrLimit):
			return verifiedRecord{}, ErrLimit
		}
		return verifiedRecord{}, ErrAuthority
	}
	if key.Scope != scope || key.MaxSequenceAdvance == 0 || (tombstone && !key.AllowTombstone) ||
		(key.Binding == nil) == !key.SourceAttested {
		return verifiedRecord{}, ErrAuthority
	}
	public := append(ed25519.PublicKey(nil), key.PublicKey...)
	if !identity.NodeID(e.SignerNodeID).MatchesPublicKey(public) {
		return verifiedRecord{}, ErrAuthority
	}
	digest, err := verifySignature(e, public, limits)
	if err != nil {
		return verifiedRecord{}, err
	}
	if key.Binding != nil {
		if err := verifyBinding(e, key.Binding, limits); err != nil {
			return verifiedRecord{}, err
		}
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
	return verifiedRecord{envelope: e, wire: append([]byte(nil), wire...), digest: digest, publicKey: public, scope: scope, tombstone: tombstone,
		maxAdvance: min(limits.MaxSequenceAdvance, key.MaxSequenceAdvance)}, nil
}
