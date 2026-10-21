// Package nodekeys implements root-certified operational keys and model-A
// pairwise credential material. A verified keyset is not membership or admission.
package nodekeys

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

const Version = 1
const Suite = "ed25519-x25519-hkdf-sha256-xtier-nodekeys-v1"
const SignaturePurpose identity.SignaturePurpose = "node-keyset/v1"
const maxWireBytes = 8192
const maxCanonicalInteger = 1<<53 - 1

type Purpose string

const (
	PurposeRecordSigning Purpose = "record-signing"
	PurposeKeyAgreement  Purpose = "key-agreement"
	PurposeNodeSession   Purpose = "node-session"
)

var (
	ErrEncoding     = errors.New("nodekeys: noncanonical or ambiguous encoding")
	ErrSchema       = errors.New("nodekeys: invalid keyset schema or key")
	ErrContext      = errors.New("nodekeys: trusted verification context is required")
	ErrSignature    = errors.New("nodekeys: identity-root signature failed")
	ErrTransition   = errors.New("nodekeys: keyset epoch or predecessor rejected")
	ErrExpired      = errors.New("nodekeys: keyset or key is outside its validity interval")
	ErrRevoked      = errors.New("nodekeys: keyset or key is revoked")
	ErrMaterial     = errors.New("nodekeys: private material is unavailable or mismatched")
	ErrPurpose      = errors.New("nodekeys: key purpose is not permitted")
	ErrBinding      = errors.New("nodekeys: pairwise binding does not match verified keys")
	ErrSharedSecret = errors.New("nodekeys: invalid X25519 shared secret")
)

// Fields are deliberately lexicographically ordered in the v1 canonical wire
// representation. Keys use the fixed order key-agreement, node-session,
// record-signing; all strings are restricted ASCII and integers are exact.
type PublicKey struct {
	Algorithm string  `json:"algorithm"`
	ExpiresAt uint64  `json:"expires_at"`
	KeyID     string  `json:"key_id"`
	NotBefore uint64  `json:"not_before"`
	PublicKey string  `json:"public_key"`
	Purpose   Purpose `json:"purpose"`
}

type PublicKeySet struct {
	BookID         string          `json:"book_id"`
	Keys           [3]PublicKey    `json:"keys"`
	Epoch          uint64          `json:"keyset_epoch"`
	NodeID         identity.NodeID `json:"node_id"`
	NotAfter       uint64          `json:"not_after"`
	NotBefore      uint64          `json:"not_before"`
	PreviousDigest string          `json:"previous_keyset_digest"`
	Purpose        string          `json:"purpose"`
	Suite          string          `json:"suite"`
	Version        uint32          `json:"version"`
}

type signedWire struct {
	KeySet        PublicKeySet `json:"key_set"`
	RootSignature string       `json:"root_signature"`
}

type SignedKeySet struct {
	wire        signedWire
	initialized bool
}

func (signed SignedKeySet) Public() PublicKeySet { return signed.wire.KeySet }
func (signed SignedKeySet) Bytes() []byte {
	if !signed.initialized {
		return nil
	}
	raw, _ := json.Marshal(signed.wire)
	return raw
}
func (signed SignedKeySet) Digest() string {
	if !signed.initialized {
		return ""
	}
	return keysetDigest(signed.wire.KeySet)
}
func (signed SignedKeySet) MarshalJSON() ([]byte, error) {
	if !signed.initialized {
		return nil, ErrSchema
	}
	return signed.Bytes(), nil
}

// VerificationContext comes from accepted local identity/governance state.
// Never fill its root, book or accepted head from the incoming record itself.
// The caller remains responsible for membership, policy freshness and admission.
type VerificationContext struct {
	TrustedRoot    identity.PublicIdentity
	ExpectedBookID string
	ExpectedNodeID identity.NodeID
	AcceptedEpoch  uint64
	AcceptedDigest string
	Now            time.Time
	KeySetRevoked  bool
	RevokedKeyIDs  map[string]bool
}

// VerifiedKeySet is opaque and can only be obtained through Verify. It attests
// the supplied context at verification time; callers must reverify when their
// accepted head, revocation view or policy changes.
type VerifiedKeySet struct {
	signed      SignedKeySet
	digest      string
	root        identity.PublicIdentity
	initialized bool
}

func (verified VerifiedKeySet) Public() PublicKeySet { return verified.signed.Public() }
func (verified VerifiedKeySet) Bytes() []byte        { return verified.signed.Bytes() }
func (verified VerifiedKeySet) Digest() string       { return verified.digest }

// Root is the trusted public identity supplied by the verifier, never a root
// key accepted from the incoming record. The returned value is detached.
func (verified VerifiedKeySet) Root() identity.PublicIdentity { return verified.root }

// ValidAt rechecks only this snapshot's validity window. A new handshake must
// also call Verify against the caller's current head and revocation context.
func (verified VerifiedKeySet) ValidAt(now time.Time) error { return verified.validAt(now) }
func (verified VerifiedKeySet) MarshalJSON() ([]byte, error) {
	if !verified.initialized {
		return nil, ErrContext
	}
	return verified.Bytes(), nil
}
func (*VerifiedKeySet) UnmarshalJSON([]byte) error { return ErrContext }
func (verified VerifiedKeySet) Key(purpose Purpose) (PublicKey, bool) {
	if !verified.initialized {
		return PublicKey{}, false
	}
	for _, key := range verified.Public().Keys {
		if key.Purpose == purpose {
			return key, true
		}
	}
	return PublicKey{}, false
}
func (verified VerifiedKeySet) PublicKeyBytes(purpose Purpose) ([]byte, error) {
	key, ok := verified.Key(purpose)
	if !ok {
		return nil, ErrPurpose
	}
	return decodeBase64Key(key.PublicKey, 32)
}

type GenerationOptions struct {
	BookID         string
	Epoch          uint64
	PreviousDigest string
	NotBefore      time.Time
	NotAfter       time.Time
}

// Generate uses three independent random private seeds per book/epoch. These
// operational secrets must be persisted separately: the identity seed alone
// does not recover them. The persistent identity root and NodeID never change.
func Generate(root *identity.Identity, options GenerationOptions) (*KeyMaterial, SignedKeySet, error) {
	if root == nil || root.Public().Validate() != nil {
		return nil, SignedKeySet{}, ErrContext
	}
	if !validDigest(options.BookID) || options.Epoch == 0 || options.Epoch > maxCanonicalInteger || options.NotBefore.Unix() <= 0 || options.NotAfter.Unix() <= options.NotBefore.Unix() {
		return nil, SignedKeySet{}, ErrSchema
	}
	if options.Epoch == 1 && options.PreviousDigest != "" || options.Epoch > 1 && !validDigest(options.PreviousDigest) {
		return nil, SignedKeySet{}, ErrTransition
	}
	material := &KeyMaterial{bookID: options.BookID, nodeID: root.NodeID(), epoch: options.Epoch, initialized: true}
	for _, seed := range []*[32]byte{&material.recordSeed, &material.exchangePrivate, &material.sessionSeed} {
		if _, err := rand.Read(seed[:]); err != nil {
			return nil, SignedKeySet{}, ErrMaterial
		}
	}
	set := PublicKeySet{BookID: options.BookID, Epoch: options.Epoch, NodeID: root.NodeID(), NotBefore: uint64(options.NotBefore.Unix()), NotAfter: uint64(options.NotAfter.Unix()), PreviousDigest: options.PreviousDigest, Purpose: "node-keyset", Suite: Suite, Version: Version}
	keys, err := material.publicKeys(set.NotBefore, set.NotAfter)
	if err != nil {
		return nil, SignedKeySet{}, err
	}
	set.Keys = keys
	if err := validateKeySet(set, root.Public()); err != nil {
		return nil, SignedKeySet{}, err
	}
	payload, _ := json.Marshal(set)
	signature, err := root.Sign(SignaturePurpose, payload)
	if err != nil {
		return nil, SignedKeySet{}, ErrSignature
	}
	signed := SignedKeySet{wire: signedWire{KeySet: set, RootSignature: base64.RawURLEncoding.EncodeToString(signature)}, initialized: true}
	material.keysetDigest = signed.Digest()
	return material, signed, nil
}

func Verify(raw []byte, context VerificationContext) (VerifiedKeySet, error) {
	if context.Now.IsZero() || context.Now.Unix() < 0 || context.TrustedRoot.Validate() != nil || context.TrustedRoot.NodeID != context.ExpectedNodeID || !validDigest(context.ExpectedBookID) {
		return VerifiedKeySet{}, ErrContext
	}
	if context.AcceptedEpoch > maxCanonicalInteger || context.AcceptedEpoch == 0 && context.AcceptedDigest != "" || context.AcceptedEpoch > 0 && !validDigest(context.AcceptedDigest) {
		return VerifiedKeySet{}, ErrContext
	}
	var wire signedWire
	if err := strictCanonicalDecode(raw, &wire, maxWireBytes); err != nil {
		return VerifiedKeySet{}, err
	}
	set := wire.KeySet
	if set.BookID != context.ExpectedBookID || set.NodeID != context.ExpectedNodeID {
		return VerifiedKeySet{}, ErrContext
	}
	if err := validateKeySet(set, context.TrustedRoot); err != nil {
		return VerifiedKeySet{}, err
	}
	payload, _ := json.Marshal(set)
	signature, err := decodeBase64Key(wire.RootSignature, ed25519.SignatureSize)
	if err != nil || !context.TrustedRoot.Verify(SignaturePurpose, payload, signature) {
		return VerifiedKeySet{}, ErrSignature
	}
	digest := keysetDigest(set)
	if context.AcceptedEpoch == 0 {
		if set.Epoch != 1 || set.PreviousDigest != "" {
			return VerifiedKeySet{}, ErrTransition
		}
	} else if set.Epoch == context.AcceptedEpoch {
		if digest != context.AcceptedDigest {
			return VerifiedKeySet{}, ErrTransition
		}
	} else if set.Epoch != context.AcceptedEpoch+1 || set.PreviousDigest != context.AcceptedDigest {
		return VerifiedKeySet{}, ErrTransition
	}
	if context.KeySetRevoked {
		return VerifiedKeySet{}, ErrRevoked
	}
	for _, key := range set.Keys {
		if context.RevokedKeyIDs[key.KeyID] {
			return VerifiedKeySet{}, ErrRevoked
		}
	}
	verified := VerifiedKeySet{signed: SignedKeySet{wire: wire, initialized: true}, digest: digest, root: context.TrustedRoot, initialized: true}
	if err := verified.validAt(context.Now); err != nil {
		return VerifiedKeySet{}, err
	}
	return verified, nil
}

func (verified VerifiedKeySet) validAt(now time.Time) error {
	if !verified.initialized || now.IsZero() || now.Unix() < 0 {
		return ErrContext
	}
	stamp := uint64(now.Unix())
	set := verified.Public()
	if stamp < set.NotBefore || stamp >= set.NotAfter {
		return ErrExpired
	}
	for _, key := range set.Keys {
		if stamp < key.NotBefore || stamp >= key.ExpiresAt {
			return ErrExpired
		}
	}
	return nil
}

func validateKeySet(set PublicKeySet, root identity.PublicIdentity) error {
	if set.Version != Version || set.Suite != Suite || set.Purpose != "node-keyset" || !validDigest(set.BookID) || set.NodeID != root.NodeID || set.Epoch == 0 || set.Epoch > maxCanonicalInteger || set.NotBefore == 0 || set.NotAfter <= set.NotBefore || set.NotAfter > maxCanonicalInteger {
		return ErrSchema
	}
	if set.Epoch == 1 && set.PreviousDigest != "" || set.Epoch > 1 && !validDigest(set.PreviousDigest) {
		return ErrTransition
	}
	seen := map[string]bool{}
	for index, purpose := range []Purpose{PurposeKeyAgreement, PurposeNodeSession, PurposeRecordSigning} {
		key := set.Keys[index]
		algorithm := "ed25519"
		if purpose == PurposeKeyAgreement {
			algorithm = "x25519"
		}
		if key.Purpose != purpose || key.Algorithm != algorithm || key.NotBefore < set.NotBefore || key.ExpiresAt > set.NotAfter || key.ExpiresAt <= key.NotBefore {
			return ErrSchema
		}
		public, err := decodeBase64Key(key.PublicKey, 32)
		if err != nil || allZero(public) {
			return ErrSchema
		}
		if seen[key.PublicKey] {
			return ErrSchema
		}
		seen[key.PublicKey] = true
		if algorithm == "ed25519" && strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(public)) == root.PublicKey {
			return ErrSchema
		}
		if key.KeyID != operationalKeyID(set.BookID, set.NodeID, set.Epoch, purpose, algorithm, key.PublicKey) {
			return ErrSchema
		}
		if purpose == PurposeKeyAgreement {
			peer, err := ecdh.X25519().NewPublicKey(public)
			if err != nil {
				return ErrSchema
			}
			// The standard library rejects low-order points through ECDH. A fixed
			// non-secret validation scalar checks usability without custom math.
			probe, _ := ecdh.X25519().NewPrivateKey([]byte{9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31})
			shared, err := probe.ECDH(peer)
			clear(shared)
			if err != nil {
				return ErrSchema
			}
		}
	}
	return nil
}

func operationalKeyID(book string, node identity.NodeID, epoch uint64, purpose Purpose, algorithm, public string) string {
	context := struct {
		Algorithm string          `json:"algorithm"`
		BookID    string          `json:"book_id"`
		Epoch     uint64          `json:"keyset_epoch"`
		NodeID    identity.NodeID `json:"node_id"`
		PublicKey string          `json:"public_key"`
		Purpose   Purpose         `json:"purpose"`
	}{algorithm, book, epoch, node, public, purpose}
	payload, _ := json.Marshal(context)
	digest := sha256.Sum256(append([]byte("xtier/node-key-id/v1\x00"), payload...))
	return "nk-" + hex.EncodeToString(digest[:])
}
func keysetDigest(set PublicKeySet) string {
	payload, _ := json.Marshal(set)
	digest := sha256.Sum256(append([]byte("xtier/node-keyset-digest/v1\x00"), payload...))
	return hex.EncodeToString(digest[:])
}
func validDigest(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
func decodeBase64Key(value string, size int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, ErrEncoding
	}
	return raw, nil
}
func allZero(value []byte) bool {
	var aggregate byte
	for _, b := range value {
		aggregate |= b
	}
	return aggregate == 0
}
