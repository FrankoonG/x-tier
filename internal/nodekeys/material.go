package nodekeys

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// KeyMaterial holds independent random operational secrets. It does not
// contain the identity root or an exportable copy of the NodeSeed.
type KeyMaterial struct {
	bookID                                   string
	nodeID                                   identity.NodeID
	epoch                                    uint64
	keysetDigest                             string
	recordSeed, exchangePrivate, sessionSeed [32]byte
	initialized                              bool
}

func (KeyMaterial) String() string                 { return "[REDACTED NodeKeyMaterial]" }
func (KeyMaterial) GoString() string               { return "nodekeys.KeyMaterial{[REDACTED]}" }
func (KeyMaterial) MarshalJSON() ([]byte, error)   { return nil, ErrMaterial }
func (KeyMaterial) MarshalText() ([]byte, error)   { return nil, ErrMaterial }
func (KeyMaterial) MarshalBinary() ([]byte, error) { return nil, ErrMaterial }
func (*KeyMaterial) UnmarshalJSON([]byte) error    { return ErrMaterial }

type secretWire struct {
	BookID          string          `json:"book_id"`
	ExchangePrivate string          `json:"exchange_private_key"`
	KeySetDigest    string          `json:"keyset_digest"`
	Epoch           uint64          `json:"keyset_epoch"`
	NodeID          identity.NodeID `json:"node_id"`
	SessionSeed     string          `json:"node_session_seed"`
	RecordSeed      string          `json:"record_signing_seed"`
	Suite           string          `json:"suite"`
	Type            string          `json:"type"`
	Version         uint32          `json:"version"`
}

// ExportForSecretStore is the only plaintext private-material export. The
// caller must protect, persist and clear its returned bytes; this package never
// writes a file, log, ordinary config, or address-book record containing them.
func (material *KeyMaterial) ExportForSecretStore() ([]byte, error) {
	if material == nil || !material.initialized || !validDigest(material.keysetDigest) {
		return nil, ErrMaterial
	}
	return json.Marshal(secretWire{BookID: material.bookID, ExchangePrivate: base64.RawURLEncoding.EncodeToString(material.exchangePrivate[:]), KeySetDigest: material.keysetDigest, Epoch: material.epoch, NodeID: material.nodeID, SessionSeed: base64.RawURLEncoding.EncodeToString(material.sessionSeed[:]), RecordSeed: base64.RawURLEncoding.EncodeToString(material.recordSeed[:]), Suite: Suite, Type: "xtier-nodekeys-secret-v1", Version: Version})
}

// ImportFromSecretStore requires an independently verified public keyset and
// rejects a secret envelope whose keys, owner, book, epoch or digest differ.
func ImportFromSecretStore(raw []byte, verified VerifiedKeySet) (*KeyMaterial, error) {
	if !verified.initialized {
		return nil, ErrContext
	}
	var wire secretWire
	if err := strictCanonicalDecode(raw, &wire, 4096); err != nil {
		return nil, err
	}
	if wire.Version != Version || wire.Suite != Suite || wire.Type != "xtier-nodekeys-secret-v1" {
		return nil, ErrMaterial
	}
	material := &KeyMaterial{bookID: wire.BookID, nodeID: wire.NodeID, epoch: wire.Epoch, keysetDigest: wire.KeySetDigest, initialized: true}
	for _, key := range []struct {
		encoded string
		target  *[32]byte
	}{{wire.ExchangePrivate, &material.exchangePrivate}, {wire.SessionSeed, &material.sessionSeed}, {wire.RecordSeed, &material.recordSeed}} {
		decoded, err := decodeBase64Key(key.encoded, 32)
		if err != nil {
			return nil, ErrMaterial
		}
		copy(key.target[:], decoded)
		clear(decoded)
	}
	if err := material.matches(verified); err != nil {
		return nil, err
	}
	return material, nil
}

func (material *KeyMaterial) publicKeys(notBefore, notAfter uint64) ([3]PublicKey, error) {
	var result [3]PublicKey
	if material == nil || !material.initialized || allZero(material.recordSeed[:]) || allZero(material.sessionSeed[:]) || allZero(material.exchangePrivate[:]) || bytes.Equal(material.recordSeed[:], material.sessionSeed[:]) || bytes.Equal(material.recordSeed[:], material.exchangePrivate[:]) || bytes.Equal(material.sessionSeed[:], material.exchangePrivate[:]) {
		return result, ErrMaterial
	}
	exchange, err := ecdh.X25519().NewPrivateKey(material.exchangePrivate[:])
	if err != nil {
		return result, ErrMaterial
	}
	record := ed25519.NewKeyFromSeed(material.recordSeed[:])
	defer clear(record)
	session := ed25519.NewKeyFromSeed(material.sessionSeed[:])
	defer clear(session)
	for index, item := range []struct {
		purpose   Purpose
		algorithm string
		public    []byte
	}{{PurposeKeyAgreement, "x25519", exchange.PublicKey().Bytes()}, {PurposeNodeSession, "ed25519", session.Public().(ed25519.PublicKey)}, {PurposeRecordSigning, "ed25519", record.Public().(ed25519.PublicKey)}} {
		encoded := base64.RawURLEncoding.EncodeToString(item.public)
		result[index] = PublicKey{Algorithm: item.algorithm, ExpiresAt: notAfter, KeyID: operationalKeyID(material.bookID, material.nodeID, material.epoch, item.purpose, item.algorithm, encoded), NotBefore: notBefore, PublicKey: encoded, Purpose: item.purpose}
	}
	return result, nil
}

func (material *KeyMaterial) matches(verified VerifiedKeySet) error {
	if material == nil || !material.initialized || !verified.initialized {
		return ErrMaterial
	}
	set := verified.Public()
	if material.bookID != set.BookID || material.nodeID != set.NodeID || material.epoch != set.Epoch || material.keysetDigest != verified.Digest() {
		return ErrMaterial
	}
	keys, err := material.publicKeys(set.NotBefore, set.NotAfter)
	if err != nil {
		return ErrMaterial
	}
	// A root may give individual purposes a narrower validity window. The
	// private material matches the key identity; Verify checks those windows.
	for index := range keys {
		keys[index].NotBefore = set.Keys[index].NotBefore
		keys[index].ExpiresAt = set.Keys[index].ExpiresAt
	}
	if keys != set.Keys {
		return ErrMaterial
	}
	return nil
}

// Signer supplies an opaque Ed25519 signer for one verified operational
// purpose. Reacquire it after authorization, epoch or validity changes; the
// enclosing record/session protocol owns its own message-domain framing.
func (material *KeyMaterial) Signer(purpose Purpose, verified VerifiedKeySet, now time.Time) (crypto.Signer, error) {
	if err := material.matches(verified); err != nil {
		return nil, err
	}
	if err := verified.validAt(now); err != nil {
		return nil, err
	}
	var seed [32]byte
	switch purpose {
	case PurposeRecordSigning:
		seed = material.recordSeed
	case PurposeNodeSession:
		seed = material.sessionSeed
	default:
		return nil, ErrPurpose
	}
	return &purposeSigner{seed: seed}, nil
}

type purposeSigner struct{ seed [32]byte }

func (purposeSigner) String() string               { return "[REDACTED NodeKeySigner]" }
func (purposeSigner) GoString() string             { return "nodekeys.Signer{[REDACTED]}" }
func (purposeSigner) MarshalJSON() ([]byte, error) { return nil, ErrMaterial }
func (signer *purposeSigner) Public() crypto.PublicKey {
	key := ed25519.NewKeyFromSeed(signer.seed[:])
	defer clear(key)
	return append(ed25519.PublicKey(nil), key.Public().(ed25519.PublicKey)...)
}
func (signer *purposeSigner) Sign(_ io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	if options == nil || options.HashFunc() != crypto.Hash(0) {
		return nil, ErrPurpose
	}
	key := ed25519.NewKeyFromSeed(signer.seed[:])
	defer clear(key)
	return ed25519.Sign(key, message), nil
}
