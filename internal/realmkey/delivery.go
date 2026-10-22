package realmkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hpke"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// RecipientPublicKeySize is the byte length of an X25519 recipient public key.
const RecipientPublicKeySize = 32

const (
	// SealedKeySize is the length of a sealed realm key: the 32-byte HPKE
	// encapsulated key, the 32-byte key and the 16-byte ChaCha20-Poly1305
	// tag (11 §2, §10.3).
	SealedKeySize = 32 + KeySize + 16
	// WrappedGrantSize is the length of WrappedGrant.Ciphertext: the 12-byte
	// random nonce, the 32-byte grant and the 16-byte GCM tag (11 §7).
	WrappedGrantSize = 12 + KeySize + 16
)

// The HPKE suite of 11 §2: base mode, DHKEM(X25519), HKDF-SHA256 and
// ChaCha20-Poly1305. Changing it changes member_profile and every sealed key.
var (
	deliveryKEM  = hpke.DHKEM(ecdh.X25519())
	deliveryKDF  = hpke.HKDFSHA256()
	deliveryAEAD = hpke.ChaCha20Poly1305()
)

// RecipientKey is a node's X25519 recipient private key, derived from the
// NodeSeed with label "xtier/v2/identity-kem/x25519" (11 §5.2). It opens key
// deliveries addressed to this node and is never stored on its own.
type RecipientKey struct {
	public RecipientPublicKey
	// ikm is the DeriveKeyPair input; the HPKE private key is rebuilt from
	// it on each open, so no serialised private key is ever held.
	ikm *secret
}

// DeriveRecipientKey derives the recipient key pair from the node seed:
// DHKEM(X25519).DeriveKeyPair(HKDF-SHA256(NodeSeed, info=label, L=32)).
func DeriveRecipientKey(seed identity.NodeSeed) (RecipientKey, error) {
	ikm, err := identity.RecipientKEMSeed(seed)
	if err != nil {
		return RecipientKey{}, err
	}
	defer clear(ikm)
	key := RecipientKey{ikm: secretFrom(ikm)}
	private, err := key.private()
	if err != nil {
		return RecipientKey{}, err
	}
	copy(key.public[:], private.PublicKey().Bytes())
	return key, nil
}

func (k RecipientKey) private() (hpke.PrivateKey, error) {
	if k.ikm == nil {
		return nil, ErrInvalidKey
	}
	private, err := deliveryKEM.DeriveKeyPair(k.ikm.bytes())
	if err != nil {
		return nil, fmt.Errorf("realmkey: derive recipient key pair: %w", err)
	}
	return private, nil
}

// Public returns the public half published in member_profile.
func (k RecipientKey) Public() RecipientPublicKey { return k.public }

// IsZero reports whether k holds no key.
func (k RecipientKey) IsZero() bool { return k.ikm == nil }

func (RecipientKey) String() string                 { return "[REDACTED recipient key]" }
func (RecipientKey) GoString() string               { return "realmkey.RecipientKey{[REDACTED]}" }
func (k RecipientKey) Format(f fmt.State, _ rune)   { redactedFormat(f, k.String()) }
func (RecipientKey) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (RecipientKey) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (RecipientKey) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*RecipientKey) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// RecipientPublicKey is the public X25519 recipient key a node publishes in
// its member_profile (12 §2.2, member_profile.key_agreement_public).
type RecipientPublicKey [RecipientPublicKeySize]byte

// DeliveryContext binds one sealed realm key to its rotation or hand-over
// record and its recipient, forming the HPKE info "xtier/v3/realm-key-delivery"
// ‖ enc(realmID, epoch, recipient, header digest) (11 §10.3).
type DeliveryContext struct {
	// Realm and Epoch name the key being delivered (the new epoch).
	Realm realm.RealmID
	Epoch realm.Epoch
	// Recipient is the node the copy is sealed to.
	Recipient identity.NodeID
	// HeaderDigest is the SHA-256 digest of the record header (everything
	// but the sealed copies).
	HeaderDigest [32]byte
}

// info returns the HPKE info: the label, a zero byte and the length-prefixed
// raw realm ID, 8-byte epoch, canonical recipient NodeID and header digest,
// framed exactly like a derivation (11 §4.1).
func (c DeliveryContext) info() ([]byte, error) {
	rawRealm, err := realmIDBytes(c.Realm)
	if err != nil {
		return nil, err
	}
	rawEpoch, err := epochBytes(c.Epoch)
	if err != nil {
		return nil, err
	}
	recipient, err := nodeIDBytes(c.Recipient)
	if err != nil {
		return nil, err
	}
	return frame(labelKeyDelivery, rawRealm, rawEpoch, recipient, c.HeaderDigest[:])
}

// SealKey seals key to one recipient with HPKE base mode, DHKEM(X25519),
// HKDF-SHA256 and ChaCha20-Poly1305 (11 §2). The result, SealedKeySize
// bytes, is public.
func SealKey(recipient RecipientPublicKey, ctx DeliveryContext, key Key) ([]byte, error) {
	if key.value == nil {
		return nil, ErrInvalidKey
	}
	info, err := ctx.info()
	if err != nil {
		return nil, err
	}
	public, err := deliveryKEM.NewPublicKey(recipient[:])
	if err != nil {
		return nil, fmt.Errorf("realmkey: invalid recipient public key: %w", err)
	}
	sealed, err := hpke.Seal(public, deliveryKDF, deliveryAEAD, info, key.value.bytes())
	if err != nil {
		return nil, fmt.Errorf("realmkey: seal key: %w", err)
	}
	return sealed, nil
}

// OpenKey opens a copy sealed to this node; any mismatch yields ErrOpen.
// The caller still compares the opened key's fingerprint with the record's
// (11 §10.3).
func OpenKey(recipient RecipientKey, ctx DeliveryContext, sealed []byte) (Key, error) {
	if len(sealed) != SealedKeySize {
		return Key{}, ErrOpen
	}
	info, err := ctx.info()
	if err != nil {
		return Key{}, ErrOpen
	}
	private, err := recipient.private()
	if err != nil {
		return Key{}, ErrOpen
	}
	plaintext, err := hpke.Open(private, deliveryKDF, deliveryAEAD, info, sealed)
	if err != nil {
		return Key{}, ErrOpen
	}
	defer clear(plaintext)
	key, err := NewKey(plaintext)
	if err != nil {
		return Key{}, ErrOpen
	}
	return key, nil
}

// WrappedGrant is a forward grant G(A→Z) encrypted with AES-256-GCM under
// grant_wrap(A,e_A) from Z's root, AAD enc(A, e_A, Z, e_Z) (11 §7). It is the
// forward_grant record payload and the only ciphertext in the record engine.
type WrappedGrant struct {
	Ancestor      realm.RealmID `json:"ancestor"`
	AncestorEpoch realm.Epoch   `json:"ancestor_epoch"`
	Grantee       realm.RealmID `json:"grantee"`
	GranteeEpoch  realm.Epoch   `json:"grantee_epoch"`
	Ciphertext    []byte        `json:"ciphertext"`
}

// aad returns enc(realmID(A), e_A, realmID(Z), e_Z) with raw realm IDs and
// 8-byte epochs. It also rejects a grant from a realm to itself.
func (w WrappedGrant) aad() ([]byte, error) {
	if w.Ancestor == w.Grantee {
		return nil, fmt.Errorf("realmkey: grant from a realm to itself")
	}
	ancestor, err := realmIDBytes(w.Ancestor)
	if err != nil {
		return nil, err
	}
	ancestorEpoch, err := epochBytes(w.AncestorEpoch)
	if err != nil {
		return nil, err
	}
	grantee, err := realmIDBytes(w.Grantee)
	if err != nil {
		return nil, err
	}
	granteeEpoch, err := epochBytes(w.GranteeEpoch)
	if err != nil {
		return nil, err
	}
	return encodeFields(ancestor, ancestorEpoch, grantee, granteeEpoch)
}

func grantAEAD(granteeRoot Root, ancestor realm.RealmID, ancestorEpoch realm.Epoch) (cipher.AEAD, error) {
	wrapKey, err := granteeRoot.grantWrapKey(ancestor, ancestorEpoch)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(wrapKey.bytes())
	clear(wrapKey.bytes())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// WrapGrant encrypts grant for its grantee; granteeRoot must be the root of
// grant.Grantee() at grant.GranteeEpoch().
func WrapGrant(granteeRoot Root, grant Grant) (WrappedGrant, error) {
	if grant.value == nil || granteeRoot.value == nil {
		return WrappedGrant{}, ErrInvalidKey
	}
	if granteeRoot.realm != grant.grantee || granteeRoot.epoch != grant.granteeEpoch {
		return WrappedGrant{}, fmt.Errorf("realmkey: grantee root is not %s at epoch %d", grant.grantee, grant.granteeEpoch)
	}
	wrapped := WrappedGrant{
		Ancestor: grant.ancestor, AncestorEpoch: grant.ancestorEpoch,
		Grantee: grant.grantee, GranteeEpoch: grant.granteeEpoch,
	}
	aad, err := wrapped.aad()
	if err != nil {
		return WrappedGrant{}, err
	}
	aead, err := grantAEAD(granteeRoot, grant.ancestor, grant.ancestorEpoch)
	if err != nil {
		return WrappedGrant{}, err
	}
	wrapped.Ciphertext = aead.Seal(nil, nil, grant.value.bytes(), aad)
	return wrapped, nil
}

// UnwrapGrant opens a wrapped grant with the grantee's root; any mismatch of
// realm, epoch or ciphertext yields ErrOpen.
func UnwrapGrant(granteeRoot Root, wrapped WrappedGrant) (Grant, error) {
	if granteeRoot.value == nil || len(wrapped.Ciphertext) != WrappedGrantSize ||
		granteeRoot.realm != wrapped.Grantee || granteeRoot.epoch != wrapped.GranteeEpoch {
		return Grant{}, ErrOpen
	}
	aad, err := wrapped.aad()
	if err != nil {
		return Grant{}, ErrOpen
	}
	aead, err := grantAEAD(granteeRoot, wrapped.Ancestor, wrapped.AncestorEpoch)
	if err != nil {
		return Grant{}, ErrOpen
	}
	plaintext, err := aead.Open(nil, nil, wrapped.Ciphertext, aad)
	if err != nil {
		return Grant{}, ErrOpen
	}
	defer clear(plaintext)
	if len(plaintext) != KeySize || allZero(plaintext) {
		return Grant{}, ErrOpen
	}
	value := secretFrom(plaintext)
	return Grant{
		ancestor: wrapped.Ancestor, ancestorEpoch: wrapped.AncestorEpoch,
		grantee: wrapped.Grantee, granteeEpoch: wrapped.GranteeEpoch,
		value: value,
	}, nil
}
