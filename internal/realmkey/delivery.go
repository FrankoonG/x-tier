package realmkey

import (
	"errors"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// RecipientPublicKeySize is the byte length of an X25519 recipient public key.
const RecipientPublicKeySize = 32

// RecipientKey is a node's X25519 recipient private key, derived from the
// NodeSeed with label "xtier/v2/identity-kem/x25519" (11 §5.2). It opens key
// deliveries addressed to this node and is never stored on its own.
type RecipientKey struct {
	public RecipientPublicKey
	value  [32]byte
	valid  bool
}

// DeriveRecipientKey derives the recipient key pair from the node seed.
func DeriveRecipientKey(seed identity.NodeSeed) (RecipientKey, error) {
	return RecipientKey{}, errors.ErrUnsupported
}

// Public returns the public half published in member_profile.
func (k RecipientKey) Public() RecipientPublicKey { return k.public }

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

// SealKey seals key to one recipient with HPKE base mode, DHKEM(X25519),
// HKDF-SHA256 and ChaCha20-Poly1305 (11 §2). The result is public.
func SealKey(recipient RecipientPublicKey, ctx DeliveryContext, key Key) ([]byte, error) {
	return nil, errors.ErrUnsupported
}

// OpenKey opens a copy sealed to this node; any mismatch yields ErrOpen.
func OpenKey(recipient RecipientKey, ctx DeliveryContext, sealed []byte) (Key, error) {
	return Key{}, errors.ErrUnsupported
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

// WrapGrant encrypts grant for its grantee; granteeRoot must be the root of
// grant.Grantee() at grant.GranteeEpoch().
func WrapGrant(granteeRoot Root, grant Grant) (WrappedGrant, error) {
	return WrappedGrant{}, errors.ErrUnsupported
}

// UnwrapGrant opens a wrapped grant with the grantee's root; any mismatch of
// realm, epoch or ciphertext yields ErrOpen.
func UnwrapGrant(granteeRoot Root, wrapped WrappedGrant) (Grant, error) {
	return Grant{}, errors.ErrUnsupported
}
