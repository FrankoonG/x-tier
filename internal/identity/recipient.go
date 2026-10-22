package identity

import (
	"crypto/hkdf"
	"crypto/sha256"
	"fmt"
)

// RecipientKEMDomainLabel separates the X25519 recipient key that receives
// sealed realm keys from the signing identity and every other NodeSeed-derived
// key (11 §4.3, §5.2). It belongs to the node identity namespace, so it keeps
// the v2 prefix of the other identity labels.
const RecipientKEMDomainLabel = "xtier/v2/identity-kem/x25519"

// RecipientKEMSize is the length of the recipient key pair's input keying
// material.
const RecipientKEMSize = 32

// RecipientKEMSeed returns HKDF-SHA256(NodeSeed, info=RecipientKEMDomainLabel,
// L=32), the input keying material that realmkey.DeriveRecipientKey hands to
// DHKEM(X25519).DeriveKeyPair (11 §5.2). Like the signing seed it uses no
// salt. The result is secret: the caller clears it once the key pair exists,
// and no other caller may use it.
func RecipientKEMSeed(seed NodeSeed) ([]byte, error) {
	if seed.value == nil {
		return nil, ErrInvalidNodeSeed
	}
	ikm, err := hkdf.Key(sha256.New, seed.value.b[:], nil, RecipientKEMDomainLabel, RecipientKEMSize)
	if err != nil {
		return nil, fmt.Errorf("derive recipient key seed: %w", err)
	}
	return ikm, nil
}
