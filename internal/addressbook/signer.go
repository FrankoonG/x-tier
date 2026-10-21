package addressbook

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// RecordSigner can sign only address-book record messages. Root signing uses
// the existing Identity API; operational signing accepts a standard protected
// crypto.Signer. Neither adapter exports private material.
type RecordSigner interface {
	PublicKey() ed25519.PublicKey
	SignRecord(message []byte) ([]byte, error)
}

type operationalRecordSigner struct{ signer crypto.Signer }

func (*operationalRecordSigner) String() string   { return "[REDACTED addressbook operational signer]" }
func (*operationalRecordSigner) GoString() string { return "[REDACTED addressbook operational signer]" }

func NewOperationalSigner(signer crypto.Signer) (RecordSigner, error) {
	if signer == nil {
		return nil, ErrSignature
	}
	if key, ok := signer.(ed25519.PrivateKey); ok && len(key) != ed25519.PrivateKeySize {
		return nil, ErrSignature
	}
	key, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return nil, ErrSignature
	}
	return &operationalRecordSigner{signer: signer}, nil
}
func (s *operationalRecordSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.signer.Public().(ed25519.PublicKey)...)
}
func (s *operationalRecordSigner) SignRecord(message []byte) ([]byte, error) {
	framed, err := identity.AddressBookRecordSigningPayload(message)
	if err != nil {
		return nil, ErrSignature
	}
	return s.signer.Sign(rand.Reader, framed, crypto.Hash(0))
}

type identityRecordSigner struct {
	root   *identity.Identity
	public ed25519.PublicKey
}

func (*identityRecordSigner) String() string   { return "[REDACTED addressbook identity signer]" }
func (*identityRecordSigner) GoString() string { return "[REDACTED addressbook identity signer]" }

func NewIdentitySigner(root *identity.Identity) (RecordSigner, error) {
	if root == nil {
		return nil, ErrSignature
	}
	public := root.Public()
	if public.Validate() != nil {
		return nil, ErrSignature
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(public.PublicKey))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrSignature
	}
	return &identityRecordSigner{root: root, public: append(ed25519.PublicKey(nil), key...)}, nil
}
func (s *identityRecordSigner) PublicKey() ed25519.PublicKey {
	return append(ed25519.PublicKey(nil), s.public...)
}
func (s *identityRecordSigner) SignRecord(message []byte) ([]byte, error) {
	return s.root.Sign(identity.SignaturePurposeAddressBookRecord, message)
}
