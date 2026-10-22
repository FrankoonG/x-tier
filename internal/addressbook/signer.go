package addressbook

import (
	"crypto/ed25519"
	"encoding/base32"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
)

// RecordSigner signs directory records with a node identity. Every record is
// signed by the identity whose NodeID is the record's signer (12 §3.1); there
// is no operational key. The adapter exports no private material.
type RecordSigner interface {
	PublicKey() ed25519.PublicKey
	SignRecord(message []byte) ([]byte, error)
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
