package membership

import (
	"bytes"
	"encoding/json"
	"io"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// KeySet preserves the existing nodekeys.SignedKeySet payload verbatim. Its
// parsed claims are untrusted until Apply verifies the outer identity-root
// signature, trusted book/root scope and nodekeys.Verify transition.
type KeySet struct {
	raw    []byte
	claims nodekeys.PublicKeySet
}

func (KeySet) recordKind() addressbook.Kind { return addressbook.NodeKeySet }
func (p KeySet) MarshalJSON() ([]byte, error) {
	if len(p.raw) == 0 {
		return nil, reject(Invalid)
	}
	return append([]byte(nil), p.raw...), nil
}
func (*KeySet) UnmarshalJSON([]byte) error { return reject(Invalid) }
func NewKeySetPayload(raw []byte) (KeySet, error) {
	if len(raw) == 0 || len(raw) > 8192 {
		return KeySet{}, reject(Invalid)
	}
	canonical, err := addressbook.CanonicalPayload(raw)
	if err != nil || !bytes.Equal(canonical, raw) {
		return KeySet{}, reject(Invalid)
	}
	var claims struct {
		KeySet        nodekeys.PublicKeySet `json:"key_set"`
		RootSignature string                `json:"root_signature"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&claims) != nil || d.Decode(new(any)) != io.EOF {
		return KeySet{}, reject(Invalid)
	}
	round, err := json.Marshal(claims)
	if err != nil {
		return KeySet{}, reject(Invalid)
	}
	round, err = addressbook.CanonicalPayload(round)
	if err != nil || !bytes.Equal(round, raw) {
		return KeySet{}, reject(Invalid)
	}
	return KeySet{raw: append([]byte(nil), raw...), claims: claims.KeySet}, nil
}
