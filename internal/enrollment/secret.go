package enrollment

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"sync"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

type PrivateKey struct{ *privateState }
type privateState struct {
	mu      sync.Mutex
	seed    [32]byte
	book    addressbook.BookID
	node    identity.NodeID
	request string
	public  string
	live    bool
}

func (PrivateKey) String() string                 { return "[REDACTED enrollment private key]" }
func (PrivateKey) GoString() string               { return "[REDACTED enrollment private key]" }
func (PrivateKey) MarshalJSON() ([]byte, error)   { return nil, fail(SecretBoundary) }
func (PrivateKey) MarshalText() ([]byte, error)   { return nil, fail(SecretBoundary) }
func (PrivateKey) MarshalBinary() ([]byte, error) { return nil, fail(SecretBoundary) }
func (*PrivateKey) UnmarshalJSON([]byte) error    { return fail(SecretBoundary) }
func (k *PrivateKey) Destroy() {
	if k == nil || k.privateState == nil {
		return
	}
	k.mu.Lock()
	clear(k.seed[:])
	k.live = false
	k.mu.Unlock()
}

type secretWire struct {
	Version    uint32             `json:"version"`
	Type       string             `json:"type"`
	Suite      Suite              `json:"suite"`
	BookID     addressbook.BookID `json:"book_id"`
	NodeID     identity.NodeID    `json:"node_id"`
	RequestID  string             `json:"request_id"`
	PublicKey  string             `json:"public_key"`
	PrivateKey string             `json:"private_key"`
}

// ExportForSecretStore is an explicit plaintext secret boundary. The caller
// must protect, persist and clear the returned bytes; normal JSON is disabled.
func (k *PrivateKey) ExportForSecretStore() ([]byte, error) {
	if k == nil || k.privateState == nil {
		return nil, fail(SecretBoundary)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.live {
		return nil, fail(SecretBoundary)
	}
	return canonical(secretWire{Version, "xtier-enrollment-key-v1", fixedSuite, k.book, k.node, k.request, k.public, base64.RawURLEncoding.EncodeToString(k.seed[:])})
}
func ImportFromSecretStore(raw []byte, join VerifiedJoin) (*PrivateKey, error) {
	if !join.verified {
		return nil, fail(WrongBinding)
	}
	var value secretWire
	if strict(raw, &value, 2048) != nil || value.Version != Version || value.Type != "xtier-enrollment-key-v1" || value.Suite != fixedSuite || value.BookID != join.body.BookID || value.NodeID != join.body.Identity.NodeID || value.RequestID != join.body.RequestID || value.PublicKey != join.body.EnrollmentKey {
		return nil, fail(WrongBinding)
	}
	seed, err := raw64(value.PrivateKey, 32)
	if err != nil {
		return nil, fail(SecretBoundary)
	}
	defer clear(seed)
	key, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil || base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()) != value.PublicKey {
		return nil, fail(WrongRecipient)
	}
	result := &PrivateKey{privateState: &privateState{book: value.BookID, node: value.NodeID, request: value.RequestID, public: value.PublicKey, live: true}}
	copy(result.seed[:], seed)
	return result, nil
}
func newPrivate(book addressbook.BookID, node identity.NodeID, request string) (*PrivateKey, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fail(SecretBoundary)
	}
	result := &PrivateKey{privateState: &privateState{book: book, node: node, request: request, public: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), live: true}}
	seed := key.Bytes()
	copy(result.seed[:], seed)
	clear(seed)
	return result, nil
}

type Secret struct{ *secretState }
type secretState struct {
	mu    sync.Mutex
	value []byte
}

func (Secret) String() string                 { return "[REDACTED bootstrap secret]" }
func (Secret) GoString() string               { return "[REDACTED bootstrap secret]" }
func (Secret) MarshalJSON() ([]byte, error)   { return nil, fail(SecretBoundary) }
func (Secret) MarshalText() ([]byte, error)   { return nil, fail(SecretBoundary) }
func (Secret) MarshalBinary() ([]byte, error) { return nil, fail(SecretBoundary) }
func NewBootstrapSecret(raw []byte, limits Limits) (*Secret, error) {
	if !limits.valid() || len(raw) == 0 || len(raw) > limits.MaxBootstrapBytes {
		return nil, fail(LimitExceeded)
	}
	return &Secret{secretState: &secretState{value: append([]byte(nil), raw...)}}, nil
}
func (s *Secret) Destroy() {
	if s == nil || s.secretState == nil {
		return
	}
	s.mu.Lock()
	clear(s.value)
	s.value = nil
	s.mu.Unlock()
}

// CopyForBootstrap returns plaintext only at the explicit secure-client/secret
// store boundary. Possession does not satisfy live NodeID/enrollment PoP.
func (s *Secret) CopyForBootstrap() ([]byte, error) {
	if s == nil || s.secretState == nil {
		return nil, fail(SecretBoundary)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.value) == 0 {
		return nil, fail(SecretBoundary)
	}
	return append([]byte(nil), s.value...), nil
}
