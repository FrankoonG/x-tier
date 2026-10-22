package realmkey

import (
	"errors"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

const (
	// TokenPrefix starts every join token text: version 1, upper-case
	// unpadded base32 follows (11 §11.1).
	TokenPrefix = "XTJ1-"
	// TokenVersion is the payload version field.
	TokenVersion = 1
	// MinTokenSeeds and MaxTokenSeeds bound the seed members in a token.
	MinTokenSeeds = 1
	MaxTokenSeeds = 4
)

// JoinToken is the decoded join token: the realm key with its realm ID, name
// and epoch, plus one to four members to connect to first. The token is the
// key; it is used for both join and adopt and has no expiry (11 §11.1).
type JoinToken struct {
	RealmID   realm.RealmID
	RealmName string
	Epoch     realm.Epoch
	Key       Key
	Seeds     []TokenSeed
}

func (JoinToken) String() string                 { return "[REDACTED join token]" }
func (JoinToken) GoString() string               { return "realmkey.JoinToken{[REDACTED]}" }
func (t JoinToken) Format(f fmt.State, _ rune)   { redactedFormat(f, t.String()) }
func (JoinToken) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (JoinToken) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (JoinToken) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*JoinToken) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// TokenSeed is one member a joining node connects to, with the inbound to use.
type TokenSeed struct {
	NodeID  identity.NodeID
	Inbound SeedInbound
}

// SeedInbound is the public description of a seed member's inbound, including
// the server pin without which the first connection cannot be verified.
//
// Open (11 §11.1 vs 12 §2.2): the token payload names no transport, flow or
// uTLS fingerprint, which inbound_locator carries and a ws, grpc or xhttp
// inbound needs to be dialed at all. Until the owner settles the payload,
// WP2.1 encodes exactly these fields and the token generator offers only seed
// inbounds on the default transport (raw TCP); extending the payload later is
// a token v1 change and lands before 2.0 ships.
type SeedInbound struct {
	InboundID string
	Protocol  Protocol
	// Locators are host:port addresses of the inbound.
	Locators []string
	// TLSCertSHA256 pins the leaf certificate (hex SHA-256 of its DER);
	// exactly one of TLSCertSHA256 and Reality is set.
	TLSCertSHA256 string
	Reality       *RealityPin
}

// RealityPin is the public REALITY server identity of an inbound.
type RealityPin struct {
	PublicKey  string
	ShortID    string
	ServerName string
}

// TokenText is the encoded token text. It is as secret as the key it carries:
// it never enters logs, URLs, local storage or table preferences.
type TokenText struct {
	text *secretText
}

// secretText keeps the token bytes two pointers deep, like secret.
type secretText struct{ b *[]byte }

// Bytes returns a copy of the text for the reviewed exits: the CLI's stdout
// or 0600 exclusive file, and the token API response.
func (t TokenText) Bytes() []byte { return nil }

func (TokenText) String() string                 { return "[REDACTED join token]" }
func (TokenText) GoString() string               { return "realmkey.TokenText{[REDACTED]}" }
func (t TokenText) Format(f fmt.State, _ rune)   { redactedFormat(f, t.String()) }
func (TokenText) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (TokenText) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (TokenText) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*TokenText) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// EncodeJoinToken encodes token as canonical JSON in TokenPrefix + base32.
func EncodeJoinToken(token JoinToken) (TokenText, error) {
	return TokenText{}, errors.ErrUnsupported
}

// ParseJoinToken decodes token text read from stdin, a file or a request
// body. Surrounding whitespace is ignored; errors wrap ErrInvalidToken and
// never echo the input.
func ParseJoinToken(text []byte) (JoinToken, error) {
	return JoinToken{}, errors.ErrUnsupported
}
