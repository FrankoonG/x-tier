package realmkey

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
	// MaxSeedLocators bounds the addresses listed for one seed inbound.
	MaxSeedLocators = 4
	// MaxRealmNameBytes bounds the realm display name carried in a token.
	MaxRealmNameBytes = 128
	// MaxTokenTextSize bounds the token text accepted by ParseJoinToken,
	// surrounding whitespace included. Every valid token fits well within.
	MaxTokenTextSize = 16 << 10
	// tokenCheckSize is the length of the corruption check appended to the
	// payload before base32 encoding.
	tokenCheckSize = 8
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
func (t TokenText) Bytes() []byte {
	if t.text == nil {
		return nil
	}
	return bytes.Clone(*t.text.b)
}

func (TokenText) String() string                 { return "[REDACTED join token]" }
func (TokenText) GoString() string               { return "realmkey.TokenText{[REDACTED]}" }
func (t TokenText) Format(f fmt.State, _ rune)   { redactedFormat(f, t.String()) }
func (TokenText) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (TokenText) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (TokenText) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*TokenText) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// The token payload as JSON (11 §11.1). Field order is the sorted key order,
// so encoding/json writes the canonical form of 12 §2.2 (sorted keys, Go
// escapes, unsigned integers, no whitespace) by construction. Parsing
// re-encodes and compares, so any other spelling of the same payload, a
// duplicate or differently cased key, or an unknown field is refused.
type tokenWire struct {
	Epoch     uint64     `json:"epoch"`
	Key       string     `json:"key"`
	RealmID   string     `json:"realm_id"`
	RealmName string     `json:"realm_name"`
	Seeds     []seedWire `json:"seeds"`
	V         int        `json:"v"`
}

type seedWire struct {
	Inbound inboundWire `json:"inbound"`
	NodeID  string      `json:"node_id"`
}

type inboundWire struct {
	InboundID     string       `json:"inbound_id"`
	Locators      []string     `json:"locators"`
	Protocol      string       `json:"protocol"`
	Reality       *realityWire `json:"reality,omitempty"`
	TLSCertSHA256 string       `json:"tls_cert_sha256,omitempty"`
}

type realityWire struct {
	PublicKey  string `json:"public_key"`
	ServerName string `json:"server_name"`
	ShortID    string `json:"short_id"`
}

var tokenEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// tokenFieldError names the failing field, never its value.
func tokenFieldError(field string) error {
	return fmt.Errorf("%w: field %s", ErrInvalidToken, field)
}

// EncodeJoinToken encodes token as canonical JSON in TokenPrefix + base32.
//
// The base32 body is the payload followed by an 8-byte check, the first
// bytes of SHA-256("xtier/v3/join-token-check" ‖ 0x00 ‖ payload). The check
// catches a mistyped or truncated token before any connection is tried. It
// is not authentication: whoever holds a token holds the key and can mint
// another one.
func EncodeJoinToken(token JoinToken) (TokenText, error) {
	wire, err := tokenToWire(token)
	if err != nil {
		return TokenText{}, err
	}
	payload, err := json.Marshal(wire)
	wire.Key = ""
	if err != nil {
		return TokenText{}, fmt.Errorf("%w: encode payload", ErrInvalidToken)
	}
	defer clear(payload)
	body := append(payload, tokenCheck(payload)...)
	defer clear(body)
	text := make([]byte, len(TokenPrefix)+tokenEncoding.EncodedLen(len(body)))
	copy(text, TokenPrefix)
	tokenEncoding.Encode(text[len(TokenPrefix):], body)
	if len(text) > MaxTokenTextSize {
		clear(text)
		return TokenText{}, fmt.Errorf("%w: token is too long", ErrInvalidToken)
	}
	return TokenText{text: &secretText{b: &text}}, nil
}

func tokenCheck(payload []byte) []byte {
	hash := sha256.New()
	_, _ = io.WriteString(hash, labelTokenCheck)
	_, _ = hash.Write([]byte{0})
	_, _ = hash.Write(payload)
	return hash.Sum(nil)[:tokenCheckSize]
}

// ParseJoinToken decodes token text read from stdin, a file or a request
// body. Surrounding whitespace is ignored; errors wrap ErrInvalidToken and
// never echo the input.
func ParseJoinToken(text []byte) (JoinToken, error) {
	if len(text) > MaxTokenTextSize {
		return JoinToken{}, fmt.Errorf("%w: token is too long", ErrInvalidToken)
	}
	trimmed := bytes.TrimSpace(text)
	encoded, ok := bytes.CutPrefix(trimmed, []byte(TokenPrefix))
	if !ok {
		return JoinToken{}, fmt.Errorf("%w: missing %s prefix", ErrInvalidToken, TokenPrefix)
	}
	// The decoder skips CR and LF, so reject anything outside the alphabet
	// before decoding; re-encoding below also catches non-zero tail bits.
	for _, c := range encoded {
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return JoinToken{}, fmt.Errorf("%w: invalid character", ErrInvalidToken)
		}
	}
	body := make([]byte, tokenEncoding.DecodedLen(len(encoded)))
	defer clear(body)
	n, err := tokenEncoding.Decode(body, encoded)
	if err != nil || n <= tokenCheckSize {
		return JoinToken{}, fmt.Errorf("%w: invalid encoding", ErrInvalidToken)
	}
	body = body[:n]
	reencoded := make([]byte, tokenEncoding.EncodedLen(n))
	tokenEncoding.Encode(reencoded, body)
	equal := bytes.Equal(reencoded, encoded)
	clear(reencoded)
	if !equal {
		return JoinToken{}, fmt.Errorf("%w: invalid encoding", ErrInvalidToken)
	}
	payload, check := body[:n-tokenCheckSize], body[n-tokenCheckSize:]
	if subtle.ConstantTimeCompare(tokenCheck(payload), check) != 1 {
		return JoinToken{}, fmt.Errorf("%w: check does not match; the token was altered or truncated", ErrInvalidToken)
	}

	var wire tokenWire
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wire); err != nil || decoder.Decode(new(json.RawMessage)) != io.EOF {
		return JoinToken{}, fmt.Errorf("%w: payload is not the token schema", ErrInvalidToken)
	}
	defer func() { wire.Key = "" }()
	canonical, err := json.Marshal(wire)
	if err != nil {
		return JoinToken{}, fmt.Errorf("%w: payload is not the token schema", ErrInvalidToken)
	}
	equal = bytes.Equal(canonical, payload)
	clear(canonical)
	if !equal {
		return JoinToken{}, fmt.Errorf("%w: payload is not in canonical form", ErrInvalidToken)
	}
	return tokenFromWire(wire)
}

func tokenToWire(token JoinToken) (tokenWire, error) {
	if err := validateTokenHeader(token.RealmID, token.RealmName, token.Epoch); err != nil {
		return tokenWire{}, err
	}
	if token.Key.value == nil {
		return tokenWire{}, tokenFieldError("key")
	}
	seeds, err := seedsToWire(token.Seeds)
	if err != nil {
		return tokenWire{}, err
	}
	return tokenWire{
		Epoch:     uint64(token.Epoch),
		Key:       base64.RawURLEncoding.EncodeToString(token.Key.value.bytes()),
		RealmID:   string(token.RealmID),
		RealmName: token.RealmName,
		Seeds:     seeds,
		V:         TokenVersion,
	}, nil
}

func tokenFromWire(wire tokenWire) (JoinToken, error) {
	if wire.V != TokenVersion {
		return JoinToken{}, tokenFieldError("v")
	}
	token := JoinToken{
		RealmID:   realm.RealmID(wire.RealmID),
		RealmName: wire.RealmName,
		Epoch:     realm.Epoch(wire.Epoch),
	}
	if err := validateTokenHeader(token.RealmID, token.RealmName, token.Epoch); err != nil {
		return JoinToken{}, err
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(wire.Key)
	if err != nil || len(raw) != KeySize {
		clear(raw)
		return JoinToken{}, tokenFieldError("key")
	}
	token.Key, err = NewKey(raw)
	clear(raw)
	if err != nil {
		return JoinToken{}, tokenFieldError("key")
	}
	if len(wire.Seeds) < MinTokenSeeds || len(wire.Seeds) > MaxTokenSeeds {
		return JoinToken{}, tokenFieldError("seeds")
	}
	seen := make(map[identity.NodeID]struct{}, len(wire.Seeds))
	for index, seed := range wire.Seeds {
		parsed, err := seedFromWire(seed, fmt.Sprintf("seeds[%d]", index))
		if err != nil {
			return JoinToken{}, err
		}
		if _, duplicate := seen[parsed.NodeID]; duplicate {
			return JoinToken{}, tokenFieldError(fmt.Sprintf("seeds[%d].node_id", index))
		}
		seen[parsed.NodeID] = struct{}{}
		token.Seeds = append(token.Seeds, parsed)
	}
	return token, nil
}

func validateTokenHeader(id realm.RealmID, name string, epoch realm.Epoch) error {
	if _, err := realmIDBytes(id); err != nil {
		return tokenFieldError("realm_id")
	}
	if !validRealmName(name) {
		return tokenFieldError("realm_name")
	}
	if epoch < realm.FirstEpoch {
		return tokenFieldError("epoch")
	}
	return nil
}

func validRealmName(name string) bool {
	if name == "" || len(name) > MaxRealmNameBytes || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.In(r, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

func seedsToWire(seeds []TokenSeed) ([]seedWire, error) {
	if len(seeds) < MinTokenSeeds || len(seeds) > MaxTokenSeeds {
		return nil, tokenFieldError("seeds")
	}
	out := make([]seedWire, 0, len(seeds))
	seen := make(map[identity.NodeID]struct{}, len(seeds))
	for index, seed := range seeds {
		path := fmt.Sprintf("seeds[%d]", index)
		wire := seedWire{
			NodeID: string(seed.NodeID),
			Inbound: inboundWire{
				InboundID:     seed.Inbound.InboundID,
				Locators:      append([]string(nil), seed.Inbound.Locators...),
				Protocol:      string(seed.Inbound.Protocol),
				TLSCertSHA256: seed.Inbound.TLSCertSHA256,
			},
		}
		if pin := seed.Inbound.Reality; pin != nil {
			wire.Inbound.Reality = &realityWire{PublicKey: pin.PublicKey, ServerName: pin.ServerName, ShortID: pin.ShortID}
		}
		// Validate through the same path the parser uses.
		if _, err := seedFromWire(wire, path); err != nil {
			return nil, err
		}
		if _, duplicate := seen[seed.NodeID]; duplicate {
			return nil, tokenFieldError(path + ".node_id")
		}
		seen[seed.NodeID] = struct{}{}
		out = append(out, wire)
	}
	return out, nil
}

func seedFromWire(wire seedWire, path string) (TokenSeed, error) {
	node, err := identity.ParseNodeID(wire.NodeID)
	if err != nil {
		return TokenSeed{}, tokenFieldError(path + ".node_id")
	}
	in := wire.Inbound
	inbound := SeedInbound{
		InboundID:     in.InboundID,
		Protocol:      Protocol(in.Protocol),
		TLSCertSHA256: in.TLSCertSHA256,
	}
	if !validInboundID(in.InboundID) {
		return TokenSeed{}, tokenFieldError(path + ".inbound.inbound_id")
	}
	if !inbound.Protocol.Valid() {
		return TokenSeed{}, tokenFieldError(path + ".inbound.protocol")
	}
	if len(in.Locators) == 0 || len(in.Locators) > MaxSeedLocators {
		return TokenSeed{}, tokenFieldError(path + ".inbound.locators")
	}
	seenLocators := make(map[string]struct{}, len(in.Locators))
	for index, locator := range in.Locators {
		if _, duplicate := seenLocators[locator]; duplicate || !validLocator(locator) {
			return TokenSeed{}, tokenFieldError(fmt.Sprintf("%s.inbound.locators[%d]", path, index))
		}
		seenLocators[locator] = struct{}{}
		inbound.Locators = append(inbound.Locators, locator)
	}
	switch {
	case in.Reality != nil && in.TLSCertSHA256 != "":
		return TokenSeed{}, tokenFieldError(path + ".inbound.tls_cert_sha256")
	case in.Reality != nil:
		// Hysteria2 runs on QUIC-TLS and cannot be pinned by REALITY.
		if inbound.Protocol == ProtocolHysteria2 {
			return TokenSeed{}, tokenFieldError(path + ".inbound.reality")
		}
		if !validRealityPublicKey(in.Reality.PublicKey) {
			return TokenSeed{}, tokenFieldError(path + ".inbound.reality.public_key")
		}
		if !validShortID(in.Reality.ShortID) {
			return TokenSeed{}, tokenFieldError(path + ".inbound.reality.short_id")
		}
		if !validHostName(in.Reality.ServerName) {
			return TokenSeed{}, tokenFieldError(path + ".inbound.reality.server_name")
		}
		inbound.Reality = &RealityPin{PublicKey: in.Reality.PublicKey, ShortID: in.Reality.ShortID, ServerName: in.Reality.ServerName}
	case !validCertHash(in.TLSCertSHA256):
		return TokenSeed{}, tokenFieldError(path + ".inbound.tls_cert_sha256")
	}
	return TokenSeed{NodeID: node, Inbound: inbound}, nil
}

// validLocator accepts host:port with a port in 1–65535 written without
// leading zeros, and a host that is a canonical IP literal (bracketed for
// IPv6, no zone) or a DNS name. Which addresses are worth dialing is the
// dialer's decision (12 §14.2), not the token's.
func validLocator(locator string) bool {
	host, port, err := net.SplitHostPort(locator)
	if err != nil || host == "" {
		return false
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != port {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" || addr.String() != host {
			return false
		}
		return net.JoinHostPort(host, port) == locator
	}
	return !strings.Contains(locator, "[") && validHostName(host)
}

func validHostName(name string) bool {
	if name == "" || len(name) > 253 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validCertHash(value string) bool {
	if len(value) != 2*sha256.Size || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

// validRealityPublicKey accepts the X25519 public key in the unpadded
// base64url form Xray prints and reads.
func validRealityPublicKey(value string) bool {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && !allZero(raw)
}

// validShortID accepts Xray's REALITY shortId: up to 16 lower-case hex
// characters of even length, empty included.
func validShortID(value string) bool {
	if len(value) > 16 || len(value)%2 != 0 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
