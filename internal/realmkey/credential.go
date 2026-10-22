package realmkey

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// ErrInvalidCredential reports a zero InboundCredential or a missing consumer.
var ErrInvalidCredential = errors.New("realmkey: invalid inbound credential")

// Protocol is the canonical protocol name that enters credential derivation
// and selects the account encoding (11 §8.1). Changing an inbound's protocol
// changes its credentials.
type Protocol string

const (
	ProtocolVLESS     Protocol = "vless"
	ProtocolVMess     Protocol = "vmess"
	ProtocolTrojan    Protocol = "trojan"
	ProtocolHysteria2 Protocol = "hysteria2"
)

// InboundTarget names the inbound a credential opens: target node T, inbound
// ID i and protocol p of 11 §4.2. There is deliberately no source node.
type InboundTarget struct {
	Node      identity.NodeID
	InboundID string
	Protocol  Protocol
}

// fields returns T, i and p in their canonical derivation forms (11 §4.1):
// the canonical NodeID string, the configured inbound ID and the protocol
// name.
func (t InboundTarget) fields() ([][]byte, error) {
	node, err := nodeIDBytes(t.Node)
	if err != nil {
		return nil, fmt.Errorf("realmkey: credential target: %w", err)
	}
	if !validInboundID(t.InboundID) {
		return nil, fmt.Errorf("realmkey: credential target has an invalid inbound ID")
	}
	if !t.Protocol.Valid() {
		return nil, ErrUnsupportedProtocol
	}
	return [][]byte{node, []byte(t.InboundID), []byte(t.Protocol)}, nil
}

// CredentialSource is the secret a credential is derived from: a Root for
// realm accounts (cred_realm) or a Grant for grant accounts (cred_grant). Only
// this package implements it.
type CredentialSource interface {
	credentialSource()
}

func (Root) credentialSource()  {}
func (Grant) credentialSource() {}

// InboundCredential is one derived node account for one inbound: the realm
// account when derived from a Root, a grant account when derived from a
// Grant. It is computed on demand and never stored (12 §9.1).
type InboundCredential struct {
	principal realm.Principal
	target    InboundTarget
	value     *secret
}

// DeriveInboundCredential is the only credential derivation (11 §4.2):
// cred_realm(T,i,p) = derive(root, "xtier/v3/cred/realm", T, i, p) from a
// Root, or cred_grant(T,i,p) = derive(G, "xtier/v3/cred/grant", T, i, p) from
// a Grant. Pointers to either are accepted; nil and zero sources are not.
func DeriveInboundCredential(source CredentialSource, target InboundTarget) (InboundCredential, error) {
	fields, err := target.fields()
	if err != nil {
		return InboundCredential{}, err
	}
	var (
		input     *secret
		label     string
		principal realm.Principal
	)
	switch s := source.(type) {
	case Root:
		input, label, principal = s.value, labelCredRealm, rootPrincipal(s)
	case *Root:
		if s != nil {
			input, label, principal = s.value, labelCredRealm, rootPrincipal(*s)
		}
	case Grant:
		input, label, principal = s.value, labelCredGrant, grantPrincipal(s)
	case *Grant:
		if s != nil {
			input, label, principal = s.value, labelCredGrant, grantPrincipal(*s)
		}
	}
	if input == nil {
		return InboundCredential{}, ErrInvalidKey
	}
	value, err := derive(input.bytes(), label, fields...)
	if err != nil {
		return InboundCredential{}, err
	}
	return InboundCredential{principal: principal, target: target, value: value}, nil
}

func rootPrincipal(r Root) realm.Principal {
	return realm.Principal{
		Class: realm.ClassRealm,
		Tree:  realm.TreeOf(r.realm),
		Realm: r.realm,
		Epoch: r.epoch,
		Tier:  realm.TierFullControl,
	}
}

func grantPrincipal(g Grant) realm.Principal {
	return realm.Principal{
		Class:        realm.ClassGrant,
		Tree:         realm.TreeOf(g.ancestor),
		Realm:        g.ancestor,
		Grantee:      g.grantee,
		Epoch:        g.ancestorEpoch,
		GranteeEpoch: g.granteeEpoch,
		Tier:         realm.TierDirectForward,
	}
}

// Principal returns the non-secret principal the account resolves to on the
// target node: class realm or grant, Tree = realm.TreeOf(Realm), realm,
// grantee, epochs and tier. It passes realm.Principal.Validate. The compiler
// re-classes superseded accounts as ClassStale; the credential never does.
func (c InboundCredential) Principal() realm.Principal { return c.principal }

// Target returns the inbound the credential opens.
func (c InboundCredential) Target() InboundTarget { return c.target }

// IsZero reports whether c holds no credential.
func (c InboundCredential) IsZero() bool { return c.value == nil }

// WithUUID passes the VLESS/VMess UUID form to consume: the first 16 bytes
// with the RFC 9562 version 8 and variant bits set, in lower-case canonical
// text (11 §8.1). Other protocols get ErrUnsupportedProtocol. The byte copy
// is wiped afterwards; the string handed to consume cannot be, so consume
// must not retain it beyond building the Xray configuration.
func (c InboundCredential) WithUUID(consume func(string) error) error {
	if c.value == nil || consume == nil {
		return ErrInvalidCredential
	}
	if !c.target.Protocol.usesUUID() {
		return ErrUnsupportedProtocol
	}
	var raw [16]byte
	copy(raw[:], c.value.bytes()[:16])
	raw[6] = raw[6]&0x0f | 0x80
	raw[8] = raw[8]&0x3f | 0x80
	var text [36]byte
	hex.Encode(text[0:8], raw[0:4])
	text[8] = '-'
	hex.Encode(text[9:13], raw[4:6])
	text[13] = '-'
	hex.Encode(text[14:18], raw[6:8])
	text[18] = '-'
	hex.Encode(text[19:23], raw[8:10])
	text[23] = '-'
	hex.Encode(text[24:36], raw[10:16])
	err := consume(string(text[:]))
	clear(raw[:])
	clear(text[:])
	return err
}

// WithPassword passes the Trojan/Hysteria2 password form, the unpadded
// base64url text of the 32 bytes (43 characters, 11 §8.1), to consume. Other
// protocols get ErrUnsupportedProtocol. The same retention rule as WithUUID
// applies.
func (c InboundCredential) WithPassword(consume func(string) error) error {
	if c.value == nil || consume == nil {
		return ErrInvalidCredential
	}
	if c.target.Protocol.usesUUID() || !c.target.Protocol.Valid() {
		return ErrUnsupportedProtocol
	}
	text := make([]byte, base64.RawURLEncoding.EncodedLen(KeySize))
	base64.RawURLEncoding.Encode(text, c.value.bytes())
	err := consume(string(text))
	clear(text)
	return err
}

// WithAccount passes the account in the form its protocol uses: the UUID for
// VLESS and VMess, the password for Trojan and Hysteria2. It is what the
// compiler hands to xraycredential.CollisionSet and the Xray client list.
func (c InboundCredential) WithAccount(consume func(string) error) error {
	if c.target.Protocol.usesUUID() {
		return c.WithUUID(consume)
	}
	return c.WithPassword(consume)
}

func (InboundCredential) String() string                 { return "[REDACTED inbound credential]" }
func (InboundCredential) GoString() string               { return "realmkey.InboundCredential{[REDACTED]}" }
func (c InboundCredential) Format(f fmt.State, _ rune)   { redactedFormat(f, c.String()) }
func (InboundCredential) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (InboundCredential) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (InboundCredential) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*InboundCredential) UnmarshalJSON([]byte) error    { return ErrSecretExport }
