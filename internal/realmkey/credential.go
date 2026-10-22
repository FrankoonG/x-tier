package realmkey

import (
	"errors"
	"fmt"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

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
	value     [KeySize]byte
	valid     bool
}

// DeriveInboundCredential is the only credential derivation (11 §4.2):
// cred_realm(T,i,p) from a Root or cred_grant(T,i,p) from a Grant.
func DeriveInboundCredential(source CredentialSource, target InboundTarget) (InboundCredential, error) {
	return InboundCredential{}, errors.ErrUnsupported
}

// Principal returns the non-secret principal the account resolves to on the
// target node: class realm or grant, Tree = realm.TreeOf(Realm), realm,
// grantee, epochs and tier. It passes realm.Principal.Validate. The compiler
// re-classes superseded accounts as ClassStale; the credential never does.
func (c InboundCredential) Principal() realm.Principal { return c.principal }

// Target returns the inbound the credential opens.
func (c InboundCredential) Target() InboundTarget { return c.target }

// WithUUID passes the VLESS/VMess UUID form (RFC 9562 version 8) to consume
// and wipes its copy afterwards. Other protocols get ErrUnsupportedProtocol.
func (c InboundCredential) WithUUID(consume func(string) error) error {
	return errors.ErrUnsupported
}

// WithPassword passes the Trojan/Hysteria2 password form (unpadded base64url
// of the 32 bytes) to consume. Other protocols get ErrUnsupportedProtocol.
func (c InboundCredential) WithPassword(consume func(string) error) error {
	return errors.ErrUnsupported
}

func (InboundCredential) String() string                 { return "[REDACTED inbound credential]" }
func (InboundCredential) GoString() string               { return "realmkey.InboundCredential{[REDACTED]}" }
func (c InboundCredential) Format(f fmt.State, _ rune)   { redactedFormat(f, c.String()) }
func (InboundCredential) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (InboundCredential) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (InboundCredential) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*InboundCredential) UnmarshalJSON([]byte) error    { return ErrSecretExport }
