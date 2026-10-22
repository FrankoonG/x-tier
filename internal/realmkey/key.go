// Package realmkey owns realm key material: the realm key, everything derived
// from it (11 §4), key delivery to recipient keys (11 §5, §10.3), forward
// grants (11 §7), the keyring (11 §13.1) and the join token (11 §11.1).
//
// It is the only derivation entry point; nothing else computes credentials.
// Every secret type here redacts itself under fmt and refuses JSON, text and
// binary marshaling. The only ways out are KeyRing.ExportSecret for the
// statestore object and EncodeJoinToken for the token, each reviewed by name.
// Primitives come from the Go standard library only (11 §2).
package realmkey

import (
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/FrankoonG/x-tier/internal/realm"
)

var (
	// ErrSecretExport is returned by every marshaling method of a secret type.
	ErrSecretExport = errors.New("realmkey: secret material cannot be marshaled")
	// ErrInvalidKey reports key material of the wrong size or all zero.
	ErrInvalidKey = errors.New("realmkey: invalid key")
	// ErrUnsupportedProtocol reports a protocol that has no node credential
	// encoding (11 §8.1), including Shadowsocks-2022 and WireGuard.
	ErrUnsupportedProtocol = errors.New("realmkey: unsupported protocol")
	// ErrOpen reports a sealed key or wrapped grant that does not open for
	// this recipient, context or epoch. It never says which check failed.
	ErrOpen = errors.New("realmkey: sealed material does not open")
	// ErrInvalidToken reports a join token that does not parse. Messages name
	// at most the failing field, never token text (11 §13.3).
	ErrInvalidToken = errors.New("realmkey: invalid join token")
)

const (
	// KeySize is the byte length of a realm key.
	KeySize = 32
	// FingerprintSize is the byte length of a key fingerprint.
	FingerprintSize = 10
)

// redactedFormat makes every fmt verb, including %d and %x, print only the
// redaction marker, so no verb can reach the underlying bytes.
func redactedFormat(f fmt.State, marker string) { _, _ = io.WriteString(f, marker) }

// Key is a realm key K(R,e): 32 bytes from crypto/rand, regenerated on every
// rotation and never derived from an older key (11 §3.1). Holding it is
// membership.
type Key struct {
	value       [KeySize]byte
	initialized bool
}

// GenerateKey draws a fresh realm key from crypto/rand.
func GenerateKey() (Key, error) { return Key{}, errors.ErrUnsupported }

// NewKey validates and copies raw key bytes for the token and keyring
// decoders; it rejects wrong sizes and the all-zero key.
func NewKey(raw []byte) (Key, error) { return Key{}, errors.ErrUnsupported }

// Bytes returns a copy of the key for the token encoder and keyring export
// only. Every call site is a reviewed exit point.
func (k Key) Bytes() []byte { return nil }

// IsZero reports whether k holds no key.
func (k Key) IsZero() bool { return !k.initialized }

// Equal compares two keys in constant time.
func (k Key) Equal(other Key) bool { return false }

func (Key) String() string                 { return "[REDACTED realm key]" }
func (Key) GoString() string               { return "realmkey.Key{[REDACTED]}" }
func (k Key) Format(f fmt.State, _ rune)   { redactedFormat(f, k.String()) }
func (Key) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (Key) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (Key) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*Key) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// Root is root(R,e), the per-epoch derivation root of one realm (11 §4.2). It
// exists only in memory; every credential, grant and MAC key comes from it.
type Root struct {
	realm realm.RealmID
	epoch realm.Epoch
	value [KeySize]byte
	valid bool
}

// DeriveRoot computes root(R,e) = derive(K, "xtier/v3/realm-root", realmID, e).
func DeriveRoot(key Key, id realm.RealmID, epoch realm.Epoch) (Root, error) {
	return Root{}, errors.ErrUnsupported
}

// Realm returns the realm the root belongs to.
func (r Root) Realm() realm.RealmID { return r.realm }

// Epoch returns the epoch the root belongs to.
func (r Root) Epoch() realm.Epoch { return r.epoch }

// Fingerprint returns the public key fingerprint (11 §3.4).
func (r Root) Fingerprint() (Fingerprint, error) { return Fingerprint{}, errors.ErrUnsupported }

// DirectoryKey returns the directory MAC key of this realm and epoch (12 §3.1).
func (r Root) DirectoryKey() (DirectoryKey, error) { return DirectoryKey{}, errors.ErrUnsupported }

// ForwardGrant computes G(R→Z), the grant this realm, as ancestor, issues to
// the recognised descendant grantee at granteeEpoch (11 §4.2, §7).
func (r Root) ForwardGrant(grantee realm.RealmID, granteeEpoch realm.Epoch) (Grant, error) {
	return Grant{}, errors.ErrUnsupported
}

func (Root) String() string                 { return "[REDACTED realm root]" }
func (Root) GoString() string               { return "realmkey.Root{[REDACTED]}" }
func (r Root) Format(f fmt.State, _ rune)   { redactedFormat(f, r.String()) }
func (Root) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (Root) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (Root) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*Root) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// Fingerprint is the public one-way fingerprint of a realm key, shown as 16
// base32 characters so operators can compare keys aloud (11 §3.4).
type Fingerprint [FingerprintSize]byte

var fingerprintEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// String returns the 16-character lower-case base32 form.
func (f Fingerprint) String() string {
	return strings.ToLower(fingerprintEncoding.EncodeToString(f[:]))
}

// DirectoryKey is directory_key(R,e), the HMAC-SHA256 key that binds directory
// records to their home realm and epoch (11 §4.2, 12 §3.1).
type DirectoryKey struct {
	realm realm.RealmID
	epoch realm.Epoch
	value [KeySize]byte
	valid bool
}

// Realm returns the home realm the key binds records to.
func (k DirectoryKey) Realm() realm.RealmID { return k.realm }

// Epoch returns the epoch the key binds records to.
func (k DirectoryKey) Epoch() realm.Epoch { return k.epoch }

// MAC returns HMAC-SHA256 over the canonical record bytes.
func (k DirectoryKey) MAC(canonical []byte) ([]byte, error) { return nil, errors.ErrUnsupported }

// Verify checks mac over the canonical record bytes in constant time.
func (k DirectoryKey) Verify(canonical, mac []byte) bool { return false }

func (DirectoryKey) String() string                 { return "[REDACTED directory key]" }
func (DirectoryKey) GoString() string               { return "realmkey.DirectoryKey{[REDACTED]}" }
func (k DirectoryKey) Format(f fmt.State, _ rune)   { redactedFormat(f, k.String()) }
func (DirectoryKey) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (DirectoryKey) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (DirectoryKey) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*DirectoryKey) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// Grant is a forward grant G(A→Z): issued by ancestor A at A's epoch to
// descendant Z at Z's epoch. Z's members use it to derive grant accounts on
// A's nodes; it changes whenever either epoch changes (11 §4.2, §7).
type Grant struct {
	ancestor      realm.RealmID
	ancestorEpoch realm.Epoch
	grantee       realm.RealmID
	granteeEpoch  realm.Epoch
	value         [KeySize]byte
	valid         bool
}

// Ancestor returns the issuing realm.
func (g Grant) Ancestor() realm.RealmID { return g.ancestor }

// AncestorEpoch returns the issuing realm's epoch.
func (g Grant) AncestorEpoch() realm.Epoch { return g.ancestorEpoch }

// Grantee returns the descendant realm the grant was issued to.
func (g Grant) Grantee() realm.RealmID { return g.grantee }

// GranteeEpoch returns the descendant's epoch the grant is bound to.
func (g Grant) GranteeEpoch() realm.Epoch { return g.granteeEpoch }

func (Grant) String() string                 { return "[REDACTED forward grant]" }
func (Grant) GoString() string               { return "realmkey.Grant{[REDACTED]}" }
func (g Grant) Format(f fmt.State, _ rune)   { redactedFormat(f, g.String()) }
func (Grant) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (Grant) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (Grant) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*Grant) UnmarshalJSON([]byte) error    { return ErrSecretExport }
