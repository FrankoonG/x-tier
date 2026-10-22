// Package realmkey owns realm key material: the realm key, everything derived
// from it (11 §4), key delivery to recipient keys (11 §5, §10.3), forward
// grants (11 §7), the keyring (11 §13.1) and the join token (11 §11.1).
//
// It is the only derivation entry point; nothing else computes credentials.
// Every secret type here redacts itself under fmt and refuses JSON, text and
// binary marshaling. The only ways out are KeyRing.ExportSecret for the
// statestore object and EncodeJoinToken for the token, each reviewed by name.
// Primitives come from the Go standard library only (11 §2).
//
// Secret bytes always sit two pointers deep (see secret): fmt skips Format
// for %p and for values reached through unexported fields, and on those paths
// it prints the inner pointer as an address. The arrays are never mutated
// after construction, so copies of a value may share them.
package realmkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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
	// ErrInvalidKey reports key material of the wrong size, all zero, or not
	// initialised.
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
	value *secret
}

// GenerateKey draws a fresh realm key from crypto/rand.
func GenerateKey() (Key, error) {
	value := newSecret()
	if _, err := rand.Read(value.bytes()); err != nil {
		return Key{}, fmt.Errorf("realmkey: generate key: %w", err)
	}
	if allZero(value.bytes()) {
		return Key{}, ErrInvalidKey
	}
	return Key{value: value}, nil
}

// NewKey validates and copies raw key bytes for the token and keyring
// decoders; it rejects wrong sizes and the all-zero key.
func NewKey(raw []byte) (Key, error) {
	if len(raw) != KeySize || allZero(raw) {
		return Key{}, ErrInvalidKey
	}
	return Key{value: secretFrom(raw)}, nil
}

// Bytes returns a copy of the key for the token encoder and keyring export
// only. Every call site is a reviewed exit point. It returns nil for the zero
// Key.
func (k Key) Bytes() []byte {
	if k.value == nil {
		return nil
	}
	return append([]byte(nil), k.value.bytes()...)
}

// IsZero reports whether k holds no key.
func (k Key) IsZero() bool { return k.value == nil }

// Equal compares two keys in constant time. Two zero Keys are equal.
func (k Key) Equal(other Key) bool {
	if k.value == nil || other.value == nil {
		return k.value == nil && other.value == nil
	}
	return subtle.ConstantTimeCompare(k.value.bytes(), other.value.bytes()) == 1
}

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
	value *secret
}

// DeriveRoot computes root(R,e) = derive(K, "xtier/v3/realm-root", realmID, e).
// The realm ID enters as its 16 raw bytes and the epoch as 8 big-endian
// bytes; the epoch must be at least realm.FirstEpoch.
func DeriveRoot(key Key, id realm.RealmID, epoch realm.Epoch) (Root, error) {
	if key.value == nil {
		return Root{}, ErrInvalidKey
	}
	rawID, err := realmIDBytes(id)
	if err != nil {
		return Root{}, err
	}
	rawEpoch, err := epochBytes(epoch)
	if err != nil {
		return Root{}, err
	}
	value, err := derive(key.value.bytes(), labelRealmRoot, rawID, rawEpoch)
	if err != nil {
		return Root{}, err
	}
	return Root{realm: id, epoch: epoch, value: value}, nil
}

// Realm returns the realm the root belongs to.
func (r Root) Realm() realm.RealmID { return r.realm }

// Epoch returns the epoch the root belongs to.
func (r Root) Epoch() realm.Epoch { return r.epoch }

// Fingerprint returns the public key fingerprint (11 §3.4): the first 10
// bytes of derive(root, "xtier/v3/key-fingerprint").
func (r Root) Fingerprint() (Fingerprint, error) {
	if r.value == nil {
		return Fingerprint{}, ErrInvalidKey
	}
	full, err := derive(r.value.bytes(), labelFingerprint)
	if err != nil {
		return Fingerprint{}, err
	}
	var fingerprint Fingerprint
	copy(fingerprint[:], full.bytes()[:FingerprintSize])
	clear(full.bytes())
	return fingerprint, nil
}

// DirectoryKey returns the directory MAC key of this realm and epoch (12 §3.1):
// derive(root, "xtier/v3/directory-key").
func (r Root) DirectoryKey() (DirectoryKey, error) {
	if r.value == nil {
		return DirectoryKey{}, ErrInvalidKey
	}
	value, err := derive(r.value.bytes(), labelDirectoryKey)
	if err != nil {
		return DirectoryKey{}, err
	}
	return DirectoryKey{realm: r.realm, epoch: r.epoch, value: value}, nil
}

// ForwardGrant computes G(R→Z), the grant this realm, as ancestor, issues to
// the recognised descendant grantee at granteeEpoch (11 §4.2, §7):
// derive(root, "xtier/v3/forward-grant", realmID(Z), e_Z). A realm never
// grants to itself.
func (r Root) ForwardGrant(grantee realm.RealmID, granteeEpoch realm.Epoch) (Grant, error) {
	if r.value == nil {
		return Grant{}, ErrInvalidKey
	}
	if grantee == r.realm {
		return Grant{}, fmt.Errorf("realmkey: realm %s cannot grant to itself", grantee)
	}
	rawGrantee, err := realmIDBytes(grantee)
	if err != nil {
		return Grant{}, err
	}
	rawEpoch, err := epochBytes(granteeEpoch)
	if err != nil {
		return Grant{}, err
	}
	value, err := derive(r.value.bytes(), labelForwardGrant, rawGrantee, rawEpoch)
	if err != nil {
		return Grant{}, err
	}
	return Grant{
		ancestor: r.realm, ancestorEpoch: r.epoch,
		grantee: grantee, granteeEpoch: granteeEpoch,
		value: value,
	}, nil
}

// grantWrapKey is grant_wrap(A,e_A) = derive(root, "xtier/v3/grant-wrap",
// realmID(A), e_A), derived from the grantee's root (11 §4.2, §7).
func (r Root) grantWrapKey(ancestor realm.RealmID, ancestorEpoch realm.Epoch) (*secret, error) {
	if r.value == nil {
		return nil, ErrInvalidKey
	}
	rawAncestor, err := realmIDBytes(ancestor)
	if err != nil {
		return nil, err
	}
	rawEpoch, err := epochBytes(ancestorEpoch)
	if err != nil {
		return nil, err
	}
	return derive(r.value.bytes(), labelGrantWrap, rawAncestor, rawEpoch)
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

// Equal compares two fingerprints in constant time.
func (f Fingerprint) Equal(other Fingerprint) bool {
	return subtle.ConstantTimeCompare(f[:], other[:]) == 1
}

// DirectoryKey is directory_key(R,e), the HMAC-SHA256 key that binds directory
// records to their home realm and epoch (11 §4.2, 12 §3.1).
type DirectoryKey struct {
	realm realm.RealmID
	epoch realm.Epoch
	value *secret
}

// Realm returns the home realm the key binds records to.
func (k DirectoryKey) Realm() realm.RealmID { return k.realm }

// Epoch returns the epoch the key binds records to.
func (k DirectoryKey) Epoch() realm.Epoch { return k.epoch }

// MAC returns HMAC-SHA256 over the canonical record bytes.
func (k DirectoryKey) MAC(canonical []byte) ([]byte, error) {
	if k.value == nil {
		return nil, ErrInvalidKey
	}
	mac := hmac.New(sha256.New, k.value.bytes())
	_, _ = mac.Write(canonical)
	return mac.Sum(nil), nil
}

// Verify checks mac over the canonical record bytes in constant time. It is
// false for the zero DirectoryKey and for a MAC of the wrong length.
func (k DirectoryKey) Verify(canonical, mac []byte) bool {
	if k.value == nil || len(mac) != sha256.Size {
		return false
	}
	want, err := k.MAC(canonical)
	return err == nil && hmac.Equal(want, mac)
}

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
	value         *secret
}

// Ancestor returns the issuing realm.
func (g Grant) Ancestor() realm.RealmID { return g.ancestor }

// AncestorEpoch returns the issuing realm's epoch.
func (g Grant) AncestorEpoch() realm.Epoch { return g.ancestorEpoch }

// Grantee returns the descendant realm the grant was issued to.
func (g Grant) Grantee() realm.RealmID { return g.grantee }

// GranteeEpoch returns the descendant's epoch the grant is bound to.
func (g Grant) GranteeEpoch() realm.Epoch { return g.granteeEpoch }

// IsZero reports whether g holds no grant.
func (g Grant) IsZero() bool { return g.value == nil }

// Equal reports whether two grants are the same grant: same realms, epochs
// and value, the value compared in constant time.
func (g Grant) Equal(other Grant) bool {
	if g.value == nil || other.value == nil {
		return g.value == nil && other.value == nil
	}
	return g.ancestor == other.ancestor && g.ancestorEpoch == other.ancestorEpoch &&
		g.grantee == other.grantee && g.granteeEpoch == other.granteeEpoch &&
		subtle.ConstantTimeCompare(g.value.bytes(), other.value.bytes()) == 1
}

func (Grant) String() string                 { return "[REDACTED forward grant]" }
func (Grant) GoString() string               { return "realmkey.Grant{[REDACTED]}" }
func (g Grant) Format(f fmt.State, _ rune)   { redactedFormat(f, g.String()) }
func (Grant) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (Grant) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (Grant) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*Grant) UnmarshalJSON([]byte) error    { return ErrSecretExport }

// secret holds key material two pointers away from the type that owns it.
// fmt prints a value reached through an unexported field without calling
// its Format method, and for a verb that does not fit a pointer (%s, %q, %t
// and others) it then prints what the pointer points to. One level down it
// prints only addresses, so the bytes stay out of every formatting path.
type secret struct{ b *[KeySize]byte }

func newSecret() *secret { return &secret{b: new([KeySize]byte)} }

func secretFrom(raw []byte) *secret {
	s := newSecret()
	copy(s.b[:], raw)
	return s
}

func (s *secret) bytes() []byte { return s.b[:] }

func allZero(raw []byte) bool {
	var acc byte
	for _, b := range raw {
		acc |= b
	}
	return acc == 0
}
