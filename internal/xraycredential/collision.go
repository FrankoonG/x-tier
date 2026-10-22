package xraycredential

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"github.com/xtls/xray-core/common/uuid"
)

var (
	// ErrUnsupportedProtocol reports a protocol CollisionSet cannot compare.
	ErrUnsupportedProtocol = errors.New("xraycredential: protocol has no account comparison")
	// ErrCredentialFormat reports a credential Xray would not accept for the
	// protocol. It never carries the credential.
	ErrCredentialFormat = errors.New("xraycredential: credential has no valid form for the protocol")
	// ErrCredentialCollision reports two accounts on one inbound that Xray
	// would treat as the same account. Errors matching it are *CollisionError.
	ErrCredentialCollision = errors.New("xraycredential: accounts collide")
)

// Protocol names accepted by NewCollisionSet. They match the canonical names
// of realmkey.Protocol; "hysteria" is the configstore spelling of Hysteria2.
const (
	ProtocolVLESS     = "vless"
	ProtocolVMess     = "vmess"
	ProtocolTrojan    = "trojan"
	ProtocolHysteria2 = "hysteria2"
	ProtocolHysteria  = "hysteria"
)

// maxPasswordBytes bounds Trojan and Hysteria2 passwords, matching the user
// credential limit of configstore.
const maxPasswordBytes = 4096

// CollisionError names both accounts of a collision by their owners, which
// are non-secret labels such as account handles or user names.
type CollisionError struct {
	Protocol string
	First    string
	Second   string
}

func (e *CollisionError) Error() string {
	return fmt.Sprintf("xraycredential: %s accounts %q and %q are the same account to Xray", e.Protocol, e.First, e.Second)
}

// Is matches ErrCredentialCollision.
func (e *CollisionError) Is(target error) bool { return target == ErrCredentialCollision }

// CollisionSet collects the accounts of one inbound and refuses one that Xray
// would match as an account already present (11 §8.1, 12 §11). Xray looks
// accounts up by an equivalence class, not by the text:
//
//   - VLESS ignores UUID bytes 6 and 7 and accepts upper-case, undashed and
//     short SHA-1-mapped spellings (VLESSLookupKey);
//   - VMess accepts the same spellings and uses all 16 bytes;
//   - Trojan keys accounts by SHA-224 of the exact password, and Hysteria2
//     by the exact auth string.
//
// The compiler adds every derived node account and every user account of an
// inbound and fails on the first collision, naming both owners, instead of
// letting Xray silently pick one.
//
// The set keeps no credential: each class is stored as HMAC-SHA256 under a key
// drawn for this set alone, so a dump of the set cannot be matched against
// guesses. It is not safe for concurrent use.
type CollisionSet struct {
	protocol string
	key      *[32]byte
	owners   map[string]string
}

// NewCollisionSet returns an empty set for one inbound of protocol.
func NewCollisionSet(protocol string) (*CollisionSet, error) {
	switch protocol {
	case ProtocolVLESS, ProtocolVMess, ProtocolTrojan, ProtocolHysteria2, ProtocolHysteria:
	default:
		return nil, ErrUnsupportedProtocol
	}
	key := new([32]byte)
	if _, err := rand.Read(key[:]); err != nil {
		return nil, fmt.Errorf("xraycredential: draw collision key: %w", err)
	}
	return &CollisionSet{protocol: protocol, key: key, owners: make(map[string]string)}, nil
}

// Add records the account owner holds with credential. It fails with
// ErrCredentialFormat when Xray would reject the credential, and with a
// *CollisionError when an account already in the set has the same class.
func (s *CollisionSet) Add(owner, credential string) error {
	if s == nil || s.key == nil {
		return ErrUnsupportedProtocol
	}
	class, err := equivalenceClass(s.protocol, credential)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, s.key[:])
	_, _ = mac.Write(class)
	clear(class)
	slot := hex.EncodeToString(mac.Sum(nil))
	if first, exists := s.owners[slot]; exists {
		return &CollisionError{Protocol: s.protocol, First: first, Second: owner}
	}
	s.owners[slot] = owner
	return nil
}

// Len reports how many accounts the set holds.
func (s *CollisionSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.owners)
}

func (*CollisionSet) String() string                 { return "[REDACTED credential collision set]" }
func (*CollisionSet) GoString() string               { return "xraycredential.CollisionSet{[REDACTED]}" }
func (s *CollisionSet) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, s.String()) }
func (*CollisionSet) MarshalJSON() ([]byte, error)   { return nil, ErrUnsupportedProtocol }
func (*CollisionSet) MarshalText() ([]byte, error)   { return nil, ErrUnsupportedProtocol }
func (*CollisionSet) MarshalBinary() ([]byte, error) { return nil, ErrUnsupportedProtocol }

// equivalenceClass returns the bytes Xray's lookup for protocol reduces
// credential to, tagged with the protocol. Two credentials are the same
// account exactly when their classes are equal.
func equivalenceClass(protocol, credential string) ([]byte, error) {
	switch protocol {
	case ProtocolVLESS:
		key, err := VLESSLookupKey(credential)
		if err != nil {
			return nil, ErrCredentialFormat
		}
		return append([]byte("vless\x00"), key...), nil
	case ProtocolVMess:
		parsed, err := uuid.ParseString(credential)
		if err != nil {
			return nil, ErrCredentialFormat
		}
		return append([]byte("vmess\x00"), parsed[:]...), nil
	case ProtocolTrojan, ProtocolHysteria2, ProtocolHysteria:
		if credential == "" || len(credential) > maxPasswordBytes || !utf8.ValidString(credential) {
			return nil, ErrCredentialFormat
		}
		tag := "trojan\x00"
		if protocol != ProtocolTrojan {
			tag = "hysteria2\x00"
		}
		return append([]byte(tag), credential...), nil
	}
	return nil, ErrUnsupportedProtocol
}
