package realmkey

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Derivation constants (11 §4.1, §4.3). The label table is frozen: changing
// any of these changes every credential in every realm. The known-answer
// tests in kat_test.go pin each one.
const (
	derivationSalt = "xtier/v3"

	labelRealmRoot    = "xtier/v3/realm-root"
	labelCredRealm    = "xtier/v3/cred/realm"
	labelCredGrant    = "xtier/v3/cred/grant"
	labelForwardGrant = "xtier/v3/forward-grant"
	labelGrantWrap    = "xtier/v3/grant-wrap"
	labelDirectoryKey = "xtier/v3/directory-key"
	labelFingerprint  = "xtier/v3/key-fingerprint"
	labelKeyDelivery  = "xtier/v3/realm-key-delivery"
	// labelTokenCheck prefixes the join token's corruption check (a plain
	// SHA-256, not a derivation); it shares the namespace so no hash input
	// can be mistaken for another.
	labelTokenCheck = "xtier/v3/join-token-check"
)

// frame builds label ‖ 0x00 ‖ enc(f1) ‖ enc(f2) ‖ … with enc(f) =
// uint16_be(len(f)) ‖ f, the HKDF info of 11 §4.1. The same framing is the
// HPKE info of a key delivery (11 §10.3).
func frame(label string, fields ...[]byte) ([]byte, error) {
	out := make([]byte, 0, len(label)+1+fieldsLen(fields))
	out = append(out, label...)
	out = append(out, 0)
	return appendFields(out, fields...)
}

// encodeFields returns enc(f1) ‖ enc(f2) ‖ …, the grant-wrapping AAD (11 §7).
func encodeFields(fields ...[]byte) ([]byte, error) {
	return appendFields(make([]byte, 0, fieldsLen(fields)), fields...)
}

func fieldsLen(fields [][]byte) int {
	total := 0
	for _, field := range fields {
		total += 2 + len(field)
	}
	return total
}

func appendFields(out []byte, fields ...[]byte) ([]byte, error) {
	for _, field := range fields {
		if len(field) > math.MaxUint16 {
			return nil, fmt.Errorf("realmkey: derivation field of %d bytes is too long", len(field))
		}
		out = binary.BigEndian.AppendUint16(out, uint16(len(field)))
		out = append(out, field...)
	}
	return out, nil
}

// derive is derive(secret, label, f1, …) of 11 §4.1: HKDF-SHA256 with salt
// "xtier/v3", info frame(label, fields…) and 32 bytes of output.
func derive(input []byte, label string, fields ...[]byte) (*secret, error) {
	info, err := frame(label, fields...)
	if err != nil {
		return nil, err
	}
	okm, err := hkdf.Key(sha256.New, input, []byte(derivationSalt), string(info), KeySize)
	if err != nil {
		return nil, fmt.Errorf("realmkey: derive %s: %w", label, err)
	}
	out := secretFrom(okm)
	clear(okm)
	return out, nil
}

var realmIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// realmIDBytes returns the 16 raw bytes of a canonical realm ID, the form
// that enters derivations (11 §4.1). It accepts exactly the canonical text:
// "realm-" and 26 lower-case base32 characters whose unused trailing bits are
// zero, so two spellings can never name one realm.
//
// realm.RealmID.Raw is the shared decoder once WP2.2 implements it; this copy
// keeps derivation independent of that schedule, and a test asserts the two
// agree as soon as Raw exists.
func realmIDBytes(id realm.RealmID) ([]byte, error) {
	text := string(id)
	body, ok := strings.CutPrefix(text, realm.RealmIDPrefix)
	if !ok || len(text) != realm.RealmIDTextLength || body != strings.ToLower(body) {
		return nil, realm.ErrInvalidRealmID
	}
	raw, err := realmIDEncoding.DecodeString(strings.ToUpper(body))
	if err != nil || len(raw) != realm.RealmIDSize || strings.ToLower(realmIDEncoding.EncodeToString(raw)) != body {
		return nil, realm.ErrInvalidRealmID
	}
	return raw, nil
}

// encodeRealmID is the inverse of realmIDBytes, used to build realm IDs in
// tests and to check the canonical form.
func encodeRealmID(raw [realm.RealmIDSize]byte) realm.RealmID {
	return realm.RealmID(realm.RealmIDPrefix + strings.ToLower(realmIDEncoding.EncodeToString(raw[:])))
}

// errInvalidEpoch reports an epoch below realm.FirstEpoch.
var errInvalidEpoch = fmt.Errorf("realmkey: epoch must be at least %d", realm.FirstEpoch)

func epochBytes(epoch realm.Epoch) ([]byte, error) {
	if epoch < realm.FirstEpoch {
		return nil, errInvalidEpoch
	}
	return binary.BigEndian.AppendUint64(nil, uint64(epoch)), nil
}

// nodeIDBytes returns the canonical NodeID string accepted by
// identity.ParseNodeID, the form T takes in derivations (11 §4.1).
func nodeIDBytes(id identity.NodeID) ([]byte, error) {
	parsed, err := identity.ParseNodeID(string(id))
	if err != nil {
		return nil, err
	}
	return []byte(parsed), nil
}

// inboundIDPattern is configstore's inbound ID syntax (ValidInboundID). It
// is repeated here so key material does not depend on the config package; a
// test keeps the two in step.
var inboundIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func validInboundID(id string) bool { return inboundIDPattern.MatchString(id) }

// Valid reports whether p is one of the four node protocols of 11 §8.1.
func (p Protocol) Valid() bool {
	switch p {
	case ProtocolVLESS, ProtocolVMess, ProtocolTrojan, ProtocolHysteria2:
		return true
	}
	return false
}

// usesUUID reports whether the protocol's account is a UUID; the others use a
// password.
func (p Protocol) usesUUID() bool { return p == ProtocolVLESS || p == ProtocolVMess }
