// Package realm holds the realm vocabulary shared by every layer: realm
// identifiers, epochs, tiers, the tree snapshot, the single tier evaluator and
// the inbound principal.
//
// It is the leaf of the realm packages: it imports no key material, so
// internal/realmkey, the directory, the compiler and the data plane can all
// depend on it. Nothing in this package is secret.
package realm

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"strings"
)

var (
	// ErrInvalidRealmID reports a realm ID that is not in canonical text form.
	ErrInvalidRealmID = errors.New("realm: invalid realm ID")
)

const (
	// RealmIDPrefix starts the canonical text form of every realm ID.
	RealmIDPrefix = "realm-"
	// RealmIDSize is the byte length of the random value behind a realm ID.
	RealmIDSize = 16
	// RealmIDTextLength is the length of the canonical text form: the prefix
	// plus 26 characters of unpadded lower-case base32.
	RealmIDTextLength = len(RealmIDPrefix) + 26
	// RealmIDShortLength is the length of the short form shown in the panel.
	RealmIDShortLength = 8
)

// RealmID names a realm for its whole life: 16 random bytes chosen at
// creation, never derived from a key, unchanged by rotation (11 §3.2). The
// value is the canonical text form, "realm-" plus lower-case unpadded base32.
type RealmID string

var realmIDEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewRealmID draws a fresh realm ID from crypto/rand.
func NewRealmID() (RealmID, error) {
	var raw [RealmIDSize]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return realmIDFromRaw(raw), nil
}

func realmIDFromRaw(raw [RealmIDSize]byte) RealmID {
	return RealmID(RealmIDPrefix + strings.ToLower(realmIDEncoding.EncodeToString(raw[:])))
}

// ParseRealmID accepts only the canonical text form and returns it unchanged.
func ParseRealmID(text string) (RealmID, error) {
	if _, err := RealmID(text).Raw(); err != nil {
		return "", err
	}
	return RealmID(text), nil
}

// Raw returns the 16 random bytes that enter every derivation (11 §4.1).
// It fails with ErrInvalidRealmID unless id is in canonical text form.
func (id RealmID) Raw() ([RealmIDSize]byte, error) {
	var raw [RealmIDSize]byte
	body, ok := strings.CutPrefix(string(id), RealmIDPrefix)
	if !ok || len(id) != RealmIDTextLength || body != strings.ToLower(body) {
		return raw, ErrInvalidRealmID
	}
	decoded, err := realmIDEncoding.DecodeString(strings.ToUpper(body))
	if err != nil || len(decoded) != RealmIDSize {
		return raw, ErrInvalidRealmID
	}
	copy(raw[:], decoded)
	// Unpadded base32 of 16 bytes leaves two unused bits; only the encoding
	// with those bits clear is canonical.
	if realmIDFromRaw(raw) != id {
		return [RealmIDSize]byte{}, ErrInvalidRealmID
	}
	return raw, nil
}

// Valid reports whether id is in canonical text form.
func (id RealmID) Valid() bool {
	_, err := id.Raw()
	return err == nil
}

// Body returns the 26-character base32 body of a canonical ID, the form used
// in account handles (12 §9.3).
func (id RealmID) Body() string { return strings.TrimPrefix(string(id), RealmIDPrefix) }

// String returns the canonical text form.
func (id RealmID) String() string { return string(id) }

// Epoch is the version of a realm key: 1 at creation, +1 on every rotation,
// never decreasing except through a restored backup, which leaves the node
// behind until it catches up (11 §3.3).
type Epoch uint64

// FirstEpoch is the epoch of the key generated when a realm is created.
const FirstEpoch Epoch = 1

// TreeID names one realm tree on this node. A node belongs to at most one
// realm per tree (10 §3.3), so the tree is keyed by the RealmID of this node's
// own realm in it; unlike the top-level realm, that key survives adoption,
// release and detach.
//
// The key is local: two nodes in different realms of the same tree hold
// different TreeIDs for it. Never compare a TreeID with one received from a
// peer or use it to decide whether two nodes share a tree; compare realms in
// a TreeSnapshot instead.
type TreeID string

// TreeOf returns the key of the tree in which this node is a member of r.
func TreeOf(r RealmID) TreeID { return TreeID(r) }

// Tier is the relation of this node to a target node (10 §4.1). The zero value
// is not a tier and grants nothing.
type Tier string

const (
	// TierFullControl lets the caller manage the target, use it as egress or
	// transit and act in its realm. Same-realm members also hold this tier.
	TierFullControl Tier = "full_control"
	// TierDirectForward lets the caller use the target as egress or transit.
	TierDirectForward Tier = "direct_forward"
	// TierViaForward allows use only through a member of the nearest
	// last-layer realm as first hop; past it the traffic is that realm's.
	TierViaForward Tier = "via_forward"
	// TierVisible lists the target in the address book with no rights.
	TierVisible Tier = "visible"
	// TierInvisible means the target is outside this node's view. It never
	// appears in API output: invisible nodes are simply not listed.
	TierInvisible Tier = "invisible"
)

// Valid reports whether t is one of the five tiers.
func (t Tier) Valid() bool {
	switch t {
	case TierFullControl, TierDirectForward, TierViaForward, TierVisible, TierInvisible:
		return true
	}
	return false
}

// DisplayMember is the tier word the API and panel show for a same-realm
// target instead of full_control (10 §4.1, 16 §1.4).
const DisplayMember = "member"

// Shared size limits (12 §6.2, default and changeable; 11, 14 and 16 use the
// same numbers). Joining or adopting past them is refused, never truncated.
const (
	// MaxRealmMembers bounds the roster of one realm.
	MaxRealmMembers = 64
	// MaxTreeRealms bounds the realms of one tree.
	MaxTreeRealms = 64
	// MaxViewNodes bounds the nodes in one directory view.
	MaxViewNodes = 256
)
