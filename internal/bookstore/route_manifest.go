package bookstore

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const MaxRouteManifestPayload = 8 << 10
const MaxRouteManifestWire = MaxRouteManifestPayload + 2048
const MaxRouteManifestLifetime = time.Minute

var ErrRouteManifest = errors.New("bookstore: invalid or unauthorized route manifest")
var ErrControlHistoryRequired = errors.New("bookstore: accepted control history is required")

const routeManifestDomain = "xtier/route-manifest/v1\x00"

type routeManifestBody struct {
	Version            uint32             `json:"version"`
	BookID             string             `json:"book_id"`
	Origin             identity.NodeID    `json:"origin_node_id"`
	KeyID              string             `json:"signer_key_id"`
	KeyEpoch           uint64             `json:"key_epoch"`
	KeySetDigest       string             `json:"keyset_digest"`
	Checkpoint         addressbook.Digest `json:"checkpoint_digest"`
	CheckpointSequence uint64             `json:"checkpoint_sequence"`
	IssuedAt           uint64             `json:"issued_at"`
	ExpiresAt          uint64             `json:"expires_at"`
	Payload            json.RawMessage    `json:"payload"`
}
type routeManifestWire struct {
	routeManifestBody
	Signature string `json:"signature"`
}

// VerifiedRouteManifest attests the current authorized origin signature and
// exact local checkpoint ancestry. Its payload still needs the circuit schema,
// replay reservation, hop adjacency and operation-specific permission checks.
type VerifiedRouteManifest struct {
	body        routeManifestBody
	initialized bool
}

func (VerifiedRouteManifest) MarshalJSON() ([]byte, error) { return nil, ErrRouteManifest }
func (*VerifiedRouteManifest) UnmarshalJSON([]byte) error  { return ErrRouteManifest }
func (v VerifiedRouteManifest) Payload() []byte            { return bytes.Clone(v.body.Payload) }
func (v VerifiedRouteManifest) ExpiresAt() time.Time {
	if !v.initialized {
		return time.Time{}
	}
	return time.Unix(int64(v.body.ExpiresAt), 0).UTC()
}
func (v VerifiedRouteManifest) CheckpointDigest() addressbook.Digest { return v.body.Checkpoint }
func (v VerifiedRouteManifest) Origin() identity.NodeID              { return v.body.Origin }
func (v VerifiedRouteManifest) BookID() string                       { return v.body.BookID }

func (a *NodeSessionAuthority) CurrentCheckpoint() (membership.Head, bool) {
	if a == nil {
		return membership.Head{}, false
	}
	return a.state.Head(addressbook.BookCheckpoint, string(a.book), "")
}

// RouteManifestDeadline lets the circuit compiler encode the same conservative
// whole-second deadline in its payload and the signature wrapper.
func (a *NodeSessionAuthority) RouteManifestDeadline(now time.Time) (time.Time, error) {
	_, until, err := a.manifestKeys(a.LocalNodeID(), now)
	if err != nil {
		return time.Time{}, err
	}
	if ceiling := now.Add(MaxRouteManifestLifetime); ceiling.Before(until) {
		until = ceiling
	}
	until = until.UTC().Truncate(time.Second)
	if !until.After(now) {
		return time.Time{}, ErrRouteManifest
	}
	return until, nil
}

func (a *NodeSessionAuthority) manifestKeys(origin identity.NodeID, now time.Time) (nodekeys.VerifiedKeySet, time.Time, error) {
	if a == nil || !validTime(now) || !a.until.After(now) || a.state.HasQuarantine() {
		return nodekeys.VerifiedKeySet{}, time.Time{}, ErrRouteManifest
	}
	permit, decision := membership.AuthorizeUntil(a.state, membership.Request{Subject: origin, Action: membership.Membership}, now, a.until)
	keys, ok := a.state.KeySet(origin)
	if !permit.Valid() || decision.State != membership.Ready || !ok || keys.ValidAt(now) != nil {
		return nodekeys.VerifiedKeySet{}, time.Time{}, ErrRouteManifest
	}
	return keys, decision.ValidUntil, nil
}

func (a *NodeSessionAuthority) SignRouteManifest(payload []byte, expires, now time.Time) ([]byte, error) {
	keys, until, err := a.manifestKeys(a.LocalNodeID(), now)
	if err != nil {
		return nil, err
	}
	if len(payload) == 0 || len(payload) > MaxRouteManifestPayload || !expires.After(now) || expires.After(now.Add(MaxRouteManifestLifetime)) || expires.After(until) || expires.Unix() <= now.Unix() {
		return nil, ErrRouteManifest
	}
	canonical, err := addressbook.CanonicalPayload(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, ErrRouteManifest
	}
	if keys.Digest() != a.localKeys.Digest() {
		return nil, ErrRouteManifest
	}
	cp, ok := a.state.Head(addressbook.BookCheckpoint, string(a.book), "")
	if !ok {
		return nil, ErrRouteManifest
	}
	key, ok := keys.Key(nodekeys.PurposeRecordSigning)
	if !ok {
		return nil, ErrRouteManifest
	}
	body := routeManifestBody{Version: 1, BookID: string(a.book), Origin: a.local, KeyID: key.KeyID, KeyEpoch: keys.Public().Epoch, KeySetDigest: keys.Digest(), Checkpoint: cp.Digest, CheckpointSequence: cp.Sequence, IssuedAt: uint64(now.Unix()), ExpiresAt: uint64(expires.Unix()), Payload: bytes.Clone(payload)}
	unsigned, err := canonicalPublic(body)
	if err != nil {
		return nil, err
	}
	signer, err := a.material.Signer(nodekeys.PurposeRecordSigning, keys, now)
	if err != nil {
		return nil, ErrRouteManifest
	}
	signature, err := signer.Sign(rand.Reader, append([]byte(routeManifestDomain), unsigned...), crypto.Hash(0))
	if err != nil {
		return nil, ErrRouteManifest
	}
	wire, err := canonicalPublic(routeManifestWire{routeManifestBody: body, Signature: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil || len(wire) > MaxRouteManifestWire {
		return nil, ErrRouteManifest
	}
	return wire, nil
}

func (a *NodeSessionAuthority) VerifyRouteManifest(wire []byte, origin identity.NodeID, requiredCheckpoint addressbook.Digest, now time.Time) (VerifiedRouteManifest, error) {
	if len(wire) == 0 || len(wire) > MaxRouteManifestWire {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	var parsed routeManifestWire
	if DecodeGovernanceJSON(wire, &parsed) != nil {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	canonical, err := canonicalPublic(parsed)
	if err != nil || !bytes.Equal(canonical, wire) || parsed.Version != 1 || a == nil || parsed.BookID != string(a.book) || parsed.Origin != origin || parsed.Checkpoint != requiredCheckpoint || len(parsed.Payload) > MaxRouteManifestPayload || parsed.ExpiresAt <= parsed.IssuedAt || parsed.ExpiresAt-parsed.IssuedAt > uint64(MaxRouteManifestLifetime/time.Second) || parsed.IssuedAt > uint64(now.Unix()) || parsed.ExpiresAt <= uint64(now.Unix()) {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	keys, until, err := a.manifestKeys(origin, now)
	if err != nil {
		return VerifiedRouteManifest{}, err
	}
	key, ok := keys.Key(nodekeys.PurposeRecordSigning)
	if !ok || key.KeyID != parsed.KeyID || keys.Public().Epoch != parsed.KeyEpoch || keys.Digest() != parsed.KeySetDigest || parsed.IssuedAt < key.NotBefore || parsed.ExpiresAt > key.ExpiresAt || time.Unix(int64(parsed.ExpiresAt), 0).After(until) {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	if !a.coversCheckpoint(parsed.Checkpoint, parsed.CheckpointSequence) {
		return VerifiedRouteManifest{}, ErrControlHistoryRequired
	}
	public, err := keys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
	if err != nil {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(parsed.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != parsed.Signature {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	unsigned, err := canonicalPublic(parsed.routeManifestBody)
	if err != nil || !ed25519.Verify(public, append([]byte(routeManifestDomain), unsigned...), signature) {
		return VerifiedRouteManifest{}, ErrRouteManifest
	}
	return VerifiedRouteManifest{body: parsed.routeManifestBody, initialized: true}, nil
}

func (a *NodeSessionAuthority) coversCheckpoint(digest addressbook.Digest, sequence uint64) bool {
	if a == nil {
		return false
	}
	return a.state.CoversCheckpoint(digest, sequence)
}
