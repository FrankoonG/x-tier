package bookstore

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const MaxRendezvousWire = 32 << 10
const rendezvousDomain = "xtier/traversal-rendezvous/v1\x00"

type rendezvousBody struct {
	Version            uint32             `json:"version"`
	BookID             string             `json:"book_id"`
	Signer             identity.NodeID    `json:"signer"`
	KeyID              string             `json:"key_id"`
	KeyEpoch           uint64             `json:"key_epoch"`
	KeySetDigest       string             `json:"keyset_digest"`
	Checkpoint         addressbook.Digest `json:"checkpoint"`
	CheckpointSequence uint64             `json:"checkpoint_sequence"`
	IssuedAt           uint64             `json:"issued_at"`
	ExpiresAt          uint64             `json:"expires_at"`
	Payload            json.RawMessage    `json:"payload"`
}
type rendezvousWire struct {
	rendezvousBody
	Signature string `json:"signature"`
}
type VerifiedRendezvous struct {
	body  rendezvousBody
	valid bool
}

func (VerifiedRendezvous) MarshalJSON() ([]byte, error) { return nil, ErrRouteManifest }
func (v VerifiedRendezvous) Payload() []byte            { return bytes.Clone(v.body.Payload) }
func (v VerifiedRendezvous) Signer() identity.NodeID    { return v.body.Signer }
func (v VerifiedRendezvous) BookID() string             { return v.body.BookID }
func (v VerifiedRendezvous) ExpiresAt() time.Time {
	if !v.valid {
		return time.Time{}
	}
	return time.Unix(int64(v.body.ExpiresAt), 0).UTC()
}

// SignRendezvous signs only a short-lived control envelope. Its payload must
// separately bind both explicit candidates, credentials, QUIC certificate pins,
// route scope and target acceptance; this method supplies no such permissions.
func (a *NodeSessionAuthority) SignRendezvous(payload []byte, expires, now time.Time) ([]byte, error) {
	if a == nil || len(payload) == 0 || len(payload) > 16<<10 {
		return nil, ErrRouteManifest
	}
	keys, until, err := a.manifestKeys(a.local, now)
	if err != nil {
		return nil, err
	}
	if !expires.After(now) || expires.Unix() <= now.Unix() || expires.After(now.Add(time.Minute)) || expires.After(until) {
		return nil, ErrRouteManifest
	}
	canonical, err := addressbook.CanonicalPayload(payload)
	if err != nil || !bytes.Equal(canonical, payload) {
		return nil, ErrRouteManifest
	}
	cp, ok := a.CurrentCheckpoint()
	if !ok {
		return nil, ErrRouteManifest
	}
	key, ok := keys.Key(nodekeys.PurposeRecordSigning)
	if !ok || uint64(expires.Unix()) > key.ExpiresAt {
		return nil, ErrRouteManifest
	}
	body := rendezvousBody{1, string(a.book), a.local, key.KeyID, keys.Public().Epoch, keys.Digest(), cp.Digest, cp.Sequence, uint64(now.Unix()), uint64(expires.Unix()), bytes.Clone(payload)}
	unsigned, _ := canonicalPublic(body)
	signer, err := a.material.Signer(nodekeys.PurposeRecordSigning, keys, now)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, append([]byte(rendezvousDomain), unsigned...), crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	wire, err := canonicalPublic(rendezvousWire{body, base64.RawURLEncoding.EncodeToString(sig)})
	if err != nil || len(wire) > MaxRendezvousWire {
		return nil, ErrRouteManifest
	}
	return wire, nil
}
func (a *NodeSessionAuthority) VerifyRendezvous(wire []byte, signer identity.NodeID, now time.Time) (VerifiedRendezvous, error) {
	if a == nil || len(wire) == 0 || len(wire) > MaxRendezvousWire || !validTime(now) {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	var parsed rendezvousWire
	if DecodeGovernanceJSON(wire, &parsed) != nil {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	canonical, _ := canonicalPublic(parsed)
	if !bytes.Equal(canonical, wire) || parsed.Version != 1 || parsed.BookID != string(a.book) || parsed.Signer != signer || parsed.ExpiresAt <= parsed.IssuedAt || parsed.ExpiresAt-parsed.IssuedAt > 60 || parsed.IssuedAt > uint64(now.Unix()) || parsed.ExpiresAt <= uint64(now.Unix()) || len(parsed.Payload) == 0 || len(parsed.Payload) > 16<<10 {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	keys, until, err := a.manifestKeys(signer, now)
	if err != nil {
		return VerifiedRendezvous{}, err
	}
	key, ok := keys.Key(nodekeys.PurposeRecordSigning)
	if !ok || key.KeyID != parsed.KeyID || keys.Public().Epoch != parsed.KeyEpoch || keys.Digest() != parsed.KeySetDigest || parsed.IssuedAt < key.NotBefore || parsed.ExpiresAt > key.ExpiresAt || time.Unix(int64(parsed.ExpiresAt), 0).After(until) || !a.coversCheckpoint(parsed.Checkpoint, parsed.CheckpointSequence) {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(parsed.Signature)
	if err != nil || len(sig) != 64 || base64.RawURLEncoding.EncodeToString(sig) != parsed.Signature {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	public, err := keys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
	if err != nil {
		return VerifiedRendezvous{}, err
	}
	unsigned, _ := canonicalPublic(parsed.rendezvousBody)
	if !ed25519.Verify(public, append([]byte(rendezvousDomain), unsigned...), sig) {
		return VerifiedRendezvous{}, ErrRouteManifest
	}
	return VerifiedRendezvous{parsed.rendezvousBody, true}, nil
}
