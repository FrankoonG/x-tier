package realmdir

import (
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// Sign builds this node's next record for home: the payload's stream at the
// next position under home's current epoch, linked to the stored head, bound
// with home's directory key and signed by the node identity. A node whose
// directory was lost must fetch its own stream heads from a peer before
// signing, or its records collide with its old ones (12 §3.4).
func (d Directory) Sign(env Env, signer addressbook.RecordSigner, home realm.RealmID, payload Payload) (addressbook.SignedRecord, error) {
	if !d.valid() || !env.valid() || signer == nil || payload == nil {
		return addressbook.SignedRecord{}, ErrInvalid
	}
	binding, held := env.Keys.DirectoryKey(home)
	if !held || binding.Realm() != home {
		return addressbook.SignedRecord{}, ErrNotHeld
	}
	node, err := identity.NewNodeID(signer.PublicKey())
	if err != nil {
		return addressbook.SignedRecord{}, ErrInvalid
	}
	raw, err := encodePayload(payload)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	scope := addressbook.SigningScope{RealmID: home, Kind: payload.Kind(), LogicalOwner: string(node), ResourceID: payload.resource(),
		SignerNodeID: string(node), RealmEpoch: binding.Epoch(), Purpose: addressbook.Purpose}
	if _, err := decodePayload(scope, raw, payload.tombstone()); err != nil {
		return addressbook.SignedRecord{}, err
	}
	stream, err := addressbook.StreamID(home, scope.Kind, scope.LogicalOwner, scope.ResourceID)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	sequence, previous := uint64(1), addressbook.Digest("")
	if state, ok := d.realms[home]; ok {
		if head, ok := state.Lookup(stream, env.Now); ok {
			switch {
			case head.Header.RealmEpoch > binding.Epoch():
				return addressbook.SignedRecord{}, ErrNotHeld
			case head.Header.RealmEpoch == binding.Epoch():
				sequence = head.Header.Sequence + 1
			}
			previous = head.Digest
		}
	}
	now := uint64(env.Now.Unix())
	header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, RealmID: home,
		Kind: scope.Kind, LogicalOwner: scope.LogicalOwner, SignerNodeID: scope.SignerNodeID, RealmEpoch: binding.Epoch(),
		StreamID: stream, Sequence: sequence, PreviousDigest: previous, IssuedAt: now,
		ValidUntil: now + uint64(lifetime(scope.Kind)/time.Second)}
	return addressbook.Sign(header, raw, signer, binding, addressbook.DefaultLimits())
}

// Publish signs a record and applies it locally. It fails unless the record
// became its stream head.
func (d Directory) Publish(ctx context.Context, env Env, signer addressbook.RecordSigner, home realm.RealmID, payload Payload) (Directory, addressbook.SignedRecord, error) {
	record, err := d.Sign(env, signer, home, payload)
	if err != nil {
		return d, addressbook.SignedRecord{}, err
	}
	next, result, err := d.Ingest(ctx, env, Local(), Bundle{Format: BundleFormat, Records: []json.RawMessage{record.Bytes()}})
	if err != nil {
		return d, addressbook.SignedRecord{}, err
	}
	if result.Applied != 1 {
		return d, addressbook.SignedRecord{}, ErrInvalid
	}
	return next, record, nil
}

// Republish lists what node should sign again after home moved to a new
// epoch (12 §3.3, §3.4): its own profile, presence and inbound locators
// still under an older epoch, and the carried display name and parent link
// when node may write them and no key holder has rewritten them yet, or
// only with an older version than this node carried.
//
// A carried value keeps its version (12 §3.4 restarts it at 1; that lost
// marks): a holder that wrote a newer mark just before the rotation, or saw
// one, carries it, while a holder that had not seen it yet carries the
// older value. Rewritten both at version 1, the older value could win on
// the signer and the mark was gone for good, as a record under the old
// epoch is no longer taken (15 via/double-handoff: B marked C as the
// rotations of A's mark of B ran, and B kept D's key). With the versions
// kept, the newer write wins at the new epoch as it did at the old one.
func (d Directory) Republish(env Env, home realm.RealmID, node identity.NodeID) ([]Payload, error) {
	if !d.valid() || !env.valid() {
		return nil, ErrInvalid
	}
	a := d.analyze(env, analyzeOptions{noLimits: true})
	f, ok := a.facts[home]
	if !ok {
		return nil, ErrInvalid
	}
	var out []Payload
	// The greatest version written under the current epoch by a stream
	// that counts, per realm-level kind.
	current := map[addressbook.Kind]uint64{}
	written := map[addressbook.Kind]bool{}
	for _, r := range f.records {
		if r.view.Header.RealmEpoch == f.epoch {
			if a.eligible[r.view.Header.StreamID] {
				written[r.view.Header.Kind] = true
				switch payload := r.payload.(type) {
				case RealmInfo:
					current[addressbook.RealmInfo] = max(current[addressbook.RealmInfo], payload.Version)
				case ChildLink:
					current[addressbook.ChildLink] = max(current[addressbook.ChildLink], payload.Version)
				}
			}
			continue
		}
		if signerOf(r) != node || r.view.Tombstone {
			continue
		}
		switch r.payload.(type) {
		case MemberProfile, MemberPresence, InboundLocator:
			out = append(out, r.payload)
		}
	}
	// What this node carried into the current epoch, if it followed the
	// rotation that started it.
	var carry carried
	if c := a.carryOf(home); c != nil && c.Epoch == f.epoch {
		carry = *c
	}
	info := a.info[home]
	if written[addressbook.RealmInfo] {
		info = carry.Info
	}
	if info != nil && (!written[addressbook.RealmInfo] || info.Version > current[addressbook.RealmInfo]) && a.keyHolder(home, node) {
		copy := *info
		out = append(out, copy)
	}
	link := a.link[home]
	if written[addressbook.ChildLink] {
		link = carry.Link
	}
	if link != nil && (!written[addressbook.ChildLink] || link.Version > current[addressbook.ChildLink]) && a.member(link.ParentRealmID, node) {
		copy := *link
		out = append(out, copy)
	}
	return out, nil
}
