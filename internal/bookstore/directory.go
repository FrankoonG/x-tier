package bookstore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const DirectoryFormat = "signed-node-directory-v1"
const MaxDirectoryRecords = 128
const MaxDirectoryBundleBytes = 1 << 20
const MaxPresenceLifetimeSeconds = 300
const MaxPresenceInbounds = 32
const OwnerSnapshotMaxAdvance = addressbook.OwnerSnapshotMaxAdvance

// Presence advertises signed public facts only. Neither possession of this
// record nor its RuntimeInstanceID grants membership, reachability, relay,
// credential access, or permission to dial any advertised locator.
type Presence struct {
	Version           uint32            `json:"version"`
	NodeID            identity.NodeID   `json:"node_id"`
	RuntimeInstanceID string            `json:"runtime_instance_id"`
	Inbounds          []PresenceInbound `json:"inbounds"`
}

type PresenceInbound struct {
	ID                   string   `json:"id"`
	Protocol             string   `json:"protocol"`
	Locator              string   `json:"locator"`
	Services             []string `json:"services"`
	Stream               bool     `json:"stream"`
	Packet               bool     `json:"packet"`
	TLSName              string   `json:"tls_name,omitempty"`
	PublicTLSFingerprint string   `json:"public_tls_fingerprint,omitempty"`
}

type DirectoryBundle struct {
	Format  string               `json:"format"`
	BookID  string               `json:"book_id"`
	Records []PublicRecordExport `json:"records"`
}

type DirectoryRecordView struct {
	NodeID        identity.NodeID       `json:"node_id"`
	State         string                `json:"state"`
	Head          HeadView              `json:"head"`
	Tombstone     bool                  `json:"tombstone"`
	Profile       *Profile              `json:"profile,omitempty"`
	Advertisement *InboundAdvertisement `json:"inbound_advertisement,omitempty"`
	Presence      *Presence             `json:"presence,omitempty"`
	Record        PublicRecordExport    `json:"record"`
	ForkEvidence  []PublicRecordExport  `json:"fork_evidence,omitempty"`
}

type DirectoryView struct {
	BookID            string                `json:"book_id"`
	InventoryRevision int64                 `json:"inventory_revision"`
	RevisionScope     string                `json:"revision_scope"`
	RecordRevision    uint64                `json:"record_revision"`
	Records           []DirectoryRecordView `json:"records"`
}

type DirectoryResult struct {
	Action         string              `json:"action"`
	BookID         string              `json:"book_id"`
	BeforeRevision int64               `json:"before_revision"`
	AfterRevision  int64               `json:"after_revision"`
	RevisionScope  string              `json:"revision_scope"`
	DryRun         bool                `json:"dry_run"`
	Changed        bool                `json:"changed"`
	Outcomes       []string            `json:"outcomes"`
	SkippedCount   int                 `json:"skipped_count"`
	Skipped        []DirectorySkip     `json:"skipped"`
	Published      *PublicRecordExport `json:"published,omitempty"`
	Directory      *DirectoryView      `json:"directory,omitempty"`
}

type DirectorySkip struct {
	Index  int              `json:"index"`
	NodeID identity.NodeID  `json:"node_id"`
	Kind   addressbook.Kind `json:"kind"`
	Reason string           `json:"reason"`
}

type directoryEnvelope struct {
	addressbook.Header
	Payload   json.RawMessage `json:"canonical_payload"`
	Signature string          `json:"signature"`
}

func decodeDirectoryEnvelope(raw []byte, bookID string) (directoryEnvelope, error) {
	var envelope directoryEnvelope
	if DecodeGovernanceJSON(raw, &envelope) != nil || envelope.BookID != addressbook.BookID(bookID) || !directoryKind(envelope.Kind) {
		return directoryEnvelope{}, ErrInvalid
	}
	round, err := canonicalPublic(envelope)
	if err != nil || !bytes.Equal(round, raw) {
		return directoryEnvelope{}, ErrInvalid
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(signature) != envelope.Signature {
		return directoryEnvelope{}, ErrInvalid
	}
	scope := addressbook.SigningScope{BookID: envelope.BookID, Kind: envelope.Kind, LogicalOwner: envelope.LogicalOwner, SignerNodeID: envelope.SignerNodeID, ResourceID: directoryResource(envelope.Kind, envelope.Payload)}
	tombstone := directoryTombstone(envelope.Payload)
	if directoryValidator().ValidatePayload(context.Background(), scope, envelope.Payload, tombstone) != nil {
		return directoryEnvelope{}, addressbook.ErrSchema
	}
	return envelope, nil
}

func directoryToken(value string, max int) bool {
	if len(value) == 0 || len(value) > max {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c) {
			continue
		}
		return false
	}
	return true
}

func directoryHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	var any byte
	for _, b := range raw {
		any |= b
	}
	return any != 0
}

func directoryTLSName(value string) bool {
	if len(value) > 253 || strings.ToLower(value) != value {
		return false
	}
	if ip, err := netip.ParseAddr(value); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast()
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validatePresence(value Presence, owner identity.NodeID) error {
	if _, err := identity.ParseNodeID(owner.String()); err != nil {
		return ErrInvalid
	}
	if value.Version != 1 || value.NodeID != owner || !directoryHex(value.RuntimeInstanceID, 16) || value.Inbounds == nil || len(value.Inbounds) > MaxPresenceInbounds {
		return ErrInvalid
	}
	return validatePresenceInbounds(value.Inbounds)
}

func validatePresenceInbounds(inbounds []PresenceInbound) error {
	ids := map[string]bool{}
	for _, inbound := range inbounds {
		address, err := netip.ParseAddrPort(inbound.Locator)
		if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || address.Addr().Unmap().IsUnspecified() || address.Addr().Unmap().IsMulticast() || address.String() != inbound.Locator ||
			!directoryToken(inbound.ID, 64) || ids[inbound.ID] || !directoryToken(inbound.Protocol, 32) || strings.ToLower(inbound.Protocol) != inbound.Protocol ||
			(!inbound.Stream && !inbound.Packet) || len(inbound.Services) == 0 || len(inbound.Services) > 6 {
			return ErrInvalid
		}
		ids[inbound.ID] = true
		services := map[string]bool{}
		for _, service := range inbound.Services {
			switch service {
			case "address-sync", "rendr", "relay", "admin", "credentials", "forward":
			default:
				return ErrInvalid
			}
			if services[service] {
				return ErrInvalid
			}
			services[service] = true
		}
		if inbound.TLSName != "" && !directoryTLSName(inbound.TLSName) || inbound.PublicTLSFingerprint != "" && !directoryHex(inbound.PublicTLSFingerprint, 32) {
			return ErrInvalid
		}
	}
	return nil
}

func directoryKind(kind addressbook.Kind) bool {
	return kind == addressbook.NodeProfile || kind == addressbook.NodePresence || kind == addressbook.InboundAdvertisement
}
func directoryResource(kind addressbook.Kind, raw json.RawMessage) string {
	if kind != addressbook.InboundAdvertisement {
		return ""
	}
	var payload struct {
		ResourceID string `json:"resource_id"`
	}
	_ = json.Unmarshal(raw, &payload)
	return payload.ResourceID
}
func directoryTombstone(raw json.RawMessage) bool {
	var payload struct {
		Tombstone bool `json:"tombstone"`
	}
	_ = json.Unmarshal(raw, &payload)
	return payload.Tombstone
}
func directoryScope(scope addressbook.SigningScope) bool {
	return directoryKind(scope.Kind) && scope.LogicalOwner == scope.SignerNodeID && (scope.Kind == addressbook.InboundAdvertisement && directoryToken(scope.ResourceID, 64) || scope.Kind != addressbook.InboundAdvertisement && scope.ResourceID == "")
}
func directoryValidator(states ...membership.State) addressbook.PayloadValidator {
	return addressbook.PayloadValidatorFunc(func(ctx context.Context, scope addressbook.SigningScope, raw json.RawMessage, tombstone bool) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !directoryScope(scope) {
			return addressbook.ErrSchema
		}
		if tombstone {
			expected := map[string]any{"tombstone": true}
			if scope.Kind == addressbook.InboundAdvertisement {
				expected["resource_id"] = scope.ResourceID
			}
			canonical, _ := canonicalPublic(expected)
			if !bytes.Equal(raw, canonical) {
				return addressbook.ErrSchema
			}
			return nil
		}
		var expected json.RawMessage
		if scope.Kind == addressbook.InboundAdvertisement {
			var value InboundAdvertisement
			if DecodeGovernanceJSON(raw, &value) != nil || validateInboundAdvertisement(value, scope, states...) != nil {
				return addressbook.ErrSchema
			}
			expected, _ = canonicalPublic(value)
		} else if scope.Kind == addressbook.NodePresence {
			var value Presence
			if DecodeGovernanceJSON(raw, &value) != nil || validatePresence(value, identity.NodeID(scope.LogicalOwner)) != nil {
				return addressbook.ErrSchema
			}
			expected, _ = canonicalPublic(value)
		} else {
			var value Profile
			if DecodeGovernanceJSON(raw, &value) != nil || !validName(value.DisplayName) {
				return addressbook.ErrSchema
			}
			expected, _ = canonicalPublic(value)
		}
		if !bytes.Equal(raw, expected) {
			return addressbook.ErrSchema
		}
		return nil
	})
}

func directoryLimits(entry bookEntry) addressbook.Limits {
	limits := limitsFor(entry.Genesis.Genesis.Policy)
	limits.MaxStreamsPerOwner, limits.MaxStreamsPerSigner = 2+MaxInboundAdvertisements, 2+MaxInboundAdvertisements
	limits.MaxSequenceAdvance = OwnerSnapshotMaxAdvance
	// Reserve enough wire space for base64 expansion, envelope metadata and
	// the separately stored own profile. A complete public export must fit
	// the bounded bundle even when every directory stream retains a fork.
	limits.MaxSnapshotBytes = 3*MaxDirectoryBundleBytes/4 - (32 << 10)
	return limits
}

func directoryState(entry bookEntry) (addressbook.State, error) {
	if entry.Directory == nil {
		return addressbook.NewState(addressbook.BookID(entry.Genesis.Genesis.BookID))
	}
	return addressbook.RestoreSnapshot(*entry.Directory, directoryLimits(entry))
}

// Only stream indexes are read from the locally fenced snapshot. Network
// callers never supply a Snapshot or choose its stored public-key witnesses.
func directoryStreams(snapshot addressbook.Snapshot) ([]addressbook.Digest, error) {
	var index struct {
		Records map[addressbook.Digest]json.RawMessage `json:"records"`
	}
	if json.Unmarshal(snapshot.Data, &index) != nil || index.Records == nil {
		return nil, ErrIntegrity
	}
	streams := make([]addressbook.Digest, 0, len(index.Records))
	for id := range index.Records {
		streams = append(streams, id)
	}
	slices.Sort(streams)
	return streams, nil
}

func validateDirectoryEntry(entry bookEntry) error {
	if entry.Directory == nil {
		return nil
	}
	if entry.Governance == nil || len(entry.Directory.Data) > MaxSnapshotBytes {
		return ErrIntegrity
	}
	state, err := directoryState(entry)
	if err != nil || state.BookID() != addressbook.BookID(entry.Genesis.Genesis.BookID) {
		return ErrIntegrity
	}
	streams, err := directoryStreams(*entry.Directory)
	if err != nil {
		return err
	}
	for _, stream := range streams {
		_, ok := state.Lookup(stream, time.Unix(1, 0))
		if !ok {
			return ErrIntegrity
		}
		wires := [][]byte{}
		wire, _ := state.HeadWire(stream)
		wires = append(wires, wire)
		if first, second, fork := state.ForkEvidence(stream); fork {
			wires = append(wires, first, second)
		}
		for _, raw := range wires {
			var envelope struct {
				addressbook.Header
				Payload json.RawMessage `json:"canonical_payload"`
			}
			if json.Unmarshal(raw, &envelope) != nil || envelope.LogicalOwner != envelope.SignerNodeID || envelope.BookID != state.BookID() {
				return ErrIntegrity
			}
			if _, err := identity.ParseNodeID(envelope.LogicalOwner); err != nil {
				return ErrIntegrity
			}
			scope := addressbook.SigningScope{BookID: envelope.BookID, Kind: envelope.Kind, LogicalOwner: envelope.LogicalOwner, SignerNodeID: envelope.SignerNodeID, ResourceID: directoryResource(envelope.Kind, envelope.Payload)}
			tombstone := directoryTombstone(envelope.Payload)
			if directoryValidator().ValidatePayload(context.Background(), scope, envelope.Payload, tombstone) != nil {
				return ErrIntegrity
			}
		}
	}
	return nil
}

func directoryAuthority(entry bookEntry, state membership.State, now time.Time) addressbook.Authorizer {
	return addressbook.AuthorizerFunc(func(ctx context.Context, request addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
		deny := func() (addressbook.AuthorizedKey, error) {
			return addressbook.AuthorizedKey{}, addressbook.ErrAuthority
		}
		if ctx.Err() != nil {
			return addressbook.AuthorizedKey{}, ctx.Err()
		}
		scope := request.Scope
		if scope.BookID != state.BookID() || !directoryScope(scope) || scope.Purpose != addressbook.Purpose {
			return deny()
		}
		node, err := identity.ParseNodeID(scope.SignerNodeID)
		if err != nil {
			return deny()
		}
		trust, err := VerifyGovernanceTrust(string(state.BookID()), entry.Genesis, entry.Governance.TrustBinding, now)
		if err != nil {
			return deny()
		}
		permit, decision := membership.AuthorizeUntil(state, membership.Request{Subject: node, Action: membership.Membership}, now, bookAuthorizationUntil(entry, trust.ValidUntil()))
		keys, known := state.KeySet(node)
		if !permit.Valid() || decision.State != membership.Ready || !known || keys.ValidAt(now) != nil || scope.KeyEpoch != keys.Public().Epoch {
			return deny()
		}
		key, known := keys.Key(nodekeys.PurposeRecordSigning)
		if !known || key.KeyID != scope.SignerKeyID {
			return deny()
		}
		public, err := keys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
		if err != nil {
			return deny()
		}
		if (scope.Kind == addressbook.NodePresence || scope.Kind == addressbook.InboundAdvertisement) && request.Header.ValidUntil-request.Header.IssuedAt > MaxPresenceLifetimeSeconds {
			return deny()
		}
		return addressbook.AuthorizedKey{Scope: scope, PublicKey: ed25519.PublicKey(public), NotBefore: key.NotBefore, ExpiresAt: key.ExpiresAt, MaxSequenceAdvance: OwnerSnapshotMaxAdvance, AllowTombstone: true, AllowOwnerSnapshots: true}, nil
	})
}

func publicDirectoryRecord(wire []byte) (PublicRecordExport, error) {
	var envelope struct {
		addressbook.Header
		Payload json.RawMessage `json:"canonical_payload"`
	}
	if json.Unmarshal(wire, &envelope) != nil {
		return PublicRecordExport{}, ErrInvalid
	}
	body, err := canonicalPublic(struct {
		addressbook.Header
		Payload json.RawMessage `json:"canonical_payload"`
	}{envelope.Header, envelope.Payload})
	if err != nil {
		return PublicRecordExport{}, err
	}
	digest := sha256.Sum256(append([]byte("xtier/addressbook/signed-envelope/v1\x00"), body...))
	return PublicRecordExport{Kind: envelope.Kind, Digest: addressbook.Digest(hex.EncodeToString(digest[:])), WireBase64URL: base64.RawURLEncoding.EncodeToString(wire)}, nil
}

func boundedDirectoryBundle(bundle DirectoryBundle, bookID string) error {
	if bundle.Format != DirectoryFormat || bundle.BookID != bookID || !validDigest(bookID) || bundle.Records == nil || len(bundle.Records) > MaxDirectoryRecords {
		return ErrInvalid
	}
	size := 0
	seen := map[addressbook.Digest]bool{}
	for _, item := range bundle.Records {
		if !directoryKind(item.Kind) || !validDigest(string(item.Digest)) || seen[item.Digest] || len(item.WireBase64URL) > base64.RawURLEncoding.EncodedLen(16<<10) {
			return ErrInvalid
		}
		size += len(item.WireBase64URL)
		if size > MaxDirectoryBundleBytes {
			return ErrLimit
		}
		seen[item.Digest] = true
	}
	raw, err := json.Marshal(bundle)
	if err != nil || len(raw) > MaxDirectoryBundleBytes {
		return ErrLimit
	}
	return nil
}

// DecodeDirectoryBundle accepts the exact JSON transport encoding. It rejects
// duplicate/unknown fields and alternate numeric/string encodings before use.
func DecodeDirectoryBundle(raw []byte) (DirectoryBundle, error) {
	var bundle DirectoryBundle
	if len(raw) == 0 || len(raw) > MaxDirectoryBundleBytes || strictDecode(raw, &bundle) != nil || boundedDirectoryBundle(bundle, bundle.BookID) != nil {
		return DirectoryBundle{}, ErrInvalid
	}
	return bundle, nil
}

func directoryRecordView(entry bookEntry, governance membership.State, state addressbook.State, stream addressbook.Digest, now time.Time) (DirectoryRecordView, error) {
	view, ok := state.Lookup(stream, now)
	wire, known := state.HeadWire(stream)
	if !ok || !known {
		return DirectoryRecordView{}, ErrIntegrity
	}
	public, err := publicDirectoryRecord(wire)
	if err != nil || public.Digest != view.Digest {
		return DirectoryRecordView{}, ErrIntegrity
	}
	out := DirectoryRecordView{NodeID: identity.NodeID(view.Header.LogicalOwner), State: "current", Tombstone: view.Tombstone, Record: public,
		Head: HeadView{Kind: view.Header.Kind, StreamID: stream, Digest: view.Digest, KeyEpoch: view.Header.KeyEpoch, Sequence: view.Header.Sequence, IssuedAt: view.Header.IssuedAt, ValidUntil: view.Header.ValidUntil, Stale: view.Stale, Quarantined: view.Quarantined}}
	if !view.Tombstone {
		if view.Header.Kind == addressbook.NodeProfile {
			out.Profile = &Profile{}
			if json.Unmarshal(view.Payload, out.Profile) != nil {
				return DirectoryRecordView{}, ErrIntegrity
			}
		} else if view.Header.Kind == addressbook.InboundAdvertisement {
			out.Advertisement = &InboundAdvertisement{}
			if json.Unmarshal(view.Payload, out.Advertisement) != nil {
				return DirectoryRecordView{}, ErrIntegrity
			}
		} else {
			out.Presence = &Presence{}
			if json.Unmarshal(view.Payload, out.Presence) != nil {
				return DirectoryRecordView{}, ErrIntegrity
			}
		}
	}
	scope := addressbook.SigningScope{BookID: view.Header.BookID, Kind: view.Header.Kind, LogicalOwner: view.Header.LogicalOwner, SignerNodeID: view.Header.SignerNodeID, SignerKeyID: view.Header.SignerKeyID, KeyEpoch: view.Header.KeyEpoch, Purpose: view.Header.Purpose, ResourceID: directoryResource(view.Header.Kind, view.Payload)}
	if entry.Governance == nil {
		out.State = "unauthorized"
	} else if _, err := directoryAuthority(entry, governance, now).Authorize(context.Background(), addressbook.AuthorizationRequest{Scope: scope, Header: view.Header, Tombstone: view.Tombstone}); err != nil {
		out.State = "unauthorized"
	}
	if view.Stale {
		out.State = "stale"
	}
	if view.Tombstone {
		out.State = "tombstone"
	}
	if first, second, fork := state.ForkEvidence(stream); fork {
		out.Head.Fork, out.State = true, "forked"
		for _, evidence := range [][]byte{first, second} {
			record, err := publicDirectoryRecord(evidence)
			if err != nil {
				return DirectoryRecordView{}, err
			}
			out.ForkEvidence = append(out.ForkEvidence, record)
			digest := sha256.Sum256(evidence)
			out.Head.ForkEvidenceSHA256 = append(out.Head.ForkEvidenceSHA256, hex.EncodeToString(digest[:]))
		}
	}
	return out, nil
}

func (manager *Manager) directoryView(current inventory, entry bookEntry, now time.Time) (DirectoryView, error) {
	state, err := directoryState(entry)
	if err != nil {
		return DirectoryView{}, err
	}
	governance, err := restoreGovernance(entry)
	if err != nil {
		return DirectoryView{}, err
	}
	out := DirectoryView{BookID: entry.Genesis.Genesis.BookID, InventoryRevision: current.Revision, RevisionScope: RevisionScope, RecordRevision: state.Revision(), Records: []DirectoryRecordView{}}
	local, err := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil {
		return DirectoryView{}, err
	}
	ownStream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeProfile, manager.root.NodeID().String(), "")
	ownView, err := directoryRecordView(entry, governance, local, ownStream, now)
	if err != nil {
		return DirectoryView{}, err
	}
	if entry.Directory != nil {
		streams, err := directoryStreams(*entry.Directory)
		if err != nil {
			return DirectoryView{}, err
		}
		for _, stream := range streams {
			view, err := directoryRecordView(entry, governance, state, stream, now)
			if err != nil {
				return DirectoryView{}, err
			}
			if stream == ownStream {
				if view.Head.Fork {
					// Keep current local profile readback while retaining historical
					// stream taint and both conflicting signed records.
					ownView.Head.Fork, ownView.Head.Quarantined, ownView.State = true, true, "forked"
					ownView.ForkEvidence = view.ForkEvidence
					ownView.Head.ForkEvidenceSHA256 = view.Head.ForkEvidenceSHA256
				}
				continue
			}
			out.Records = append(out.Records, view)
		}
	}
	// The own profile remains in its original two-record local snapshot. Add
	// its signed readback to the public view without importing foreign records
	// into that snapshot or changing either durable watermark.
	out.Records = append(out.Records, ownView)
	slices.SortFunc(out.Records, func(a, b DirectoryRecordView) int {
		return strings.Compare(string(a.Head.StreamID), string(b.Head.StreamID))
	})
	return out, nil
}

func (manager *Manager) Directory(ctx context.Context, bookID string, now time.Time) (DirectoryView, error) {
	if !validDigest(bookID) || !validTime(now) {
		return DirectoryView{}, ErrInvalid
	}
	var result DirectoryView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		result, err = manager.directoryView(current, entry, now)
		return err
	})
	return result, err
}

// ExportDirectory exports only public signed artifacts, including both sides
// of every retained fork. No protected snapshot, public-key witness supplied
// by a peer, or private operational material crosses this boundary.
func (manager *Manager) ExportDirectory(ctx context.Context, bookID string, now time.Time) (DirectoryBundle, error) {
	view, err := manager.Directory(ctx, bookID, now)
	if err != nil {
		return DirectoryBundle{}, err
	}
	return exportDirectoryView(view)
}

func exportDirectoryView(view DirectoryView) (DirectoryBundle, error) {
	bookID := view.BookID
	bundle := DirectoryBundle{Format: DirectoryFormat, BookID: bookID, Records: []PublicRecordExport{}}
	for _, record := range view.Records {
		if record.Head.Fork {
			bundle.Records = append(bundle.Records, record.ForkEvidence...)
		} else if record.State == "current" || record.Tombstone {
			bundle.Records = append(bundle.Records, record.Record)
		}
	}
	if err := boundedDirectoryBundle(bundle, bookID); err != nil {
		return DirectoryBundle{}, err
	}
	return bundle, nil
}

// applyDirectoryWiresState changes only the supplied candidate. The caller owns
// the books lock and publishes its entire candidate with one inventory CAS.
func (manager *Manager) applyDirectoryWiresState(ctx context.Context, candidate *bookEntry, governance membership.State, state addressbook.State, wires [][]byte, now time.Time, action string) (DirectoryResult, error) {
	entry := *candidate
	result := DirectoryResult{Action: action, BookID: entry.Genesis.Genesis.BookID, RevisionScope: RevisionScope, Outcomes: make([]string, len(wires)), Skipped: []DirectorySkip{}}
	for index := range result.Outcomes {
		result.Outcomes[index] = "not_processed"
	}
	skip := func(index int, header addressbook.Header, reason string) {
		result.Outcomes[index] = "skipped"
		result.Skipped = append(result.Skipped, DirectorySkip{Index: index, NodeID: identity.NodeID(header.LogicalOwner), Kind: header.Kind, Reason: reason})
		result.SkippedCount++
	}
	type version struct {
		stream          addressbook.Digest
		epoch, sequence uint64
	}
	headers := make([]addressbook.Header, len(wires))
	pairs, firstIndexes := map[int]int{}, map[version]int{}
	for index, wire := range wires {
		var e struct{ addressbook.Header }
		if json.Unmarshal(wire, &e) != nil {
			return DirectoryResult{}, ErrInvalid
		}
		headers[index] = e.Header
		key := version{e.StreamID, e.KeyEpoch, e.Sequence}
		if first, ok := firstIndexes[key]; ok {
			if _, paired := pairs[first]; !paired {
				pairs[first] = index
			}
		} else {
			firstIndexes[key] = index
		}
	}
	consumed := map[int]bool{}
	beforeRevision := state.Revision()
	for index, wire := range wires {
		if err := ctx.Err(); err != nil {
			return DirectoryResult{}, err
		}
		if consumed[index] {
			continue
		}
		envelope := struct{ addressbook.Header }{headers[index]}
		secondIndex, paired := pairs[index]
		var secondWire []byte
		if paired {
			secondWire = wires[secondIndex]
			consumed[secondIndex] = true
		}
		// Exact retained evidence is a no-op, even when its original lease
		// or signing epoch has since retired. It never reauthorizes anything.
		head, _ := state.HeadWire(envelope.StreamID)
		firstEvidence, secondEvidence, hasFork := state.ForkEvidence(envelope.StreamID)
		known := func(raw []byte) bool {
			return bytes.Equal(head, raw) || bytes.Equal(firstEvidence, raw) || bytes.Equal(secondEvidence, raw)
		}
		if known(wire) && (!paired || known(secondWire)) {
			result.Outcomes[index] = string(addressbook.Duplicate)
			if paired {
				result.Outcomes[secondIndex] = string(addressbook.Duplicate)
			}
			continue
		}
		var next addressbook.State
		var change addressbook.Result
		var err error
		if action == "apply-directory" && envelope.Kind == addressbook.NodeProfile && envelope.LogicalOwner == manager.root.NodeID().String() {
			if hasFork {
				skip(index, envelope.Header, "quarantined")
				if paired {
					skip(secondIndex, headers[secondIndex], "quarantined")
				}
				continue
			}
			// The separately fenced local profile is authoritative. Verify
			// returned bytes against that accepted state so an old cache can
			// neither replace it nor conceal same-version equivocation.
			local, restoreErr := addressbook.RestoreSnapshot(entry.Snapshot, limitsFor(entry.Genesis.Genesis.Policy))
			if restoreErr != nil {
				return DirectoryResult{}, restoreErr
			}
			localWire, _ := local.HeadWire(envelope.StreamID)
			if !paired && bytes.Equal(localWire, wire) {
				result.Outcomes[index] = string(addressbook.Duplicate)
				continue
			}
			var checked addressbook.State
			if paired {
				checked, change, err = addressbook.ApplyOwnerEvidence(ctx, local, wire, secondWire, directoryAuthority(entry, governance, now), directoryValidator(governance), now, directoryLimits(entry))
			} else {
				checked, change, err = addressbook.Apply(ctx, local, wire, directoryAuthority(entry, governance, now), directoryValidator(governance), now, directoryLimits(entry))
			}
			if err == nil && change.Outcome != addressbook.ForkDetected {
				skip(index, envelope.Header, "own_profile_not_current")
				continue
			}
			if err == nil {
				next, err = addressbook.ProjectLocalStreams(state, checked, []addressbook.Digest{envelope.StreamID}, directoryLimits(entry))
			}
		} else {
			var payload struct {
				Payload json.RawMessage `json:"canonical_payload"`
			}
			_ = json.Unmarshal(wire, &payload)
			tombstone := directoryTombstone(payload.Payload)
			if !paired {
				if err := inboundAuthEpochTransition(state, envelope.Header, payload.Payload, now); err != nil {
					return DirectoryResult{}, err
				}
			}
			if paired || tombstone {
				next, change, err = addressbook.ApplyOwnerEvidence(ctx, state, wire, secondWire, directoryAuthority(entry, governance, now), directoryValidator(governance), now, directoryLimits(entry))
			} else {
				next, change, err = addressbook.Apply(ctx, state, wire, directoryAuthority(entry, governance, now), directoryValidator(governance), now, directoryLimits(entry))
			}
		}
		if err != nil {
			if action == "apply-directory" {
				reason := ""
				switch {
				case errors.Is(err, addressbook.ErrAuthority):
					reason = "unverified_unauthorized"
				case errors.Is(err, addressbook.ErrLifetime):
					reason = "expired"
					if envelope.IssuedAt > uint64(now.Unix()) || paired && headers[secondIndex].IssuedAt > uint64(now.Unix()) {
						reason = "not_yet_valid"
					}
				case errors.Is(err, addressbook.ErrStale):
					reason = "older_version"
				case errors.Is(err, addressbook.ErrQuarantined):
					reason = "quarantined"
				}
				if reason != "" {
					skip(index, envelope.Header, reason)
					if paired {
						skip(secondIndex, headers[secondIndex], reason)
					}
					continue
				}
			}
			return DirectoryResult{}, err
		}
		state = next
		result.Outcomes[index] = string(change.Outcome)
		if paired {
			result.Outcomes[secondIndex] = string(change.Outcome)
		}
		if action == "publish-presence" || action == "publish-inbound" {
			record, err := publicDirectoryRecord(wire)
			if err != nil {
				return DirectoryResult{}, err
			}
			result.Published = &record
		}
		// Authenticated equivocation must survive even if a later record
		// would fail. Unprocessed input indexes remain explicit in Outcomes.
		if change.Outcome == addressbook.ForkDetected {
			break
		}
	}
	result.Changed = state.Revision() != beforeRevision
	if result.Changed {
		snapshot, err := addressbook.EncodeSnapshot(state, directoryLimits(entry))
		if err != nil {
			return DirectoryResult{}, err
		}
		candidate.Directory = &snapshot
	}
	return result, nil
}

func (manager *Manager) changeDirectory(ctx context.Context, expected int64, bookID, action string, now time.Time, dryRun bool, build func(bookEntry, membership.State, addressbook.State) ([][]byte, error)) (DirectoryResult, error) {
	if !validDigest(bookID) || !validTime(now) || build == nil {
		return DirectoryResult{}, ErrInvalid
	}
	var result DirectoryResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(current, expected); err != nil {
			return err
		}
		entry, ok := current.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		governance, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		state, err := directoryState(entry)
		if err != nil {
			return err
		}
		wires, err := build(entry, governance, state)
		if err != nil {
			return err
		}
		result, err = manager.applyDirectoryWiresState(ctx, &entry, governance, state, wires, now, action)
		if err != nil {
			return err
		}
		result.BeforeRevision, result.AfterRevision, result.DryRun = current.Revision, current.Revision, dryRun
		if result.Changed {
			result.AfterRevision++
		}
		next := current
		if result.Changed {
			next = advancedInventory(current)
			next.Books[bookID] = entry
		}
		view, err := manager.directoryView(next, entry, now)
		if err != nil {
			return err
		}
		result.Directory = &view
		if dryRun || !result.Changed {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return manager.commitLocked(current, next)
	})
	if err != nil {
		return DirectoryResult{}, err
	}
	return result, nil
}

// PublishPresence signs only this daemon's node. The caller must obtain the
// runtime instance and capability facts from the actual runtime; this method
// validates their public encoding and cannot attest to a caller-invented ID.
func (manager *Manager) PublishPresence(ctx context.Context, expected int64, bookID string, payload Presence, lifetimeSeconds int64, now time.Time, dryRun bool) (DirectoryResult, error) {
	if lifetimeSeconds < 1 || lifetimeSeconds > MaxPresenceLifetimeSeconds || validatePresence(payload, manager.root.NodeID()) != nil {
		return DirectoryResult{}, ErrInvalid
	}
	return manager.changeDirectory(ctx, expected, bookID, "publish-presence", now, dryRun, func(entry bookEntry, governance membership.State, state addressbook.State) ([][]byte, error) {
		if lifetimeSeconds > entry.Genesis.Genesis.Policy.MaxRecordLifetimeSeconds {
			return nil, ErrInvalid
		}
		verified, err := manager.verifiedKeys(entry, now)
		if err != nil {
			return nil, err
		}
		accepted, ok := governance.KeySet(manager.root.NodeID())
		if !ok || accepted.Digest() != verified.Digest() {
			return nil, addressbook.ErrAuthority
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, verified)
		if err != nil {
			return nil, err
		}
		operational, err := material.Signer(nodekeys.PurposeRecordSigning, verified, now)
		if err != nil {
			return nil, err
		}
		signer, err := addressbook.NewOperationalSigner(operational)
		if err != nil {
			return nil, err
		}
		key, _ := verified.Key(nodekeys.PurposeRecordSigning)
		stream, _ := addressbook.StreamID(state.BookID(), addressbook.NodePresence, manager.root.NodeID().String(), "")
		header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: state.BookID(), Kind: addressbook.NodePresence, LogicalOwner: manager.root.NodeID().String(), SignerNodeID: manager.root.NodeID().String(), SignerKeyID: key.KeyID, KeyEpoch: verified.Public().Epoch, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: min(key.ExpiresAt, uint64(now.Unix()+lifetimeSeconds))}
		if old, found := state.Lookup(stream, now); found {
			if old.Quarantined {
				return nil, addressbook.ErrQuarantined
			}
			header.PreviousDigest = old.Digest
			if old.Header.KeyEpoch == header.KeyEpoch {
				if old.Header.Sequence == ^uint64(0) {
					return nil, ErrLimit
				}
				header.Sequence = old.Header.Sequence + 1
			}
		}
		raw, err := canonicalPublic(payload)
		if err != nil {
			return nil, err
		}
		record, err := addressbook.Sign(header, raw, signer, directoryLimits(entry))
		if err != nil {
			return nil, err
		}
		return [][]byte{record.Bytes()}, nil
	})
}

func (manager *Manager) ApplyDirectory(ctx context.Context, expected int64, bookID string, bundle DirectoryBundle, now time.Time, dryRun bool) (DirectoryResult, error) {
	if err := boundedDirectoryBundle(bundle, bookID); err != nil {
		return DirectoryResult{}, err
	}
	return manager.changeDirectory(ctx, expected, bookID, "apply-directory", now, dryRun, func(entry bookEntry, _ membership.State, _ addressbook.State) ([][]byte, error) {
		return directoryBundleWires(entry, bundle)
	})
}

func directoryBundleWires(entry bookEntry, bundle DirectoryBundle) ([][]byte, error) {
	if err := boundedDirectoryBundle(bundle, entry.Genesis.Genesis.BookID); err != nil {
		return nil, err
	}
	wires := make([][]byte, 0, len(bundle.Records))
	for _, item := range bundle.Records {
		wire, err := base64.RawURLEncoding.Strict().DecodeString(item.WireBase64URL)
		if err != nil || len(wire) == 0 || len(wire) > directoryLimits(entry).MaxEnvelopeBytes || base64.RawURLEncoding.EncodeToString(wire) != item.WireBase64URL {
			return nil, ErrInvalid
		}
		if _, err := decodeDirectoryEnvelope(wire, entry.Genesis.Genesis.BookID); err != nil {
			return nil, err
		}
		record, err := publicDirectoryRecord(wire)
		if err != nil || record != item {
			return nil, ErrInvalid
		}
		wires = append(wires, wire)
	}
	return wires, nil
}

// applyDirectoryBundleState applies independently signed directory records to
// one caller-owned candidate, without acquiring a lock or committing storage.
func (manager *Manager) applyDirectoryBundleState(ctx context.Context, entry *bookEntry, bundle DirectoryBundle, now time.Time) (DirectoryResult, error) {
	if entry == nil || ctx == nil || !validTime(now) {
		return DirectoryResult{}, ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return DirectoryResult{}, err
	}
	wires, err := directoryBundleWires(*entry, bundle)
	if err != nil {
		return DirectoryResult{}, err
	}
	governance, err := restoreGovernance(*entry)
	if err != nil {
		return DirectoryResult{}, err
	}
	state, err := directoryState(*entry)
	if err != nil {
		return DirectoryResult{}, err
	}
	return manager.applyDirectoryWiresState(ctx, entry, governance, state, wires, now, "apply-directory")
}
