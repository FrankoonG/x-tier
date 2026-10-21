package bookstore

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const AuthModelPairwise = "pairwise"
const AuthSuiteVLESS = "x25519-hkdf-sha256-vless-uuid-v1"
const MaxInboundAdvertisements = 32

var ErrCarrierCredential = errors.New("bookstore: current signed carrier authorization is unavailable")

type AuthDescriptor struct {
	Version         uint32 `json:"version"`
	Model           string `json:"model"`
	Suite           string `json:"suite"`
	Epoch           uint64 `json:"auth_epoch"`
	Salt            string `json:"salt"`
	TargetKeyEpoch  uint64 `json:"target_keyset_epoch"`
	TargetKeyDigest string `json:"target_keyset_digest"`
	ExchangeKeyID   string `json:"target_exchange_key_id"`
}

type InboundAdvertisement struct {
	Version        uint32          `json:"version"`
	ResourceID     string          `json:"resource_id"`
	NodeID         identity.NodeID `json:"node_id"`
	Enabled        bool            `json:"enabled"`
	PrincipalClass string          `json:"principal_class"`
	Security       string          `json:"security"`
	Inbound        PresenceInbound `json:"inbound"`
	Auth           AuthDescriptor  `json:"auth"`
}

// InboundPublication contains only locally chosen public carrier properties.
// The manager supplies node/key identity and the monotonic auth epoch itself.
type InboundPublication struct {
	Inbound    PresenceInbound `json:"inbound"`
	Enabled    bool            `json:"enabled"`
	Security   string          `json:"security"`
	RotateAuth bool            `json:"rotate_auth"`
}

func inboundServiceAction(service string) (membership.Action, bool) {
	switch service {
	case "rendr":
		return membership.UserEgress, true
	case "address-sync":
		return membership.Sync, true
	case "relay":
		return membership.Relay, true
	case "forward":
		return membership.Forward, true
	case "credentials":
		return membership.CredentialDelivery, true
	}
	return "", false
}

func validateInboundAdvertisement(value InboundAdvertisement, scope addressbook.SigningScope, states ...membership.State) error {
	if value.Version != 1 || value.ResourceID != scope.ResourceID || !configstore.ValidInboundID(value.ResourceID) || value.NodeID.String() != scope.LogicalOwner || scope.LogicalOwner != scope.SignerNodeID || value.PrincipalClass != "node" || value.Inbound.ID != value.ResourceID || value.Inbound.Protocol != "vless" {
		return addressbook.ErrSchema
	}
	if validatePresenceInbounds([]PresenceInbound{value.Inbound}) != nil {
		return addressbook.ErrSchema
	}
	if value.Security != "tls" && value.Security != "trusted-private" {
		return addressbook.ErrSchema
	}
	if value.Security == "trusted-private" && configstore.ValidateIsolatedPlaintextEndpoint(value.Inbound.Locator) != nil {
		return addressbook.ErrSchema
	}
	for _, service := range value.Inbound.Services {
		if _, ok := inboundServiceAction(service); !ok {
			return addressbook.ErrSchema
		}
	}
	auth := value.Auth
	if auth.Version != 1 || auth.Model != AuthModelPairwise || auth.Suite != AuthSuiteVLESS || auth.Salt != nodekeys.PairwiseSalt || auth.Epoch == 0 || auth.Epoch >= 1<<53 || auth.TargetKeyEpoch == 0 || auth.TargetKeyEpoch >= 1<<53 || !validDigest(auth.TargetKeyDigest) || auth.ExchangeKeyID == "" {
		return addressbook.ErrSchema
	}
	if len(states) != 0 {
		keys, ok := states[0].KeySet(value.NodeID)
		if !ok {
			return addressbook.ErrAuthority
		}
		key, ok := keys.Key(nodekeys.PurposeKeyAgreement)
		if !ok || keys.Public().Epoch != auth.TargetKeyEpoch || keys.Digest() != auth.TargetKeyDigest || key.KeyID != auth.ExchangeKeyID {
			return addressbook.ErrAuthority
		}
	}
	return nil
}

func (m *Manager) PublishInbound(ctx context.Context, expected int64, bookID string, publication InboundPublication, lifetimeSeconds int64, now time.Time, dryRun bool) (DirectoryResult, error) {
	if lifetimeSeconds < 1 || lifetimeSeconds > MaxPresenceLifetimeSeconds || !configstore.ValidInboundID(publication.Inbound.ID) {
		return DirectoryResult{}, ErrInvalid
	}
	return m.changeDirectory(ctx, expected, bookID, "publish-inbound", now, dryRun, func(entry bookEntry, governance membership.State, state addressbook.State) ([][]byte, error) {
		keys, err := m.verifiedKeys(entry, now)
		if err != nil {
			return nil, err
		}
		accepted, ok := governance.KeySet(m.root.NodeID())
		if !ok || accepted.Digest() != keys.Digest() {
			return nil, ErrCarrierCredential
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, keys)
		if err != nil {
			return nil, err
		}
		recordKey, _ := keys.Key(nodekeys.PurposeRecordSigning)
		exchangeKey, _ := keys.Key(nodekeys.PurposeKeyAgreement)
		stream, err := addressbook.StreamID(state.BookID(), addressbook.InboundAdvertisement, m.root.NodeID().String(), publication.Inbound.ID)
		if err != nil {
			return nil, err
		}
		header := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: state.BookID(), Kind: addressbook.InboundAdvertisement, LogicalOwner: m.root.NodeID().String(), SignerNodeID: m.root.NodeID().String(), SignerKeyID: recordKey.KeyID, KeyEpoch: keys.Public().Epoch, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: min(recordKey.ExpiresAt, exchangeKey.ExpiresAt, uint64(now.Unix()+lifetimeSeconds))}
		if lifetimeSeconds > entry.Genesis.Genesis.Policy.MaxRecordLifetimeSeconds {
			return nil, ErrInvalid
		}
		epoch := uint64(1)
		if old, ok := state.Lookup(stream, now); ok {
			if old.Quarantined || old.Tombstone {
				return nil, addressbook.ErrQuarantined
			}
			var previous InboundAdvertisement
			if json.Unmarshal(old.Payload, &previous) != nil {
				return nil, ErrIntegrity
			}
			epoch = previous.Auth.Epoch
			if publication.RotateAuth || previous.Auth.TargetKeyEpoch != keys.Public().Epoch || previous.Auth.TargetKeyDigest != keys.Digest() {
				epoch++
			}
			if epoch >= 1<<53 {
				return nil, ErrLimit
			}
			header.PreviousDigest = old.Digest
			if old.Header.KeyEpoch == header.KeyEpoch {
				if old.Header.Sequence == ^uint64(0) {
					return nil, ErrLimit
				}
				header.Sequence = old.Header.Sequence + 1
			}
		}
		value := InboundAdvertisement{Version: 1, ResourceID: publication.Inbound.ID, NodeID: m.root.NodeID(), Enabled: publication.Enabled, PrincipalClass: "node", Security: publication.Security, Inbound: publication.Inbound, Auth: AuthDescriptor{Version: 1, Model: AuthModelPairwise, Suite: AuthSuiteVLESS, Epoch: epoch, Salt: nodekeys.PairwiseSalt, TargetKeyEpoch: keys.Public().Epoch, TargetKeyDigest: keys.Digest(), ExchangeKeyID: exchangeKey.KeyID}}
		scope := addressbook.SigningScope{BookID: state.BookID(), Kind: addressbook.InboundAdvertisement, LogicalOwner: m.root.NodeID().String(), SignerNodeID: m.root.NodeID().String(), ResourceID: value.ResourceID}
		if err := validateInboundAdvertisement(value, scope, governance); err != nil {
			return nil, err
		}
		payload, err := canonicalPublic(value)
		if err != nil {
			return nil, err
		}
		operational, err := material.Signer(nodekeys.PurposeRecordSigning, keys, now)
		if err != nil {
			return nil, err
		}
		signer, err := addressbook.NewOperationalSigner(operational)
		if err != nil {
			return nil, err
		}
		record, err := addressbook.Sign(header, payload, signer, directoryLimits(entry))
		if err != nil {
			return nil, err
		}
		return [][]byte{record.Bytes()}, nil
	})
}

func (m *Manager) RotateInboundAuth(ctx context.Context, expected int64, bookID, inboundID string, lifetimeSeconds int64, now time.Time, dryRun bool) (DirectoryResult, error) {
	if !validDigest(bookID) || !configstore.ValidInboundID(inboundID) || !validTime(now) {
		return DirectoryResult{}, ErrInvalid
	}
	var publication InboundPublication
	err := m.locked(ctx, func() error {
		inventory, err := m.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err := checkRevision(inventory, expected); err != nil {
			return err
		}
		entry, ok := inventory.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		state, err := directoryState(entry)
		if err != nil {
			return err
		}
		stream, _ := addressbook.StreamID(state.BookID(), addressbook.InboundAdvertisement, m.root.NodeID().String(), inboundID)
		record, ok := state.Lookup(stream, now)
		if !ok || record.Quarantined || record.Tombstone {
			return ErrCarrierCredential
		}
		var advertised InboundAdvertisement
		if DecodeGovernanceJSON(record.Payload, &advertised) != nil {
			return ErrIntegrity
		}
		publication = InboundPublication{Inbound: advertised.Inbound, Enabled: advertised.Enabled, Security: advertised.Security, RotateAuth: true}
		return nil
	})
	if err != nil {
		return DirectoryResult{}, err
	}
	return m.PublishInbound(ctx, expected, bookID, publication, lifetimeSeconds, now, dryRun)
}

type CarrierCredentialInfo struct {
	Binding          nodekeys.PairwiseBinding `json:"binding"`
	DescriptorDigest addressbook.Digest       `json:"descriptor_digest"`
	NotBefore        time.Time                `json:"not_before"`
	ValidUntil       time.Time                `json:"valid_until"`
	Assurance        string                   `json:"assurance"`
}

// CarrierCredential may cross only the internal protocol compiler boundary.
// It cannot be serialized into an ordinary read DTO, log, or shared config.
type CarrierCredential struct {
	leaf  nodekeys.Leaf
	info  CarrierCredentialInfo
	check func() error
}

func (CarrierCredential) String() string                 { return "[REDACTED carrier credential]" }
func (CarrierCredential) GoString() string               { return "[REDACTED carrier credential]" }
func (CarrierCredential) MarshalJSON() ([]byte, error)   { return nil, ErrSecretExport }
func (CarrierCredential) MarshalText() ([]byte, error)   { return nil, ErrSecretExport }
func (CarrierCredential) MarshalBinary() ([]byte, error) { return nil, ErrSecretExport }
func (*CarrierCredential) UnmarshalJSON([]byte) error    { return ErrSecretExport }
func (c *CarrierCredential) Info() CarrierCredentialInfo {
	if c == nil {
		return CarrierCredentialInfo{}
	}
	return c.info
}

func (c *CarrierCredential) WithVLESSUUID(consume func(string) error) error {
	if c == nil || consume == nil || time.Now().Before(c.info.NotBefore) || !time.Now().Before(c.info.ValidUntil) {
		return ErrCarrierCredential
	}
	if c.check == nil || c.check() != nil {
		return ErrCarrierCredential
	}
	raw := c.leaf.Bytes()
	defer clear(raw)
	if len(raw) != nodekeys.LeafSize {
		return ErrCarrierCredential
	}
	raw[6] = raw[6]&0x0f | 0x40
	raw[8] = raw[8]&0x3f | 0x80
	uuid := fmt.Sprintf("%s-%s-%s-%s-%s", hex.EncodeToString(raw[:4]), hex.EncodeToString(raw[4:6]), hex.EncodeToString(raw[6:8]), hex.EncodeToString(raw[8:10]), hex.EncodeToString(raw[10:16]))
	return consume(uuid)
}

func (m *Manager) MaterializeCarrier(ctx context.Context, bookID string, source, target identity.NodeID, inboundID, service string, now time.Time) (*CarrierCredential, error) {
	action, allowed := inboundServiceAction(service)
	if !allowed || !validDigest(bookID) || !validTime(now) || !configstore.ValidInboundID(inboundID) || source == target {
		return nil, ErrCarrierCredential
	}
	var result *CarrierCredential
	err := m.locked(ctx, func() error {
		inventory, err := m.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := inventory.Books[bookID]
		if !ok {
			return ErrUnknownBook
		}
		if m.root.NodeID() != source && m.root.NodeID() != target {
			return ErrCarrierCredential
		}
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		trust, err := VerifyGovernanceTrust(bookID, entry.Genesis, entry.Governance.TrustBinding, now)
		if err != nil {
			return err
		}
		upper := bookAuthorizationUntil(entry, trust.ValidUntil())
		permit, decision := membership.AuthorizeUntil(state, membership.Request{Subject: source, Action: action, Target: target, Resource: inboundID, PrincipalClass: "node"}, now, upper)
		if !permit.Valid() || decision.State != membership.Ready {
			return ErrCarrierCredential
		}
		until := decision.ValidUntil
		for _, node := range []identity.NodeID{source, target} {
			permit, d := membership.AuthorizeUntil(state, membership.Request{Subject: node, Action: membership.Membership}, now, upper)
			if !permit.Valid() || d.State != membership.Ready {
				return ErrCarrierCredential
			}
			if d.ValidUntil.Before(until) {
				until = d.ValidUntil
			}
		}
		sourceKeys, aok := state.KeySet(source)
		targetKeys, bok := state.KeySet(target)
		if !aok || !bok {
			return ErrCarrierCredential
		}
		directory, err := directoryState(entry)
		if err != nil {
			return err
		}
		stream, _ := addressbook.StreamID(state.BookID(), addressbook.InboundAdvertisement, target.String(), inboundID)
		record, ok := directory.Lookup(stream, now)
		if !ok || record.Stale || record.Quarantined || record.Tombstone {
			return ErrCarrierCredential
		}
		var advertisement InboundAdvertisement
		if DecodeGovernanceJSON(record.Payload, &advertisement) != nil || !advertisement.Enabled || !slices.Contains(advertisement.Inbound.Services, service) {
			return ErrCarrierCredential
		}
		scope := addressbook.SigningScope{BookID: state.BookID(), Kind: addressbook.InboundAdvertisement, LogicalOwner: target.String(), SignerNodeID: target.String(), ResourceID: inboundID}
		if validateInboundAdvertisement(advertisement, scope, state) != nil || record.Header.KeyEpoch != targetKeys.Public().Epoch {
			return ErrCarrierCredential
		}
		ownKeys := sourceKeys
		if m.root.NodeID() == target {
			ownKeys = targetKeys
		}
		material, err := nodekeys.ImportFromSecretStore(entry.Material, ownKeys)
		if err != nil {
			return err
		}
		skey, _ := sourceKeys.Key(nodekeys.PurposeKeyAgreement)
		tkey, _ := targetKeys.Key(nodekeys.PurposeKeyAgreement)
		binding := nodekeys.PairwiseBinding{BookID: bookID, Protocol: "vless", SourceNodeID: source, TargetNodeID: target, SourceKeyID: skey.KeyID, SourceEpoch: sourceKeys.Public().Epoch, TargetKeyID: tkey.KeyID, TargetEpoch: targetKeys.Public().Epoch, TargetAuthEpoch: advertisement.Auth.Epoch, TargetInboundID: inboundID}
		leaf, err := nodekeys.DerivePairwise(material, sourceKeys, targetKeys, binding, now)
		if err != nil {
			return ErrCarrierCredential
		}
		for _, expiry := range []uint64{record.Header.ValidUntil, skey.ExpiresAt, tkey.ExpiresAt} {
			candidate := time.Unix(int64(expiry), 0)
			if candidate.Before(until) {
				until = candidate
			}
		}
		result = &CarrierCredential{leaf: leaf, info: CarrierCredentialInfo{Binding: binding, DescriptorDigest: record.Digest, NotBefore: now, ValidUntil: until, Assurance: "xray_bearer"}}
		return ctx.Err()
	})
	if err != nil {
		return nil, err
	}
	info := result.info
	result.check = func() error {
		fresh, err := m.MaterializeCarrier(ctx, bookID, source, target, inboundID, service, time.Now().UTC())
		if err != nil || fresh.info.Binding != info.Binding || fresh.info.DescriptorDigest != info.DescriptorDigest {
			return ErrCarrierCredential
		}
		return nil
	}
	return result, nil
}

func inboundAuthEpochTransition(state addressbook.State, header addressbook.Header, payload json.RawMessage, now time.Time) error {
	if header.Kind != addressbook.InboundAdvertisement || directoryTombstone(payload) {
		return nil
	}
	var incoming InboundAdvertisement
	if json.Unmarshal(payload, &incoming) != nil {
		return ErrInvalid
	}
	old, exists := state.Lookup(header.StreamID, now)
	if !exists {
		if incoming.Auth.Epoch > OwnerSnapshotMaxAdvance {
			return addressbook.ErrSequenceJump
		}
		return nil
	}
	if header.KeyEpoch < old.Header.KeyEpoch || header.KeyEpoch == old.Header.KeyEpoch && header.Sequence <= old.Header.Sequence {
		return nil
	}
	if old.Tombstone {
		return nil
	}
	var previous InboundAdvertisement
	if json.Unmarshal(old.Payload, &previous) != nil {
		return ErrIntegrity
	}
	if incoming.Auth.Epoch < previous.Auth.Epoch || incoming.Auth.Epoch-previous.Auth.Epoch > OwnerSnapshotMaxAdvance {
		return addressbook.ErrSequenceJump
	}
	return nil
}
