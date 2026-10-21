package membership

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

var actions = []Action{Admit, Sync, Relay, Forward, Admin, UserEgress, CredentialDelivery, BootstrapAction}
var commonSettings = []string{"log_level", "max_cache_entries", "max_fetch_fan_out", "max_nested_depth", "max_response_bytes", "max_response_nodes"}

func validAction(a Action) bool { return slices.Contains(actions, a) }
func immediateAction(a Action) bool {
	return a == Admit || a == Sync || a == Admin || a == CredentialDelivery || a == BootstrapAction
}
func validDigest(d addressbook.Digest) bool {
	s := string(d)
	if len(s) != 64 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func validNode(n identity.NodeID) bool { _, err := identity.ParseNodeID(string(n)); return err == nil }
func token(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:/-", c) {
			continue
		}
		return false
	}
	return true
}
func validStamp(now time.Time) bool {
	return !now.IsZero() && now.Unix() > 0 && uint64(now.Unix()) < maxUnix
}
func seconds(d time.Duration) uint64 { return uint64(d / time.Second) }
func boundedDuration(d time.Duration) bool {
	return d >= time.Second && d <= 365*24*time.Hour && d%time.Second == 0
}
func validAuthority(a Authority) bool {
	return a.Identity.Validate() == nil && token(a.KeyID) && a.Generation > 0 && a.Generation <= maxInteger && a.NotBefore > 0 && a.ExpiresAt > a.NotBefore && a.ExpiresAt <= maxUnix
}
func sameAuthorityKey(a, b Authority) bool {
	return a.Identity == b.Identity && a.KeyID == b.KeyID && a.Generation == b.Generation
}

// Governance belongs to the designated key and generation, not to every
// operational key held by the same NodeID. Signature verification separately
// binds these header fields to the exact trusted public key.
func governanceSigned(h addressbook.Header, a Authority) bool {
	return h.SignerNodeID == string(a.Identity.NodeID) && h.SignerKeyID == a.KeyID && h.KeyEpoch == a.Generation
}
func emptyRef(ref GrantRef) bool { return ref == GrantRef{} }
func validRef(ref GrantRef) bool { return validNode(ref.Issuer) && token(ref.ID) }
func orderedStrings[T ~string](values []T) bool {
	if values == nil {
		return false
	}
	for i, v := range values {
		if v == "" || i > 0 && values[i-1] >= v {
			return false
		}
	}
	return true
}
func subset[T comparable](small, big []T) bool {
	for _, v := range small {
		if !slices.Contains(big, v) {
			return false
		}
	}
	return true
}
func validScope(s Scope, action Action) bool {
	if !orderedStrings(s.AdmitSubjects) || !orderedStrings(s.Groups) || !orderedStrings(s.Targets) || !orderedStrings(s.Resources) || !orderedStrings(s.Operations) {
		return false
	}
	for _, n := range append(append([]identity.NodeID(nil), s.AdmitSubjects...), s.Targets...) {
		if !validNode(n) {
			return false
		}
	}
	for _, v := range append(append([]string(nil), s.Groups...), s.Resources...) {
		if !token(v) {
			return false
		}
	}
	if action == Admit {
		return len(s.Operations) == 0 && len(s.Groups) > 0 && len(s.Targets) == 0 && len(s.Resources) == 0 && (s.AnyAdmitSubject && len(s.AdmitSubjects) == 0 || !s.AnyAdmitSubject && len(s.AdmitSubjects) > 0)
	}
	if action == Admin {
		if len(s.Operations) == 0 {
			return false
		}
		for _, op := range s.Operations {
			if op != NodeInboundOperation && op != NodeOutboundOperation && op != CommonSettingOperation {
				return false
			}
		}
	} else if len(s.Operations) != 0 {
		return false
	}
	return !s.AnyAdmitSubject && len(s.AdmitSubjects) == 0 && len(s.Targets) > 0 && len(s.Resources) > 0
}
func scopeSubset(child, parent Scope) bool {
	return (!child.AnyAdmitSubject || parent.AnyAdmitSubject) && (parent.AnyAdmitSubject || subset(child.AdmitSubjects, parent.AdmitSubjects)) && subset(child.Groups, parent.Groups) && subset(child.Targets, parent.Targets) && subset(child.Resources, parent.Resources) && subset(child.Operations, parent.Operations)
}
func cloneScope(s Scope) Scope {
	s.AdmitSubjects = append([]identity.NodeID{}, s.AdmitSubjects...)
	s.Groups = append([]string{}, s.Groups...)
	s.Targets = append([]identity.NodeID{}, s.Targets...)
	s.Resources = append([]string{}, s.Resources...)
	s.Operations = append([]Operation{}, s.Operations...)
	return s
}
func (p Parameters) valid() bool {
	r := p.Records
	if !boundedDuration(p.MaxCheckpointAge) || !boundedDuration(p.MaxCheckpointLifetime) || !boundedDuration(p.MaxGrantLifetime) || !boundedDuration(p.MaxSessionLifetime) || p.MaxCheckpointAge > p.MaxCheckpointLifetime || p.MaxControlHeads < 1 || p.MaxControlHeads > 256 || p.MaxRevocations < 1 || p.MaxRevocations > 1024 || p.MaxDependencies < p.MaxControlHeads || p.MaxDependencies > 4096 {
		return false
	}
	if r.MaxEnvelopeBytes < 1 || r.MaxEnvelopeBytes > 128<<10 || r.MaxPayloadBytes < 1 || r.MaxPayloadBytes > 64<<10 || r.MaxPayloadBytes > r.MaxEnvelopeBytes || r.MaxSnapshotBytes < 1 || r.MaxSnapshotBytes > 32<<20 || r.MaxStreams < 1 || r.MaxStreams > 4096 || r.MaxStreamsPerOwner < 1 || r.MaxStreamsPerOwner > r.MaxStreams || r.MaxStreamsPerSigner < 1 || r.MaxStreamsPerSigner > r.MaxStreams || r.MaxSequenceAdvance == 0 || r.MaxSequenceAdvance > maxInteger || !boundedDuration(r.MaxRecordLifetime) || r.MaxFutureSkew < 0 || r.MaxFutureSkew > 5*time.Minute {
		return false
	}
	for _, rules := range []map[Action]SLA{p.RevocationSLA, p.ExpirySLA} {
		if len(rules) != len(actions) {
			return false
		}
		for _, action := range actions {
			rule, ok := rules[action]
			if !ok || rule.Immediate && rule.Drain != 0 || !rule.Immediate && (!boundedDuration(rule.Drain) || rule.Drain > p.MaxSessionLifetime) || immediateAction(action) && !rule.Immediate {
				return false
			}
		}
	}
	return true
}
func cloneParameters(p Parameters) Parameters {
	r := make(map[Action]SLA, len(p.RevocationSLA))
	e := make(map[Action]SLA, len(p.ExpirySLA))
	for k, v := range p.RevocationSLA {
		r[k] = v
	}
	for k, v := range p.ExpirySLA {
		e[k] = v
	}
	p.RevocationSLA = r
	p.ExpirySLA = e
	return p
}
func canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, reject(Invalid)
	}
	raw, err = addressbook.CanonicalPayload(raw)
	if err != nil {
		return nil, reject(Invalid)
	}
	return raw, nil
}
func commitment(domain string, value any) (addressbook.Digest, error) {
	raw, err := canonical(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
	return addressbook.Digest(hex.EncodeToString(sum[:])), nil
}
func PolicyCommitment(policy Policy) (addressbook.Digest, error) {
	return commitment("xtier/membership/initial-policy/v1", policy)
}
func ControlRoot(heads []Head) (addressbook.Digest, error) {
	return commitment("xtier/membership/control-map/v1", struct {
		Heads []Head `json:"heads"`
	}{heads})
}

func decodePayload(kind addressbook.Kind, raw []byte) (Payload, error) {
	var value Payload
	switch kind {
	case addressbook.BookPolicy:
		value = &Policy{}
	case addressbook.CapabilityGrant:
		value = &CapabilityGrant{}
	case addressbook.MembershipGrant:
		value = &MembershipGrant{}
	case addressbook.Revocation:
		value = &Revocation{}
	case addressbook.NodeKeySet:
		value, err := NewKeySetPayload(raw)
		return &value, err
	case addressbook.BookCheckpoint:
		value = &Checkpoint{}
	default:
		return nil, reject(Unsupported)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil {
		return nil, reject(Invalid)
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, reject(Invalid)
	}
	round, err := canonical(value)
	if err != nil || !bytes.Equal(round, raw) {
		return nil, reject(Invalid)
	}
	return value, nil
}

func Sign(header addressbook.Header, payload Payload, signer addressbook.RecordSigner, parameters Parameters) (addressbook.SignedRecord, error) {
	if !parameters.valid() || payload == nil {
		return addressbook.SignedRecord{}, reject(Invalid)
	}
	raw, err := canonical(payload)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	if payload.recordKind() != header.Kind {
		return addressbook.SignedRecord{}, reject(Invalid)
	}
	parsed, err := decodePayload(header.Kind, raw)
	if err != nil {
		return addressbook.SignedRecord{}, err
	}
	if err := validateStatic(header, parsed, parameters); err != nil {
		return addressbook.SignedRecord{}, err
	}
	return addressbook.Sign(header, raw, signer, parameters.Records)
}

func validateStatic(h addressbook.Header, payload Payload, params Parameters) error {
	book := h.BookID
	validGrant := func(version uint32, b addressbook.BookID, id, resource string, issuer identity.NodeID, epoch, start, end uint64) bool {
		return version == Version && b == book && token(id) && id == resource && issuer == identity.NodeID(h.SignerNodeID) && h.LogicalOwner == string(issuer) && epoch > 0 && epoch <= maxInteger && start >= h.IssuedAt && end == h.ValidUntil && end > start && end-start <= seconds(params.MaxGrantLifetime)
	}
	switch p := payload.(type) {
	case *Policy:
		if p.Version != Version || p.BookID != book || p.Epoch == 0 || p.Epoch > maxInteger || p.Epoch == 1 && p.Previous != "" || p.Epoch > 1 && !validDigest(p.Previous) || !validAuthority(p.Admin) {
			return reject(Invalid)
		}
		if p.Rules.Governance != Governance || p.Rules.GrantCompatibility != InvalidatePrevious || p.Rules.ControlVisibility != FullBook {
			return reject(Unsupported)
		}
		if !orderedStrings(p.Rules.CommonSettings) || !subset(p.Rules.CommonSettings, commonSettings) {
			return reject(ScopeDenied)
		}
	case *CapabilityGrant:
		if !validGrant(p.Version, p.BookID, p.ID, p.ResourceID, p.Issuer, p.PolicyEpoch, p.NotBefore, p.ExpiresAt) || !validNode(p.Subject) || !emptyRef(p.Parent) || !validAction(p.Action) || !validScope(p.Scope, p.Action) {
			return reject(Invalid)
		}
		if p.MaxDelegationDepth != 0 {
			return reject(ScopeDenied)
		}
	case *MembershipGrant:
		if !validGrant(p.Version, p.BookID, p.ID, p.ResourceID, p.Issuer, p.PolicyEpoch, p.NotBefore, p.ExpiresAt) || p.Subject.Validate() != nil || p.Action != Admit || !validScope(p.Scope, Admit) || p.Scope.AnyAdmitSubject || len(p.Scope.AdmitSubjects) != 1 || p.Scope.AdmitSubjects[0] != p.Subject.NodeID || !emptyRef(p.Parent) && !validRef(p.Parent) {
			return reject(Invalid)
		}
	case *Revocation:
		if (p.ResourceID != GovernanceRevocations && p.ResourceID != SponsorRevocations) || p.Version != Version || p.BookID != book || p.Issuer != identity.NodeID(h.SignerNodeID) || h.LogicalOwner != string(p.Issuer) || p.PolicyEpoch == 0 || p.PolicyEpoch > maxInteger || p.Targets == nil || len(p.Targets) > params.MaxRevocations {
			return reject(Invalid)
		}
		last := ""
		for _, target := range p.Targets {
			key := revocationID(target)
			if key == "" || key <= last {
				return reject(Invalid)
			}
			last = key
		}
	case *KeySet:
		if len(p.raw) == 0 || p.claims.BookID != string(book) || p.claims.NodeID != identity.NodeID(h.LogicalOwner) || p.claims.NodeID != identity.NodeID(h.SignerNodeID) || p.claims.Epoch != h.KeyEpoch {
			return reject(InvalidTransition)
		}
	case *Checkpoint:
		if p.Version != Version || p.BookID != book || p.Sequence == 0 || p.Sequence > maxInteger || p.Sequence == 1 && p.Previous != "" || p.Sequence > 1 && !validDigest(p.Previous) || p.PolicyEpoch == 0 || !validDigest(p.PolicyDigest) || !validDigest(p.ControlRoot) || p.Heads == nil || len(p.Heads) > params.MaxControlHeads || p.RevocationFrontier == nil || h.ValidUntil-h.IssuedAt > seconds(params.MaxCheckpointLifetime) {
			return reject(Invalid)
		}
		var previous addressbook.Digest
		for _, head := range p.Heads {
			if !validHead(book, head) || head.Kind == addressbook.BookCheckpoint || head.StreamID <= previous {
				return reject(Invalid)
			}
			previous = head.StreamID
		}
		root, err := ControlRoot(p.Heads)
		if err != nil || root != p.ControlRoot {
			return reject(InsufficientProof)
		}
		var prior string
		for _, frontier := range p.RevocationFrontier {
			key := string(frontier.Issuer) + "/" + frontier.Head.ResourceID
			if !validNode(frontier.Issuer) || key <= prior || frontier.Head.Kind != addressbook.Revocation || frontier.Head.Owner != string(frontier.Issuer) || !slices.Contains(p.Heads, frontier.Head) {
				return reject(Invalid)
			}
			prior = key
		}
		for _, head := range p.Heads {
			if head.Kind == addressbook.Revocation {
				found := false
				for _, frontier := range p.RevocationFrontier {
					found = found || frontier.Head == head
				}
				if !found {
					return reject(InsufficientProof)
				}
			}
		}
	default:
		return reject(Unsupported)
	}
	return nil
}
func validHead(book addressbook.BookID, head Head) bool {
	if !validDigest(head.StreamID) || !validDigest(head.Digest) || head.KeyEpoch == 0 || head.KeyEpoch > maxInteger || head.Sequence == 0 || head.Sequence > maxInteger {
		return false
	}
	switch head.Kind {
	case addressbook.BookPolicy, addressbook.BookCheckpoint, addressbook.CapabilityGrant, addressbook.MembershipGrant, addressbook.Revocation, addressbook.NodeKeySet:
	default:
		return false
	}
	expected, err := addressbook.StreamID(book, head.Kind, head.Owner, head.ResourceID)
	return err == nil && expected == head.StreamID
}
func revocationID(target RevocationTarget) string {
	switch target.Kind {
	case RevokeGrant:
		if !validRef(target.Grant) || target.Node != "" || target.KeyID != "" {
			return ""
		}
		return "grant/" + string(target.Grant.Issuer) + "/" + target.Grant.ID
	case RevokeNode:
		if !emptyRef(target.Grant) || !validNode(target.Node) || target.KeyID != "" {
			return ""
		}
		return "node/" + string(target.Node)
	case RevokeKey:
		if !emptyRef(target.Grant) || !validNode(target.Node) || !token(target.KeyID) {
			return ""
		}
		return "key/" + string(target.Node) + "/" + target.KeyID
	default:
		return ""
	}
}
