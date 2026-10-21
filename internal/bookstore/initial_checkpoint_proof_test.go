package bookstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func initialProofFixture(t *testing.T) (*Manager, *statestore.Store, MutationResult, GovernanceResult, time.Time) {
	t.Helper()
	m, store := bookTestManager(t)
	created := createTestBook(t, m)
	now := bookTestNow.Add(time.Second)
	governance, err := m.InitGovernance(context.Background(), created.AfterRevision, created.BookID, governanceTestOptions(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	return m, store, created, governance, now
}

func exportedInitialProof(t *testing.T, m *Manager, id string, now time.Time) InitialCheckpointProof {
	t.Helper()
	proof, err := m.ExportInitialCheckpointProof(context.Background(), id, now)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func verifyInitialTestProof(t *testing.T, proof InitialCheckpointProof, now time.Time) VerifiedInitialCheckpoint {
	t.Helper()
	wire, err := proof.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifyInitialCheckpointProof(context.Background(), proof.BookID, wire, now)
	if err != nil {
		t.Fatal(err)
	}
	return verified
}

func TestInitialCheckpointProofRotatedKeysAndHighCheckpointAreReadOnly(t *testing.T) {
	m, store, created, result, now := initialProofFixture(t)
	for epoch := uint64(2); epoch <= 3; epoch++ {
		now = now.Add(time.Second)
		rotated, err := m.RotateKeys(context.Background(), result.AfterRevision, created.BookID, 3600, now, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ExportInitialCheckpointProof(context.Background(), created.BookID, now); !errors.Is(err, ErrInitialCheckpointIncomplete) {
			t.Fatal("uncheckpointed key change was exported as a complete proof", err)
		}
		result, err = m.PublishGovernance(context.Background(), rotated.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
		if err != nil {
			t.Fatal(err)
		}
	}
	before, err := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if err != nil {
		t.Fatal(err)
	}
	proof := exportedInitialProof(t, m, created.BookID, now)
	verified := verifyInitialTestProof(t, proof, now)
	if verified.BookID() != addressbook.BookID(created.BookID) || verified.CheckpointHead().Sequence != 3 {
		t.Fatal("verified current checkpoint identity was lost")
	}
	decision := verified.Evaluate(membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, now)
	if decision.State != membership.Ready || decision.SubjectKeyEpoch != 3 {
		t.Fatal("accepted rotated keyset or current checkpoint was lost", decision)
	}
	keys, found := verified.KeySet(m.root.NodeID())
	if !found || keys.Public().Epoch != 3 || keys.Digest() != proof.KeyHeads[0].Digest {
		t.Fatal("public key metadata changed across proof verification")
	}
	after, _ := store.Read(statestore.BookInventory, MaxInventoryBytes)
	if !bytes.Equal(before, after) {
		t.Fatal("proof export or verification changed protected inventory")
	}
	// CLI transports the bounded proof as exact wire; public pretty printing
	// does not touch the contained signatures or the proof's own fixed codec.
	wire, _ := proof.Bytes()
	pretty, _ := json.MarshalIndent(map[string]string{"proof_wire_base64url": base64.RawURLEncoding.EncodeToString(wire)}, "", "  ")
	var envelope map[string]string
	_ = json.Unmarshal(pretty, &envelope)
	decoded, _ := base64.RawURLEncoding.DecodeString(envelope["proof_wire_base64url"])
	if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, decoded, now); err != nil {
		t.Fatal("pretty CLI export changed exact proof", err)
	}
	proof.KeyHeads[0].Digest = strings.Repeat("f", 64)
	view := verified.ControlHeads()
	view[0].Digest = "changed"
	if verified.Evaluate(membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, now).State != membership.Ready {
		t.Fatal("caller mutated opaque accepted proof")
	}
	if d := verified.Evaluate(membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}, now.Add(301*time.Second)); d.State == membership.Ready {
		t.Fatal("retained proof refreshed checkpoint expiry")
	}
	if _, err := json.Marshal(verified); err == nil {
		t.Fatal("opaque proof marshaled as authority")
	}
	var fabricated VerifiedInitialCheckpoint
	if err := json.Unmarshal(wire, &fabricated); err == nil || fabricated.BookID() != "" {
		t.Fatal("JSON fabricated a verified proof")
	}
}

func TestInitialCheckpointProofRejectsMalformedMissingAndUnsignedMetadata(t *testing.T) {
	m, _, created, _, now := initialProofFixture(t)
	good := exportedInitialProof(t, m, created.BookID, now)
	for _, variant := range []string{"wrong-book", "wrong-genesis-root", "missing-leaf", "duplicate-leaf", "missing-key-meta", "duplicate-key-meta", "key-node", "key-root", "key-epoch", "key-digest", "record-digest", "record-kind", "record-signature", "trust-signature", "policy-signature", "checkpoint-signature", "too-many-records"} {
		t.Run(variant, func(t *testing.T) {
			p := cloneGovernanceTrustValue(good)
			switch variant {
			case "wrong-book":
				p.BookID = strings.Repeat("a", 64)
			case "wrong-genesis-root":
				p.Genesis.Genesis.AdminRoot.PublicKey = strings.Repeat("a", 52)
			case "missing-leaf":
				p.Records = p.Records[:0]
			case "duplicate-leaf":
				p.Records = append(p.Records, p.Records[0])
			case "missing-key-meta":
				p.KeyHeads = p.KeyHeads[:0]
			case "duplicate-key-meta":
				p.KeyHeads = append(p.KeyHeads, p.KeyHeads[0])
			case "key-node":
				p.KeyHeads[0].NodeID = "wrong"
			case "key-root":
				p.KeyHeads[0].Root = initialProofOtherRoot(t).Public()
			case "key-epoch":
				p.KeyHeads[0].Epoch++
			case "key-digest":
				p.KeyHeads[0].Digest = strings.Repeat("f", 64)
			case "record-digest":
				p.Records[0].Digest = addressbook.Digest(strings.Repeat("f", 64))
			case "record-kind":
				p.Records[0].Kind = addressbook.Revocation
			case "record-signature":
				p.Records[0].WireBase64URL = initialProofBreakSignature(t, p.Records[0].WireBase64URL, "signature")
			case "trust-signature":
				p.GenesisBindingWireBase64URL = initialProofBreakSignature(t, p.GenesisBindingWireBase64URL, "root_signature")
			case "policy-signature":
				p.PolicyWireBase64URL = initialProofBreakSignature(t, p.PolicyWireBase64URL, "signature")
			case "checkpoint-signature":
				p.CheckpointWireBase64URL = initialProofBreakSignature(t, p.CheckpointWireBase64URL, "signature")
			case "too-many-records":
				for len(p.Records) <= MaxStreamsPerBook {
					p.Records = append(p.Records, p.Records[0])
				}
			}
			wire, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, wire, now); !errors.Is(err, ErrInitialCheckpointProof) {
				t.Fatal("invalid proof accepted", err)
			}
		})
	}
	wire, _ := good.Bytes()
	for _, bad := range [][]byte{append(append([]byte(nil), wire...), '\n'), []byte(`{"version":1,"version":1}`), append([]byte(`{"unknown":1,`), wire[1:]...), bytes.Repeat([]byte("x"), MaxInitialCheckpointProofBytes+1)} {
		if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, bad, now); err == nil {
			t.Fatal("noncanonical/unknown/oversize proof accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := VerifyInitialCheckpointProof(ctx, created.BookID, wire, now); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled verification continued", err)
	}
}

func initialProofOtherRoot(t *testing.T) *identity.Identity {
	t.Helper()
	seed, err := identity.NewNodeSeed(bytes.Repeat([]byte{69}, 32))
	if err != nil {
		t.Fatal(err)
	}
	root, err := identity.FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func initialProofBreakSignature(t *testing.T, encoded, key string) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		t.Fatal("fixture decode")
	}
	var signature string
	_ = json.Unmarshal(object[key], &signature)
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || len(sig) == 0 {
		t.Fatal("fixture signature")
	}
	sig[0] ^= 1
	object[key], _ = json.Marshal(base64.RawURLEncoding.EncodeToString(sig))
	changed, err := canonicalPublic(object)
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(changed)
}

func initialProofResignCheckpoint(t *testing.T, m *Manager, proof *InitialCheckpointProof, change func(*addressbook.Header, *membership.Checkpoint)) {
	t.Helper()
	raw, _ := base64.RawURLEncoding.DecodeString(proof.CheckpointWireBase64URL)
	var envelope struct {
		addressbook.Header
		Payload membership.Checkpoint `json:"canonical_payload"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		t.Fatal("checkpoint fixture")
	}
	change(&envelope.Header, &envelope.Payload)
	payload, err := canonicalPublic(envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := addressbook.NewIdentitySigner(m.root)
	record, err := addressbook.Sign(envelope.Header, payload, signer, limitsFor(proof.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	proof.CheckpointWireBase64URL = base64.RawURLEncoding.EncodeToString(record.Bytes())
}

func TestInitialCheckpointProofAuthenticatesHighCheckpointBeforeAcceptingItsHeads(t *testing.T) {
	m, _, created, _, now := initialProofFixture(t)
	good := exportedInitialProof(t, m, created.BookID, now)
	high := cloneGovernanceTrustValue(good)
	initialProofResignCheckpoint(t, m, &high, func(h *addressbook.Header, cp *membership.Checkpoint) {
		h.Sequence = 777
		cp.Sequence = 777
		h.PreviousDigest = addressbook.Digest(strings.Repeat("a", 64))
		cp.Previous = h.PreviousDigest
	})
	verified := verifyInitialTestProof(t, high, now)
	if verified.CheckpointHead().Sequence != 777 {
		t.Fatal("independently signed high checkpoint not accepted for first contact")
	}
	// The same high sequence remains an invalid incremental local transition.
	raw, _ := base64.RawURLEncoding.DecodeString(high.CheckpointWireBase64URL)
	if _, err := m.ApplyGovernance(context.Background(), 2, created.BookID, raw, now, false); err == nil {
		t.Fatal("first-contact proof relaxed existing local state transitions")
	}
	for _, variant := range []string{"false-root", "false-leaf", "duplicate-head", "future-checkpoint", "old-checkpoint", "wrong-policy", "wrong-sequence"} {
		t.Run(variant, func(t *testing.T) {
			p := cloneGovernanceTrustValue(good)
			initialProofResignCheckpoint(t, m, &p, func(h *addressbook.Header, cp *membership.Checkpoint) {
				switch variant {
				case "false-root":
					cp.ControlRoot = addressbook.Digest(strings.Repeat("d", 64))
				case "false-leaf":
					for i, head := range cp.Heads {
						if head.Kind == addressbook.NodeKeySet {
							cp.Heads[i].Digest = addressbook.Digest(strings.Repeat("d", 64))
						}
					}
					cp.ControlRoot, _ = membership.ControlRoot(cp.Heads)
				case "duplicate-head":
					cp.Heads = append(cp.Heads, cp.Heads[0])
					cp.ControlRoot, _ = membership.ControlRoot(cp.Heads)
				case "future-checkpoint":
					h.IssuedAt++
					h.ValidUntil++
				case "old-checkpoint":
					h.IssuedAt--
					h.ValidUntil = uint64(now.Unix())
				case "wrong-policy":
					cp.PolicyDigest = addressbook.Digest(strings.Repeat("e", 64))
				case "wrong-sequence":
					cp.Sequence = 3
					cp.Previous = addressbook.Digest(strings.Repeat("e", 64))
				}
			})
			wire, _ := p.Bytes()
			if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, wire, now); err == nil {
				t.Fatal("invalid root-signed checkpoint became accepted authority")
			}
		})
	}
}

func TestInitialCheckpointProofRejectsUncommittedSameEpochKeyMaterial(t *testing.T) {
	m, _, created, _, now := initialProofFixture(t)
	proof := exportedInitialProof(t, m, created.BookID, now)
	_, replacement, err := nodekeys.Generate(m.root, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: bookTestNow, NotAfter: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := base64.RawURLEncoding.DecodeString(proof.Records[0].WireBase64URL)
	var header addressbook.Header
	_ = json.Unmarshal(wire, &header)
	signer, _ := addressbook.NewIdentitySigner(m.root)
	record, err := addressbook.Sign(header, replacement.Bytes(), signer, limitsFor(proof.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	proof.Records[0].WireBase64URL = base64.RawURLEncoding.EncodeToString(record.Bytes())
	proof.KeyHeads[0].Digest = replacement.Digest()
	raw, _ := proof.Bytes()
	if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, raw, now); err == nil {
		t.Fatal("unsigned key metadata replaced checkpoint-committed operational keys")
	}
}

func TestInitialCheckpointProofCompleteForeignMemberAndRevocationClosure(t *testing.T) {
	m, _, created, result, now := initialProofFixture(t)
	foreign := initialProofOtherRoot(t)
	grant := membership.MembershipGrant{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ResourceID: "foreign", ID: "foreign", Issuer: m.root.NodeID(), Subject: foreign.Public(), Action: membership.Admit, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{foreign.NodeID()}, Groups: []string{"test"}, Targets: []identity.NodeID{}, Resources: []string{}, Operations: []membership.Operation{}}, PolicyEpoch: 1}
	draft, _ := json.Marshal(grant)
	result, err := m.PublishGovernance(context.Background(), result.AfterRevision, created.BookID, addressbook.MembershipGrant, draft, 200, now, false)
	if err != nil {
		t.Fatal(err)
	}
	_, signed, err := nodekeys.Generate(foreign, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: now, NotAfter: now.Add(10 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	stream, _ := addressbook.StreamID(addressbook.BookID(created.BookID), addressbook.NodeKeySet, foreign.NodeID().String(), "")
	signer, _ := addressbook.NewIdentitySigner(foreign)
	record, err := addressbook.Sign(addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: addressbook.BookID(created.BookID), Kind: addressbook.NodeKeySet, LogicalOwner: foreign.NodeID().String(), SignerNodeID: foreign.NodeID().String(), SignerKeyID: rootRecordKeyID, KeyEpoch: 1, StreamID: stream, Sequence: 1, IssuedAt: uint64(now.Unix()), ValidUntil: uint64(now.Add(200 * time.Second).Unix())}, signed.Bytes(), signer, limitsFor(created.Book.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.ApplyGovernance(context.Background(), result.AfterRevision, created.BookID, record.Bytes(), now, false)
	if err != nil {
		t.Fatal(err)
	}
	result, err = m.PublishGovernance(context.Background(), result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	proof := exportedInitialProof(t, m, created.BookID, now)
	verified := verifyInitialTestProof(t, proof, now)
	request := membership.Request{Subject: foreign.NodeID(), Action: membership.Membership}
	if verified.Evaluate(request, now).State != membership.Ready {
		t.Fatal("complete admitted foreign member did not verify")
	}
	if len(proof.KeyHeads) != 2 {
		t.Fatal("not all committed public keysets were exported")
	}
	late := now.Add(11 * time.Second)
	lateProof := exportedInitialProof(t, m, created.BookID, late)
	if d := verifyInitialTestProof(t, lateProof, late).Evaluate(request, late); d.State == membership.Ready || d.Reason != membership.Expired {
		t.Fatal("historical key verification refreshed expired member keys", d)
	}
	revoke := membership.Revocation{Version: membership.Version, BookID: addressbook.BookID(created.BookID), ResourceID: membership.GovernanceRevocations, Issuer: m.root.NodeID(), PolicyEpoch: 1, Targets: []membership.RevocationTarget{{Kind: membership.RevokeNode, Node: foreign.NodeID()}}}
	draft, _ = json.Marshal(revoke)
	result, err = m.PublishGovernance(context.Background(), result.AfterRevision, created.BookID, addressbook.Revocation, draft, 200, now, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.ExportInitialCheckpointProof(context.Background(), created.BookID, now); !errors.Is(err, ErrInitialCheckpointIncomplete) {
		t.Fatal("uncheckpointed revocation silently omitted", err)
	}
	_, err = m.PublishGovernance(context.Background(), result.AfterRevision, created.BookID, addressbook.BookCheckpoint, nil, 300, now, false)
	if err != nil {
		t.Fatal(err)
	}
	revoked := exportedInitialProof(t, m, created.BookID, now)
	if d := verifyInitialTestProof(t, revoked, now).Evaluate(request, now); d.State != membership.Denied || d.Reason != membership.Revoked {
		t.Fatal("complete proof forgot signed revocation", d)
	}
	for i, record := range revoked.Records {
		if record.Kind == addressbook.Revocation {
			revoked.Records = append(revoked.Records[:i:i], revoked.Records[i+1:]...)
			break
		}
	}
	raw, _ := revoked.Bytes()
	if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, raw, now); err == nil {
		t.Fatal("withheld revocation leaf produced a verified proof")
	}
}

func TestInitialCheckpointProofDeclinesExpiredAndLaterPolicyExports(t *testing.T) {
	m, _, created, result, now := initialProofFixture(t)
	if _, err := m.ExportInitialCheckpointProof(context.Background(), created.BookID, now.Add(301*time.Second)); err == nil {
		t.Fatal("expired checkpoint exported as fresh")
	}
	proof := exportedInitialProof(t, m, created.BookID, now)
	policyWire, _ := base64.RawURLEncoding.DecodeString(proof.PolicyWireBase64URL)
	var envelope struct {
		Payload membership.Policy `json:"canonical_payload"`
	}
	_ = json.Unmarshal(policyWire, &envelope)
	policy := envelope.Payload
	policy.Epoch = 2
	stateProof := verifyInitialTestProof(t, proof, now)
	head, _ := stateProof.state.Head(addressbook.BookPolicy, created.BookID, "")
	policy.Previous = head.Digest
	policy.Admin.Identity = initialProofOtherRoot(t).Public()
	policy.Admin.KeyID = "successor-root"
	policy.Admin.Generation = 2
	draft, _ := json.Marshal(policy)
	if _, err := m.PublishGovernance(context.Background(), result.AfterRevision, created.BookID, addressbook.BookPolicy, draft, 300, now, false); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ExportInitialCheckpointProof(context.Background(), created.BookID, now); !errors.Is(err, ErrInitialCheckpointUnsupported) {
		t.Fatal("later administrator presented as original-authority proof", err)
	}
}

func TestInitialCheckpointProofExportCannotHidePersistedKeyFork(t *testing.T) {
	m, store, created, result, now := initialProofFixture(t)
	proof := exportedInitialProof(t, m, created.BookID, now)
	wire, _ := base64.RawURLEncoding.DecodeString(proof.Records[0].WireBase64URL)
	var header addressbook.Header
	if json.Unmarshal(wire, &header) != nil {
		t.Fatal("key envelope fixture")
	}
	_, alternate, err := nodekeys.Generate(m.root, nodekeys.GenerationOptions{BookID: created.BookID, Epoch: 1, NotBefore: bookTestNow, NotAfter: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := addressbook.NewIdentitySigner(m.root)
	fork, err := addressbook.Sign(header, alternate.Bytes(), signer, limitsFor(created.Book.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	changed, err := m.ApplyGovernance(context.Background(), result.AfterRevision, created.BookID, fork.Bytes(), now, false)
	if err != nil || changed.Change == nil || changed.Change.Outcome != addressbook.ForkDetected {
		t.Fatal("fixture did not persist a signed fork", err)
	}
	restarted, err := NewManager(store, m.root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.ExportInitialCheckpointProof(context.Background(), created.BookID, now); !errors.Is(err, addressbook.ErrQuarantined) {
		t.Fatal("plain public proof hid locally known fork evidence", err)
	}
}

// Regression from the independent first-contact proof review. A cached view
// must not outlive a shorter genesis-binding lease while its CP is still fresh.
func TestInitialCheckpointProofRetainedViewCannotOutliveTrustBinding(t *testing.T) {
	m, _, created, _, now := initialProofFixture(t)
	proof := exportedInitialProof(t, m, created.BookID, now)
	oldRaw, _ := base64.RawURLEncoding.DecodeString(proof.GenesisBindingWireBase64URL)
	old, err := DecodeGovernanceTrust(created.BookID, proof.Genesis, oldRaw)
	if err != nil {
		t.Fatal(err)
	}
	statement := old.Statement()
	deadline := now.Add(2 * time.Second)
	short, err := NewGovernanceTrust(m.root, proof.Genesis, statement.InitialPolicy, statement.Parameters, statement.Options, now, deadline)
	if err != nil {
		t.Fatal(err)
	}
	proof.GenesisBindingWireBase64URL = base64.RawURLEncoding.EncodeToString(short.Bytes())
	raw, _ := proof.Bytes()
	verified, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, raw, now)
	if err != nil {
		t.Fatal(err)
	}
	request := membership.Request{Subject: m.root.NodeID(), Action: membership.Membership}
	permit, decision := verified.Authorize(request, now)
	if !permit.Valid() || decision.State != membership.Ready || !decision.ValidUntil.Equal(deadline) || !permit.Decision().ValidUntil.Equal(deadline) {
		t.Fatal("temporary permit did not inherit the signed trust-binding deadline", decision)
	}
	underlying := membership.Evaluate(verified.state, request, now)
	if decision.CapabilityDigest == underlying.CapabilityDigest {
		t.Fatal("shortened authority lease did not change its capability commitment")
	}
	late := deadline.Add(time.Second)
	if _, err := VerifyInitialCheckpointProof(context.Background(), created.BookID, raw, late); !errors.Is(err, ErrGovernanceTrustExpired) {
		t.Fatal("fixture trust binding did not expire", err)
	}
	if d := verified.Evaluate(request, late); d.State == membership.Ready {
		t.Fatal("retained first-contact view outlived the signed trust binding", d)
	}
	if permit, d := verified.Authorize(request, deadline); permit.Valid() || d.State == membership.Ready {
		t.Fatal("exact lease deadline yielded a reusable permit", d)
	}
}
