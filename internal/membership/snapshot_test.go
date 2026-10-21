package membership

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

func roundTripLocal(t *testing.T, f *fixture, state State) State {
	t.Helper()
	raw, fence, err := EncodeLocalSnapshot(state)
	if err != nil {
		t.Fatal("encode local", err)
	}
	restored, err := RestoreLocalSnapshot(raw, fence, f.anchor, f.params)
	if err != nil {
		t.Fatal("restore local", err)
	}
	encoded, again, err := EncodeLocalSnapshot(restored)
	if err != nil || again != fence || !bytes.Equal(raw, encoded) || restored.Revision() != state.Revision() {
		t.Fatal("local snapshot changed trusted bytes/revision", err)
	}
	return restored
}

func TestLocalSnapshotRecoversExpiredStateWithoutReinitializing(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	before := Evaluate(f.state, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	restored := roundTripLocal(t, f, f.state)
	after := Evaluate(restored, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	if after.State != Ready || after.CapabilityDigest != before.CapabilityDigest {
		t.Fatal("restored current scope differs")
	}
	late := Evaluate(restored, Request{Subject: f.member.NodeID(), Action: Membership}, f.now.Add(2*time.Hour))
	if late.State == Ready {
		t.Fatal("snapshot restore refreshed expired authority")
	}
	if restored.checkpointDigest != f.state.checkpointDigest || restored.policyDigest != f.state.policyDigest {
		t.Fatal("expired/current head was reset to genesis")
	}
}

func TestLocalSnapshotPreservesHighestPendingCheckpoint(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	receiver := f.state
	rev := f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
	f.putRecord(rev)
	cp := f.checkpoint()
	pending, _, err := Apply(context.Background(), receiver, cp.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	restored := roundTripLocal(t, f, pending)
	if restored.checkpointDigest != cp.Digest() {
		t.Fatal("restore lost highest pending checkpoint")
	}
	d := Evaluate(restored, Request{Subject: f.member.NodeID(), Action: Membership}, f.now)
	if d.Reason != InsufficientProof || d.State == Ready {
		t.Fatalf("pending proof became ready: %+v", d)
	}
	complete, _, err := Apply(context.Background(), restored, rev.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	if Evaluate(complete, Request{Subject: f.member.NodeID(), Action: Membership}, f.now).Reason != Revoked {
		t.Fatal("pending leaf could not complete after restore")
	}
}

func TestLocalSnapshotRequiresExternalExactFenceAnchorAndParameters(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	old, oldFence, err := EncodeLocalSnapshot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	f.checkpoint()
	current, currentFence, err := EncodeLocalSnapshot(f.state)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		raw    []byte
		fence  LocalSnapshotFence
		anchor GenesisAnchor
		params Parameters
	}{
		{"zero-fence", current, LocalSnapshotFence{}, f.anchor, f.params},
		{"rollback", old, currentFence, f.anchor, f.params},
		{"wrong-revision", current, oldFence, f.anchor, f.params},
		{"missing", nil, currentFence, f.anchor, f.params},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := RestoreLocalSnapshot(test.raw, test.fence, test.anchor, test.params); err == nil {
				t.Fatal("untrusted snapshot accepted")
			}
		})
	}
	tampered := append([]byte(nil), current...)
	tampered[len(tampered)/2] ^= 1
	if _, err := RestoreLocalSnapshot(tampered, currentFence, f.anchor, f.params); err == nil {
		t.Fatal("modified bytes accepted")
	}
	anchor := f.anchor
	anchor.PolicyCommitment = addressbook.Digest(string(anchor.BookID))
	if _, err := RestoreLocalSnapshot(current, currentFence, anchor, f.params); err == nil {
		t.Fatal("wrong external anchor accepted")
	}
	params := f.params
	params.MaxSessionLifetime -= time.Second
	if _, err := RestoreLocalSnapshot(current, currentFence, f.anchor, params); err == nil {
		t.Fatal("changed parameters silently migrated state")
	}
}

func TestLocalSnapshotPreservesForkEvidenceAndBlocksPlainCheckpoint(t *testing.T) {
	for _, kind := range []string{"keyset", "revocation", "grant"} {
		t.Run(kind, func(t *testing.T) {
			f := newFixture(t)
			f.hierarchy()
			f.checkpoint()
			var conflicting addressbook.SignedRecord
			switch kind {
			case "keyset":
				_, signed, err := nodekeys.Generate(f.member, nodekeys.GenerationOptions{BookID: string(f.anchor.BookID), Epoch: 1, NotBefore: f.now.Add(-10 * time.Minute), NotAfter: f.now.Add(2 * time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				head, _ := f.state.Head(addressbook.NodeKeySet, f.member.NodeID().String(), "")
				original := f.state.facts[head.Digest]
				body, _ := canonical(keyPayload(t, signed.Bytes()))
				sig := rootSigner(t, f.member, "identity-root", 1)
				conflicting, err = addressbook.Sign(original.header, body, sig.signer, f.params.Records)
				if err != nil {
					t.Fatal(err)
				}
			case "revocation":
				left := f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()}), f.adminSigner)
				conflicting = f.record(f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.target.NodeID()}), f.adminSigner)
				f.putRecord(left)
			case "grant":
				cap := f.capability(f.member.NodeID(), "fork-grant", Sync, operationScope(f.target.NodeID(), "control/public"))
				left := f.record(cap, f.adminSigner)
				cap.Scope.Resources = []string{"another-resource"}
				conflicting = f.record(cap, f.adminSigner)
				f.putRecord(left)
			}
			change := f.putRecord(conflicting)
			if change.Outcome != addressbook.ForkDetected || !f.state.HasQuarantine() {
				t.Fatal("fork did not taint")
			}
			restored := roundTripLocal(t, f, f.state)
			if !restored.HasQuarantine() {
				t.Fatal("taint disappeared on restore")
			}
			if _, err := CheckpointCandidate(restored); err == nil {
				t.Fatal("ordinary checkpoint hid fork evidence")
			}
			found := false
			for stream := range restored.heads {
				_, _, fork := restored.records.ForkEvidence(stream)
				found = found || fork
			}
			if !found {
				t.Fatal("signed fork witnesses were lost")
			}
		})
	}
}

func TestLocalSnapshotKeepsExpiredRevocationAndDeclinesSelfConsistentCorruption(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	p := f.revocation(f.adminSigner, RevocationTarget{Kind: RevokeNode, Node: f.member.NodeID()})
	record := f.record(p, f.adminSigner)
	h := record.Header()
	h.ValidUntil = uint64(f.now.Add(time.Minute).Unix())
	body, _ := canonical(p)
	record, err := addressbook.Sign(h, body, f.adminSigner.signer, f.params.Records)
	if err != nil {
		t.Fatal(err)
	}
	f.putRecord(record)
	f.now = f.now.Add(2 * time.Minute)
	f.checkpoint()
	restored := roundTripLocal(t, f, f.state)
	if Evaluate(restored, Request{Subject: f.member.NodeID(), Action: Membership}, f.now).Reason != Revoked {
		t.Fatal("expired known revocation was forgotten")
	}
	raw, fence, err := EncodeLocalSnapshot(restored)
	if err != nil {
		t.Fatal(err)
	}
	// Even a trusted caller's accidental inconsistent serialization must not
	// create a second truth for derived indexes or forget signed revocations.
	var doc localDocument
	if json.Unmarshal(raw, &doc) != nil {
		t.Fatal("fixture")
	}
	doc.Revocations = []RevocationTarget{}
	changed, _ := json.Marshal(doc)
	fence.Digest = localDigest(changed)
	if _, err := RestoreLocalSnapshot(changed, fence, f.anchor, f.params); err == nil {
		t.Fatal("inconsistent revocation index accepted")
	}
}

func TestPublicEvaluationDTOUsesStableSnakeCase(t *testing.T) {
	f := newFixture(t)
	f.hierarchy()
	f.checkpoint()
	wire, _ := json.Marshal(map[string]any{"subject": f.member.NodeID(), "action": "membership"})
	var request Request
	if json.Unmarshal(wire, &request) != nil {
		t.Fatal("request decode")
	}
	d := Evaluate(f.state, request, f.now)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(raw, &fields)
	for _, key := range []string{"book_id", "state", "reason", "subject_key_epoch", "subject_keyset_digest", "capability_digest", "valid_until", "max_session_lifetime_ns"} {
		if _, ok := fields[key]; !ok {
			t.Fatalf("missing snake_case field %s", key)
		}
	}
	if _, exists := fields["State"]; exists || d.State != Ready {
		t.Fatal("DTO contract mismatch")
	}
}

func TestSnapshotBudgetRejectsGrowthButKeepsSpaceForForkEvidence(t *testing.T) {
	f := newFixture(t)
	limited := f.params
	limited.Records.MaxSnapshotBytes = 2*(limited.Records.MaxEnvelopeBytes+1024) + 32<<10
	state, err := New(f.anchor, limited)
	if err != nil {
		t.Fatal(err)
	}
	policyHead, _ := f.state.Head(addressbook.BookPolicy, string(f.anchor.BookID), "")
	policyFact := f.state.facts[policyHead.Digest]
	state, _, err = Apply(context.Background(), state, policyFact.wire, f.now)
	if err != nil {
		t.Fatal("small accepted state did not fit", err)
	}
	keyHead, _ := f.state.Head(addressbook.NodeKeySet, f.admin.NodeID().String(), "")
	keyWire, _ := f.state.Record(keyHead)
	unchanged, _, err := Apply(context.Background(), state, keyWire, f.now)
	if err == nil || unchanged.Revision() != state.Revision() {
		t.Fatal("state grew beyond its persistable snapshot budget")
	}
	p := *policyFact.payload.(*Policy)
	p.Rules.CommonSettings = []string{"log_level"}
	body, _ := canonical(p)
	fork, err := addressbook.Sign(policyFact.header, body, f.adminSigner.signer, limited.Records)
	if err != nil {
		t.Fatal(err)
	}
	tainted, change, err := Apply(context.Background(), state, fork.Bytes(), f.now)
	if err != nil || change.Outcome != addressbook.ForkDetected {
		t.Fatal("snapshot budget lost quarantine evidence", err)
	}
	raw, fence, err := EncodeLocalSnapshot(tainted)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := RestoreLocalSnapshot(raw, fence, f.anchor, limited)
	if err != nil || !loaded.HasQuarantine() {
		t.Fatal("reserved fork evidence was not durable", err)
	}
}
