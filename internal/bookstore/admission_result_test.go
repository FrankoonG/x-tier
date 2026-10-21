package bookstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type admissionFixture struct {
	base     *durableBootstrapFixture
	book     bookEntry
	baseline VerifiedInitialCheckpoint
	join     enrollment.VerifiedJoin
	invite   enrollment.VerifiedInvite
	recipe   bootstrapauth.GrantRecipe
	member   addressbook.SignedRecord
	proof    InitialCheckpointProof
	records  enrollment.OperationalRecords
	now      time.Time
}

func admissionRecords(t *testing.T, f *admissionFixture) enrollment.OperationalRecords {
	return admissionRecordsWithPolicy(t, f, 3600, f.book.Genesis.Genesis.Policy.MaxRecordLifetimeSeconds)
}

func admissionRecordsWithPolicy(t *testing.T, f *admissionFixture, keyLifetime, recordLifetime int64) enrollment.OperationalRecords {
	t.Helper()
	m := f.base.b
	material, signed, err := nodekeys.Generate(m.root, nodekeys.GenerationOptions{BookID: f.base.book, Epoch: 1, NotBefore: f.now, NotAfter: f.now.Add(time.Duration(keyLifetime) * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: m.root.Public(), ExpectedBookID: f.base.book, ExpectedNodeID: m.root.NodeID(), Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	entry := bookEntry{Genesis: f.book.Genesis, KeySet: signed.Bytes(), KeyEpoch: 1, KeySetDigest: signed.Digest(), Profile: Profile{DisplayName: "Applicant local profile"}}
	entry.Genesis.Genesis.Policy.MaxRecordLifetimeSeconds = recordLifetime
	snapshot, err := m.initializeRecords(context.Background(), entry, keys, material, nil, f.now)
	if err != nil {
		t.Fatal(err)
	}
	state, err := addressbook.RestoreSnapshot(snapshot, limitsFor(entry.Genesis.Genesis.Policy))
	if err != nil {
		t.Fatal(err)
	}
	keyStream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeKeySet, m.root.NodeID().String(), "")
	profileStream, _ := addressbook.StreamID(state.BookID(), addressbook.NodeProfile, m.root.NodeID().String(), "")
	keyWire, keyOK := state.HeadWire(keyStream)
	profileWire, profileOK := state.HeadWire(profileStream)
	if !keyOK || !profileOK {
		t.Fatal("operational record fixture missing")
	}
	return enrollment.OperationalRecords{KeySet: keyWire, Profile: profileWire}
}

func admissionJoin(t *testing.T, f *admissionFixture, records enrollment.OperationalRecords, group string) enrollment.VerifiedJoin {
	t.Helper()
	signed, private, err := enrollment.NewOperationalJoin(f.base.b.root, addressbook.BookID(f.base.book), group, records, f.now, f.now.Add(120*time.Second), enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	defer private.Destroy()
	join, err := enrollment.VerifyJoin(signed.Bytes(), addressbook.BookID(f.base.book), f.base.b.root.NodeID(), f.now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	return join
}

func newAdmissionFixture(t *testing.T) *admissionFixture {
	return newAdmissionFixtureWithRecords(t, nil)
}

func newAdmissionFixtureWithRecords(t *testing.T, changeRecords func(*admissionFixture) enrollment.OperationalRecords) *admissionFixture {
	t.Helper()
	d := newDurableBootstrapFixture(t)
	f := &admissionFixture{base: d, now: time.Now().UTC()}
	if err := d.a.locked(context.Background(), func() error {
		current, err := d.a.loadLocked(true)
		f.book = current.Books[d.book]
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.records = admissionRecords(t, f)
	if changeRecords != nil {
		f.records = changeRecords(f)
	}
	f.join = admissionJoin(t, f, f.records, "members")
	issued, err := d.a.IssueInvite(context.Background(), d.issued.AfterRevision, d.book, InviteIssueOptions{JoinWire: f.join.Bytes(), IntendedNode: d.b.root.NodeID(), HelperInbound: d.inbound, ExpiresAt: f.now.Add(60 * time.Second), Bootstrap: []byte("admission verification test")}, f.now, false)
	if err != nil {
		t.Fatal(err)
	}
	f.now = time.Now().UTC()
	f.baseline, err = VerifyInitialCheckpointProof(context.Background(), d.book, d.proof, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.a.locked(context.Background(), func() error {
		current, err := d.a.loadLocked(true)
		f.book = current.Books[d.book]
		return err
	}); err != nil {
		t.Fatal(err)
	}
	saved := f.book.Invites[issued.View.InviteID]
	authority, err := f.baseline.EnrollmentAuthority(enrollment.Helper{NodeID: d.a.root.NodeID(), InboundID: d.inbound})
	if err != nil {
		t.Fatal(err)
	}
	f.invite, err = enrollment.VerifyInvite(context.Background(), saved.Entry.InviteWire, f.join, d.a.root.NodeID(), authority, f.now, enrollmentLimits())
	if err != nil {
		t.Fatal(err)
	}
	header, payload, err := inviteMembershipRecipe(f.book, saved, f.join)
	if err != nil {
		t.Fatal(err)
	}
	f.recipe = bootstrapauth.GrantRecipe{Header: header, Payload: payload}
	signer, _ := addressbook.NewIdentitySigner(d.a.root)
	f.member, err = membership.Sign(header, payload, signer, f.book.Governance.Parameters)
	if err != nil {
		t.Fatal(err)
	}
	f.proof = f.candidate(t, f.records.KeySet, nil)
	return f
}

func (f *admissionFixture) candidate(t *testing.T, keyWire []byte, extra func(membership.State) membership.State) InitialCheckpointProof {
	t.Helper()
	ctx := context.Background()
	state, _, err := membership.Apply(ctx, f.baseline.state, f.member.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = membership.Apply(ctx, state, keyWire, f.now)
	if err != nil {
		t.Fatal(err)
	}
	if extra != nil {
		state = extra(state)
	}
	cp, err := membership.CheckpointCandidate(state)
	if err != nil {
		t.Fatal(err)
	}
	record, err := f.base.a.signGovernance(state, f.book.Governance.Anchor, f.book.Governance.Parameters, addressbook.BookCheckpoint, f.base.book, "", cp, f.now, f.book.Governance.Options.CheckpointLifetimeSeconds, f.book.Governance.Anchor.Admin)
	if err != nil {
		t.Fatal(err)
	}
	state, _, err = membership.Apply(ctx, state, record.Bytes(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	candidate := f.book
	if err := saveGovernance(&candidate, state); err != nil {
		t.Fatal(err)
	}
	proof, err := initialProofForEntry(ctx, candidate, f.now)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func (f *admissionFixture) verify(proof InitialCheckpointProof) (VerifiedAdmissionResult, error) {
	wire, err := proof.Bytes()
	if err != nil {
		return VerifiedAdmissionResult{}, err
	}
	return VerifyAdmissionResult(context.Background(), f.baseline, f.join, f.invite, f.recipe, f.member.Bytes(), wire, f.now)
}

func TestAdmissionResultExactGrantKeysAndProfileRetainOriginalLease(t *testing.T) {
	f := newAdmissionFixture(t)
	baselineHeads := f.baseline.ControlHeads()
	wire, _ := f.proof.Bytes()
	got, err := f.verify(f.proof)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(wire)
	if got.BookID() != addressbook.BookID(f.base.book) || got.GrantDigest() != f.member.Digest() || got.ProofDigest() != addressbook.Digest(hex.EncodeToString(sum[:])) || got.LocalKeys().Root() != f.base.b.root.Public() || got.Profile().DisplayName != "Applicant local profile" || !got.ValidUntil().After(f.now) || got.ValidUntil().After(f.baseline.ValidUntil()) || got.ValidUntil().After(time.Unix(int64(f.recipe.Payload.ExpiresAt), 0)) {
		t.Fatal("verified result widened or lost its exact binding")
	}
	if !slices.Equal(baselineHeads, f.baseline.ControlHeads()) || len(got.post.ControlHeads()) != len(baselineHeads)+2 {
		t.Fatal("verification mutated baseline or inserted unrelated leaves")
	}
	for _, head := range got.post.ControlHeads() {
		if head.Kind == addressbook.NodeProfile {
			t.Fatal("profile was promoted into governance")
		}
	}
	if err := f.baseline.AdmissionVerifier().Verify(context.Background(), f.join, f.invite, f.recipe, f.member.Bytes(), wire, f.now); err != nil {
		t.Fatal("TLS adapter did not invoke strict verifier", err)
	}
	wire[0] ^= 1
	if bytes.Equal(wire, got.proof) {
		t.Fatal("verified proof retained a caller-mutable slice")
	}
	if _, err := json.Marshal(got); err == nil {
		t.Fatal("opaque admission result serialized as authority")
	}
	var fabricated VerifiedAdmissionResult
	if err := json.Unmarshal([]byte(`{}`), &fabricated); err == nil || fabricated.BookID() != "" {
		t.Fatal("JSON fabricated verified admission")
	}
}

func TestAdmissionResultRejectsAlternateJoinKeysGroupAndRecipe(t *testing.T) {
	f := newAdmissionFixture(t)
	for _, mode := range []string{"different-request", "wrong-group", "legacy-join", "wrong-keys-in-proof", "wrong-recipe-group", "wrong-recipe-header", "wrong-membership-wire", "oversize-proof", "expired-lease", "expired-checkpoint", "zero-baseline", "existing-applicant"} {
		t.Run(mode, func(t *testing.T) {
			copy := *f
			proof := cloneGovernanceTrustValue(f.proof)
			switch mode {
			case "different-request":
				copy.join = admissionJoin(t, f, f.records, "members")
			case "wrong-group":
				copy.join = admissionJoin(t, f, f.records, "other")
			case "legacy-join":
				signed, key, err := enrollment.NewJoin(f.base.b.root, addressbook.BookID(f.base.book), "members", f.now, f.now.Add(time.Minute), enrollmentLimits())
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				copy.join, err = enrollment.VerifyJoin(signed.Bytes(), addressbook.BookID(f.base.book), f.base.b.root.NodeID(), f.now, enrollmentLimits())
				if err != nil {
					t.Fatal(err)
				}
			case "wrong-keys-in-proof":
				other := admissionRecords(t, f)
				proof = f.candidate(t, other.KeySet, nil)
				verifyInitialTestProof(t, proof, f.now) // Independently valid, wrong for this Join.
			case "wrong-recipe-group":
				copy.recipe = cloneGovernanceTrustValue(f.recipe)
				copy.recipe.Payload.Scope.Groups = []string{"other"}
			case "wrong-recipe-header":
				copy.recipe.Header.IssuedAt--
			case "wrong-membership-wire":
				header := f.recipe.Header
				header.IssuedAt--
				signer, _ := addressbook.NewIdentitySigner(f.base.a.root)
				var err error
				copy.member, err = membership.Sign(header, f.recipe.Payload, signer, f.book.Governance.Parameters)
				if err != nil {
					t.Fatal(err)
				}
			case "oversize-proof":
				_, err := VerifyAdmissionResult(context.Background(), f.baseline, f.join, f.invite, f.recipe, f.member.Bytes(), bytes.Repeat([]byte{'p'}, bootstrapauth.MaxAdmissionProofBytes+1), f.now)
				if !errors.Is(err, ErrAdmissionResult) {
					t.Fatal("oversize proof not rejected", err)
				}
				return
			case "expired-lease":
				copy.baseline.validUntil = f.now
			case "expired-checkpoint":
				copy.now = f.now.Add(301 * time.Second)
			case "zero-baseline":
				copy.baseline = VerifiedInitialCheckpoint{}
			case "existing-applicant":
				copy.baseline = verifyInitialTestProof(t, f.proof, f.now)
			}
			if _, err := copy.verify(proof); !errors.Is(err, ErrAdmissionResult) {
				t.Fatal("incompatible admission result accepted", mode, err)
			}
		})
	}
}

func TestAdmissionResultRejectsValidCheckpointForkRollbackAndExtraLeaf(t *testing.T) {
	f := newAdmissionFixture(t)
	for _, mode := range []string{"wrong-previous", "same-slot-fork", "skipped-sequence", "rollback", "extra-capability", "different-binding", "missing-leaf"} {
		t.Run(mode, func(t *testing.T) {
			proof := cloneGovernanceTrustValue(f.proof)
			independentlyValid := true
			switch mode {
			case "wrong-previous":
				initialProofResignCheckpoint(t, f.base.a, &proof, func(h *addressbook.Header, cp *membership.Checkpoint) {
					h.PreviousDigest = addressbook.Digest(strings.Repeat("a", 64))
					cp.Previous = h.PreviousDigest
				})
			case "same-slot-fork":
				initialProofResignCheckpoint(t, f.base.a, &proof, func(h *addressbook.Header, cp *membership.Checkpoint) {
					old, _, err := closedAdmissionCheckpoint(f.baseline)
					if err != nil {
						t.Fatal(err)
					}
					h.Sequence, cp.Sequence = old.Sequence, old.Sequence
					h.PreviousDigest, cp.Previous = old.PreviousDigest, old.PreviousDigest
				})
			case "skipped-sequence":
				initialProofResignCheckpoint(t, f.base.a, &proof, func(h *addressbook.Header, cp *membership.Checkpoint) {
					h.Sequence++
					cp.Sequence++
				})
			case "rollback":
				if err := json.Unmarshal(f.base.proof, &proof); err != nil {
					t.Fatal(err)
				}
			case "extra-capability":
				proof = f.candidate(t, f.records.KeySet, func(state membership.State) membership.State {
					grant := membership.CapabilityGrant{Version: membership.Version, BookID: addressbook.BookID(f.base.book), ResourceID: "unexpected-sync", ID: "unexpected-sync", Issuer: f.base.a.root.NodeID(), Subject: f.base.b.root.NodeID(), Action: membership.Sync, Scope: membership.Scope{AdmitSubjects: []identity.NodeID{}, Groups: []string{}, Targets: []identity.NodeID{f.base.a.root.NodeID()}, Resources: []string{"book"}, Operations: []membership.Operation{}}, NotBefore: f.recipe.Payload.NotBefore, ExpiresAt: f.recipe.Payload.ExpiresAt, PolicyEpoch: 1}
					record, err := f.base.a.signGovernance(state, f.book.Governance.Anchor, f.book.Governance.Parameters, addressbook.CapabilityGrant, f.base.a.root.NodeID().String(), grant.ID, grant, time.Unix(int64(grant.NotBefore), 0), int64(grant.ExpiresAt-grant.NotBefore), f.book.Governance.Anchor.Admin)
					if err != nil {
						t.Fatal(err)
					}
					next, _, err := membership.Apply(context.Background(), state, record.Bytes(), f.now)
					if err != nil {
						t.Fatal(err)
					}
					return next
				})
			case "different-binding":
				g := f.book.Governance
				binding, err := NewGovernanceTrust(f.base.a.root, f.book.Genesis, initialGovernancePolicy(f.book), g.Parameters, g.Options, f.now, time.Unix(int64(g.Anchor.Admin.ExpiresAt-1), 0))
				if err != nil {
					t.Fatal(err)
				}
				proof.GenesisBindingWireBase64URL = base64.RawURLEncoding.EncodeToString(binding.Bytes())
			case "missing-leaf":
				proof.Records = proof.Records[1:]
				independentlyValid = false
			}
			if independentlyValid {
				verifyInitialTestProof(t, proof, f.now)
			}
			if _, err := f.verify(proof); !errors.Is(err, ErrAdmissionResult) {
				t.Fatal("unauthorized checkpoint transition accepted", mode, err)
			}
		})
	}
}

func TestAdmissionResultRejectsUncheckpointedOrQuarantinedBaseline(t *testing.T) {
	f := newAdmissionFixture(t)
	for _, mode := range []string{"uncheckpointed-grant", "tainted-admin-keys"} {
		t.Run(mode, func(t *testing.T) {
			copy := *f
			var err error
			if mode == "uncheckpointed-grant" {
				copy.baseline.state, _, err = membership.Apply(context.Background(), f.baseline.state, f.member.Bytes(), f.now)
			} else {
				head, ok := f.baseline.state.Head(addressbook.NodeKeySet, f.base.a.root.NodeID().String(), "")
				wire, found := f.baseline.state.Record(head)
				var r struct {
					addressbook.Header
					Payload json.RawMessage `json:"canonical_payload"`
				}
				if !ok || !found || json.Unmarshal(wire, &r) != nil {
					t.Fatal("admin key fixture unavailable")
				}
				r.Header.ValidUntil--
				signer, _ := addressbook.NewIdentitySigner(f.base.a.root)
				fork, signErr := addressbook.Sign(r.Header, r.Payload, signer, f.book.Governance.Parameters.Records)
				if signErr != nil {
					t.Fatal(signErr)
				}
				copy.baseline.state, _, err = membership.Apply(context.Background(), f.baseline.state, fork.Bytes(), f.now)
				if !copy.baseline.state.HasQuarantine() {
					t.Fatal("fixture did not preserve a real signed key fork", err)
				}
			}
			if mode == "uncheckpointed-grant" && err != nil {
				t.Fatal(err)
			}
			if _, err := copy.verify(f.proof); !errors.Is(err, ErrAdmissionResult) {
				t.Fatal("nonclosed or tainted baseline accepted", err)
			}
		})
	}
}

func TestAdmissionResultEnforcesBookPolicyOnOtherwiseValidJoinRecords(t *testing.T) {
	for _, mode := range []string{"key-lifetime", "profile-lifetime"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdmissionFixtureWithRecords(t, func(f *admissionFixture) enrollment.OperationalRecords {
				if mode == "key-lifetime" {
					return admissionRecordsWithPolicy(t, f, 3601, 600)
				}
				records := admissionRecordsWithPolicy(t, f, 3600, 601)
				// Keep the keyset record within policy. Only the independently
				// operational-signed profile exceeds this target book's limit.
				var envelope struct {
					addressbook.Header
					Payload json.RawMessage `json:"canonical_payload"`
				}
				if err := json.Unmarshal(records.KeySet, &envelope); err != nil {
					t.Fatal(err)
				}
				envelope.ValidUntil = envelope.IssuedAt + 600
				signer, _ := addressbook.NewIdentitySigner(f.base.b.root)
				record, err := addressbook.Sign(envelope.Header, envelope.Payload, signer, f.book.Governance.Parameters.Records)
				if err != nil {
					t.Fatal(err)
				}
				records.KeySet = record.Bytes()
				return records
			})
			verifyInitialTestProof(t, f.proof, f.now)
			if _, err := f.verify(f.proof); !errors.Is(err, ErrAdmissionResult) {
				t.Fatal("valid standalone Join exceeded accepted book policy", mode, err)
			}
		})
	}
}
