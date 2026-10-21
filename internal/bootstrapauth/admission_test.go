package bootstrapauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type admissionVerifierFunc func(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, GrantRecipe, []byte, []byte, time.Time) error

func (f admissionVerifierFunc) Verify(ctx context.Context, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, recipe GrantRecipe, member, proof []byte, now time.Time) error {
	return f(ctx, join, invite, recipe, member, proof, now)
}

func operationalSessionConfigs(t *testing.T) (*enrollmentFixture, ServerConfig, ClientConfig, *consumerFixture) {
	t.Helper()
	f, server, client, consumer := sessionConfigs(t)
	f.limits.MaxJoinBytes = 8192
	f.cfg.Limits = f.limits
	material, signed, err := nodekeys.Generate(f.root, nodekeys.GenerationOptions{BookID: string(f.book), Epoch: 1, NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := nodekeys.Verify(signed.Bytes(), nodekeys.VerificationContext{TrustedRoot: f.root.Public(), ExpectedBookID: string(f.book), ExpectedNodeID: f.root.NodeID(), Now: f.now})
	if err != nil {
		t.Fatal(err)
	}
	rootSigner, err := addressbook.NewIdentitySigner(f.root)
	if err != nil {
		t.Fatal(err)
	}
	keyStream, _ := addressbook.StreamID(f.book, addressbook.NodeKeySet, f.root.NodeID().String(), "")
	h := addressbook.Header{Version: addressbook.Version, Suite: addressbook.Suite, Purpose: addressbook.Purpose, BookID: f.book, Kind: addressbook.NodeKeySet, LogicalOwner: f.root.NodeID().String(), SignerNodeID: f.root.NodeID().String(), SignerKeyID: "identity-root", KeyEpoch: 1, StreamID: keyStream, Sequence: 1, IssuedAt: uint64(f.now.Unix()), ValidUntil: uint64(f.now.Add(20 * time.Minute).Unix())}
	keyRecord, err := addressbook.Sign(h, signed.Bytes(), rootSigner, addressbook.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	private, err := material.Signer(nodekeys.PurposeRecordSigning, keys, f.now)
	if err != nil {
		t.Fatal(err)
	}
	profileSigner, err := addressbook.NewOperationalSigner(private)
	if err != nil {
		t.Fatal(err)
	}
	profileKey, _ := keys.Key(nodekeys.PurposeRecordSigning)
	h.Kind, h.SignerKeyID = addressbook.NodeProfile, profileKey.KeyID
	h.StreamID, _ = addressbook.StreamID(f.book, h.Kind, h.LogicalOwner, "")
	profileRecord, err := addressbook.Sign(h, []byte(`{"display_name":"Applicant"}`), profileSigner, addressbook.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	join, enrollmentKey, err := enrollment.NewOperationalJoin(f.root, f.book, "group-a", enrollment.OperationalRecords{KeySet: keyRecord.Bytes(), Profile: profileRecord.Bytes()}, f.now, f.now.Add(10*time.Minute), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(enrollmentKey.Destroy)
	f.private = enrollmentKey
	f.join, err = enrollment.VerifyJoin(join.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	// The earlier v1 invitation was only fixture construction, never consumed.
	f.store.entries = map[enrollment.InviteKey]enrollment.Entry{}
	client.Join, client.Invite = f.join, f.verify(f.issue())
	client.Authenticator, err = NewApplicantAuthenticator(f.root, enrollmentKey)
	if err != nil {
		t.Fatal(err)
	}
	server.EnrollmentLimits, client.EnrollmentLimits = f.limits, f.limits
	return f, server, client, consumer
}

// These transport tests deliberately keep the proof opaque. The trusted test
// callback accepts only these exact bytes and bindings; bookstore separately
// owns/tests governance-root and complete post-admission closure verification.
func exactAdmissionVerifier(f *enrollmentFixture, client ClientConfig, proof []byte, calls *atomic.Int64) AdmissionVerifier {
	return admissionVerifierFunc(func(ctx context.Context, join enrollment.VerifiedJoin, invite enrollment.VerifiedInvite, recipe GrantRecipe, member, received []byte, now time.Time) error {
		calls.Add(1)
		if ctx.Err() != nil || now.IsZero() || join.Digest() != client.Join.Digest() || invite.Digest() != client.Invite.Digest() || recipe.Header != f.issuer.record.Header() || recipe.Payload.Subject != f.root.Public() || !bytes.Equal(member, f.issuer.record.Bytes()) || !bytes.Equal(received, proof) {
			return ErrAuthority
		}
		// A verifier must not be able to replace the already checked Result bytes.
		clear(member)
		clear(received)
		recipe.Payload.Scope.Groups[0] = "callback-local-copy"
		return nil
	})
}

func attachAdmissionProof(server *ServerConfig, consumer *consumerFixture, proof []byte) {
	server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
		artifacts, err := consumer.Consume(ctx, call)
		if err == nil {
			artifacts.Checkpoint = bytes.Clone(proof)
		}
		return artifacts, err
	})
}

func TestOperationalJoinRealTLSVerifiesExactAdmissionAtBothEndpoints(t *testing.T) {
	for _, size := range []int{32, MaxAdmissionProofBytes} {
		t.Run(stringSize(size), func(t *testing.T) {
			f, server, client, consumer := operationalSessionConfigs(t)
			proof := bytes.Repeat([]byte{'p'}, size)
			var serverCalls, clientCalls atomic.Int64
			server.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &serverCalls)
			client.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &clientCalls)
			attachAdmissionProof(&server, consumer, proof)
			cr, sr, owner := runPair(t, server, client)
			if cr.err != nil || sr.err != nil || cr.out.State != "membership-prepared" || sr.out.State != "membership-prepared" {
				t.Fatal("verified admission result failed", cr.out.State, cr.err, sr.out.State, sr.err)
			}
			sum := sha256.Sum256(proof)
			if serverCalls.Load() != 1 || clientCalls.Load() != 1 || owner.InUse() != 0 || cr.out.CheckpointDigest != addressbook.Digest(hex.EncodeToString(sum[:])) || cr.out.CheckpointDigest != sr.out.CheckpointDigest || !bytes.Equal(cr.out.Checkpoint, proof) || !bytes.Equal(sr.out.Checkpoint, proof) || !bytes.Equal(cr.out.Membership, f.issuer.record.Bytes()) {
				t.Fatal("callback failed exact/once/copy ownership contract")
			}
		})
	}
}

func stringSize(n int) string {
	if n == MaxAdmissionProofBytes {
		return "maximum-proof"
	}
	return "small-proof"
}

func TestOperationalJoinRequiresVerifierBeforeApplicantProofOrConsume(t *testing.T) {
	for _, missing := range []string{"client", "server"} {
		t.Run(missing, func(t *testing.T) {
			f, server, client, consumer := operationalSessionConfigs(t)
			proof := []byte("strictly bound transport test proof")
			var calls atomic.Int64
			verifier := exactAdmissionVerifier(f, client, proof, &calls)
			server.AdmissionVerifier, client.AdmissionVerifier = verifier, verifier
			attachAdmissionProof(&server, consumer, proof)
			if missing == "client" {
				client.AdmissionVerifier = nil
			} else {
				server.AdmissionVerifier = nil
			}
			cr, sr, owner := runPair(t, server, client)
			if cr.err == nil || sr.err == nil || cr.out.State != "" || f.issuer.calls.Load() != 0 || calls.Load() != 0 || owner.InUse() != 0 {
				t.Fatal("missing verifier allowed proof/consume", cr.err, sr.err)
			}
		})
	}
}

func TestAdmissionServerPostCommitRefusalRemainsUnknown(t *testing.T) {
	for _, mode := range []string{"empty-proof", "oversize-proof", "bad-membership", "verifier-refusal", "verifier-deadline", "revoked-during-verification"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, consumer := operationalSessionConfigs(t)
			proof := []byte("exact admission proof")
			var clientCalls, serverCalls atomic.Int64
			client.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &clientCalls)
			server.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &serverCalls)
			switch mode {
			case "empty-proof":
				proof = nil
			case "oversize-proof":
				proof = bytes.Repeat([]byte{'p'}, MaxAdmissionProofBytes+1)
			case "verifier-refusal":
				server.AdmissionVerifier = admissionVerifierFunc(func(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, GrantRecipe, []byte, []byte, time.Time) error {
					serverCalls.Add(1)
					return errors.New("synthetic mismatched committed checkpoint")
				})
			case "verifier-deadline":
				server.Limits.AuthorizationBudget = 50 * time.Millisecond
				server.AdmissionVerifier = admissionVerifierFunc(func(ctx context.Context, _ enrollment.VerifiedJoin, _ enrollment.VerifiedInvite, _ GrantRecipe, _, _ []byte, _ time.Time) error {
					serverCalls.Add(1)
					<-ctx.Done()
					return nil // Completion after the budget still fails closed.
				})
			case "revoked-during-verification":
				server.AdmissionVerifier = admissionVerifierFunc(func(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, GrantRecipe, []byte, []byte, time.Time) error {
					serverCalls.Add(1)
					f.auth.deny.Store(true)
					return nil
				})
			}
			attachAdmissionProof(&server, consumer, proof)
			if mode == "bad-membership" {
				base := server.Consumer
				server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
					a, err := base.Consume(ctx, call)
					a.Membership = []byte("invalid grant")
					return a, err
				})
			}
			cr, sr, _ := runPair(t, server, client)
			requireClientUncertain(t, cr, client.Invite)
			if sr.err == nil || sr.out.State != "commit-unknown" || sr.out.MembershipDigest != "" || sr.out.CheckpointDigest != "" || len(sr.out.Membership) != 0 || len(sr.out.Checkpoint) != 0 || f.issuer.calls.Load() != 1 || clientCalls.Load() != 0 {
				t.Fatal("artifact failure lost committed uncertainty", sr.out.State, sr.err)
			}
			wantCalls := int64(1)
			if mode == "empty-proof" || mode == "oversize-proof" || mode == "bad-membership" {
				wantCalls = 0
			}
			if serverCalls.Load() != wantCalls {
				t.Fatal("invalid artifact reached trusted verifier", serverCalls.Load())
			}
			f.store.mu.Lock()
			stored := f.store.entries[enrollment.InviteKey{BookID: f.book, InviteID: client.Invite.Header().InviteID, IntendedNode: f.root.NodeID()}]
			f.store.mu.Unlock()
			if stored.State != enrollment.Consumed {
				t.Fatal("postcommit verifier refusal rewound durable consumption")
			}
		})
	}
}

func TestAdmissionClientRejectsTamperedResultBeforeTrustedCallback(t *testing.T) {
	for _, mode := range []string{"proof-bytes", "proof-digest", "uppercase-digest", "oversize-proof", "empty-proof", "membership-only-downgrade", "membership-digest", "bad-membership", "wrong-outcome", "unknown-with-proof", "semantic-proof-refusal", "valid"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, _ := operationalSessionConfigs(t)
			proof := []byte("exact transport callback proof")
			var calls atomic.Int64
			client.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &calls)
			cr, submitted := runScriptedServer(t, server, client, nil, func(result *resultWire, transcript [32]byte) {
				result.Outcome, result.Reason = "membership-prepared", "none"
				result.Membership, result.MembershipDigest = b64(f.issuer.record.Bytes()), f.issuer.record.Digest()
				result.Checkpoint, result.CheckpointDigest = b64(proof), admissionDigest(proof)
				switch mode {
				case "proof-bytes":
					result.Checkpoint = b64([]byte("different"))
				case "proof-digest":
					result.CheckpointDigest = addressbook.Digest(strings.Repeat("0", 64))
				case "uppercase-digest":
					result.CheckpointDigest = addressbook.Digest(strings.ToUpper(string(result.CheckpointDigest)))
				case "oversize-proof":
					raw := bytes.Repeat([]byte{'p'}, MaxAdmissionProofBytes+1)
					result.Checkpoint, result.CheckpointDigest = b64(raw), admissionDigest(raw)
				case "empty-proof":
					result.Checkpoint = ""
				case "membership-only-downgrade":
					result.Checkpoint, result.CheckpointDigest = "", ""
				case "membership-digest":
					result.MembershipDigest = addressbook.Digest(strings.Repeat("0", 64))
				case "bad-membership":
					result.Membership = b64([]byte("invalid grant"))
				case "wrong-outcome":
					result.Outcome = "joined"
				case "unknown-with-proof":
					result.Outcome, result.Reason = "commit-unknown", "commit-unknown"
					result.Membership, result.MembershipDigest = "", ""
				case "semantic-proof-refusal":
					raw := []byte("different semantic proof, valid byte hash")
					result.Checkpoint, result.CheckpointDigest = b64(raw), admissionDigest(raw)
				}
				body, _ := canon(result.resultBase)
				result.Commitment = hexHash(digest("xtier/bootstrap/result/v1", transcript[:], []byte{2}, body))
			})
			if !submitted {
				t.Fatal("test did not reach authenticated Result")
			}
			if mode == "valid" {
				if cr.err != nil || cr.out.State != "membership-prepared" || !bytes.Equal(cr.out.Checkpoint, proof) || calls.Load() != 1 {
					t.Fatal("valid callback-bound result refused", cr.err)
				}
				return
			}
			requireClientUncertain(t, cr, client.Invite)
			wantCalls := int64(0)
			if mode == "semantic-proof-refusal" {
				wantCalls = 1
			}
			if calls.Load() != wantCalls {
				t.Fatal("Result binding did not precede trusted callback", calls.Load())
			}
		})
	}
}

func TestLegacyJoinNeverInvokesAdmissionVerifierAndRefusesProof(t *testing.T) {
	for _, withProof := range []bool{false, true} {
		f, server, client, consumer := sessionConfigs(t)
		var calls atomic.Int64
		verifier := admissionVerifierFunc(func(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, GrantRecipe, []byte, []byte, time.Time) error {
			calls.Add(1)
			return ErrAuthority
		})
		server.AdmissionVerifier, client.AdmissionVerifier = verifier, verifier
		if withProof {
			attachAdmissionProof(&server, consumer, []byte("v1 cannot carry proof"))
		}
		cr, sr, _ := runPair(t, server, client)
		if calls.Load() != 0 {
			t.Fatal("Join v1 implicitly upgraded to admission verification")
		}
		if withProof {
			requireClientUncertain(t, cr, client.Invite)
			if sr.err == nil || sr.out.State != "commit-unknown" {
				t.Fatal("v1 accepted a checkpoint artifact")
			}
		} else if cr.err != nil || sr.err != nil || cr.out.State != "membership-prepared" || cr.out.MembershipDigest != f.issuer.record.Digest() || len(cr.out.Checkpoint) != 0 || cr.out.CheckpointDigest != "" {
			t.Fatal("v1 behavior changed", cr.err, sr.err)
		}
	}
}

func TestAdmissionArtifactPreflightMatchesResultEncodingBounds(t *testing.T) {
	_, _, client, _ := operationalSessionConfigs(t)
	member, proof := bytes.Repeat([]byte{'m'}, MaxMembershipArtifactBytes), bytes.Repeat([]byte{'p'}, MaxAdmissionProofBytes)
	if err := ValidateAdmissionArtifactsSize(client.Join, member, proof); err != nil {
		t.Fatal(err)
	}
	base := resultBase{Instance: b64(bytes.Repeat([]byte{1}, 16)), Outcome: "membership-prepared", Reason: "none", Invite: addressbook.Digest(strings.Repeat("a", 64)), Membership: b64(member), MembershipDigest: addressbook.Digest(strings.Repeat("b", 64)), Checkpoint: b64(proof), CheckpointDigest: admissionDigest(proof), Transcript: strings.Repeat("c", 64)}
	frame, err := encodeFrame(4, resultWire{base, strings.Repeat("d", 64)})
	if err != nil || len(frame)-12 > admissionResultLimit || len(frame)-12 <= legacyResultLimit {
		t.Fatal("max accepted artifacts do not fit enlarged Result", len(frame), err)
	}
	for _, pair := range []Artifacts{{Checkpoint: proof}, {Membership: member}, {Membership: append(member, 'x'), Checkpoint: proof}, {Membership: member, Checkpoint: append(proof, 'x')}} {
		if err := ValidateAdmissionArtifactsSize(client.Join, pair.Membership, pair.Checkpoint); err == nil {
			t.Fatal("preflight accepted invalid artifact shape/size")
		}
	}
	if err := ValidateAdmissionArtifactsSize(enrollment.VerifiedJoin{}, member, proof); err == nil {
		t.Fatal("zero join passed preflight")
	}
	var result resultWire
	if _, err := readFrame(bytes.NewReader(frame), 4, &result); err != nil {
		t.Fatal("bounded large Result did not round-trip", err)
	}
	_, _, legacy, _ := sessionConfigs(t)
	if err := ValidateAdmissionArtifactsSize(legacy.Join, member, nil); err != nil {
		t.Fatal("legacy artifact maximum rejected", err)
	}
	if err := ValidateAdmissionArtifactsSize(legacy.Join, member, []byte{1}); err == nil {
		t.Fatal("legacy preflight accepted admission proof")
	}
}

func TestAdmissionClientVerifierCannotOutliveBudgetOrAuthority(t *testing.T) {
	for _, mode := range []string{"deadline", "authority-changed"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, consumer := operationalSessionConfigs(t)
			proof := []byte("admission callback lifetime test")
			var serverCalls, clientCalls atomic.Int64
			server.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &serverCalls)
			attachAdmissionProof(&server, consumer, proof)
			client.Limits.AuthorizationBudget = 50 * time.Millisecond
			client.AdmissionVerifier = admissionVerifierFunc(func(ctx context.Context, _ enrollment.VerifiedJoin, _ enrollment.VerifiedInvite, _ GrantRecipe, _, _ []byte, _ time.Time) error {
				clientCalls.Add(1)
				if mode == "deadline" {
					<-ctx.Done()
				} else {
					f.auth.deny.Store(true)
				}
				return nil
			})
			cr, _, _ := runPair(t, server, client)
			requireClientUncertain(t, cr, client.Invite)
			if clientCalls.Load() != 1 || serverCalls.Load() != 1 || f.issuer.calls.Load() != 1 {
				t.Fatal("test did not reach postcommit client verification")
			}
		})
	}
}

func TestOperationalJoinUnknownCommitCarriesNoProofAndCallsNoVerifier(t *testing.T) {
	f, server, client, consumer := operationalSessionConfigs(t)
	proof := []byte("must not escape unknown commit")
	var calls atomic.Int64
	server.AdmissionVerifier = exactAdmissionVerifier(f, client, proof, &calls)
	client.AdmissionVerifier = server.AdmissionVerifier
	f.store.uncertain = true
	attachAdmissionProof(&server, consumer, proof)
	cr, sr, _ := runPair(t, server, client)
	if cr.err != nil || cr.out.State != "commit-unknown" || sr.out.State != "commit-unknown" || sr.err == nil || calls.Load() != 0 || len(cr.out.Checkpoint) != 0 || cr.out.CheckpointDigest != "" || len(cr.out.Membership) != 0 {
		t.Fatal("unknown commit exposed admission artifacts", cr.err, sr.err)
	}
}

func TestLargeResultStringGrammarRemainsCanonicalAndBounded(t *testing.T) {
	base := resultBase{Instance: "instance", Outcome: "membership-prepared", Reason: "none", Membership: strings.Repeat("a", 70000)}
	raw, err := canon(resultWire{resultBase: base, Commitment: "commitment"})
	if err != nil || len(raw) <= legacyResultLimit {
		t.Fatal("large Result test fixture failed", err)
	}
	if err := strict(raw, &resultWire{}); err != nil {
		t.Fatal("canonical large Result refused", err)
	}
	for _, mode := range []string{"duplicate", "unknown", "null", "number", "missing", "nested", "noncanonical", "surrogate", "invalid-utf8"} {
		t.Run(mode, func(t *testing.T) {
			changed := string(raw)
			switch mode {
			case "duplicate":
				changed = strings.Replace(changed, "{", `{"reason_code":"none",`, 1)
			case "unknown":
				changed = strings.Replace(changed, "{", `{"other":"value",`, 1)
			case "null":
				changed = strings.Replace(changed, `"checkpoint_wire":""`, `"checkpoint_wire":null`, 1)
			case "number":
				changed = strings.Replace(changed, `"checkpoint_wire":""`, `"checkpoint_wire":1`, 1)
			case "missing":
				changed = strings.Replace(changed, `"checkpoint_wire":"",`, "", 1)
			case "nested":
				changed = strings.Replace(changed, `"checkpoint_wire":""`, `"checkpoint_wire":{}`, 1)
			case "noncanonical":
				changed = " " + changed
			case "surrogate":
				changed = strings.Replace(changed, `"checkpoint_wire":""`, `"checkpoint_wire":"\ud800"`, 1)
			case "invalid-utf8":
				changed = strings.Replace(changed, `"checkpoint_wire":""`, "\"checkpoint_wire\":\"\xff\"", 1)
			}
			if err := strict([]byte(changed), &resultWire{}); err == nil {
				t.Fatal("large Result accepted noncanonical string grammar")
			}
		})
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], admissionResultLimit+9)
	if _, err := readFrame(bytes.NewReader(header[:]), 4, &resultWire{}); !errors.Is(err, ErrProtocol) {
		t.Fatal("oversized Result was not refused before body allocation", err)
	}
}
