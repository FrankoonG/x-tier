package enrollment

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestConsumeFinalClaimRejectsInvalidationAfterInitialVerification(t *testing.T) {
	for _, change := range []string{"generation", "revocation", "context", "deadline", "authority", "recipe"} {
		t.Run(change, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			entered, resume := make(chan struct{}), make(chan struct{})
			f.issuer.beforeReturn = func() { close(entered); <-resume }
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			completed := make(chan error, 1)
			go func() {
				_, err := Consume(ctx, f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence"))
				completed <- err
			}()
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("consume did not reach preparation after Verify")
			}
			switch change {
			case "generation":
				f.channel.mu.Lock()
				f.channel.generation++
				f.channel.mu.Unlock()
			case "revocation":
				f.channel.mu.Lock()
				f.channel.revoked = true
				f.channel.mu.Unlock()
			case "context":
				cancel()
			case "deadline":
				f.now = f.now.Add(61 * time.Second)
			case "authority":
				f.auth.deny.Store(true)
			case "recipe":
				f.auth.grantID = "replacement-recipe"
			}
			close(resume)
			select {
			case err := <-completed:
				if err == nil {
					t.Fatal("stale Verify allowed a consumed invite")
				}
			case <-time.After(time.Second):
				t.Fatal("invalidated consume remained blocked")
			}
			if f.store.entries[inviteKey(invite.header)].State != Pending {
				t.Fatal("invalidated receipt changed protected pending state")
			}
			if f.channel.outcome != ConsumeRetired || f.channel.claimed {
				t.Fatal("invalidated reservation was not retired before claim", f.channel.outcome)
			}
			if (change == "generation" || change == "revocation") && f.channel.claims != 1 {
				t.Fatal("final owner-generation Claim was skipped")
			}
		})
	}
}

func TestConsumeSettlementOccursOutsideTransactionAndCannotReopenReceipt(t *testing.T) {
	for _, outcome := range []string{"committed", "failed", "unknown-published", "unknown-unpublished", "disconnect-after-claim"} {
		t.Run(outcome, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var settled atomic.Int64
			f.channel.settleHook = func(ConsumeOutcome) {
				settled.Add(1)
				if !f.store.mu.TryLock() {
					t.Error("receipt settled while protected transaction lock remained held")
					return
				}
				f.store.mu.Unlock()
			}
			want := ConsumeCommitted
			switch outcome {
			case "failed":
				f.store.failCommit = true
				want = ConsumeRetired
			case "unknown-published":
				f.store.uncertain = true
				want = ConsumeUncertain
			case "unknown-unpublished":
				f.store.uncertainBeforePublish = true
				want = ConsumeUncertain
			case "disconnect-after-claim":
				f.store.beforeCommit = func() {
					if !f.channel.claimed {
						t.Error("commit preceded receipt Claim")
					}
					cancel()
					f.channel.mu.Lock()
					f.channel.revoked = true
					f.channel.generation++
					f.channel.mu.Unlock()
				}
			}
			receipt, err := Consume(ctx, f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence"))
			if want == ConsumeCommitted {
				if err != nil || receipt.State != "consumed-membership-prepared" {
					t.Fatal("post-claim cancellation reversed a durable committed outcome", err)
				}
			} else if err == nil || receipt.State != "" {
				t.Fatal("failed/uncertain commit reported success")
			}
			if want == ConsumeUncertain && !errors.Is(err, &Error{Reason: CommitUnknown}) {
				t.Fatal("unknown durable outcome was collapsed", err)
			}
			if !f.channel.claimed || !f.channel.settled || f.channel.outcome != want || settled.Load() != 1 {
				t.Fatal("receipt lifecycle did not settle exactly once", f.channel.outcome, settled.Load())
			}
			f.store.failCommit = false
			f.store.uncertain = false
			f.store.uncertainBeforePublish = false
			f.store.beforeCommit = nil
			if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); err == nil {
				t.Fatal("settled receipt reopened on retry")
			}
			if outcome == "failed" {
				// A new proven channel can retry a definitely rolled-back durable
				// invite, but the failed channel's old receipt remains unusable.
				f.channel = &channelFixture{helper: f.auth.helpers[0], authority: f.auth}
				f.store.channel = f.channel
				if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); err != nil {
					t.Fatal("fresh channel could not consume a definitely pending invite", err)
				}
			}
		})
	}
}

func TestIssueUnknownCommitRetainsExactRecoverablePublicArtifacts(t *testing.T) {
	f := fixture(t)
	f.store.uncertain = true
	returned, err := Issue(context.Background(), f.cfg, f.join, f.auth.helpers, f.now.Add(3*time.Minute), f.secret)
	if !errors.Is(err, &Error{Reason: CommitUnknown}) || len(returned.Bytes()) != 0 {
		t.Fatal("unknown issuance returned a supposedly settled invite", err)
	}
	if len(f.store.entries) != 1 {
		t.Fatal("unknown fixture did not publish one pending entry")
	}
	var retained Entry
	for _, entry := range f.store.entries {
		retained = entry
	}
	if !bytes.Equal(retained.JoinWire, f.join.Bytes()) || len(retained.InviteWire) == 0 {
		t.Fatal("pending commit lost exact public artifacts")
	}
	join, err := VerifyJoin(retained.JoinWire, f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	invite, err := VerifyInvite(context.Background(), retained.InviteWire, join, f.sponsor.NodeID(), f.auth, f.now, f.limits)
	if err != nil || invite.Digest() != retained.InviteDigest || invite.header.InviteID != retained.Key.InviteID {
		t.Fatal("protected readback did not recover the original signed invite", err)
	}
	secret, err := OpenBootstrap(context.Background(), invite, f.private, f.auth, f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	got, _ := secret.CopyForBootstrap()
	defer clear(got)
	want, _ := f.secret.CopyForBootstrap()
	defer clear(want)
	if !bytes.Equal(got, want) {
		t.Fatal("recovered HPKE ciphertext did not retain the original secret")
	}
	f.store.uncertain = false
	if _, err := Issue(context.Background(), f.cfg, join, f.auth.helpers, f.now.Add(3*time.Minute), f.secret); !errors.Is(err, &Error{Reason: Replay}) {
		t.Fatal("recovery regenerated an invite for the consumed join identity", err)
	}
	actual := f.store.entries[retained.Key]
	if !bytes.Equal(actual.InviteWire, retained.InviteWire) || actual.InviteDigest != retained.InviteDigest {
		t.Fatal("replay changed the committed random artifact")
	}
	if _, err := Consume(context.Background(), f.cfg, actual.InviteWire, join, []byte("trusted-channel-test-evidence")); err != nil {
		t.Fatal("recovered pending artifact could not be consumed with a proven channel", err)
	}
}

func TestConsumeRejectsMismatchedRetainedArtifactBytes(t *testing.T) {
	for _, field := range []string{"invite", "join"} {
		t.Run(field, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			key := inviteKey(invite.header)
			entry := f.store.entries[key]
			if field == "invite" {
				entry.InviteWire = append(bytes.Clone(entry.InviteWire), ' ')
			} else {
				entry.JoinWire = nil
			}
			f.store.entries[key] = entry
			if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); !errors.Is(err, &Error{Reason: WrongBinding}) {
				t.Fatal("protected digest/payload disagreement was ignored", err)
			}
			if f.channel.calls.Load() != 0 || f.issuer.calls.Load() != 0 {
				t.Fatal("inconsistent pending artifacts reached channel/grant preparation")
			}
		})
	}
}

type approvalHook struct {
	base          Authority
	after         func()
	consumeChecks int
}

func (a *approvalHook) Authorize(ctx context.Context, header InviteHeader, phase Phase, now time.Time) (Approval, error) {
	approval, err := a.base.Authorize(ctx, header, phase, now)
	if phase == ConsumePhase {
		a.consumeChecks++
		if a.consumeChecks == 2 {
			a.after()
		}
	}
	return approval, err
}

func TestConsumeRechecksClockAfterFinalAuthorityCallbackBeforeClaim(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	current := &approvalHook{base: f.auth, after: func() { f.now = f.now.Add(61 * time.Second) }}
	f.store.authority = current
	_, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence"))
	if !errors.Is(err, &Error{Reason: Expired}) || current.consumeChecks != 2 {
		t.Fatal("expired final authority callback reached receipt Claim", err)
	}
	if f.channel.claims != 0 || f.channel.outcome != ConsumeRetired || f.store.entries[inviteKey(invite.header)].State != Pending {
		t.Fatal("expired lease was claimed or was not retired")
	}
}
