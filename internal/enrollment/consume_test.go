package enrollment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func TestPreparedGrantMustMatchExactAuthorizedRecipe(t *testing.T) {
	for _, variant := range []string{"id", "subject", "group", "parent", "expiry", "policy", "action", "scope", "sequence", "predecessor"} {
		t.Run(variant, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			var wire struct {
				addressbook.Header
				Payload   json.RawMessage `json:"canonical_payload"`
				Signature string          `json:"signature"`
			}
			_ = json.Unmarshal(f.issuer.record.Bytes(), &wire)
			var grant membership.MembershipGrant
			_ = json.Unmarshal(wire.Payload, &grant)
			switch variant {
			case "id":
				grant.ID = "another-grant"
				grant.ResourceID = grant.ID
				wire.StreamID, _ = addressbook.StreamID(wire.BookID, wire.Kind, wire.LogicalOwner, grant.ID)
			case "subject":
				grant.Subject = f.helper.Public()
			case "group":
				grant.Scope.Groups = []string{"group-b"}
			case "parent":
				grant.Parent = membership.GrantRef{}
			case "expiry":
				grant.ExpiresAt += 60
				wire.ValidUntil += 60
			case "policy":
				grant.PolicyEpoch++
			case "action":
				grant.Action = membership.Admin
			case "scope":
				grant.Scope.AnyAdmitSubject = true
			case "sequence":
				wire.Sequence++
			case "predecessor":
				wire.PreviousDigest = addressbook.Digest(strings.Repeat("d", 64))
			}
			raw, _ := canonical(grant)
			record, err := addressbook.Sign(wire.Header, raw, f.cfg.Signer, addressbook.DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			f.issuer.record = record
			if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); !errors.Is(err, &Error{Reason: Unauthorized}) {
				t.Fatal("wrong prepared membership committed", err)
			}
			if f.store.entries[inviteKey(invite.header)].State != Pending {
				t.Fatal("grant mismatch consumed pending state")
			}
		})
	}
}

func TestConsumeUsesTransactionAuthorityNotStalePreflightSnapshot(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	changed := &authorityFixture{state: f.auth.state, sponsor: f.auth.sponsor, helpers: f.auth.helpers, public: f.auth.public, keyID: f.auth.keyID, epoch: f.auth.epoch, grantID: f.auth.grantID, parent: f.auth.parent, start: f.auth.start, end: f.auth.end}
	changed.deny.Store(true)
	f.store.authority = changed
	if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); !errors.Is(err, &Error{Reason: Unauthorized}) {
		t.Fatal("stale preflight bypassed transaction authority", err)
	}
	if f.issuer.calls.Load() != 0 || f.store.entries[inviteKey(invite.header)].State != Pending {
		t.Fatal("revoked transaction issued membership")
	}
}

func TestRetainedReplayRecordsAreBounded(t *testing.T) {
	f := fixture(t)
	f.cfg.Limits.MaxPendingPerBook = 1
	f.cfg.Limits.MaxPendingPerSponsor = 1
	f.cfg.Limits.MaxRecordsPerBook = 1
	f.cfg.Limits.MaxRecordsPerSponsor = 1
	invite := f.issue()
	if _, err := Consume(context.Background(), f.cfg, invite.Bytes(), f.join, []byte("trusted-channel-test-evidence")); err != nil {
		t.Fatal(err)
	}
	request, key, err := NewJoin(f.root, f.book, "group-a", f.now, f.now.Add(10*time.Minute), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	join, err := VerifyJoin(request.Bytes(), f.book, f.root.NodeID(), f.now, f.limits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Issue(context.Background(), f.cfg, join, f.auth.helpers, f.now.Add(time.Minute), f.secret); !errors.Is(err, &Error{Reason: LimitExceeded}) {
		t.Fatal("consumed tombstone was forgotten to reclaim quota", err)
	}
}

func TestPrivateHandleCopiesShareDestructionAndRedaction(t *testing.T) {
	f := fixture(t)
	copyKey := *f.private
	copySecret := *f.secret
	for _, value := range []any{copyKey, copySecret, f.private, f.secret} {
		if _, err := json.Marshal(value); err == nil {
			t.Fatal("value copy serialized secret")
		}
		if output := fmt.Sprintf("%v %+v %#v", value, value, value); !strings.Contains(output, "REDACTED") || strings.Contains(output, "synthetic-sensitive") {
			t.Fatal("value copy leaked formatting")
		}
	}
	f.private.Destroy()
	if _, err := copyKey.ExportForSecretStore(); err == nil {
		t.Fatal("copied private handle survived destruction")
	}
	f.secret.Destroy()
	if _, err := copySecret.CopyForBootstrap(); err == nil {
		t.Fatal("copied bootstrap secret survived destruction")
	}
	var zero PrivateKey
	zero.Destroy()
	if _, err := zero.ExportForSecretStore(); err == nil {
		t.Fatal("zero private handle exported")
	}
}
