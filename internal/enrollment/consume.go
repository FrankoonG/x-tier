package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func inviteKey(header InviteHeader) InviteKey {
	return InviteKey{header.BookID, header.InviteID, header.IntendedNode}
}

// Issue returns a directed invite only after the sponsor's protected store
// atomically registers its pending ID and unique join-request binding.
func Issue(ctx context.Context, cfg Config, join VerifiedJoin, helpers []Helper, expires time.Time, bootstrap *Secret) (Invite, error) {
	if cfg.Store == nil || ctx == nil {
		return Invite{}, fail(NotPending)
	}
	invite, err := buildInvite(ctx, cfg, join, helpers, expires, bootstrap)
	if err != nil {
		return Invite{}, err
	}
	err = cfg.Store.Transact(ctx, func(tx Transaction) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if tx == nil {
			return fail(NotPending)
		}
		now := cfg.Clock()
		if err := validateHeader(invite.header, join, now, cfg.Limits); err != nil {
			return err
		}
		if _, err := approved(ctx, tx.Authority(), invite.header, IssuePhase, now); err != nil {
			return err
		}
		if _, found, err := tx.FindJoin(invite.header.BookID, invite.header.JoinDigest); err != nil {
			return err
		} else if found {
			return fail(Replay)
		}
		if _, found, err := tx.Get(inviteKey(invite.header)); err != nil {
			return err
		} else if found {
			return fail(Replay)
		}
		book, sponsor, err := tx.PendingCount(invite.header.BookID, invite.header.Sponsor)
		if err != nil {
			return err
		}
		if book < 0 || sponsor < 0 || book >= cfg.Limits.MaxPendingPerBook || sponsor >= cfg.Limits.MaxPendingPerSponsor {
			return fail(LimitExceeded)
		}
		storedBook, storedSponsor, err := tx.StoredCount(invite.header.BookID, invite.header.Sponsor)
		if err != nil {
			return err
		}
		if storedBook < book || storedSponsor < sponsor || storedBook >= cfg.Limits.MaxRecordsPerBook || storedSponsor >= cfg.Limits.MaxRecordsPerSponsor {
			return fail(LimitExceeded)
		}
		return tx.CreatePending(Entry{Key: inviteKey(invite.header), Sponsor: invite.header.Sponsor, JoinDigest: invite.header.JoinDigest, InviteDigest: invite.digest, InviteWire: invite.Bytes(), JoinWire: join.Bytes(), ExpiresAt: invite.header.ExpiresAt, State: Pending})
	})
	if err != nil {
		return Invite{}, err
	}
	return invite, nil
}

// Consume is sponsor-only. Durable replay state and the grant bytes commit in
// the same externally protected transaction. A raw leaf credential, encrypted
// token, valid signed invite, or caller-supplied status never suffices.
func Consume(ctx context.Context, cfg Config, wire []byte, join VerifiedJoin, evidence []byte) (Receipt, error) {
	if ctx == nil || cfg.Clock == nil || cfg.Store == nil || !cfg.Limits.valid() {
		return Receipt{}, fail(ChannelRequired)
	}
	if len(evidence) == 0 || len(evidence) > cfg.Limits.MaxProofBytes {
		return Receipt{}, fail(LimitExceeded)
	}
	invite, err := VerifyInvite(ctx, wire, join, cfg.Sponsor, cfg.Authority, cfg.Clock(), cfg.Limits)
	if err != nil {
		return Receipt{}, err
	}
	var receipt Receipt
	var lease ConsumeLease
	// Until the storage adapter returns a known outcome, an interrupted call
	// cannot promise rollback. This also avoids reopening a claimed receipt if
	// an adapter unexpectedly panics; its owner remains responsible for cleanup.
	outcome := ConsumeUncertain
	defer func() {
		if lease != nil {
			lease.Settle(outcome)
		}
	}()
	err = cfg.Store.Transact(ctx, func(tx Transaction) error {
		if tx == nil {
			return fail(NotPending)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		now := cfg.Clock()
		if err := validateHeader(invite.header, join, now, cfg.Limits); err != nil {
			return err
		}
		approval, err := approved(ctx, tx.Authority(), invite.header, ConsumePhase, now)
		if err != nil {
			return err
		}
		entry, found, err := tx.Get(inviteKey(invite.header))
		if err != nil {
			return err
		}
		if !found {
			return fail(NotPending)
		}
		if entry.State != Pending {
			return fail(Replay)
		}
		if entry.Key != inviteKey(invite.header) || entry.Sponsor != cfg.Sponsor || entry.InviteDigest != invite.digest || entry.JoinDigest != join.digest || !bytes.Equal(entry.InviteWire, invite.wire) || !bytes.Equal(entry.JoinWire, join.wire) || entry.ExpiresAt != invite.header.ExpiresAt || len(entry.Membership) != 0 {
			return fail(WrongBinding)
		}
		channelVerifier, issuer := tx.Channel(), tx.Issuer()
		if channelVerifier == nil || issuer == nil {
			return fail(ChannelRequired)
		}
		channel, reserved, err := channelVerifier.Verify(ctx, invite, append([]byte(nil), evidence...), now)
		lease = reserved
		if err != nil || lease == nil {
			return fail(ChannelRequired)
		}
		if channel.BookID != invite.header.BookID || channel.InviteID != invite.header.InviteID || channel.IntendedNode != invite.header.IntendedNode || channel.EnrollmentKey != invite.header.EnrollmentKey || channel.Sponsor != cfg.Sponsor || channel.Service != BootstrapService || !slices.Contains(invite.header.Helpers, channel.Helper) || !validHex(string(channel.Binding), 32) || !channel.ValidUntil.After(now) {
			return fail(ChannelRequired)
		}
		if !channelAuthorityMatches(channel, invite.header, approval) {
			return fail(ChannelRequired)
		}
		grant, err := issuer.Prepare(ctx, invite, channel, now)
		if err != nil {
			return err
		}
		if !grantMatchesInvite(grant, invite, approval, now) {
			return fail(Unauthorized)
		}
		// Preparation may take time. Recheck authorization/lease before the
		// transaction commits; issuer side effects outside this tx are forbidden.
		current := cfg.Clock()
		if !channel.ValidUntil.After(current) {
			return fail(Expired)
		}
		if err := validateHeader(invite.header, join, current, cfg.Limits); err != nil {
			return err
		}
		latest, err := approved(ctx, tx.Authority(), invite.header, ConsumePhase, current)
		if err != nil {
			return err
		}
		if !grantMatchesInvite(grant, invite, latest, current) {
			return fail(Unauthorized)
		}
		if !channelAuthorityMatches(channel, invite.header, latest) {
			return fail(ChannelRequired)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		// This owner-atomic claim is deliberately after preparation and the
		// latest transaction authority check. A stale Verify result alone
		// cannot authorize a receipt whose generation was invalidated meanwhile.
		claimTime := cfg.Clock()
		if !channel.ValidUntil.After(claimTime) || validateHeader(invite.header, join, claimTime, cfg.Limits) != nil || !grantMatchesInvite(grant, invite, latest, claimTime) {
			return fail(Expired)
		}
		if err := lease.Claim(ctx, channel, grant, claimTime); err != nil {
			return fail(ChannelRequired)
		}
		entry.State = Consumed
		entry.Membership = grant.Bytes()
		entry.ChannelBinding = channel.Binding
		if err := tx.CommitConsumed(entry); err != nil {
			return err
		}
		receipt = Receipt{Key: entry.Key, InviteDigest: entry.InviteDigest, MembershipDigest: grant.Digest(), State: "consumed-membership-prepared"}
		return nil
	})
	if err != nil {
		if !errors.Is(err, &Error{Reason: CommitUnknown}) {
			outcome = ConsumeRetired
		}
		return Receipt{}, err
	}
	outcome = ConsumeCommitted
	return receipt, nil
}

func channelAuthorityMatches(channel ChannelBinding, header InviteHeader, approval Approval) bool {
	if !validHex(string(channel.TrustBindingDigest), 32) || channel.TrustBindingDigest != approval.TrustBindingDigest || !validHex(string(channel.SponsorCapabilityDigest), 32) || channel.SponsorCapabilityDigest != approval.Sponsor.Decision().CapabilityDigest {
		return false
	}
	index := slices.Index(header.Helpers, channel.Helper)
	return index >= 0 && index < len(approval.Helpers) && validHex(string(channel.HelperCapabilityDigest), 32) && channel.HelperCapabilityDigest == approval.Helpers[index].Decision().CapabilityDigest
}

func grantMatchesInvite(grant addressbook.SignedRecord, invite VerifiedInvite, approval Approval, now time.Time) bool {
	h := grant.Header()
	expected := invite.header
	if h.BookID != expected.BookID || h.Kind != addressbook.MembershipGrant || h.SignerNodeID != string(expected.Sponsor) || h.LogicalOwner != string(expected.Sponsor) || h.SignerKeyID != expected.SignerKeyID || h.KeyEpoch != expected.SignerEpoch || h.Sequence != 1 || h.PreviousDigest != "" || h.ValidUntil <= uint64(now.Unix()) || h.IssuedAt > uint64(now.Unix()) {
		return false
	}
	var record struct {
		addressbook.Header
		Payload   json.RawMessage `json:"canonical_payload"`
		Signature string          `json:"signature"`
	}
	if json.Unmarshal(grant.Bytes(), &record) != nil {
		return false
	}
	var p membership.MembershipGrant
	if strict(record.Payload, &p, 16<<10) != nil {
		return false
	}
	return p.Version == membership.Version && p.BookID == expected.BookID && p.Issuer == expected.Sponsor && p.Subject == invite.join.body.Identity && p.ID == p.ResourceID && p.ID == approval.MembershipGrantID && p.Action == membership.Admit && p.PolicyEpoch == approval.MembershipPolicyEpoch && p.Parent == approval.MembershipParent && p.NotBefore == approval.MembershipNotBefore && p.ExpiresAt == approval.MembershipExpiresAt && p.ExpiresAt == h.ValidUntil && !p.Scope.AnyAdmitSubject && len(p.Scope.AdmitSubjects) == 1 && p.Scope.AdmitSubjects[0] == expected.IntendedNode && len(p.Scope.Groups) == 1 && p.Scope.Groups[0] == expected.Group && len(p.Scope.Targets) == 0 && len(p.Scope.Resources) == 0 && len(p.Scope.Operations) == 0
}
