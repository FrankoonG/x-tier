package bootstrapauth

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
)

type phaseProvider struct {
	base   AuthProvider
	before func(Phase)
	reject Phase
}

func (p phaseProvider) Snapshot(ctx context.Context, join enrollment.VerifiedJoin, h enrollment.InviteHeader, phase Phase, now time.Time) (SecuritySnapshot, error) {
	if p.before != nil {
		p.before(phase)
	}
	if phase == p.reject {
		return SecuritySnapshot{}, ErrAuthority
	}
	return p.base.Snapshot(ctx, join, h, phase, now)
}

func requireClientUncertain(t *testing.T, cr endpointResult, invite enrollment.VerifiedInvite) {
	t.Helper()
	if cr.err == nil || cr.out.State != "commit-unknown" || cr.out.Reason != "commit-unknown" || cr.out.InviteDigest != invite.Digest() || !isNonce(cr.out.InstanceID, 16) {
		t.Fatal("proof submission uncertainty missing", cr.out.State, cr.err)
	}
	if cr.out.MembershipDigest != "" || cr.out.CheckpointDigest != "" || len(cr.out.Membership) != 0 || len(cr.out.Checkpoint) != 0 {
		t.Fatal("uncertain outcome retained unverified artifacts")
	}
}

func TestClientLostResultAfterCommitRequiresReconciliation(t *testing.T) {
	for _, mode := range []string{"lost-result", "local-view-changed"} {
		t.Run(mode, func(t *testing.T) {
			f, server, client, consumer := sessionConfigs(t)
			if mode == "lost-result" {
				server.Consumer = consumeFunc(func(ctx context.Context, call ConsumeCall) (Artifacts, error) {
					artifacts, err := consumer.Consume(ctx, call)
					if err == nil {
						call.s.owner.Invalidate()
					} // Close only after real consumption settled committed.
					return artifacts, err
				})
			} else {
				client.AuthProvider = phaseProvider{base: client.AuthProvider, reject: ResultPhase}
			}
			cr, sr, _ := runPair(t, server, client)
			requireClientUncertain(t, cr, client.Invite)
			consumer.mu.Lock()
			call := consumer.call
			consumer.mu.Unlock()
			if call.s == nil {
				t.Fatal("fixture never completed live proof")
			}
			call.s.owner.mu.Lock()
			receiptState := call.s.state
			call.s.owner.mu.Unlock()
			f.store.mu.Lock()
			stored := f.store.entries[enrollment.InviteKey{BookID: f.book, InviteID: client.Invite.Header().InviteID, IntendedNode: f.root.NodeID()}]
			f.store.mu.Unlock()
			if receiptState != committed || stored.State != enrollment.Consumed || len(stored.Membership) == 0 || f.issuer.calls.Load() != 1 {
				t.Fatal("reply fault happened before confirmed consumption", receiptState, sr.err)
			}
			if mode == "local-view-changed" && (sr.err != nil || sr.out.State != "membership-prepared") {
				t.Fatal("server did not send a complete result", sr.err)
			}
			if _, _, err := call.ChannelVerifier().Verify(context.Background(), client.Invite, call.Evidence(), time.Now()); !errors.Is(err, ErrReceipt) {
				t.Fatal("lost result permitted receipt replay")
			}
		})
	}
}

type partialProofWriteConn struct {
	net.Conn
	fail atomic.Bool
}

func (c *partialProofWriteConn) Write(p []byte) (int, error) {
	if !c.fail.Load() {
		return c.Conn.Write(p)
	}
	part := max(1, len(p)/2)
	n, _ := c.Conn.Write(p[:part])
	_ = c.Conn.Close()
	return n, errors.New("synthetic partial proof record write")
}

func TestClientPartialProofWriteConservativelyReturnsUnknown(t *testing.T) {
	f, server, client, _ := sessionConfigs(t)
	owner, err := NewServerOwner(server)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	a, b := net.Pipe()
	raw := &partialProofWriteConn{Conn: a}
	client.AuthProvider = phaseProvider{base: client.AuthProvider, before: func(phase Phase) {
		if phase == ProofPhase {
			raw.fail.Store(true)
		}
	}}
	done := make(chan endpointResult, 1)
	go func() {
		out, err := owner.Accept(context.Background(), b, client.Ingress)
		done <- endpointResult{out, err}
	}()
	out, err := RunClient(context.Background(), raw, client)
	requireClientUncertain(t, endpointResult{out, err}, client.Invite)
	sr := takeServer(t, done)
	if sr.err == nil || f.issuer.calls.Load() != 0 {
		t.Fatal("partial proof unexpectedly consumed", sr.err)
	}
}
