package bootstrapauth

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

type providerFixture struct {
	f     *enrollmentFixture
	until time.Time
}

func (p *providerFixture) Snapshot(ctx context.Context, join enrollment.VerifiedJoin, h enrollment.InviteHeader, _ Phase, now time.Time) (SecuritySnapshot, error) {
	a, err := p.f.auth.Authorize(ctx, h, enrollment.VerifyPhase, now)
	if err != nil {
		return SecuritySnapshot{}, err
	}
	keys, _ := p.f.auth.state.KeySet(p.f.sponsor.NodeID())
	return SecuritySnapshot{Admin: p.f.sponsor.NodeID(), PolicyEpoch: 1, KeyContext: nodekeys.VerificationContext{TrustedRoot: keys.Root(), ExpectedBookID: string(p.f.book), ExpectedNodeID: p.f.sponsor.NodeID(), AcceptedEpoch: keys.Public().Epoch, AcceptedDigest: keys.Digest(), Now: now}, TrustBindingDigest: addressbook.Digest(strings.Repeat("d", 64)), TrustValidUntil: p.until, Admit: a.Sponsor, Helper: a.Helpers[0]}, nil
}

type recipesFixture struct{ f *enrollmentFixture }

func (p recipesFixture) PrepareRecipe(context.Context, enrollment.VerifiedJoin, enrollment.VerifiedInvite, time.Time) (GrantRecipe, error) {
	var r struct {
		addressbook.Header
		Payload json.RawMessage `json:"canonical_payload"`
	}
	if json.Unmarshal(p.f.issuer.record.Bytes(), &r) != nil {
		return GrantRecipe{}, ErrConfig
	}
	var recipe GrantRecipe
	recipe.Header = r.Header
	_ = json.Unmarshal(r.Payload, &recipe.Payload)
	return recipe, nil
}

type consumerFixture struct {
	f      *enrollmentFixture
	mu     sync.Mutex
	call   ConsumeCall
	before func(ConsumeCall)
}

func (c *consumerFixture) Consume(ctx context.Context, call ConsumeCall) (Artifacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.call = call
	if c.before != nil {
		c.before(call)
	}
	c.f.store.channel = call.ChannelVerifier()
	cfg := c.f.cfg
	cfg.Clock = time.Now
	receipt, err := enrollment.Consume(ctx, cfg, call.Invite().Bytes(), call.Join(), call.Evidence())
	if err != nil {
		return Artifacts{}, err
	}
	c.f.store.mu.Lock()
	entry := c.f.store.entries[receipt.Key]
	c.f.store.mu.Unlock()
	return Artifacts{Membership: append([]byte(nil), entry.Membership...)}, nil
}
func sessionConfigs(t *testing.T) (*enrollmentFixture, ServerConfig, ClientConfig, *consumerFixture) {
	t.Helper()
	f := fixture(t)
	invite := f.verify(f.issue())
	keys, _ := f.auth.state.KeySet(f.sponsor.NodeID())
	rev := context.Background()
	provider := &providerFixture{f: f, until: f.now.Add(10 * time.Minute)}
	consumer := &consumerFixture{f: f}
	limits := Limits{MaxSessions: 4, SessionBudget: 5 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}
	server := ServerConfig{BookID: f.book, ServerNodeID: f.sponsor.NodeID(), ServerKeySet: keys, Material: f.serverMaterial, Authority: f.auth, AuthProvider: provider, Recipes: recipesFixture{f}, Consumer: consumer, Revocation: rev, Clock: time.Now, Limits: limits, EnrollmentLimits: f.limits}
	applicant, err := NewApplicantAuthenticator(f.root, f.private)
	if err != nil {
		t.Fatal(err)
	}
	client := ClientConfig{BookID: f.book, ServerNodeID: f.sponsor.NodeID(), ServerKeySet: keys, Join: f.join, Invite: invite, Ingress: ActualIngress{Helper: f.sponsor.NodeID(), InboundID: "bootstrap-entry", Service: enrollment.BootstrapService}, Authority: f.auth, AuthProvider: provider, Authenticator: applicant, Revocation: rev, Clock: time.Now, Limits: limits, EnrollmentLimits: f.limits}
	return f, server, client, consumer
}

type endpointResult struct {
	out Outcome
	err error
}

func runPair(t *testing.T, server ServerConfig, client ClientConfig) (endpointResult, endpointResult, *ServerOwner) {
	t.Helper()
	owner, err := NewServerOwner(server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	a, b := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	done := make(chan endpointResult, 1)
	go func() { out, err := owner.Accept(ctx, b, client.Ingress); done <- endpointResult{out, err} }()
	out, err := RunClient(ctx, a, client)
	var sr endpointResult
	select {
	case sr = <-done:
	case <-ctx.Done():
		t.Fatal("server leaked")
	}
	return endpointResult{out, err}, sr, owner
}

func TestRealTLSBootstrapAndAtomicReceipt(t *testing.T) {
	f, server, client, consumer := sessionConfigs(t)
	cr, sr, owner := runPair(t, server, client)
	if cr.err != nil || sr.err != nil {
		t.Fatalf("TLS client=%v server=%v", cr.err, sr.err)
	}
	if cr.out.State != "membership-prepared" || cr.out.MembershipDigest != f.issuer.record.Digest() || sr.out.MembershipDigest != cr.out.MembershipDigest || owner.InUse() != 0 {
		t.Fatal("TLS/atomic consume result missing")
	}
	consumer.mu.Lock()
	call := consumer.call
	consumer.mu.Unlock()
	if _, _, err := call.ChannelVerifier().Verify(context.Background(), client.Invite, call.Evidence(), time.Now()); !errors.Is(err, ErrReceipt) {
		t.Fatal("committed TLS receipt replayed")
	}
}

func TestWrongApplicantRootAndEnrollmentPrivateKeyFail(t *testing.T) {
	for _, variant := range []string{"root", "enrollment", "pin", "ingress", "expired-proof"} {
		t.Run(variant, func(t *testing.T) {
			f, server, client, _ := sessionConfigs(t)
			switch variant {
			case "root":
				client.Authenticator, _ = NewApplicantAuthenticator(testRoot(t, 99), f.private)
			case "enrollment":
				_, key, err := enrollment.NewJoin(f.root, f.book, "group-a", time.Now(), time.Now().Add(time.Minute), f.limits)
				if err != nil {
					t.Fatal(err)
				}
				defer key.Destroy()
				client.Authenticator, _ = NewApplicantAuthenticator(f.root, key)
			case "pin":
				_, set, err := nodekeys.Generate(f.sponsor, nodekeys.GenerationOptions{BookID: string(f.book), Epoch: 1, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)})
				if err != nil {
					t.Fatal(err)
				}
				other, err := nodekeys.Verify(set.Bytes(), nodekeys.VerificationContext{TrustedRoot: f.sponsor.Public(), ExpectedBookID: string(f.book), ExpectedNodeID: f.sponsor.NodeID(), Now: time.Now()})
				if err != nil {
					t.Fatal(err)
				}
				client.ServerKeySet = other
			case "ingress":
				client.Ingress.InboundID = "admin-entry"
			case "expired-proof":
				client.AuthProvider = &providerFixture{f: f, until: time.Now().Add(-time.Second)}
			}
			cr, sr, owner := runPair(t, server, client)
			if cr.err == nil || cr.out.State != "" || sr.out.State == "membership-prepared" || owner.InUse() != 0 || f.issuer.calls.Load() != 0 {
				t.Fatalf("%s accepted client=%v server=%v", variant, cr.err, sr.err)
			}
		})
	}
}

type noDeadlineConn struct{ net.Conn }

func (noDeadlineConn) SetDeadline(time.Time) error      { return nil }
func (noDeadlineConn) SetReadDeadline(time.Time) error  { return nil }
func (noDeadlineConn) SetWriteDeadline(time.Time) error { return nil }

func TestServerWatchdogAndCapacityBoundStalledTLS(t *testing.T) {
	_, server, client, _ := sessionConfigs(t)
	server.Limits.MaxSessions = 1
	server.Limits.SessionBudget = 150 * time.Millisecond
	owner, err := NewServerOwner(server)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close(context.Background())
	a, b := net.Pipe()
	defer a.Close()
	done := make(chan error, 1)
	go func() { _, err := owner.Accept(context.Background(), noDeadlineConn{b}, client.Ingress); done <- err }()
	deadline := time.Now().Add(time.Second)
	for owner.InUse() != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	x, y := net.Pipe()
	defer x.Close()
	if _, err := owner.Accept(context.Background(), y, client.Ingress); !errors.Is(err, ErrCapacity) {
		t.Fatal("stalled handshake bypassed quota", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("stalled handshake succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("no-op deadline stalled owner watchdog")
	}
	if owner.InUse() != 0 {
		t.Fatal("stalled handshake leaked slot")
	}
}

func TestReceiptClaimCancellationAndUnknownSettlement(t *testing.T) {
	for _, stage := range []string{"before-claim", "after-claim", "definite-failure", "unknown", "unknown-before-publish"} {
		t.Run(stage, func(t *testing.T) {
			f, server, client, consumer := sessionConfigs(t)
			var owner *ServerOwner
			consumer.before = func(call ConsumeCall) {
				owner = call.s.owner
				if stage == "before-claim" {
					f.issuer.beforeReturn = owner.Invalidate
				} else if stage == "after-claim" {
					f.store.beforeCommit = owner.Invalidate
				} else if stage == "definite-failure" {
					f.store.failCommit = true
				} else if stage == "unknown-before-publish" {
					f.store.uncertainBeforePublish = true
				} else {
					f.store.uncertain = true
				}
			}
			cr, sr, _ := runPair(t, server, client)
			consumer.mu.Lock()
			call := consumer.call
			consumer.mu.Unlock()
			if call.s == nil {
				t.Fatalf("no real TLS receipt produced: %v %v", cr.err, sr.err)
			}
			call.s.owner.mu.Lock()
			state := call.s.state
			call.s.owner.mu.Unlock()
			switch stage {
			case "before-claim":
				if state != retired || len(f.store.entries[enrollment.InviteKey{BookID: f.book, InviteID: client.Invite.Header().InviteID, IntendedNode: f.root.NodeID()}].Membership) != 0 {
					t.Fatal("canceled pre-claim session consumed")
				}
			case "after-claim":
				if state != committed {
					t.Fatal("post-claim disconnect rewound durable consumption", state)
				}
			case "definite-failure":
				if state != retired || cr.out.State != "rejected" {
					t.Fatal("definite failure did not retire", state, cr.err, sr.err)
				}
			case "unknown", "unknown-before-publish":
				if state != uncertain || cr.out.State != "commit-unknown" {
					t.Fatal("unknown outcome downgraded", state, cr.err, sr.err)
				}
				lease := call.s.lease
				lease.Settle(enrollment.ConsumeRetired)
				call.s.owner.mu.Lock()
				still := call.s.state
				call.s.owner.mu.Unlock()
				if still != uncertain {
					t.Fatal("unknown returned to retryable state")
				}
			}
		})
	}
}
