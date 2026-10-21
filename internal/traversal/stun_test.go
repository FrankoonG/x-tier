package traversal

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/pion/stun/v3"
)

func TestSTUNCheckAuthenticatesRoleNominationAndTicket(t *testing.T) {
	a, b, _, _ := fixtureRequests(t)
	message, err := createCheck(a, Controlling, true, false)
	if err != nil {
		t.Fatal(err)
	}
	check, err := parseCheck(message.Raw, b)
	if err != nil || check.role != Controlling || !check.nominate || check.tie != a.TieBreaker {
		t.Fatal("valid authenticated request rejected", err)
	}
	for name, change := range map[string]func(Request) Request{
		"wrong-password": func(r Request) Request { r.Local.Credentials.Password = "a-different-private-password"; return r },
		"wrong-username": func(r Request) Request { r.Local.Credentials.UsernameFragment = "other-fragment"; return r },
		"other-ticket":   func(r Request) Request { r.Ticket.ID = "other-ticket"; return r },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseCheck(bytes.Clone(message.Raw), change(b)); err == nil {
				t.Fatal("check crossed credential/ticket boundary")
			}
		})
	}
	tampered := bytes.Clone(message.Raw)
	tampered[len(tampered)-1] ^= 1
	if _, err := parseCheck(tampered, b); err == nil {
		t.Fatal("invalid fingerprint accepted")
	}
	if _, err := parseCheck(append(bytes.Clone(message.Raw), 0, 0, 0, 0), b); err == nil {
		t.Fatal("trailing data accepted")
	}
}

func TestUnsignedNominationAfterIntegrityCannotInfluenceChecks(t *testing.T) {
	a, b, _, _ := fixtureRequests(t)
	digest, _ := hex.DecodeString(TicketDigest(a.Ticket))
	message, err := stun.Build(stun.TransactionID, stun.BindingRequest, stun.NewUsername(b.Local.Credentials.UsernameFragment+":"+a.Local.Credentials.UsernameFragment), stun.RawAttribute{Type: ticketAttribute, Value: digest}, stun.NewShortTermIntegrity(b.Local.Credentials.Password), stun.RawAttribute{Type: stun.AttrUseCandidate}, stun.Fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseCheck(message.Raw, b); !errors.Is(err, ErrIntegrity) {
		t.Fatal("uncovered USE-CANDIDATE after HMAC changed nomination", err)
	}
}

func TestRoleConflictResolutionMatchesRFC8445(t *testing.T) {
	for _, test := range []struct {
		local, remote Role
		left, right   uint64
		want          Role
		conflict      bool
	}{
		{Controlling, Controlling, 200, 100, Controlling, true},
		{Controlling, Controlling, 100, 200, Controlled, false},
		{Controlled, Controlled, 200, 100, Controlling, false},
		{Controlled, Controlled, 100, 200, Controlled, true},
		{Controlling, Controlled, 200, 100, Controlling, false},
	} {
		role, conflict := repairRole(test.local, test.remote, test.left, test.right)
		if role != test.want || conflict != test.conflict {
			t.Fatal("role conflict incorrectly widened simultaneous controllers", role, conflict)
		}
	}
}

type rendezvousFixture struct {
	reply  []byte
	called int
}

func (r *rendezvousFixture) Exchange(context.Context, []byte) ([]byte, error) {
	r.called++
	return bytes.Clone(r.reply), nil
}
func TestRendezvousRequiresBilateralSignedTicketAndExactCandidates(t *testing.T) {
	a, _, _, _ := fixtureRequests(t)
	local := Signal{Ticket: a.Ticket, Peer: a.Local, Proof: []byte("local-signed-ticket")}
	remote := Signal{Ticket: a.Ticket, Peer: a.Remote, Proof: []byte("target-signed-accept")}
	raw, err := EncodeSignal(remote)
	if err != nil {
		t.Fatal(err)
	}
	transport := &rendezvousFixture{reply: raw}
	checks := 0
	verify := func(_ context.Context, signal Signal) error {
		checks++
		if len(signal.Proof) == 0 {
			return ErrDenied
		}
		return nil
	}
	got, err := ExchangeRendezvous(context.Background(), transport, local, verify)
	if err != nil || checks != 2 || got.Peer.NodeID != remote.Peer.NodeID {
		t.Fatal("verified rendezvous did not preserve remote", err)
	}
	remote.Peer.Candidates[0].ValidUntil = remote.Peer.Candidates[0].ValidUntil.Add(time.Second)
	transport.reply, _ = EncodeSignal(remote)
	if _, err := ExchangeRendezvous(context.Background(), transport, local, verify); !errors.Is(err, ErrDenied) {
		t.Fatal("candidate mutation escaped signed digest", err)
	}
	before := transport.called
	if _, err := ExchangeRendezvous(context.Background(), transport, local, func(context.Context, Signal) error { return ErrDenied }); !errors.Is(err, ErrDenied) || transport.called != before {
		t.Fatal("unapproved local offer was transmitted")
	}
	duplicate := bytes.Replace(raw, []byte(`"ticket":`), append([]byte(`"proof":"AA==","ticket":`)), 1)
	if _, err := DecodeSignal(duplicate); err == nil {
		t.Fatal("duplicate rendezvous field accepted")
	}
}
