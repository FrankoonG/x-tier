package bootstrapauth

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/enrollment"
)

type receiptVerifier struct{ s *serverSession }
type consumeLease struct{ s *serverSession }

func (s *serverSession) call() (ConsumeCall, error) {
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	if s.invalid || s.ctx.Err() != nil || s.owner.cfg.Revocation.Err() != nil || s.generation != s.owner.generation || s.state != proven || !s.deadline.After(s.owner.cfg.Clock()) {
		return ConsumeCall{}, ErrReceipt
	}
	s.state = reserved
	return ConsumeCall{s: s, recipe: clone(s.recipe), evidence: append([]byte(nil), s.evidence...)}, nil
}
func (v *receiptVerifier) Verify(ctx context.Context, invite enrollment.VerifiedInvite, evidence []byte, now time.Time) (enrollment.ChannelBinding, enrollment.ConsumeLease, error) {
	if v == nil || v.s == nil || ctx == nil {
		return enrollment.ChannelBinding{}, nil, ErrReceipt
	}
	s := v.s
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	if ctx.Err() != nil || s.ctx.Err() != nil || s.owner.cfg.Revocation.Err() != nil || s.invalid || s.generation != s.owner.generation || s.state != reserved || s.lease != nil || invite.Digest() != s.invite.Digest() || !bytes.Equal(evidence, s.evidence) || !s.deadline.After(now) || !s.deadline.After(s.owner.cfg.Clock()) {
		return enrollment.ChannelBinding{}, nil, ErrReceipt
	}
	s.lease = &consumeLease{s: s}
	return s.binding, s.lease, nil
}
func (l *consumeLease) Claim(ctx context.Context, expected enrollment.ChannelBinding, grant addressbook.SignedRecord, now time.Time) error {
	if l == nil || l.s == nil || ctx == nil {
		return ErrReceipt
	}
	s := l.s
	var envelope struct {
		addressbook.Header
		Payload   json.RawMessage `json:"canonical_payload"`
		Signature string          `json:"signature"`
	}
	if json.Unmarshal(grant.Bytes(), &envelope) != nil {
		return ErrReceipt
	}
	recipePayload, err := canon(s.recipe.Payload)
	if err != nil || envelope.Header != s.recipe.Header || !bytes.Equal(recipePayload, envelope.Payload) {
		return ErrReceipt
	}
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	if ctx.Err() != nil || s.ctx.Err() != nil || s.owner.cfg.Revocation.Err() != nil || s.invalid || s.state != reserved || s.lease != l || s.generation != s.owner.generation || expected != s.binding || !s.deadline.After(now) || !s.deadline.After(s.owner.cfg.Clock()) {
		return ErrReceipt
	}
	s.state = claimed
	return nil
}
func (l *consumeLease) Settle(outcome enrollment.ConsumeOutcome) {
	if l == nil || l.s == nil {
		return
	}
	s := l.s
	s.owner.mu.Lock()
	defer s.owner.mu.Unlock()
	if s.lease != l || s.state == committed || s.state == retired {
		return
	}
	switch outcome {
	case enrollment.ConsumeCommitted:
		if s.state == claimed || s.state == uncertain {
			s.state = committed
		}
	case enrollment.ConsumeUncertain:
		if s.state == claimed {
			s.state = uncertain
		}
	case enrollment.ConsumeRetired:
		if s.state == reserved || s.state == claimed {
			s.state = retired
		}
	}
}
