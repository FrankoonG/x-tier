package bootstrapauth

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/enrollment"
)

type ServerOwner struct {
	mu         sync.Mutex
	cfg        ServerConfig
	closing    bool
	generation uint64
	active     map[*serverSession]struct{}
	changed    chan struct{}
}
type serverSession struct {
	authMu     sync.Mutex
	owner      *ServerOwner
	raw        net.Conn
	tls        *tls.Conn
	ctx        context.Context
	cancel     context.CancelFunc
	closeOnce  sync.Once
	deadline   time.Time
	join       enrollment.VerifiedJoin
	invite     enrollment.VerifiedInvite
	ingress    ActualIngress
	view       securityView
	recipe     GrantRecipe
	binding    enrollment.ChannelBinding
	evidence   []byte
	instance   string
	transcript [32]byte
	state      receiptState
	lease      *consumeLease
	generation uint64
	invalid    bool
}
type receiptState uint8

const (
	unproved receiptState = iota
	proven
	reserved
	claimed
	committed
	retired
	uncertain
)

func NewServerOwner(cfg ServerConfig) (*ServerOwner, error) {
	if !validLimits(cfg.Limits) || cfg.Clock == nil || cfg.Revocation == nil || cfg.AuthProvider == nil || cfg.Authority == nil || cfg.Recipes == nil || cfg.Consumer == nil || cfg.Material == nil || !keysetFor(cfg.BookID, cfg.ServerNodeID, cfg.ServerKeySet) {
		return nil, ErrConfig
	}
	return &ServerOwner{cfg: cfg, generation: 1, active: map[*serverSession]struct{}{}, changed: make(chan struct{})}, nil
}
func (o *ServerOwner) InUse() int { o.mu.Lock(); defer o.mu.Unlock(); return len(o.active) }
func (o *ServerOwner) Invalidate() {
	o.mu.Lock()
	o.generation++
	sessions := make([]*serverSession, 0, len(o.active))
	for s := range o.active {
		s.invalid = true
		if s.state < claimed {
			s.state = retired
		}
		sessions = append(sessions, s)
	}
	o.mu.Unlock()
	for _, s := range sessions {
		s.cancel()
		s.closeRaw()
	}
}
func (o *ServerOwner) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	o.mu.Lock()
	o.closing = true
	o.mu.Unlock()
	o.Invalidate()
	for {
		o.mu.Lock()
		if len(o.active) == 0 {
			o.mu.Unlock()
			return nil
		}
		changed := o.changed
		o.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
func (s *serverSession) closeRaw() { s.closeOnce.Do(func() { _ = s.raw.Close() }) }
func (o *ServerOwner) begin(parent context.Context, raw net.Conn) (*serverSession, error) {
	if parent == nil || raw == nil {
		return nil, ErrConfig
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closing || o.cfg.Revocation.Err() != nil {
		return nil, ErrClosed
	}
	if len(o.active) >= o.cfg.Limits.MaxSessions {
		return nil, ErrCapacity
	}
	ctx, cancel := context.WithTimeout(parent, o.cfg.Limits.SessionBudget)
	deadline, _ := ctx.Deadline()
	s := &serverSession{owner: o, raw: raw, ctx: ctx, cancel: cancel, deadline: deadline, generation: o.generation}
	o.active[s] = struct{}{}
	return s, nil
}
func (s *serverSession) finish() {
	s.cancel()
	s.closeRaw()
	s.owner.mu.Lock()
	if s.state < claimed {
		s.state = retired
	} else if s.state == claimed {
		// An interrupted consumer that did not settle cannot promise rollback.
		s.state = uncertain
	}
	delete(s.owner.active, s)
	close(s.owner.changed)
	s.owner.changed = make(chan struct{})
	clear(s.evidence)
	s.owner.mu.Unlock()
}
func watch(ctx, revocation context.Context, close func()) func() {
	done := make(chan struct{})
	stop := make(chan struct{})
	go func() {
		defer closeChan(done)
		select {
		case <-ctx.Done():
			close()
		case <-revocation.Done():
			close()
		case <-stop:
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { closeChan(stop) }); <-done }
}
func closeChan(ch chan struct{}) { close(ch) }
func (s *serverSession) check(phase Phase) error {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	if s.owner.cfg.Revocation.Err() != nil {
		return ErrAuthority
	}
	s.owner.mu.Lock()
	invalid := s.invalid || s.generation != s.owner.generation
	s.owner.mu.Unlock()
	if invalid {
		return ErrAuthority
	}
	view, end, err := snapshot(s.ctx, s.owner.cfg.AuthProvider, s.join, s.invite, phase, s.owner.cfg.Clock(), s.owner.cfg.Limits.AuthorizationBudget, s.owner.cfg.BookID, s.owner.cfg.ServerNodeID, s.owner.cfg.ServerKeySet, s.ingress)
	if err != nil {
		return err
	}
	if view != s.view || !end.After(s.owner.cfg.Clock()) {
		return ErrAuthority
	}
	return nil
}
