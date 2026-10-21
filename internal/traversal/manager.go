package traversal

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"golang.org/x/time/rate"
)

type Manager struct {
	options  Options
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	sessions map[*Session]struct{}
	sockets  map[*net.UDPConn]struct{}
	closed   bool
	control  *rate.Limiter
}

func New(ctx context.Context, options Options) (*Manager, error) {
	if ctx == nil || ctx.Err() != nil || options.Authorize == nil || options.Replay == nil {
		return nil, ErrInvalid
	}
	if options.ValidateSource == nil {
		options.ValidateSource = connectivity.ValidateSelection
	}
	if options.MaxSessions == 0 {
		options.MaxSessions = MaxSessions
	}
	if options.MaxPerPeer == 0 {
		options.MaxPerPeer = min(4, options.MaxSessions)
	}
	if options.MaxPerBook == 0 {
		options.MaxPerBook = min(16, options.MaxSessions)
	}
	if options.MaxPerTarget == 0 {
		options.MaxPerTarget = min(8, options.MaxSessions)
	}
	if options.MaxPerInitiator == 0 {
		options.MaxPerInitiator = min(8, options.MaxSessions)
	}
	if options.MaxPerHelper == 0 {
		options.MaxPerHelper = min(16, options.MaxSessions)
	}
	if options.ControlRate == 0 {
		options.ControlRate = 100
	}
	if options.ReservedControlBytes == 0 {
		options.ReservedControlBytes = 8 << 20
	}
	if options.ReservedDataByteRate == 0 {
		options.ReservedDataByteRate = 1 << 30
	}
	if options.MaxSessions < 1 || options.MaxSessions > MaxSessions || options.MaxPerPeer < 1 || options.MaxPerPeer > options.MaxSessions || options.MaxPerBook < 1 || options.MaxPerBook > options.MaxSessions || options.MaxPerTarget < 1 || options.MaxPerTarget > MaxSessions || options.MaxPerInitiator < 1 || options.MaxPerInitiator > MaxSessions || options.MaxPerHelper < 1 || options.MaxPerHelper > MaxSessions || options.ControlRate > 1000 {
		return nil, ErrInvalid
	}
	owned, cancel := context.WithCancel(ctx)
	m := &Manager{options: options, ctx: owned, cancel: cancel, sessions: map[*Session]struct{}{}, sockets: map[*net.UDPConn]struct{}{}, control: rate.NewLimiter(rate.Limit(options.ControlRate), int(options.ControlRate))}
	return m, nil
}
func (m *Manager) authorize(ctx context.Context, r Request) (Evidence, error) {
	limited, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	e, err := m.options.Authorize(limited, cloneRequest(r))
	if err != nil || limited.Err() != nil || e.TicketDigest != TicketDigest(r.Ticket) || !token(e.Generation, 128) || e.Revocation == nil || e.Revocation.Err() != nil || e.ValidUntil.Before(r.Ticket.ExpiresAt) {
		return Evidence{}, ErrDenied
	}
	if err := m.options.ValidateSource(limited, r.Source); err != nil {
		return Evidence{}, ErrStale
	}
	return e, nil
}

// Start transfers one exclusively owned native UDP socket on success. It binds
// every local candidate to that exact socket before claiming the durable ticket.
// Concurrent receive loops and shared QUIC/WG sockets are not supported here.
func (m *Manager) Start(ctx context.Context, r Request, socket *net.UDPConn) (*Session, error) {
	if m == nil || ctx == nil || socket == nil || ValidateRequest(r) != nil {
		return nil, ErrInvalid
	}
	ctx, cancelStart := context.WithTimeout(ctx, 5*time.Second)
	defer cancelStart()
	r = cloneRequest(r)
	address := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	address = unmapped(address)
	if address.Addr() != r.Source.Address {
		return nil, ErrStale
	}
	for _, c := range r.Local.Candidates {
		if c.Base != address {
			return nil, ErrStale
		}
	}
	for _, c := range r.Remote.Candidates {
		if c.Endpoint.Addr().Is4() != address.Addr().Is4() {
			return nil, ErrUnsupported
		}
	}
	e, err := m.authorize(ctx, r)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return nil, ErrClosed
	}
	if _, used := m.sockets[socket]; used {
		return nil, ErrCapacity
	}
	peers, books, targets, initiators := 0, 0, 0, 0
	helperCounts := map[string]int{}
	controlBytes, dataRate := r.Ticket.Budget.MaxControlBytes, r.Ticket.Budget.DataByteRate
	for session := range m.sessions {
		existing := session.request
		if existing.Remote.NodeID == r.Remote.NodeID {
			peers++
		}
		if existing.Ticket.BookID == r.Ticket.BookID {
			books++
		}
		if existing.Ticket.Target == r.Ticket.Target {
			targets++
		}
		if existing.Ticket.Initiator == r.Ticket.Initiator {
			initiators++
		}
		for _, helper := range existing.Ticket.Helpers {
			helperCounts[string(helper)]++
		}
		controlBytes += existing.Ticket.Budget.MaxControlBytes
		dataRate += existing.Ticket.Budget.DataByteRate
	}
	if len(m.sessions) >= m.options.MaxSessions || peers >= m.options.MaxPerPeer || books >= m.options.MaxPerBook || targets >= m.options.MaxPerTarget || initiators >= m.options.MaxPerInitiator || controlBytes > m.options.ReservedControlBytes || dataRate > m.options.ReservedDataByteRate {
		return nil, ErrCapacity
	}
	for _, helper := range r.Ticket.Helpers {
		if helperCounts[string(helper)] >= m.options.MaxPerHelper {
			return nil, ErrCapacity
		}
	}
	// Failed starts still consume their ticket. A caller cannot repeat a budget
	// with the same signed offer after an uncertain disk or transmission result.
	if err := m.options.Replay.Claim(ctx, r.Ticket.ID, e.TicketDigest, r.Ticket.ExpiresAt.Add(time.Minute)); err != nil {
		return nil, errors.Join(ErrReplay, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	owned, cancel := context.WithDeadline(m.ctx, r.Ticket.ExpiresAt)
	s := newSession(m, owned, cancel, r, e, socket)
	m.sessions[s] = struct{}{}
	m.sockets[socket] = struct{}{}
	s.start()
	return s, nil
}
func (m *Manager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalid
	}
	m.mu.Lock()
	m.closed = true
	m.cancel()
	sessions := make([]*Session, 0, len(m.sessions))
	for session := range m.sessions {
		sessions = append(sessions, session)
	}
	m.mu.Unlock()
	var err error
	for _, session := range sessions {
		err = errors.Join(err, session.CloseContext(ctx))
	}
	return err
}
func (m *Manager) release(s *Session) {
	m.mu.Lock()
	delete(m.sessions, s)
	delete(m.sockets, s.socket)
	m.mu.Unlock()
}
