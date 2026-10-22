package traversal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/pion/stun/v3"
	"golang.org/x/time/rate"
)

type transaction struct {
	raw               []byte
	remote            netip.AddrPort
	role              Role
	nominate, consent bool
	tries             int
	next, expires     time.Time
}
type candidateState struct {
	candidate           Candidate
	succeeded           bool
	attempts            int
	nominationRequested bool
	lastSuccess         time.Time
	mapped              netip.AddrPort
}
type Session struct {
	ctx                                              context.Context
	cancel                                           context.CancelFunc
	request                                          Check
	validateSource                                   func(context.Context, connectivity.Selection) error
	socket                                           *net.UDPConn
	mu                                               sync.Mutex
	state                                            State
	role                                             Role
	selected, selectedLocal                          netip.AddrPort
	lastConsent, nextConsent                         time.Time
	started                                          time.Time
	candidates                                       map[netip.AddrPort]*candidateState
	order                                            []netip.AddrPort
	pending                                          map[[12]byte]*transaction
	controlPackets, controlBytes, dataBytes, dropped uint64
	control, dataRate, dataPackets                   *rate.Limiter
	writeMu                                          sync.Mutex
	ready, done                                      chan struct{}
	readyOnce, closeOnce                             sync.Once
	wg                                               sync.WaitGroup
	cause                                            error
	taken                                            bool
	packets                                          chan []byte
	stopContext                                      func() bool
}

func unmapped(ep netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
}

// Start runs one agreed check on an exclusively owned native UDP socket and
// takes ownership of the socket on success. ctx bounds the session together
// with the check's expiry; validateSource re-checks the local source before
// payload moves. Every local candidate must be bound to that exact socket.
func Start(ctx context.Context, c Check, socket *net.UDPConn, validateSource func(context.Context, connectivity.Selection) error) (*Session, error) {
	if ctx == nil || ctx.Err() != nil || socket == nil || validateSource == nil || ValidateCheck(c) != nil {
		return nil, ErrInvalid
	}
	c = cloneCheck(c)
	address := unmapped(socket.LocalAddr().(*net.UDPAddr).AddrPort())
	if address.Addr() != c.Source.Address {
		return nil, ErrStale
	}
	for _, candidate := range c.Local.Candidates {
		if candidate.Base != address {
			return nil, ErrStale
		}
	}
	for _, candidate := range c.Remote.Candidates {
		if candidate.Endpoint.Addr().Is4() != address.Addr().Is4() {
			return nil, ErrUnsupported
		}
	}
	owned, cancel := context.WithDeadline(ctx, c.ExpiresAt)
	s := newSession(owned, cancel, c, validateSource, socket)
	s.start()
	return s, nil
}

func newSession(ctx context.Context, cancel context.CancelFunc, r Check, validateSource func(context.Context, connectivity.Selection) error, socket *net.UDPConn) *Session {
	b := r.Budget
	s := &Session{ctx: ctx, cancel: cancel, request: r, validateSource: validateSource, socket: socket, state: Checking, role: r.Role, started: time.Now(), candidates: map[netip.AddrPort]*candidateState{}, pending: map[[12]byte]*transaction{}, ready: make(chan struct{}), done: make(chan struct{}), packets: make(chan []byte, 16), control: rate.NewLimiter(rate.Limit(b.ControlRate), int(b.ControlRate)), dataRate: rate.NewLimiter(rate.Limit(b.DataByteRate), max(b.MaxPayload, int(min(b.DataByteRate, 1<<30)))), dataPackets: rate.NewLimiter(rate.Limit(b.DataPacketRate), int(b.DataPacketRate))}
	remote := append([]Candidate(nil), r.Remote.Candidates...)
	sort.SliceStable(remote, func(i, j int) bool { return remote[i].Priority > remote[j].Priority })
	for _, candidate := range remote {
		s.candidates[candidate.Endpoint] = &candidateState{candidate: candidate}
		s.order = append(s.order, candidate.Endpoint)
	}
	return s
}
func (s *Session) start() {
	s.wg.Add(2)
	s.stopContext = context.AfterFunc(s.ctx, func() { s.fail("lease_expired_or_owner_closed", ErrClosed) })
	go s.readLoop()
	go s.checkLoop()
	go func() {
		s.wg.Wait()
		if s.stopContext != nil {
			s.stopContext()
		}
		close(s.done)
	}()
}
func (s *Session) fail(code string, cause error) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.cause = &Failure{Code: code, CheckID: s.request.ID, Attempts: int(s.controlPackets), cause: cause}
		s.state = Failed
		s.pending = map[[12]byte]*transaction{}
		s.mu.Unlock()
		s.cancel()
		_ = s.socket.Close()
		s.readyOnce.Do(func() { close(s.ready) })
	})
}
func (s *Session) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.CloseContext(ctx)
}
func (s *Session) CloseContext(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if ctx == nil {
		return ErrInvalid
	}
	s.fail("closed", ErrClosed)
	select {
	case <-s.done:
		if s.stopContext != nil {
			s.stopContext()
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	code := ""
	var failure *Failure
	if errors.As(s.cause, &failure) {
		code = failure.Code
	}
	return Status{State: s.state, CheckID: s.request.ID, Generation: s.request.Local.SocketGeneration, Role: s.role, Local: s.selectedLocal, Remote: s.selected, ValidUntil: s.request.ExpiresAt, ControlPackets: s.controlPackets, ControlBytes: s.controlBytes, DataBytes: s.dataBytes, Dropped: s.dropped, FailureCode: code}
}

func (s *Session) Nominate(ctx context.Context) (*PacketLease, error) {
	if ctx == nil {
		return nil, ErrInvalid
	}
	select {
	case <-s.ready:
	case <-ctx.Done():
		s.fail("nomination_canceled", ctx.Err())
		return nil, ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cause != nil {
		return nil, s.cause
	}
	if s.state != Nominated || s.taken {
		return nil, ErrStale
	}
	s.taken = true
	return &PacketLease{session: s, changed: make(chan struct{})}, nil
}

func (s *Session) sendControl(raw []byte, remote netip.AddrPort) error {
	if len(raw) > MaxControlDatagram {
		return ErrInvalid
	}
	s.mu.Lock()
	b := s.request.Budget
	if s.cause != nil || s.ctx.Err() != nil {
		s.mu.Unlock()
		return ErrClosed
	}
	if s.controlPackets >= uint64(b.MaxControlPackets) || uint64(len(raw)) > b.MaxControlBytes-s.controlBytes {
		s.mu.Unlock()
		s.fail("control_budget_exhausted", ErrCapacity)
		return ErrCapacity
	}
	if !s.control.Allow() {
		s.mu.Unlock()
		return ErrCapacity
	}
	s.controlPackets++
	s.controlBytes += uint64(len(raw))
	s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.ctx.Err() != nil {
		return ErrClosed
	}
	_ = s.socket.SetWriteDeadline(minTime(s.request.ExpiresAt, time.Now().Add(time.Second)))
	n, err := s.socket.WriteToUDPAddrPort(raw, remote)
	if err != nil && !errors.Is(err, net.ErrClosed) && s.ctx.Err() == nil {
		// A local datagram drop is ordinary UDP loss. On Linux, conntrack
		// drops one side of a simultaneous bidirectional first exchange (an
		// insert clash) and sendto reports EPERM; that is exactly how
		// connectivity checks start. The transaction stays pending and is
		// retransmitted within the check budget, and a peer that is never
		// reachable still ends as udp_checks_exhausted.
		s.drop()
		return errControlDropped
	}
	if err != nil || n != len(raw) {
		s.fail("udp_send_failed", ErrNoPair)
		return ErrNoPair
	}
	return nil
}

var errControlDropped = errors.New("traversal: control datagram dropped locally")

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func (s *Session) checkLoop() {
	defer s.wg.Done()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case now := <-ticker.C:
			if err := s.advance(now); err != nil {
				code := "udp_checks_exhausted"
				if errors.Is(err, ErrConsent) {
					code = "consent_expired"
				}
				s.fail(code, err)
				return
			}
		}
	}
}
func (s *Session) advance(now time.Time) error {
	s.mu.Lock()
	if s.cause != nil {
		s.mu.Unlock()
		return ErrClosed
	}
	if s.state == Checking && now.Sub(s.started) >= s.request.Budget.CheckDuration {
		s.mu.Unlock()
		return ErrNoPair
	}
	if s.state == Nominated && now.Sub(s.lastConsent) >= 30*time.Second {
		s.mu.Unlock()
		return ErrConsent
	}
	var raw []byte
	var remote netip.AddrPort
	for id, tx := range s.pending {
		if now.Before(tx.next) {
			continue
		}
		if tx.consent || tx.tries >= 3 || !now.Before(tx.expires) {
			delete(s.pending, id)
			continue
		}
		tx.tries++
		tx.next = now.Add(time.Duration(1<<tx.tries) * 250 * time.Millisecond)
		raw, remote = tx.raw, tx.remote
		break
	}
	if raw == nil && len(s.pending) < MaxCandidates*2 {
		if s.state == Nominated {
			if !now.Before(s.nextConsent) {
				message, err := createCheck(s.request, s.role, false, true)
				if err != nil {
					s.mu.Unlock()
					return err
				}
				s.pending[message.TransactionID] = &transaction{raw: message.Raw, remote: s.selected, role: s.role, consent: true, tries: 1, next: now.Add(4 * time.Second), expires: now.Add(4 * time.Second)}
				raw, remote = message.Raw, s.selected
				s.nextConsent = now.Add(consentInterval())
			}
		} else {
			for _, address := range s.order {
				candidate := s.candidates[address]
				pending := false
				for _, tx := range s.pending {
					if tx.remote == address {
						pending = true
						break
					}
				}
				if pending {
					continue
				}
				nominate := candidate.succeeded && s.role == Controlling
				if candidate.succeeded && !nominate {
					continue
				}
				if candidate.attempts >= 3 {
					continue
				}
				message, err := createCheck(s.request, s.role, nominate, false)
				if err != nil {
					s.mu.Unlock()
					return err
				}
				candidate.attempts++
				s.pending[message.TransactionID] = &transaction{raw: message.Raw, remote: address, role: s.role, nominate: nominate, tries: 1, next: now.Add(500 * time.Millisecond), expires: now.Add(4 * time.Second)}
				raw, remote = message.Raw, address
				break
			}
		}
	}
	s.mu.Unlock()
	if raw != nil {
		err := s.sendControl(raw, remote)
		if errors.Is(err, ErrCapacity) || errors.Is(err, errControlDropped) {
			return nil
		}
		return err
	}
	return nil
}
func consentInterval() time.Duration {
	var raw [2]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return 5 * time.Second
	}
	return 4*time.Second + time.Duration(binary.BigEndian.Uint16(raw[:])%2001)*time.Millisecond
}

func (s *Session) readLoop() {
	defer s.wg.Done()
	buffer := make([]byte, max(s.request.Budget.MaxPayload, MaxControlDatagram)+1)
	for {
		n, remote, err := s.socket.ReadFromUDPAddrPort(buffer)
		if err != nil {
			s.fail("udp_socket_closed", ErrClosed)
			return
		}
		remote = unmapped(remote)
		s.mu.Lock()
		_, allowed := s.candidates[remote]
		selected := s.selected
		state := s.state
		s.mu.Unlock()
		if !allowed || state == Nominated && remote != selected {
			s.drop()
			continue
		}
		raw := buffer[:n]
		if stun.IsMessage(raw) {
			if n > MaxControlDatagram {
				s.drop()
				continue
			}
			s.handleControl(bytes.Clone(raw), remote)
			continue
		}
		if state != Nominated || n > s.request.Budget.MaxPayload {
			s.drop()
			continue
		}
		if err := s.chargeData(n); err != nil {
			s.drop()
			continue
		}
		select {
		case s.packets <- bytes.Clone(raw):
		default:
			s.drop()
		}
	}
}
func (s *Session) drop() { s.mu.Lock(); s.dropped++; s.mu.Unlock() }
func (s *Session) chargeData(size int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cause != nil || s.state != Nominated || s.ctx.Err() != nil || !time.Now().Before(s.request.ExpiresAt) || time.Since(s.lastConsent) >= 30*time.Second {
		return ErrClosed
	}
	if uint64(size) > s.request.Budget.MaxDataBytes-s.dataBytes {
		return ErrCapacity
	}
	if !s.dataPackets.Allow() || !s.dataRate.AllowN(time.Now(), size) {
		return ErrCapacity
	}
	s.dataBytes += uint64(size)
	return nil
}
func (s *Session) handleControl(raw []byte, remote netip.AddrPort) {
	s.mu.Lock()
	b := s.request.Budget
	if s.controlPackets >= uint64(b.MaxControlPackets) || uint64(len(raw)) > b.MaxControlBytes-s.controlBytes {
		s.mu.Unlock()
		s.fail("control_budget_exhausted", ErrCapacity)
		return
	}
	s.controlPackets++
	s.controlBytes += uint64(len(raw))
	s.mu.Unlock()
	var header stun.Message
	if stun.Decode(raw, &header) != nil {
		s.drop()
		return
	}
	if header.Type == stun.BindingRequest {
		s.handleRequest(raw, remote)
		return
	}
	s.handleResponse(raw, remote)
}
func (s *Session) handleRequest(raw []byte, remote netip.AddrPort) {
	check, err := parseCheck(raw, s.request)
	if err != nil {
		s.drop()
		return
	}
	s.mu.Lock()
	if s.cause != nil {
		s.mu.Unlock()
		return
	}
	if check.consent && s.state != Nominated {
		s.mu.Unlock()
		s.drop()
		return
	}
	conflict := false
	if !check.consent && s.state != Nominated {
		prior := s.role
		s.role, conflict = repairRole(s.role, check.role, s.request.TieBreaker, check.tie)
		if prior != s.role {
			s.pending = map[[12]byte]*transaction{}
			for _, candidate := range s.candidates {
				candidate.attempts = 0
			}
		}
	}
	if check.nominate && s.role != Controlled {
		conflict = true
	}
	if check.nominate && !conflict {
		s.candidates[remote].nominationRequested = true
	}
	s.mu.Unlock()
	response, err := checkResponse(s.request, check.message, remote, conflict)
	if err != nil {
		s.drop()
		return
	}
	if err := s.sendControl(response, remote); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if check.nominate && !conflict && s.candidates[remote].succeeded {
		s.selectLocked(remote)
	}
}
func (s *Session) handleResponse(raw []byte, remote netip.AddrPort) {
	m, err := authenticatedMessage(raw, s.request.Remote.Credentials.Password, s.request.Binding)
	if err != nil {
		s.drop()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx := s.pending[m.TransactionID]
	if tx == nil || tx.remote != remote || !time.Now().Before(tx.expires) {
		s.dropped++
		return
	}
	delete(s.pending, m.TransactionID)
	if m.Type == stun.BindingError {
		var code stun.ErrorCodeAttribute
		if code.GetFrom(m) != nil {
			return
		}
		if code.Code == stun.CodeRoleConflict && s.state == Checking && !tx.consent {
			if tx.role == Controlling {
				s.role = Controlled
			} else {
				s.role = Controlling
			}
			s.pending = map[[12]byte]*transaction{}
			for _, candidate := range s.candidates {
				candidate.attempts = 0
			}
		} else if s.state == Nominated {
			// Closing the owner context wakes the joined check/read loops; no
			// untracked per-packet goroutine is created from an error response.
			s.lastConsent = time.Now().Add(-30 * time.Second)
		}
		return
	}
	if m.Type != stun.BindingSuccess {
		return
	}
	var mapped stun.XORMappedAddress
	if mapped.GetFrom(m) != nil {
		return
	}
	ip, ok := netip.AddrFromSlice(mapped.IP)
	if !ok || mapped.Port < 1 || mapped.Port > 65535 {
		return
	}
	observed := netip.AddrPortFrom(ip.Unmap(), uint16(mapped.Port))
	localKnown := false
	for _, local := range s.request.Local.Candidates {
		if local.Endpoint == observed {
			localKnown = true
			break
		}
	}
	if !localKnown {
		s.dropped++
		return
	}
	candidate := s.candidates[remote]
	candidate.succeeded = true
	candidate.lastSuccess = time.Now()
	candidate.mapped = observed
	candidate.attempts = 0
	if s.state == Nominated {
		if remote == s.selected {
			s.lastConsent = time.Now()
		}
		return
	}
	if tx.nominate && s.role == Controlling || candidate.nominationRequested && s.role == Controlled {
		s.selectLocked(remote)
	}
}
func (s *Session) selectLocked(remote netip.AddrPort) {
	if s.state != Checking || s.cause != nil || !s.candidates[remote].succeeded {
		return
	}
	s.selected = remote
	s.selectedLocal = s.candidates[remote].mapped
	s.lastConsent = s.candidates[remote].lastSuccess
	s.nextConsent = time.Now().Add(consentInterval())
	s.state = Nominated
	s.pending = map[[12]byte]*transaction{}
	s.readyOnce.Do(func() { close(s.ready) })
}
