package rendradapter

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

const (
	// ingressListenWindow bounds how long a carrier may take to present its
	// first frame. It exceeds Rendr's own handshake bound, so a carrier whose
	// first frame is an OPEN has been admitted or refused by then.
	ingressListenWindow = openHandshakeTimeout
	// ingressAcceptTimeout bounds a pending session that X-Tier has not yet
	// decided; Rendr then answers the dialer with CAPACITY.
	ingressAcceptTimeout = 5 * time.Second
)

// carrierIngress binds one authenticated carrier to one push-only Rendr
// Listener. Rendr admits a new session on the Listener whose carrier carried
// its first OPEN, so a PendingConn or PendingPacket returned by this Listener
// is attributable to exactly this carrier and its origin claim. A carrier
// admits at most one session: the claim is consumed by the first OPEN,
// whatever the decision. Carriers that join an existing session (JOIN) are
// routed by Rendr and never reach Accept.
type carrierIngress struct {
	owner    *Runtime
	claim    OriginClaim
	listener *rendr.Listener

	mu        sync.Mutex
	decided   bool
	pending   bool // counted in owner.pendingIngress
	listening bool
	gone      bool
	timer     *time.Timer
}

// admitCarrier performs X-Tier's carrier admission (claim capacity and the
// carrier's own Rendr Listener) before the carrier reaches Rendr.
func (r *Runtime) admitCarrier(claim OriginClaim) (*carrierIngress, error) {
	if r == nil || r.rt == nil {
		return nil, errors.New("rendradapter: runtime unavailable")
	}
	r.ingressMu.Lock()
	defer r.ingressMu.Unlock()
	if r.closing.Load() {
		return nil, net.ErrClosed
	}
	if r.pendingIngress >= MaxAcceptedSessions {
		return nil, errors.New("rendradapter: carrier claim capacity reached")
	}
	ln, err := r.rt.Listen(rendr.ListenConfig{AcceptBacklog: 1, AcceptTimeout: ingressAcceptTimeout})
	if err != nil {
		if !r.closing.Load() {
			r.recordError(runtimeErrorInternal)
			r.acceptFailed.Store(true)
		}
		return nil, err
	}
	i := &carrierIngress{owner: r, claim: claim, listener: ln, pending: true, listening: true}
	if r.ingresses == nil {
		r.ingresses = make(map[*carrierIngress]struct{})
	}
	r.ingresses[i] = struct{}{}
	r.pendingIngress++
	r.wg.Add(2)
	go i.acceptLoop(false)
	go i.acceptLoop(true)
	return i, nil
}

// handle transfers conn to Rendr. Rendr owns and closes it afterwards, also
// when Handle fails.
func (i *carrierIngress) handle(conn net.Conn) error {
	wrapped := &ingressCarrier{Conn: conn, ingress: i}
	if err := i.listener.Handle(wrapped); err != nil {
		_ = wrapped.Close()
		return err
	}
	i.mu.Lock()
	if i.listening && !i.gone {
		i.timer = time.AfterFunc(ingressListenWindow, i.stopListening)
	}
	i.mu.Unlock()
	return nil
}

func (i *carrierIngress) acceptLoop(packet bool) {
	defer i.owner.wg.Done()
	for {
		if packet {
			pending, err := i.listener.AcceptPacket(i.owner.ctx)
			if err != nil {
				return
			}
			i.owner.admitPacket(i, pending)
			continue
		}
		pending, err := i.listener.Accept(i.owner.ctx)
		if err != nil {
			return
		}
		i.owner.admitStream(i, pending)
	}
}

// decide consumes the carrier's claim. Only the first OPEN may use it.
func (i *carrierIngress) decide() bool {
	i.mu.Lock()
	first := !i.decided
	i.decided = true
	i.mu.Unlock()
	i.releasePending()
	return first
}

func (i *carrierIngress) releasePending() {
	i.mu.Lock()
	release := i.pending
	i.pending = false
	i.mu.Unlock()
	if release {
		i.owner.ingressMu.Lock()
		i.owner.pendingIngress--
		i.owner.ingressMu.Unlock()
	}
}

// stopListening closes the carrier's Listener: no further session can be
// admitted through this carrier. Confirmed sessions and JOINs on live
// carriers are unaffected (Rendr Listener.Close contract).
func (i *carrierIngress) stopListening() {
	i.mu.Lock()
	listening := i.listening
	i.listening = false
	timer := i.timer
	i.mu.Unlock()
	if timer != nil {
		timer.Stop()
	}
	if listening {
		_ = i.listener.Close()
	}
}

// carrierGone runs once the carrier connection was closed (by Rendr, by the
// owner, or after a failed handoff). It releases the carrier's admission.
func (i *carrierIngress) carrierGone() {
	i.mu.Lock()
	already := i.gone
	i.gone = true
	i.mu.Unlock()
	if already {
		return
	}
	i.stopListening()
	i.releasePending()
	i.owner.ingressMu.Lock()
	delete(i.owner.ingresses, i)
	i.owner.ingressMu.Unlock()
}

func (r *Runtime) closeIngresses() {
	r.ingressMu.Lock()
	current := make([]*carrierIngress, 0, len(r.ingresses))
	for i := range r.ingresses {
		current = append(current, i)
	}
	r.ingressMu.Unlock()
	for _, i := range current {
		i.stopListening()
	}
}

// ingressCarrier reports Rendr's close of an admitted carrier. Rendr uses
// embedder conns only through net.Conn.
type ingressCarrier struct {
	net.Conn
	ingress *carrierIngress
	once    sync.Once
}

func (c *ingressCarrier) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.ingress.carrierGone)
	return err
}

func (r *Runtime) admitStream(i *carrierIngress, pending *rendr.PendingConn) {
	if !i.decide() {
		_ = pending.Reject(rejectDuplicateOpen, rejectMessage(rejectDuplicateOpen))
		r.recordError(runtimeErrorProtocol)
		return
	}
	// The carrier admits no further session once this one is decided. The
	// Listener closes only after Confirm or Reject: closing it earlier would
	// answer this pending session CAPACITY.
	defer i.stopListening()
	claim := i.claim
	if string(pending.Metadata()) != streamSessionMetadata {
		_ = pending.Reject(rejectInvalidRequest, rejectMessage(rejectInvalidRequest))
		r.recordError(runtimeErrorProtocol)
		return
	}
	if code, err := r.admitClaim(claim); err != nil {
		_ = pending.Reject(code, rejectMessage(code))
		return
	}
	conn, err := pending.Confirm()
	if err != nil {
		r.abandonAdopted(claim)
		return
	}
	session := r.trackAccepted(claim, conn)
	r.runAccepted(claim, func() error {
		defer r.untrackAccepted(session)
		return r.serveAcceptedContext(session.ctx, conn, claim)
	})
}

func (r *Runtime) admitPacket(i *carrierIngress, pending *rendr.PendingPacket) {
	if !i.decide() {
		_ = pending.Reject(rejectDuplicateOpen, rejectMessage(rejectDuplicateOpen))
		r.recordError(runtimeErrorProtocol)
		return
	}
	defer i.stopListening()
	claim := i.claim
	r.dialMu.RLock()
	dialer := r.packetEgressDialer
	r.dialMu.RUnlock()
	if dialer == nil {
		_ = pending.Reject(rejectUnsupported, rejectMessage(rejectUnsupported))
		r.recordError(runtimeErrorProtocol)
		return
	}
	if string(pending.Metadata()) != packetSessionMetadata || pending.MaxPayload() < MaxPacketPayload+packetHeader {
		_ = pending.Reject(rejectInvalidRequest, rejectMessage(rejectInvalidRequest))
		r.recordError(runtimeErrorProtocol)
		return
	}
	if code, err := r.admitClaim(claim); err != nil {
		_ = pending.Reject(code, rejectMessage(code))
		return
	}
	packet, err := pending.Confirm()
	if err != nil {
		r.abandonAdopted(claim)
		return
	}
	session := r.trackAccepted(claim, packet)
	r.runAccepted(claim, func() error {
		defer r.untrackAccepted(session)
		err := r.servePacket(packet, claim, dialer)
		if r.ctx.Err() != nil {
			return nil
		}
		return err
	})
}

// admitClaim validates the carrier's origin and moves it into the accepted
// session accounting. The PendingConn is confirmed only after it succeeded.
func (r *Runtime) admitClaim(claim OriginClaim) (uint32, error) {
	if err := claim.Validate(); err != nil {
		r.recordError(runtimeErrorProtocol)
		return rejectOrigin, err
	}
	if err := r.beginAcceptedSession(); err != nil {
		if errors.Is(err, ErrSessionCapacity) || errors.Is(err, net.ErrClosed) {
			return rejectCapacity, err
		}
		r.recordError(runtimeErrorProtocol)
		return rejectOrigin, err
	}
	return 0, nil
}

func (r *Runtime) abandonAdopted(OriginClaim) {
	r.wg.Done()
	r.finishSession(&r.activeAccepted)
}

func (r *Runtime) runAccepted(claim OriginClaim, serve func() error) {
	go func() {
		defer r.wg.Done()
		defer r.finishSession(&r.activeAccepted)
		if err := serve(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
			r.recordError(categoryOf(err))
		}
	}()
}

// acceptedSession is one confirmed passive session and the origin claim it
// was admitted under. ctx is the session's flow context; done closes once
// X-Tier stopped serving the session, which also closed its egress.
type acceptedSession struct {
	claim  OriginClaim
	conn   io.Closer
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func (r *Runtime) trackAccepted(claim OriginClaim, conn io.Closer) *acceptedSession {
	parent := r.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	session := &acceptedSession{claim: claim, conn: conn, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	r.acceptedMu.Lock()
	if r.accepted == nil {
		r.accepted = make(map[*acceptedSession]struct{})
	}
	r.accepted[session] = struct{}{}
	r.acceptedMu.Unlock()
	return session
}

func (r *Runtime) untrackAccepted(session *acceptedSession) {
	r.acceptedMu.Lock()
	delete(r.accepted, session)
	r.acceptedMu.Unlock()
	session.cancel()
	session.once.Do(func() { close(session.done) })
}

// RevokeOrigins ends every accepted session whose origin claim matches: its
// flow context is cancelled, which stops a pending egress dial, and the
// session is reset (a packet session is closed). Sessions admitted from
// other carriers keep running, and no client session is touched. It
// returns once X-Tier has stopped serving every matched session, so their
// egress connections are closed, or with ErrRevocationIncomplete when ctx
// ends first.
//
// A session confirmed after the snapshot is not ended here; its egress is
// refused by the egress dialer, which re-checks the claim on every dial.
func (r *Runtime) RevokeOrigins(ctx context.Context, match func(OriginClaim) bool) error {
	if r == nil || match == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(ErrRevocationIncomplete, errors.New("rendradapter: nil revocation context"))
	}
	r.acceptedMu.Lock()
	revoked := make([]*acceptedSession, 0)
	for session := range r.accepted {
		if match(session.claim) {
			revoked = append(revoked, session)
		}
	}
	r.acceptedMu.Unlock()
	for _, session := range revoked {
		session.cancel()
		conn := session.conn
		r.scheduleSessionTask(func() { _ = abortRendrConnection(conn, r, abortRevoked) })
	}
	for _, session := range revoked {
		select {
		case <-session.done:
		case <-ctx.Done():
			return errors.Join(ErrRevocationIncomplete, ctx.Err())
		}
	}
	return nil
}
