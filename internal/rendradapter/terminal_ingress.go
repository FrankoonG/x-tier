package rendradapter

import (
	"context"
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/nodesession"
)

const OriginAssuranceNodeSession = "node_session"

// TerminalIngress owns one exact SecureConn and the Runtime that will consume
// it. Reservation succeeds before a channel-bound proof is sent; no arbitrary
// runtime string supplied by a caller can enter that proof.
type TerminalIngress struct {
	owner                     *Runtime
	conn                      *nodesession.Conn
	instance, id              [16]byte
	mu                        sync.Mutex
	started, injected, closed bool
	acceptedReserved          bool
	flowAdopted               bool
	flowDone                  chan struct{}
	receipt                   nodesession.TerminalReceipt
	ingress                   *carrierIngress
	stopRuntime               func() bool
	stopTimer                 *time.Timer
	once                      sync.Once
}

func (*TerminalIngress) String() string               { return "[REDACTED reserved terminal ingress]" }
func (*TerminalIngress) GoString() string             { return "[REDACTED reserved terminal ingress]" }
func (*TerminalIngress) MarshalJSON() ([]byte, error) { return nil, nodesession.ErrIngress }

// ReserveTerminal transfers the exact connection's ownership on success.
// The trusted gate must already have verified the actual HopSession ingress.
func (r *Runtime) ReserveTerminal(conn *nodesession.Conn) (*TerminalIngress, error) {
	if r == nil || conn == nil || !conn.TerminalProofRequired() {
		return nil, nodesession.ErrIngress
	}
	binding := conn.Binding()
	if binding.Mode != nodesession.Terminal || binding.Service != nodesession.Rendr {
		return nil, nodesession.ErrIngress
	}
	if _, server := conn.Ingress(); !server {
		return nil, nodesession.ErrIngress
	}
	if _, err := conn.Proof(); err != nil {
		return nil, err
	}
	actual, err := r.LocalInstanceID()
	if err != nil {
		return nil, err
	}
	var id [16]byte
	for id == ([16]byte{}) {
		if _, err := rand.Read(id[:]); err != nil {
			return nil, err
		}
	}
	reservation := &TerminalIngress{owner: r, conn: conn, instance: [16]byte(actual), id: id, flowDone: make(chan struct{})}
	r.secureMu.Lock()
	defer r.secureMu.Unlock()
	if r.closing.Load() || r.acceptFailed.Load() || len(r.secureIngress) >= MaxAcceptedSessions {
		return nil, ErrSessionCapacity
	}
	r.admissionMu.Lock()
	if r.closing.Load() || r.activeAccepted.Load()+r.reservedAccepted >= MaxAcceptedSessions {
		r.admissionMu.Unlock()
		return nil, ErrSessionCapacity
	}
	r.reservedAccepted++
	reservation.acceptedReserved = true
	r.admissionMu.Unlock()
	if err := conn.ClaimTerminalReservation(id); err != nil {
		r.admissionMu.Lock()
		r.reservedAccepted--
		r.admissionMu.Unlock()
		return nil, err
	}
	if r.secureIngress == nil {
		r.secureIngress = map[*TerminalIngress]struct{}{}
	}
	r.secureIngress[reservation] = struct{}{}
	r.secureWG.Add(1)
	// Cancellation signals close the TLS transport and join its authorizer and
	// monitor. The Runtime cannot release ownership before this join completes.
	reservation.mu.Lock()
	reservation.stopRuntime = context.AfterFunc(r.ctx, func() { _ = reservation.Close() })
	reservation.stopTimer = time.AfterFunc(openHandshakeTimeout, func() { _ = reservation.Close() })
	reservation.mu.Unlock()
	return reservation, nil
}

// Accept admits the carrier (its own Rendr Listener and claim), sends the
// proof, and only then hands this same secure connection to Rendr. It may be
// called once. On failure the reservation closes the connection; a caller
// must never fall back to a bearer-only ingress.
func (i *TerminalIngress) Accept(ctx context.Context) (resultErr error) {
	if i == nil || ctx == nil {
		return nodesession.ErrIngress
	}
	i.mu.Lock()
	if i.started || i.closed {
		i.mu.Unlock()
		return nodesession.ErrIngress
	}
	i.started = true
	i.mu.Unlock()
	defer func() {
		if resultErr != nil {
			_ = i.Close()
		}
	}()
	actual, err := i.owner.LocalInstanceID()
	if err != nil || [16]byte(actual) != i.instance {
		return nodesession.ErrIngress
	}
	binding := i.conn.Binding()
	ingress, ok := i.conn.Ingress()
	if !ok {
		return nodesession.ErrIngress
	}
	claim := OriginClaim{Assurance: OriginAssuranceNodeSession, ClaimedPeerNodeID: binding.SourceNodeID.String(), InboundTag: ingress.InboundID, PrincipalHandle: ingress.AccountHandle, secure: i}
	// X-Tier's claim, carrier Listener and session quota admission complete
	// BEFORE proof success. The carrier reaches Rendr only after the proof:
	// until then no Rendr byte is read from or written to it, so the proof
	// exchange stays exclusively in nodesession. Rendr's own PREFACE and the
	// session's bound InstanceID are then checked by the dialer before any
	// business OPEN.
	admitted, err := i.owner.admitCarrier(claim)
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.ingress = admitted
	closed := i.closed
	i.mu.Unlock()
	if closed {
		admitted.carrierGone()
		return nodesession.ErrIngress
	}
	receipt, err := i.conn.ServerTerminalProof(ctx, i.instance, i.id, time.Now().Add(nodesession.MaxSessionLifetime), func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		i.mu.Lock()
		closed := i.closed
		i.mu.Unlock()
		if closed {
			return nodesession.ErrIngress
		}
		actual, err := i.owner.LocalInstanceID()
		if err != nil || [16]byte(actual) != i.instance {
			return nodesession.ErrIngress
		}
		return nil
	})
	if err != nil {
		return err
	}
	i.mu.Lock()
	if i.closed {
		i.mu.Unlock()
		return nodesession.ErrIngress
	}
	i.receipt = receipt
	i.injected = true
	if i.stopTimer != nil {
		i.stopTimer.Stop()
	}
	i.mu.Unlock()
	if err := admitted.handle(i.conn); err != nil {
		return err
	}
	// Wait ownership belongs to the reservation until the actual TLS session
	// closes. Application admission and Runtime shutdown both retain that owner.
	go func() { <-i.conn.Done(); _ = i.Close() }()
	return nil
}

func (i *TerminalIngress) validate() error {
	if i == nil || i.owner == nil {
		return nodesession.ErrIngress
	}
	i.mu.Lock()
	closed, adopted, receipt := i.closed, i.flowAdopted, i.receipt
	i.mu.Unlock()
	if closed && !adopted {
		return nodesession.ErrIngress
	}
	actual, err := i.owner.LocalInstanceID()
	if err != nil || [16]byte(actual) != i.instance || receipt.RuntimeInstance() != i.instance || receipt.Reservation() != i.id {
		return nodesession.ErrIngress
	}
	if adopted {
		// A verified flow retains its original authority across carrier loss.
		// The receipt cannot be renewed by transport recovery; book revocation
		// and its original deadline still terminate the complete application.
		if i.conn.AuthorityContext().Err() != nil || !time.Now().Before(receipt.ValidUntil()) {
			return nodesession.ErrIngress
		}
		select {
		case <-i.flowDone:
			return nodesession.ErrIngress
		default:
			return nil
		}
	}
	return receipt.Current(i.conn)
}

func (i *TerminalIngress) Close() error {
	if i == nil {
		return nil
	}
	var result error
	i.once.Do(func() {
		i.mu.Lock()
		i.closed = true
		admitted := i.ingress
		reserved := i.acceptedReserved
		adopted := i.flowAdopted
		i.acceptedReserved = false
		timer, stop := i.stopTimer, i.stopRuntime
		i.mu.Unlock()
		if timer != nil {
			timer.Stop()
		}
		if stop != nil {
			stop()
		}
		// Conn.CloseContext joins all in-flight operations. Keep the Runtime's
		// reservation if a transport does not finish; shutdown reports incomplete.
		result = i.conn.CloseContext(context.Background())
		if adopted {
			<-i.flowDone
		}
		if reserved {
			i.owner.admissionMu.Lock()
			i.owner.reservedAccepted--
			i.owner.admissionMu.Unlock()
		}
		if admitted != nil {
			admitted.carrierGone()
		}
		i.owner.secureMu.Lock()
		delete(i.owner.secureIngress, i)
		i.owner.secureMu.Unlock()
		i.owner.secureWG.Done()
	})
	return result
}

func (r *Runtime) adoptAcceptedClaim(claim OriginClaim) error {
	if claim.secure == nil {
		return r.beginAcceptedSession()
	}
	i := claim.secure
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.owner != r || i.closed || !i.acceptedReserved {
		return nodesession.ErrIngress
	}
	r.admissionMu.Lock()
	defer r.admissionMu.Unlock()
	if r.closing.Load() {
		return net.ErrClosed
	}
	r.reservedAccepted--
	i.acceptedReserved = false
	i.flowAdopted = true
	r.activeAccepted.Add(1)
	r.totalAccepted.Add(1)
	r.activeSessions++
	r.wg.Add(1)
	return nil
}

func finishSecureFlow(claim OriginClaim) {
	if claim.secure != nil {
		close(claim.secure.flowDone)
	}
}

func (r *Runtime) acceptedFlowContext(claim OriginClaim) (context.Context, func()) {
	if claim.secure == nil {
		return r.ctx, func() {}
	}
	i := claim.secure
	i.mu.Lock()
	until := i.receipt.ValidUntil()
	i.mu.Unlock()
	ctx, cancel := context.WithDeadline(r.ctx, until)
	stop := context.AfterFunc(i.conn.AuthorityContext(), cancel)
	return ctx, func() { stop(); cancel() }
}

type authorityFlowConn struct {
	net.Conn
	ctx context.Context
}

func (c *authorityFlowConn) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.Conn.Read(p)
	if canceled := c.ctx.Err(); canceled != nil {
		return 0, canceled
	}
	return n, err
}
func (c *authorityFlowConn) Write(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}
func (c *authorityFlowConn) CloseWrite() error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	if half, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return ErrHalfCloseUnsupported
}

func (r *Runtime) closeTerminalIngress() {
	r.secureMu.Lock()
	current := make([]*TerminalIngress, 0, len(r.secureIngress))
	for reservation := range r.secureIngress {
		current = append(current, reservation)
	}
	r.secureMu.Unlock()
	for _, reservation := range current {
		go func() { _ = reservation.Close() }()
	}
}

// SecureCarrier verifies terminal identity before the caller returns a factory
// success to Rendr. Failure closes the secure connection without a plaintext
// fallback. The returned value is still the original TLS-record connection.
func SecureCarrier(ctx context.Context, conn *nodesession.Conn, expectedRuntime [16]byte) (*nodesession.Conn, error) {
	if conn == nil || !conn.TerminalProofRequired() {
		return nil, nodesession.ErrIngress
	}
	receipt, err := conn.ClientTerminalProof(ctx, expectedRuntime)
	if err == nil {
		err = receipt.Current(conn)
	}
	if err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	return conn, nil
}
