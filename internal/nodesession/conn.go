package nodesession

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// Proof is an opaque channel-bound value, not an independently replayable
// identity signature or a Rendr TerminalProof. Verification requires the same
// live, currently authorized Conn.
type Proof struct{ channel, binding [32]byte }

func (Proof) MarshalJSON() ([]byte, error) { return nil, ErrProof }

type Conn struct {
	secure                     *tls.Conn
	lease                      *reservation
	cfg                        Config
	side                       role
	initial                    verifiedView
	ctx                        context.Context
	cancel                     context.CancelFunc
	proof                      Proof
	terminal                   terminalProofState
	mu                         sync.Mutex
	closing                    bool
	cause                      error
	expires                    time.Time
	ops                        sync.WaitGroup
	authMu, readMu, writeMu    sync.Mutex
	writeClosed                bool
	stopOnce                   sync.Once
	done, monitorDone          chan struct{}
	stopParent, stopRevocation func() bool
}

func newConn(secure *tls.Conn, lease *reservation, cfg Config, side role, initial, latest verifiedView, proof, binding [32]byte, stopParent, stopRevocation func() bool) *Conn {
	ctx, cancel := context.WithCancel(lease.ctx)
	c := &Conn{secure: secure, lease: lease, cfg: cfg, side: side, initial: initial, ctx: ctx, cancel: cancel,
		proof: Proof{channel: proof, binding: binding}, expires: minTime(initial.expires, latest.expires),
		done: make(chan struct{}), monitorDone: make(chan struct{}), stopParent: stopParent, stopRevocation: stopRevocation}
	go c.monitor()
	return c
}

func (c *Conn) begin() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return c.cause
	}
	c.ops.Add(1)
	return nil
}
func (c *Conn) stateError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return c.cause
	}
	if !time.Now().Before(c.expires) {
		return ErrExpired
	}
	if c.ctx.Err() != nil || c.cfg.Revocation.Err() != nil {
		return ErrAuthorization
	}
	return nil
}
func (c *Conn) authorize(phase Phase) error {
	c.authMu.Lock()
	defer c.authMu.Unlock()
	if err := c.stateError(); err != nil {
		return err
	}
	current, err := verifyView(c.ctx, c.cfg, c.side, phase)
	if err != nil {
		return err
	}
	if !sameVerifiedAuthority(current, c.initial) {
		return ErrAuthorization
	}
	c.mu.Lock()
	if current.expires.Before(c.expires) {
		c.expires = current.expires
	}
	c.mu.Unlock()
	return c.stateError()
}
func (c *Conn) stop(cause error) {
	c.stopOnce.Do(func() {
		if cause == nil {
			cause = ErrClosed
		}
		c.mu.Lock()
		c.closing = true
		c.cause = cause
		c.mu.Unlock()
		c.cancel()
		c.lease.abort()
		c.stopParent()
		c.stopRevocation()
		go func() {
			c.ops.Wait()
			<-c.monitorDone
			c.lease.release()
			close(c.done)
		}()
	})
}
func (c *Conn) monitor() {
	defer close(c.monitorDone)
	for {
		c.mu.Lock()
		remaining := time.Until(c.expires)
		c.mu.Unlock()
		if remaining <= 0 {
			c.stop(ErrExpired)
			return
		}
		timer := time.NewTimer(min(AuthorizationInterval, remaining))
		select {
		case <-c.ctx.Done():
			timer.Stop()
			c.stop(ErrAuthorization)
			return
		case <-c.cfg.Revocation.Done():
			timer.Stop()
			c.stop(ErrAuthorization)
			return
		case <-timer.C:
			if err := c.authorize(MonitorPhase); err != nil {
				c.stop(err)
				return
			}
		}
	}
}
func (c *Conn) Read(p []byte) (int, error) {
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.ops.Done()
	if err := c.terminalApplicationReady(); err != nil {
		return 0, err
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if err := c.authorize(IOPhase); err != nil {
		c.stop(err)
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	private := make([]byte, min(len(p), MaxIOChunk))
	defer clear(private)
	n, readErr := c.secure.Read(private)
	if err := c.authorize(IOPhase); err != nil {
		c.stop(err)
		return 0, err
	}
	if n > 0 {
		c.mu.Lock()
		if c.closing || !time.Now().Before(c.expires) || c.ctx.Err() != nil || c.cfg.Revocation.Err() != nil {
			c.mu.Unlock()
			c.stop(ErrAuthorization)
			return 0, ErrAuthorization
		}
		copy(p, private[:n])
		c.mu.Unlock()
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		if timeout, ok := readErr.(net.Error); ok && timeout.Timeout() {
			return n, readErr
		}
		c.stop(ErrTransport)
		return n, ErrTransport
	}
	return n, readErr
}
func (c *Conn) Write(p []byte) (int, error) {
	if err := c.begin(); err != nil {
		return 0, err
	}
	defer c.ops.Done()
	if err := c.terminalApplicationReady(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return 0, io.ErrClosedPipe
	}
	written := 0
	for {
		if err := c.authorize(IOPhase); err != nil {
			c.stop(err)
			return written, err
		}
		if len(p) == 0 {
			return written, nil
		}
		chunk := p[:min(len(p), MaxIOChunk)]
		n, writeErr := c.secure.Write(chunk)
		written += n
		p = p[n:]
		if writeErr != nil {
			if timeout, ok := writeErr.(net.Error); ok && timeout.Timeout() {
				return written, writeErr
			}
			c.stop(ErrTransport)
			return written, ErrTransport
		}
		if n == 0 {
			c.stop(ErrTransport)
			return written, ErrTransport
		}
	}
}
func (c *Conn) CloseWrite() error {
	if err := c.begin(); err != nil {
		return err
	}
	defer c.ops.Done()
	if err := c.terminalApplicationReady(); err != nil {
		return err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed {
		return nil
	}
	if err := c.authorize(IOPhase); err != nil {
		c.stop(err)
		return err
	}
	if err := c.secure.CloseWrite(); err != nil {
		c.stop(ErrTransport)
		return ErrTransport
	}
	c.writeClosed = true
	return nil
}
func (c *Conn) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return c.CloseContext(ctx)
}
func (c *Conn) CloseContext(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	c.stop(ErrClosed)
	select {
	case <-c.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *Conn) Done() <-chan struct{}              { return c.done }
func (c *Conn) LocalAddr() net.Addr                { return c.secure.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr               { return c.secure.RemoteAddr() }
func (c *Conn) SetDeadline(t time.Time) error      { return c.secure.SetDeadline(t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.secure.SetReadDeadline(t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.secure.SetWriteDeadline(t) }
func (c *Conn) Binding() ExpectedBinding           { return c.cfg.Binding }

// AuthorityContext names the immutable permission generation, independently of
// a single carrier's transport lifetime. A verified application flow also needs
// its receipt deadline; transport recovery must never extend that authority.
func (c *Conn) AuthorityContext() context.Context { return c.cfg.Revocation }

// Ingress returns a detached copy of the terminal server's actual local
// ingress facts. These facts remain trusted adapter input, not a public proof.
// Hop sessions and terminal clients have no separately supplied ingress.
func (c *Conn) Ingress() (IngressContext, bool) {
	if c.cfg.ServerIngress == nil {
		return IngressContext{}, false
	}
	return *c.cfg.ServerIngress, true
}

func (c *Conn) Proof() (Proof, error) {
	if err := c.begin(); err != nil {
		return Proof{}, err
	}
	defer c.ops.Done()
	if err := c.authorize(ProofPhase); err != nil {
		c.stop(err)
		return Proof{}, err
	}
	return c.proof, nil
}
func (c *Conn) VerifyProof(proof Proof) error {
	if err := c.begin(); err != nil {
		return err
	}
	defer c.ops.Done()
	if err := c.authorize(ProofPhase); err != nil {
		c.stop(err)
		return err
	}
	if subtle.ConstantTimeCompare(proof.channel[:], c.proof.channel[:]) != 1 || subtle.ConstantTimeCompare(proof.binding[:], c.proof.binding[:]) != 1 {
		return ErrProof
	}
	return nil
}
