// Package streamio adapts a caller-owned byte stream to net.Conn deadlines even
// when the underlying deadline setters are ineffective. It owns the connection
// after New succeeds. Callers must eventually Close it or cancel its context.
//
// The underlying connection must obey the net.Conn/io.Reader/io.Writer contract:
// Close must return promptly, interrupt every pending Read/Write/CloseRead/
// CloseWrite, and make future I/O fail; Read/Write must not retain their argument
// after returning. Supported CloseRead must interrupt Read without closing Write.
// No wrapper can guarantee actual write counts and bounded shutdown for an
// arbitrary connection that violates those requirements. CloseContext reports
// ErrShutdownIncomplete when its budget expires, and Done remains observable.
//
// Read timeouts preserve queued and subsequently received bytes. Write timeouts
// terminate the connection, and an active Write joins its underlying operation
// before returning the actual count. Writes admitted by the single writer gate
// never interleave; simultaneous callers have no defined admission order.
// Read EOF and either successful half-close do not cancel the connection's
// context or its opposite direction. Context cancellation owns both directions.
package streamio

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	DefaultBufferBytes = 32 << 10
	MaxBufferBytes     = 1 << 20
	DefaultCloseBudget = 3 * time.Second
)

var (
	ErrConfig             = errors.New("streamio: invalid connection options")
	ErrUnsupported        = errors.New("streamio: underlying connection does not support half-close")
	ErrShutdownIncomplete = errors.New("streamio: connection shutdown is incomplete")
	ErrInvalidIO          = errors.New("streamio: underlying connection returned an invalid byte count")
)

// Options bounds all private byte buffers. Zero values select the defaults.
// Total private payload capacity is ReadBufferBytes + ReadChunkBytes +
// WriteChunkBytes. There is at most one underlying read and one underlying write,
// with no queued copies of waiting callers' write buffers.
type Options struct {
	ReadBufferBytes int
	ReadChunkBytes  int
	WriteChunkBytes int
	CloseBudget     time.Duration
}

func (o Options) normalized() (Options, error) {
	if o.ReadBufferBytes == 0 {
		o.ReadBufferBytes = DefaultBufferBytes
	}
	if o.ReadChunkBytes == 0 {
		o.ReadChunkBytes = min(DefaultBufferBytes, o.ReadBufferBytes)
	}
	if o.WriteChunkBytes == 0 {
		o.WriteChunkBytes = DefaultBufferBytes
	}
	if o.CloseBudget == 0 {
		o.CloseBudget = DefaultCloseBudget
	}
	if o.ReadBufferBytes < 1 || o.ReadBufferBytes > MaxBufferBytes || o.ReadChunkBytes < 1 || o.ReadChunkBytes > o.ReadBufferBytes || o.WriteChunkBytes < 1 || o.WriteChunkBytes > MaxBufferBytes || o.CloseBudget < 0 {
		return Options{}, ErrConfig
	}
	return o, nil
}

type writeResult struct {
	n   int
	err error
}

type writeRequest struct {
	data []byte
	half bool
	done chan writeResult
}

// Conn keeps the underlying connection private. Although its method set includes
// CloseWrite and CloseRead, integration must check SupportsHalfClose and
// SupportsReadHalfClose before advertising those capabilities; method presence
// alone is insufficient. Explicit false capability declarations are preserved
// when adapters are nested.
type Conn struct {
	raw         net.Conn
	halfClose   interface{ CloseWrite() error }
	readHalf    interface{ CloseRead() error }
	readHalfMu  sync.Mutex
	readHalfErr error // guarded by readHalfMu
	local       net.Addr
	remote      net.Addr
	closeBudget time.Duration
	readScratch []byte
	writeBuffer []byte
	writeGate   chan struct{}
	requests    chan writeRequest
	workers     sync.WaitGroup
	done        chan struct{}
	readDone    chan struct{}
	readIODone  chan struct{}
	ioDone      chan struct{}
	closed      chan struct{}

	// ctx is the owner's context; its end closes the stream (New).
	ctx context.Context

	mu            sync.Mutex
	changed       chan struct{}
	closing       bool
	closeCause    error
	closeErr      error
	stopContext   func() bool
	readBuffer    []byte
	readHead      int
	readSize      int
	readErr       error
	readDeadline  time.Time
	writeDeadline time.Time
	writeClosed   bool
	readClosed    bool
	activeIO      int
	activeReads   int
}

var _ net.Conn = (*Conn)(nil)

// New transfers exclusive ownership of raw only on success. Raw must not have
// independently armed deadlines or other concurrent users. New never relies on
// raw's deadline setters. Context cancellation stops the stream and both pumps.
func New(ctx context.Context, raw net.Conn, options Options) (*Conn, error) {
	if ctx == nil || raw == nil {
		return nil, ErrConfig
	}
	o, err := options.normalized()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c := &Conn{
		ctx: ctx, raw: raw, local: raw.LocalAddr(), remote: raw.RemoteAddr(), closeBudget: o.CloseBudget,
		readBuffer: make([]byte, o.ReadBufferBytes), readScratch: make([]byte, o.ReadChunkBytes), writeBuffer: make([]byte, o.WriteChunkBytes),
		writeGate: make(chan struct{}, 1), requests: make(chan writeRequest), changed: make(chan struct{}), closed: make(chan struct{}), done: make(chan struct{}), ioDone: make(chan struct{}),
		readDone: make(chan struct{}), readIODone: make(chan struct{}),
	}
	c.halfClose, _ = raw.(interface{ CloseWrite() error })
	if capability, ok := raw.(interface{ SupportsHalfClose() bool }); ok && !capability.SupportsHalfClose() {
		c.halfClose = nil
	}
	c.readHalf, _ = raw.(interface{ CloseRead() error })
	if capability, ok := raw.(interface{ SupportsReadHalfClose() bool }); ok && !capability.SupportsReadHalfClose() {
		c.readHalf = nil
	}
	c.writeGate <- struct{}{}
	c.workers.Add(2)
	go c.readPump()
	go c.writePump()
	// Holding mu ensures a callback that fires immediately sees the installed
	// stop function; completed connections unregister from long-lived contexts.
	c.mu.Lock()
	c.stopContext = context.AfterFunc(ctx, func() { c.startClose(ctx.Err()) })
	c.mu.Unlock()
	return c, nil
}

func (c *Conn) notifyLocked() {
	close(c.changed)
	c.changed = make(chan struct{})
}

func expired(deadline time.Time) bool {
	return !deadline.IsZero() && !time.Now().Before(deadline)
}

func (c *Conn) opError(op string, err error) error {
	return &net.OpError{Op: op, Net: "streamio", Source: c.local, Addr: c.remote, Err: err}
}

func (c *Conn) timeout(op string) error { return c.opError(op, os.ErrDeadlineExceeded) }

type closedCause struct{ cause error }

func (e closedCause) Error() string { return errors.Join(net.ErrClosed, e.cause).Error() }
func (e closedCause) Unwrap() []error {
	if e.cause == nil {
		return []error{net.ErrClosed}
	}
	return []error{net.ErrClosed, e.cause}
}
func (e closedCause) Timeout() bool {
	var timeout net.Error
	return errors.As(e.cause, &timeout) && timeout.Timeout()
}
func (e closedCause) Temporary() bool { return e.Timeout() }

func (c *Conn) closedErrorLocked(op string) error {
	return c.opError(op, closedCause{cause: c.closeCause})
}

func (c *Conn) beginIO(op string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return c.closedErrorLocked(op)
	}
	if op == "read" {
		if c.readClosed {
			return c.opError(op, io.ErrClosedPipe)
		}
		c.activeReads++
	}
	c.activeIO++
	return nil
}

func (c *Conn) endIO(op string) {
	c.mu.Lock()
	if op == "read" {
		c.activeReads--
		if c.readClosed && c.activeReads == 0 {
			close(c.readIODone)
		}
	}
	c.activeIO--
	if c.closing && c.activeIO == 0 {
		close(c.ioDone)
	}
	c.mu.Unlock()
}

// waitChange waits on notifications rather than polling. Every deadline update,
// buffer change and shutdown closes changed; a timer firing merely requests a
// recheck of the latest deadline under mu, so extensions/clears take effect.
func (c *Conn) waitChange(changed <-chan struct{}, deadline time.Time) {
	if deadline.IsZero() {
		select {
		case <-changed:
		case <-c.closed:
		}
		return
	}
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-changed:
	case <-c.closed:
	case <-timer.C:
	}
}

func (c *Conn) readPump() {
	defer c.workers.Done()
	defer close(c.readDone)
	defer clear(c.readScratch)
	noProgress := 0
	for {
		c.mu.Lock()
		if c.closing || c.readClosed {
			c.mu.Unlock()
			return
		}
		free := len(c.readBuffer) - c.readSize
		if free == 0 {
			changed := c.changed
			c.mu.Unlock()
			c.waitChange(changed, time.Time{})
			continue
		}
		c.mu.Unlock()
		// Only this pump adds bytes. Concurrent readers can only increase the
		// available capacity while raw.Read is in flight.
		buffer := c.readScratch[:min(free, len(c.readScratch))]
		n, err := c.raw.Read(buffer)
		if n < 0 || n > len(buffer) {
			n, err = 0, ErrInvalidIO
		}
		if err != nil {
			if cause := c.ctx.Err(); cause != nil {
				// The owner's context ended, and the raw stream with it (a
				// carrier dialled under that context ends when it does).
				// That is the close New promises, not the remote's EOF:
				// readers must not see EOF only because this pump got there
				// before the context's callback (TestCancelClosesAPending
				// ReadEvenWhenRawEndsWithEOF).
				c.startClose(cause)
				return
			}
		}
		if n == 0 && err == nil {
			noProgress++
			if noProgress < 100 {
				continue
			}
			err = io.ErrNoProgress
		} else {
			noProgress = 0
		}
		c.mu.Lock()
		if c.closing || c.readClosed {
			c.mu.Unlock()
			return
		}
		tail := (c.readHead + c.readSize) % len(c.readBuffer)
		first := copy(c.readBuffer[tail:], buffer[:n])
		copy(c.readBuffer, buffer[first:n])
		c.readSize += n
		c.readErr = err
		c.notifyLocked()
		c.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	if err := c.beginIO("read"); err != nil {
		return 0, err
	}
	defer c.endIO("read")
	for {
		c.mu.Lock()
		if c.closing {
			err := c.closedErrorLocked("read")
			c.mu.Unlock()
			return 0, err
		}
		if c.readClosed {
			c.mu.Unlock()
			return 0, c.opError("read", io.ErrClosedPipe)
		}
		if expired(c.readDeadline) {
			c.mu.Unlock()
			return 0, c.timeout("read")
		}
		if len(p) == 0 {
			c.mu.Unlock()
			return 0, nil
		}
		if c.readSize > 0 {
			n := min(len(p), c.readSize)
			first := min(n, len(c.readBuffer)-c.readHead)
			copy(p, c.readBuffer[c.readHead:c.readHead+first])
			copy(p[first:n], c.readBuffer[:n-first])
			clear(c.readBuffer[c.readHead : c.readHead+first])
			clear(c.readBuffer[:n-first])
			c.readHead = (c.readHead + n) % len(c.readBuffer)
			c.readSize -= n
			c.notifyLocked()
			var err error
			if c.readSize == 0 {
				err = c.readErr
			}
			c.mu.Unlock()
			return n, err
		}
		if c.readErr != nil {
			err := c.readErr
			c.mu.Unlock()
			return 0, err
		}
		changed, deadline := c.changed, c.readDeadline
		c.mu.Unlock()
		c.waitChange(changed, deadline)
	}
}

func (c *Conn) writePump() {
	defer c.workers.Done()
	for {
		var request writeRequest
		select {
		case <-c.closed:
			return
		case request = <-c.requests:
		}
		c.mu.Lock()
		if c.closing {
			err := c.closedErrorLocked("write")
			c.mu.Unlock()
			request.done <- writeResult{err: err}
			return
		}
		c.mu.Unlock()
		var result writeResult
		if request.half {
			result.err = c.halfClose.CloseWrite()
		} else {
			result.n, result.err = c.raw.Write(request.data)
			if result.n < 0 || result.n > len(request.data) {
				result.n, result.err = 0, ErrInvalidIO
			} else if result.n != len(request.data) && result.err == nil {
				result.err = io.ErrShortWrite
			}
		}
		request.done <- result
	}
}

func (c *Conn) writeState() (<-chan struct{}, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return nil, time.Time{}, c.closedErrorLocked("write")
	}
	if expired(c.writeDeadline) {
		return nil, time.Time{}, c.timeout("write")
	}
	return c.changed, c.writeDeadline, nil
}

func timerFor(deadline time.Time) (<-chan time.Time, func()) {
	if deadline.IsZero() {
		return nil, func() {}
	}
	timer := time.NewTimer(time.Until(deadline))
	return timer.C, func() { timer.Stop() }
}

func (c *Conn) stopOnTimeout(err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		c.startClose(os.ErrDeadlineExceeded)
	}
}

func (c *Conn) acquireWrite() error {
	for {
		changed, deadline, err := c.writeState()
		if err != nil {
			c.stopOnTimeout(err)
			return err
		}
		timer, stop := timerFor(deadline)
		select {
		case <-c.writeGate:
			stop()
			return nil
		case <-changed:
		case <-c.closed:
		case <-timer:
		}
		stop()
	}
}

func (c *Conn) execute(request writeRequest) writeResult {
	// A request has no queued copy; only the current gate holder can send one.
	for {
		changed, deadline, err := c.writeState()
		if err != nil {
			c.stopOnTimeout(err)
			return writeResult{err: err}
		}
		timer, stop := timerFor(deadline)
		sent := false
		select {
		case c.requests <- request:
			sent = true
		case <-changed:
		case <-c.closed:
		case <-timer:
		}
		stop()
		if sent {
			break
		}
	}
	for {
		changed, deadline, err := c.writeState()
		if err != nil {
			c.stopOnTimeout(err)
			// Joining is essential: raw.Write owns only our bounded scratch, and
			// its actual n is unknown until Close has interrupted it and it exits.
			result := <-request.done
			result.err = err
			return result
		}
		timer, stop := timerFor(deadline)
		select {
		case result := <-request.done:
			stop()
			return result
		case <-changed:
		case <-c.closed:
		case <-timer:
		}
		stop()
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	if err := c.beginIO("write"); err != nil {
		return 0, err
	}
	defer c.endIO("write")
	if err := c.acquireWrite(); err != nil {
		return 0, err
	}
	defer func() { clear(c.writeBuffer); c.writeGate <- struct{}{} }()
	c.mu.Lock()
	writeClosed := c.writeClosed
	c.mu.Unlock()
	if writeClosed {
		return 0, c.opError("write", io.ErrClosedPipe)
	}
	if len(p) == 0 {
		_, _, err := c.writeState()
		c.stopOnTimeout(err)
		return 0, err
	}
	request := writeRequest{done: make(chan writeResult, 1)}
	written := 0
	for written < len(p) {
		n := copy(c.writeBuffer, p[written:])
		request.data = c.writeBuffer[:n]
		result := c.execute(request)
		written += result.n
		if result.err != nil {
			return written, result.err
		}
	}
	return written, nil
}

func (c *Conn) SupportsHalfClose() bool { return c.halfClose != nil }

func (c *Conn) SupportsReadHalfClose() bool { return c.readHalf != nil }

// CloseRead discards unread buffered data, interrupts waiting reads and invokes
// only the underlying CloseRead. It preserves writes and joins the read pump and
// admitted Read calls before returning success. Unsupported carriers are left
// unchanged. Repeated calls return the first half-close result.
//
// As with net.TCPConn.CloseRead, the supported underlying operation must return
// promptly and unblock Read. A concurrent full Close/CloseContext can interrupt
// and join an underlying half-close that stalls; its budget remains effective.
func (c *Conn) CloseRead() error {
	if !c.SupportsReadHalfClose() {
		return ErrUnsupported
	}
	if err := c.beginIO("closeread"); err != nil {
		return err
	}
	defer c.endIO("closeread")
	c.readHalfMu.Lock()
	defer c.readHalfMu.Unlock()
	c.mu.Lock()
	if c.closing {
		err := c.closedErrorLocked("closeread")
		c.mu.Unlock()
		return err
	}
	if c.readClosed {
		c.mu.Unlock()
		return c.readHalfErr
	}
	c.readClosed = true
	clear(c.readBuffer)
	c.readHead, c.readSize = 0, 0
	if c.activeReads == 0 {
		close(c.readIODone)
	}
	c.notifyLocked()
	c.mu.Unlock()
	c.readHalfErr = c.readHalf.CloseRead()
	if c.readHalfErr == nil {
		<-c.readDone
		<-c.readIODone
	}
	return c.readHalfErr
}

// CloseWrite preserves reads and serializes after admitted writes. Unsupported
// carriers return ErrUnsupported without modifying either direction. An active
// half-close shares the write deadline; timeout terminates the whole connection.
func (c *Conn) CloseWrite() error {
	if !c.SupportsHalfClose() {
		return ErrUnsupported
	}
	if err := c.beginIO("closewrite"); err != nil {
		return err
	}
	defer c.endIO("closewrite")
	if err := c.acquireWrite(); err != nil {
		return err
	}
	defer func() { c.writeGate <- struct{}{} }()
	c.mu.Lock()
	if c.writeClosed {
		c.mu.Unlock()
		return nil
	}
	c.mu.Unlock()
	result := c.execute(writeRequest{half: true, done: make(chan writeResult, 1)})
	if result.err == nil {
		c.mu.Lock()
		c.writeClosed = true
		c.notifyLocked()
		c.mu.Unlock()
	}
	return result.err
}

func (c *Conn) startClose(cause error) {
	c.mu.Lock()
	if c.closing {
		c.mu.Unlock()
		return
	}
	c.closing, c.closeCause = true, cause
	if c.activeIO == 0 {
		close(c.ioDone)
	}
	close(c.closed)
	c.notifyLocked()
	stop := c.stopContext
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	// Exactly one shutdown worker owns raw.Close. Keeping it outside the caller
	// permits CloseContext to report a breached budget even for a broken raw.
	go func() {
		err := c.raw.Close()
		c.workers.Wait()
		<-c.ioDone
		c.mu.Lock()
		c.closeErr = err
		clear(c.readBuffer)
		clear(c.writeBuffer)
		c.mu.Unlock()
		close(c.done)
	}()
}

func (c *Conn) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), c.closeBudget)
	defer cancel()
	return c.CloseContext(ctx)
}

// CloseContext always initiates shutdown, including when ctx is already done.
// Successful return means raw.Close, both workers and all admitted I/O calls
// finished. Budget exhaustion is explicit and does not assert that the
// underlying connection was reclaimed.
func (c *Conn) CloseContext(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	c.startClose(nil)
	select {
	case <-c.done:
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		return err
	default:
	}
	select {
	case <-c.done:
		c.mu.Lock()
		err := c.closeErr
		c.mu.Unlock()
		return err
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}

func (c *Conn) Done() <-chan struct{} { return c.done }
func (c *Conn) LocalAddr() net.Addr   { return c.local }
func (c *Conn) RemoteAddr() net.Addr  { return c.remote }

func (c *Conn) setDeadline(read, write bool, t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return c.closedErrorLocked("set")
	}
	if read {
		c.readDeadline = t
	}
	if write {
		c.writeDeadline = t
	}
	c.notifyLocked()
	return nil
}

func (c *Conn) SetDeadline(t time.Time) error      { return c.setDeadline(true, true, t) }
func (c *Conn) SetReadDeadline(t time.Time) error  { return c.setDeadline(true, false, t) }
func (c *Conn) SetWriteDeadline(t time.Time) error { return c.setDeadline(false, true, t) }
