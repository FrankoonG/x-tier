// Package xrayudp implements the native Direct route's complete UDP datagrams.
// It owns no node/Rendr routing; the caller selects it only for native UDP.
package xrayudp

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

var (
	ErrClosed         = errors.New("xrayudp: handler is closed")
	ErrNotRunning     = errors.New("xrayudp: handler is not running")
	ErrInvalidTarget  = errors.New("xrayudp: a UDP destination is required")
	ErrCapacity       = errors.New("xrayudp: flow or destination capacity reached")
	ErrPacketTooLarge = errors.New("xrayudp: UDP payload exceeds 65507 bytes")
)

const maxFlows = 512
const maxDestinations = 32
const maxPayload = 65507

type Handler struct {
	tag              string
	idle             time.Duration
	dial             func(context.Context, string, string) (net.Conn, error)
	mu               sync.Mutex
	running, closing bool
	flows            map[*flow]struct{}
	wg               sync.WaitGroup
	once             sync.Once
	closed           chan struct{}
}

var _ featureoutbound.Handler = (*Handler)(nil)

func New(tag string) (*Handler, error) {
	if strings.TrimSpace(tag) == "" {
		return nil, errors.New("xrayudp: tag is required")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &Handler{tag: tag, idle: 60 * time.Second, dial: dialer.DialContext, flows: make(map[*flow]struct{}), closed: make(chan struct{})}, nil
}
func (h *Handler) Tag() string                        { return h.tag }
func (*Handler) SenderSettings() *serial.TypedMessage { return nil }
func (*Handler) ProxySettings() *serial.TypedMessage  { return nil }
func (h *Handler) Start() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closing {
		return ErrClosed
	}
	h.running = true
	return nil
}
func (h *Handler) Close() error {
	h.once.Do(func() {
		h.mu.Lock()
		h.closing = true
		h.running = false
		flows := make([]*flow, 0, len(h.flows))
		for f := range h.flows {
			flows = append(flows, f)
		}
		h.mu.Unlock()
		for _, f := range flows {
			f.stop()
		}
		h.wg.Wait()
		close(h.closed)
	})
	<-h.closed
	return nil
}

type endpoint struct {
	connection net.Conn
	remote     xnet.Destination
}
type flow struct {
	handler    *Handler
	ctx        context.Context
	cancel     context.CancelFunc
	link       *transport.Link
	initial    xnet.Destination
	mu         sync.Mutex
	stopped    bool
	endpoints  map[string]*endpoint
	writer     sync.Mutex
	receivers  sync.WaitGroup
	stopOnce   sync.Once
	lastActive atomic.Int64
	idleDone   chan struct{}
}

func (h *Handler) Dispatch(ctx context.Context, link *transport.Link) {
	if ctx == nil {
		ctx = context.Background()
	}
	if link == nil || link.Reader == nil || link.Writer == nil {
		reject(ctx, link, ErrInvalidTarget)
		return
	}
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil || !validTarget(outbounds[len(outbounds)-1].Target) {
		reject(ctx, link, ErrInvalidTarget)
		return
	}
	owned, cancel := context.WithCancel(ctx)
	f := &flow{handler: h, ctx: owned, cancel: cancel, link: link, initial: outbounds[len(outbounds)-1].Target, endpoints: make(map[string]*endpoint), idleDone: make(chan struct{})}
	f.lastActive.Store(time.Now().UnixNano())
	h.mu.Lock()
	var err error
	switch {
	case h.closing:
		err = ErrClosed
	case !h.running:
		err = ErrNotRunning
	case len(h.flows) >= maxFlows:
		err = ErrCapacity
	default:
		h.flows[f] = struct{}{}
		h.wg.Add(1)
	}
	h.mu.Unlock()
	if err != nil {
		cancel()
		reject(ctx, link, err)
		return
	}
	watchDone := make(chan struct{})
	stopWatch := context.AfterFunc(owned, func() { defer close(watchDone); f.stop() })
	go f.watchIdle()
	defer func() {
		f.stop()
		f.receivers.Wait()
		<-f.idleDone
		if !stopWatch() {
			<-watchDone
		}
		h.mu.Lock()
		delete(h.flows, f)
		h.mu.Unlock()
		h.wg.Done()
	}()
	if err := f.run(); err != nil && !errors.Is(err, io.EOF) && owned.Err() == nil {
		session.SubmitOutboundErrorToOriginator(ctx, err)
	}
}

func validTarget(target xnet.Destination) bool {
	return target.IsValid() && target.Network == xnet.Network_UDP && target.Port != 0 && target.Address != nil && !strings.ContainsAny(target.Address.String(), "\x00\r\n")
}

func (f *flow) watchIdle() {
	defer close(f.idleDone)
	interval := min(f.handler.idle/2, time.Second)
	if interval <= 0 {
		interval = time.Millisecond
	}
	timer := time.NewTicker(interval)
	defer timer.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case now := <-timer.C:
			if now.Sub(time.Unix(0, f.lastActive.Load())) >= f.handler.idle {
				f.cancel()
				return
			}
		}
	}
}

func (f *flow) stop() {
	f.stopOnce.Do(func() {
		f.cancel()
		f.mu.Lock()
		f.stopped = true
		sockets := make([]net.Conn, 0, len(f.endpoints))
		for _, endpoint := range f.endpoints {
			sockets = append(sockets, endpoint.connection)
		}
		f.mu.Unlock()
		for _, socket := range sockets {
			_ = socket.Close()
		}
		interrupt(f.link)
	})
}

func (f *flow) run() error {
	for {
		packets, readErr := f.link.Reader.ReadMultiBuffer()
		for _, packet := range packets {
			if packet == nil {
				continue
			}
			target := f.initial
			if packet.UDP != nil {
				target = *packet.UDP
			}
			if !validTarget(target) {
				buf.ReleaseMulti(packets)
				return ErrInvalidTarget
			}
			if packet.Len() > maxPayload {
				buf.ReleaseMulti(packets)
				return ErrPacketTooLarge
			}
			endpoint, err := f.destination(target)
			if err != nil {
				buf.ReleaseMulti(packets)
				return err
			}
			if _, err := endpoint.connection.Write(packet.Bytes()); err != nil {
				buf.ReleaseMulti(packets)
				return errors.New("xrayudp: datagram send failed")
			}
			f.lastActive.Store(time.Now().UnixNano())
		}
		buf.ReleaseMulti(packets)
		if readErr != nil {
			return readErr
		}
		if err := f.ctx.Err(); err != nil {
			return err
		}
	}
}

func (f *flow) destination(target xnet.Destination) (*endpoint, error) {
	key := target.NetAddr()
	f.mu.Lock()
	existing := f.endpoints[key]
	stopped, full := f.stopped, len(f.endpoints) >= maxDestinations
	f.mu.Unlock()
	if stopped {
		return nil, ErrClosed
	}
	if existing != nil {
		return existing, nil
	}
	if full {
		return nil, ErrCapacity
	}
	// A connected socket resolves under the flow context and filters replies
	// in the kernel to exactly the remote endpoint this flow selected.
	connection, err := f.handler.dial(f.ctx, "udp", key)
	if err != nil {
		return nil, errors.New("xrayudp: destination resolution or connect failed")
	}
	remote := xnet.DestinationFromAddr(connection.RemoteAddr())
	if !validTarget(remote) {
		_ = connection.Close()
		return nil, ErrInvalidTarget
	}
	result := &endpoint{connection: connection, remote: remote}
	f.mu.Lock()
	if f.stopped {
		f.mu.Unlock()
		_ = connection.Close()
		return nil, ErrClosed
	}
	f.endpoints[key] = result
	f.receivers.Add(1)
	f.mu.Unlock()
	go f.receive(result)
	return result, nil
}

func (f *flow) receive(endpoint *endpoint) {
	defer f.receivers.Done()
	for {
		packet := buf.NewWithSize(65535)
		_, err := packet.ReadFrom(endpoint.connection)
		if err != nil {
			packet.Release()
			if f.ctx.Err() == nil {
				f.cancel()
			}
			return
		}
		remote := endpoint.remote
		packet.UDP = &remote
		f.lastActive.Store(time.Now().UnixNano())
		f.writer.Lock()
		err = f.link.Writer.WriteMultiBuffer(buf.MultiBuffer{packet})
		f.writer.Unlock()
		if err != nil {
			f.cancel()
			return
		}
	}
}

func interrupt(link *transport.Link) {
	if link == nil {
		return
	}
	if link.Reader != nil {
		interruptObject(link.Reader, 0)
	}
	if link.Writer != nil {
		interruptObject(link.Writer, 0)
	}
}

// Native TUN and several protocol adapters expose their request connection
// through public buffer wrappers. Unwrap those rather than closing a possibly
// shared session.Inbound.Conn or relying on an ineffective wrapper interrupt.
func interruptObject(object any, depth int) bool {
	if object == nil || depth > 16 {
		return false
	}
	switch wrapper := object.(type) {
	case *buf.TimeoutWrapperReader:
		return interruptObject(wrapper.Reader, depth+1)
	case *buf.BufferedReader:
		return interruptObject(wrapper.Reader, depth+1)
	case *buf.SingleReader:
		return interruptObject(wrapper.Reader, depth+1)
	case *buf.PacketReader:
		return interruptObject(wrapper.Reader, depth+1)
	case *buf.SequentialWriter:
		return interruptObject(wrapper.Writer, depth+1)
	case *buf.BufferToBytesWriter:
		return interruptObject(wrapper.Writer, depth+1)
	case common.Interruptible:
		wrapper.Interrupt()
		return true
	case common.Closable:
		_ = wrapper.Close()
		return true
	default:
		return false
	}
}
func reject(ctx context.Context, link *transport.Link, err error) {
	session.SubmitOutboundErrorToOriginator(ctx, err)
	interrupt(link)
}
