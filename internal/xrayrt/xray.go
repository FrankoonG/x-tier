package xrayrt

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	xdispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xlog "github.com/xtls/xray-core/common/log"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/pipe"
)

// NewXrayStreamDialer binds stream dialing to one long-lived Xray instance.
// The manager supplies a generation-qualified outbound tag for every call.
func NewXrayStreamDialer(instance *core.Instance) StreamDialer {
	return func(ctx context.Context, outboundTag, network, address string) (net.Conn, error) {
		if err := contextError(ctx); err != nil {
			return nil, err
		}
		if err := validateForcedOutboundTag(outboundTag); err != nil {
			return nil, err
		}
		if network != "tcp" {
			return nil, ErrUnsupported
		}
		if instance == nil {
			return nil, errors.New("xrayrt: nil Xray instance")
		}
		if !instance.IsRunning() {
			return nil, ErrClosed
		}
		destination, err := xnet.ParseDestination(network + ":" + address)
		if err != nil {
			return nil, fmt.Errorf("xrayrt: parse destination: %w", err)
		}
		return dialDirectional(withForcedOutboundTag(ctx, outboundTag), instance, destination)
	}
}

// dialDirectional is the core.Dial equivalent that retains the two pipe ends.
// Xray's public core.Dial erases them behind net.Conn, which makes TCP
// half-close impossible. The context key is isolated here and guarded by
// core.FromContext so a future Xray change fails closed in conformance tests.
func dialDirectional(ctx context.Context, instance *core.Instance, destination xnet.Destination) (net.Conn, error) {
	if core.FromContext(ctx) != instance {
		ctx = context.WithValue(ctx, core.XrayKey(1), instance)
		if core.FromContext(ctx) != instance {
			return nil, errors.New("xrayrt: Xray instance context is unavailable")
		}
	}
	feature := instance.GetFeature(routing.DispatcherType())
	// This boundary relies on DefaultDispatcher.getLink creating lossless
	// pipes through OptionsFromContext (which never enables DiscardOverflow).
	// A custom dispatcher returning the same public writer type is not proof
	// of that property, so do not assume its writes are atomically accepted.
	dispatcher, ok := feature.(*xdispatcher.DefaultDispatcher)
	if !ok || dispatcher == nil {
		return nil, fmt.Errorf("%w: lossless default dispatcher is required", ErrUnsupported)
	}
	link, err := dispatcher.Dispatch(ctx, destination)
	if err != nil {
		return nil, err
	}
	conn, err := newDirectionalPipeConn(link)
	if err != nil {
		if link != nil {
			_ = common.Interrupt(link.Reader)
			_ = common.Interrupt(link.Writer)
		}
		return nil, err
	}
	return conn, nil
}

const directionalWriteChunkBytes = 32 << 10

// newDirectionalPipeConn accepts only the public pipe shapes produced by the
// pinned DefaultDispatcher. Its caller must establish that the pipes were not
// created with DiscardOverflow; pipe options cannot be introspected publicly.
func newDirectionalPipeConn(link *transport.Link) (*directionalConn, error) {
	if link == nil {
		return nil, fmt.Errorf("%w: missing dispatcher link", ErrUnsupported)
	}
	reader, ok := link.Reader.(*pipe.Reader)
	if !ok || reader == nil {
		return nil, fmt.Errorf("%w: unknown dispatcher reader", ErrUnsupported)
	}
	writer, counters, err := acceptedPipeWriter(link.Writer)
	if err != nil {
		return nil, err
	}
	addressConn := cnc.NewConnection(
		cnc.ConnectionInputMulti(link.Writer),
		cnc.ConnectionOutputMulti(link.Reader),
	)
	return &directionalConn{Conn: addressConn, reader: reader, writer: writer, counters: counters,
		buffered: buf.BufferedReader{Reader: reader}}, nil
}

func acceptedPipeWriter(writer buf.Writer) (*pipe.Writer, []stats.Counter, error) {
	var counters []stats.Counter
	for depth := 0; depth < 16; depth++ {
		switch current := writer.(type) {
		case *pipe.Writer:
			if current != nil {
				return current, counters, nil
			}
		case *xdispatcher.SizeStatWriter:
			if current != nil && current.Counter != nil {
				counters = append(counters, current.Counter)
				writer = current.Writer
				continue
			}
		}
		break
	}
	return nil, nil, fmt.Errorf("%w: unknown dispatcher writer", ErrUnsupported)
}

type directionalConn struct {
	// Address and deadline methods retain cnc's existing behavior. Deadline
	// setters here are still no-ops; the separate streamio adapter supplies
	// real deadlines when integrated. Read/Write never use cnc's byte counting.
	net.Conn
	reader      *pipe.Reader
	writer      *pipe.Writer
	counters    []stats.Counter
	buffered    buf.BufferedReader
	readMu      sync.Mutex
	writeMu     sync.Mutex
	writeOnce   sync.Once
	readOnce    sync.Once
	closeOnce   sync.Once
	writeClosed atomic.Bool
	readClosed  atomic.Bool
	closed      atomic.Bool
	writeErr    error
	closeErr    error
}

func (c *directionalConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if c.readClosed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	return c.buffered.Read(p)
}

func (c *directionalConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	written := 0
	for {
		if c.writeClosed.Load() {
			return written, net.ErrClosed
		}
		if written == len(p) {
			return written, nil
		}
		n := min(len(p)-written, directionalWriteChunkBytes)
		owned := buf.MergeBytes(nil, p[written:written+n])
		// pipe.Writer owns and releases the MultiBuffer on either outcome.
		// A successful lossless pipe call accepts the entire block; an error
		// accepts none. This is acceptance into the local pipe, not peer ACK.
		if err := c.writer.WriteMultiBuffer(owned); err != nil {
			return written, err
		}
		written += n
		// SizeStatWriter normally counts attempted bytes before forwarding.
		// At this boundary count only blocks that the pipe actually accepted.
		for _, counter := range c.counters {
			counter.Add(int64(n))
		}
	}
}

func (c *directionalConn) SupportsHalfClose() bool     { return c.writer != nil }
func (c *directionalConn) SupportsReadHalfClose() bool { return c.reader != nil }

func (c *directionalConn) closeWriteNow() error {
	c.writeOnce.Do(func() {
		c.writeClosed.Store(true)
		c.writeErr = c.writer.Close()
	})
	return c.writeErr
}

func (c *directionalConn) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return net.ErrClosed
	}
	return c.closeWriteNow()
}

func (c *directionalConn) CloseRead() error {
	c.readOnce.Do(func() {
		c.readClosed.Store(true)
		c.reader.Interrupt()
	})
	// Interrupt before joining the sole buffered reader. Its retained buffers
	// are public owned state and must not survive an explicit read-half close.
	c.readMu.Lock()
	c.buffered.Buffer = buf.ReleaseMulti(c.buffered.Buffer)
	c.readMu.Unlock()
	return nil
}

func (c *directionalConn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		// Do not acquire writeMu here: closing the pipe is what unblocks an
		// active Write and a CloseWrite waiting behind it. Writer.Close drains
		// already accepted output, whereas Interrupt would discard it.
		writeErr := c.closeWriteNow()
		readErr := c.CloseRead()
		c.closeErr = errors.Join(writeErr, readErr, c.Conn.Close())
	})
	return c.closeErr
}

func validateForcedOutboundTag(tag string) error {
	if tag == "" || len(tag) > 256 || strings.TrimSpace(tag) != tag {
		return errors.New("xrayrt: forced outbound tag is invalid")
	}
	for index := range tag {
		character := tag[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' ||
			character == '.' || character == ':' || character == '@' || character == '/' {
			continue
		}
		return fmt.Errorf("xrayrt: forced outbound tag contains invalid byte at %d", index)
	}
	return nil
}

func withForcedOutboundTag(ctx context.Context, outboundTag string) context.Context {
	// Dispatcher mutates outbound metadata and AccessMessage.Detour. A bridge
	// dial may inherit both from the inbound handler, whose logger can still be
	// reading them, so every nested dispatch needs independent mutable state.
	ctx = session.ContextWithOutbounds(ctx, []*session.Outbound{{}})
	if existing := xlog.AccessMessageFromContext(ctx); existing != nil {
		access := *existing
		access.Detour = ""
		ctx = xlog.ContextWithAccessMessage(ctx, &access)
	}
	content := &session.Content{}
	if existing := session.ContentFromContext(ctx); existing != nil {
		*content = *existing
		if existing.Attributes != nil {
			content.Attributes = make(map[string]string, len(existing.Attributes)+1)
			for key, value := range existing.Attributes {
				content.Attributes[key] = value
			}
		}
	}
	ctx = session.ContextWithContent(ctx, content)
	return session.SetForcedOutboundTagToContext(ctx, outboundTag)
}
