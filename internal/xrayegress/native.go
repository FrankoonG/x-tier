package xrayegress

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

var ErrNativeUnauthorized = errors.New("xrayegress: native Direct inbound is not authorized")

// NativeHandler implements the currently selected native Direct TCP route.
// Unlike the terminal handler, it resolves names on this host and emits no
// internal readiness frame. It is not a node/carrier grant or a custom outbound.
type NativeHandler struct {
	owner     *Handler
	authorize func(context.Context) error
}

var _ featureoutbound.Handler = (*NativeHandler)(nil)

// NewNativeDirect requires a caller-owned authority check against the currently
// applied inbound route table. It runs before dialing and again before any data
// forwarding, and must reject every route except an active native Direct tag.
func NewNativeDirect(tag string, authorize func(context.Context) error) (*NativeHandler, error) {
	if authorize == nil {
		return nil, ErrNativeUnauthorized
	}
	owner, err := New(tag)
	if err != nil {
		return nil, err
	}
	return &NativeHandler{owner: owner, authorize: authorize}, nil
}

func (h *NativeHandler) Tag() string                        { return h.owner.Tag() }
func (*NativeHandler) SenderSettings() *serial.TypedMessage { return nil }
func (*NativeHandler) ProxySettings() *serial.TypedMessage  { return nil }
func (h *NativeHandler) Start() error                       { return h.owner.Start() }
func (h *NativeHandler) Close() error                       { return h.owner.Close() }

func (h *NativeHandler) authorized(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrNativeUnauthorized
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil || inbound.Tag == "" || h.authorize(ctx) != nil {
		return ErrNativeUnauthorized
	}
	return nil
}

func (h *NativeHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if ctx == nil {
		ctx = context.Background()
	}
	if link == nil || link.Reader == nil || link.Writer == nil {
		rejectNative(ctx, link, ErrInvalidTarget)
		return
	}
	if err := h.authorized(ctx); err != nil {
		rejectNative(ctx, link, err)
		return
	}
	target, err := nativeTarget(ctx)
	if err != nil {
		rejectNative(ctx, link, err)
		return
	}
	dispatchCtx, finish, err := h.owner.beginDispatch()
	if err != nil {
		rejectNative(ctx, link, err)
		return
	}
	defer finish()
	flowCtx, cancel := context.WithCancel(dispatchCtx)
	parentCancel := startJoinedContextCallback(ctx, cancel)
	defer func() { parentCancel.Stop(); cancel() }()
	conn, err := h.owner.dial(flowCtx, "tcp", net.JoinHostPort(target.Address.String(), target.Port.String()))
	if err != nil {
		rejectNative(ctx, link, reportDialFailure(err))
		return
	}
	defer conn.Close()
	if err := h.owner.track(conn); err != nil {
		rejectNative(ctx, link, err)
		return
	}
	defer h.owner.untrack(conn)
	if err := h.authorized(ctx); err != nil || flowCtx.Err() != nil {
		rejectNative(ctx, link, ErrNativeUnauthorized)
		return
	}
	// Keep the parent callback attached throughout native stream lifetime.
	// Request EOF is directional and never cancels the response direction.
	if err := copyNativeHalfDuplex(flowCtx, link, conn); err != nil && flowCtx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		session.SubmitOutboundErrorToOriginator(ctx, err)
	}
}

func nativeTarget(ctx context.Context) (xnet.Destination, error) {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || outbounds[len(outbounds)-1] == nil {
		return xnet.Destination{}, ErrInvalidTarget
	}
	target := outbounds[len(outbounds)-1].Target
	if !target.IsValid() || target.Network != xnet.Network_TCP || target.Address == nil || target.Port == 0 || strings.ContainsAny(target.Address.String(), "\x00\r\n") {
		return xnet.Destination{}, ErrInvalidTarget
	}
	return target, nil
}

func copyNativeHalfDuplex(ctx context.Context, link *transport.Link, conn net.Conn) error {
	results := make(chan error, 2)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(conn))
		if err == nil {
			closer, ok := conn.(interface{ CloseWrite() error })
			if !ok {
				err = errors.New("xrayegress: native TCP socket lacks CloseWrite")
			} else {
				err = closer.CloseWrite()
			}
		}
		results <- err
	}()
	go func() {
		err := buf.Copy(buf.NewReader(conn), link.Writer)
		if err == nil {
			err = closeNativeWrite(link.Writer, 0)
		}
		results <- err
	}()
	var result error
	stopped := false
	for completed := 0; completed < 2; {
		if stopped {
			result = errors.Join(result, normalize(<-results))
			completed++
			continue
		}
		select {
		case err := <-results:
			completed++
			result = errors.Join(result, normalize(err))
			if err != nil {
				stopped = true
				_ = conn.Close()
				interruptNativeLink(link)
			}
		case <-ctx.Done():
			stopped = true
			result = errors.Join(result, ctx.Err())
			_ = conn.Close()
			interruptNativeLink(link)
		}
	}
	return result
}

// Follow only public wrappers belonging to this request. Inbound.Conn can be a
// shared carrier; neither successful EOF nor cancellation may touch that field.
func interruptNativeLink(link *transport.Link) {
	if link != nil {
		interruptNativeObject(link.Reader, 0)
		interruptNativeObject(link.Writer, 0)
	}
}

func interruptNativeObject(object any, depth int) {
	if object == nil || depth > 16 {
		return
	}
	switch wrapper := object.(type) {
	case *buf.TimeoutWrapperReader:
		interruptNativeObject(wrapper.Reader, depth+1)
	case *buf.BufferedReader:
		interruptNativeObject(wrapper.Reader, depth+1)
	case *buf.SingleReader:
		interruptNativeObject(wrapper.Reader, depth+1)
	case *buf.PacketReader:
		interruptNativeObject(wrapper.Reader, depth+1)
	case *dispatcher.SizeStatWriter:
		interruptNativeObject(wrapper.Writer, depth+1)
	case *buf.SequentialWriter:
		interruptNativeObject(wrapper.Writer, depth+1)
	case *buf.BufferToBytesWriter:
		interruptNativeObject(wrapper.Writer, depth+1)
	default:
		if !interruptNativeReadV(object, depth) {
			_ = common.Interrupt(object)
		}
	}
}

func closeNativeWrite(object any, depth int) error {
	if object == nil || depth > 16 {
		return nil
	}
	switch wrapper := object.(type) {
	case *dispatcher.SizeStatWriter:
		return closeNativeWrite(wrapper.Writer, depth+1)
	case *buf.SequentialWriter:
		return closeNativeWrite(wrapper.Writer, depth+1)
	case *buf.BufferToBytesWriter:
		return closeNativeWrite(wrapper.Writer, depth+1)
	case *stat.CounterConnection:
		return closeNativeWrite(wrapper.Connection, depth+1)
	case interface{ CloseWrite() error }:
		if capability, ok := object.(interface{ SupportsHalfClose() bool }); ok && !capability.SupportsHalfClose() {
			return nil
		}
		return wrapper.CloseWrite()
	case net.Conn:
		// An opaque bidirectional connection without CloseWrite cannot be
		// safely closed here. Xray retains its lifetime until Dispatch ends.
		return nil
	default:
		// Directional pipe/protocol writers close only their output and drain
		// accepted bytes. Interrupt would discard the final buffered reply.
		return common.Close(object)
	}
}

func rejectNative(ctx context.Context, link *transport.Link, err error) {
	session.SubmitOutboundErrorToOriginator(ctx, err)
	interruptNativeLink(link)
}
