// Package xraytun owns a dedicated, exclusive managed TUN device. The owning
// runtime supplies its administrator-bound user and routing attachment.
package xraytun

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"

	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	upstream "github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/transport/internet/stat"
	"google.golang.org/protobuf/proto"
)

var ErrUnsupported = errors.New("managed TUN: exclusive native device unsupported")
var ErrConfiguration = errors.New("managed TUN: invalid configuration or missing administrator binding")

type PacketDevice interface {
	io.ReadWriteCloser
	Name() string
	MTU() int
}
type DeviceInfo struct {
	Tag, Name  string
	Index, MTU int
}

// Attacher must bind this exact newly created device to one configured local
// user and return the owner of its routing/flow tasks. Local device ownership is
// administrator authority, not network authentication. Nil fails closed.
type Attacher func(context.Context, DeviceInfo, PacketDevice) (io.Closer, error)
type attacherKey struct{}

func WithDeviceAttacher(ctx context.Context, attach Attacher) context.Context {
	return context.WithValue(ctx, attacherKey{}, attach)
}

type Handler struct {
	ctx      context.Context
	cancel   context.CancelFunc
	device   PacketDevice
	attached io.Closer
	once     sync.Once
	done     chan struct{}
	err      error
}

func Wrap(c *upstream.Config) (*Config, error) {
	if err := validate(c); err != nil {
		return nil, err
	}
	// Deterministic: the wrapped bytes are compared to tell an unchanged
	// listener from a changed one, and a map (the accounts) encodes in no
	// fixed order otherwise (15 soak/mixed-2h: the user SOCKS listener
	// closed and bound again at every reload).
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		return nil, ErrConfiguration
	}
	return &Config{Device: raw}, nil
}
func validate(c *upstream.Config) error {
	if c == nil || c.Name == "" || len(c.Name) > 15 || c.MTU < 1280 || c.MTU > 65535 || c.AutoOutboundsInterface != "" || len(c.AutoSystemRoutingTable) != 0 || len(c.DNS) != 0 {
		return ErrConfiguration
	}
	for _, r := range c.Name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return ErrConfiguration
		}
	}
	for _, raw := range c.Gateway {
		p, e := netip.ParsePrefix(raw)
		if e != nil || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().Is4In6() {
			return ErrConfiguration
		}
	}
	return nil
}
func init() {
	common.Must(common.RegisterConfig((*Config)(nil), func(ctx context.Context, raw interface{}) (interface{}, error) {
		c := new(upstream.Config)
		if proto.Unmarshal(raw.(*Config).Device, c) != nil {
			return nil, ErrConfiguration
		}
		return New(ctx, c)
	}))
}

func New(ctx context.Context, c *upstream.Config) (*Handler, error) {
	if ctx == nil || ctx.Err() != nil || validate(c) != nil {
		return nil, ErrConfiguration
	}
	c = proto.Clone(c).(*upstream.Config)
	inbound := session.InboundFromContext(ctx)
	attach, ok := ctx.Value(attacherKey{}).(Attacher)
	if inbound == nil || inbound.Tag == "" || !ok || attach == nil {
		return nil, ErrConfiguration
	}
	owned, cancel := context.WithCancel(ctx)
	device, index, err := openDevice(c)
	if err != nil {
		cancel()
		return nil, err
	}
	h := &Handler{ctx: owned, cancel: cancel, device: device, done: make(chan struct{})}
	h.attached, err = attach(owned, DeviceInfo{Tag: inbound.Tag, Name: device.Name(), Index: index, MTU: device.MTU()}, device)
	if err != nil || h.attached == nil {
		_ = h.Close()
		return nil, ErrConfiguration
	}
	if err = startDevice(device, index); err != nil {
		_ = h.Close()
		return nil, err
	}
	go func() { <-owned.Done(); _ = h.Close() }()
	return h, nil
}
func (*Handler) Network() []xnet.Network { return nil }
func (*Handler) Process(context.Context, xnet.Network, stat.Connection, routing.Dispatcher) error {
	return ErrConfiguration
}
func (h *Handler) Start() error {
	if h.ctx.Err() != nil {
		return netClosed()
	}
	return nil
}
func (h *Handler) Close() error {
	h.once.Do(func() {
		h.cancel()
		if h.device != nil {
			h.err = h.device.Close()
		}
		if h.attached != nil {
			h.err = errors.Join(h.err, h.attached.Close())
		}
		close(h.done)
	})
	<-h.done
	return h.err
}
func netClosed() error { return errors.New("managed TUN: device stopped") }
