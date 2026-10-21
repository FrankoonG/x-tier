package xraysocks

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

func decodePacket(packet []byte) (xnet.Destination, []byte, error) {
	if len(packet) < 4 || len(packet) > 65507 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return xnet.Destination{}, nil, ErrDenied
	}
	r := bytes.NewReader(packet[3:])
	address, port, err := addressParser.ReadAddressPort(nil, r)
	if err != nil || port == 0 {
		return xnet.Destination{}, nil, ErrDenied
	}
	dest := xnet.UDPDestination(address, port)
	if !dest.IsValid() {
		return xnet.Destination{}, nil, ErrDenied
	}
	return dest, bytes.Clone(packet[len(packet)-r.Len():]), nil
}
func encodePacket(target xnet.Destination, payload []byte) ([]byte, error) {
	if !target.IsValid() || target.Network != xnet.Network_UDP || target.Port == 0 || len(payload) > 65507 {
		return nil, ErrDenied
	}
	header := buf.New()
	defer header.Release()
	_, _ = header.Write([]byte{0, 0, 0})
	if addressParser.WriteAddressPort(header, target.Address, target.Port) != nil || int(header.Len())+len(payload) > 65507 {
		return nil, ErrDenied
	}
	out := make([]byte, 0, int(header.Len())+len(payload))
	out = append(out, header.Bytes()...)
	return append(out, payload...), nil
}

type packetFlow struct {
	association *association
	ctx         context.Context
	cancel      context.CancelFunc
	target      xnet.Destination
	packets     chan []byte
}

func (f *packetFlow) stop()        { f.cancel() }
func (f *packetFlow) Interrupt()   { f.stop() }
func (f *packetFlow) Close() error { f.stop(); return nil }
func (f *packetFlow) ReadMultiBuffer() (buf.MultiBuffer, error) {
	return f.ReadMultiBufferTimeout(60 * time.Second)
}
func (f *packetFlow) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if f.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-f.ctx.Done():
		return nil, net.ErrClosed
	case <-timer.C:
		return nil, os.ErrDeadlineExceeded
	case payload := <-f.packets:
		f.association.server.releaseQueue(len(payload))
		if f.ctx.Err() != nil {
			return nil, net.ErrClosed
		}
		packet := buf.FromBytes(payload)
		target := f.target
		packet.UDP = &target
		return buf.MultiBuffer{packet}, nil
	}
}
func (f *packetFlow) WriteMultiBuffer(packets buf.MultiBuffer) error {
	defer buf.ReleaseMulti(packets)
	if f.ctx.Err() != nil {
		return net.ErrClosed
	}
	for _, payload := range packets {
		if payload == nil {
			continue
		}
		target := f.target
		if payload.UDP != nil {
			target = *payload.UDP
		}
		packet, err := encodePacket(target, payload.Bytes())
		if err != nil {
			return err
		}
		_ = f.association.socket.SetWriteDeadline(time.Now().Add(5 * time.Second))
		n, err := f.association.socket.WriteToUDPAddrPort(packet, f.association.source)
		if err != nil {
			return err
		}
		if n != len(packet) {
			return io.ErrShortWrite
		}
	}
	return nil
}
func (a *association) dispatch(target xnet.Destination, payload []byte) {
	key := target.NetAddr()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ctx.Err() != nil {
		return
	}
	flow := a.targets[key]
	if flow == nil {
		if len(a.targets) >= maxTargets {
			return
		}
		a.server.mu.Lock()
		if a.server.closing || a.server.targets >= maxTotalTargets {
			a.server.mu.Unlock()
			return
		}
		a.server.targets++
		a.server.mu.Unlock()
		ctx, cancel := context.WithCancel(a.ctx)
		// Xray dispatcher mutates Content/Outbound, so every target gets a
		// detached metadata copy while retaining authenticated inbound identity.
		in := session.InboundFromContext(ctx)
		if in == nil || in.User == nil || in.User.Email == "" {
			a.server.mu.Lock()
			a.server.targets--
			a.server.mu.Unlock()
			cancel()
			return
		}
		inbound := *in
		user := *in.User
		inbound.User = &user
		inbound.Source = xnet.UDPDestination(xnet.IPAddress(a.source.Addr().AsSlice()), xnet.Port(a.source.Port()))
		inbound.Conn = nil
		inbound.Timer = nil
		ctx = session.ContextWithInbound(ctx, &inbound)
		ctx = session.ContextWithOutbounds(ctx, nil)
		content := &session.Content{}
		if original := session.ContentFromContext(ctx); original != nil {
			content.SniffingRequest = original.SniffingRequest
		}
		ctx = session.ContextWithContent(ctx, content)
		flow = &packetFlow{association: a, ctx: ctx, cancel: cancel, target: target, packets: make(chan []byte, 32)}
		a.targets[key] = flow
		a.jobs.Add(1)
		go func() {
			defer a.jobs.Done()
			defer func() {
				flow.stop()
				a.mu.Lock()
				if a.targets[key] == flow {
					delete(a.targets, key)
				}
				a.mu.Unlock()
			drain:
				for {
					select {
					case payload := <-flow.packets:
						a.server.releaseQueue(len(payload))
					default:
						break drain
					}
				}
				a.server.mu.Lock()
				a.server.targets--
				a.server.mu.Unlock()
			}()
			_ = a.dispatcher.DispatchLink(flow.ctx, target, &transport.Link{Reader: flow, Writer: flow})
		}()
	}
	if flow.ctx.Err() != nil {
		return
	}
	a.server.mu.Lock()
	if a.server.queuedBytes+len(payload) > maxQueuedPayload {
		a.server.mu.Unlock()
		return
	}
	a.server.queuedBytes += len(payload)
	a.server.mu.Unlock()
	select {
	case <-flow.ctx.Done():
		a.server.releaseQueue(len(payload))
	case flow.packets <- payload:
	default:
		a.server.releaseQueue(len(payload))
	}
}

func (s *Server) releaseQueue(n int) { s.mu.Lock(); s.queuedBytes -= n; s.mu.Unlock() }
