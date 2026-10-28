package xraybridge

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport"
)

const maxPacketDestinations = 32
const packetAssociationIdle = 60 * time.Second

func (h *Handler) dispatchPackets(parent context.Context, dispatch *activeDispatch, link *transport.Link, request UserRequest) error {
	if h.packetEgress == nil {
		return ErrUnsupportedUDP
	}
	limit := h.packetEgress.PacketLimit()
	if limit < 1 || limit > 65507 {
		return errors.New("xraybridge: invalid mesh packet capacity")
	}
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	var sessionsMu sync.Mutex
	sessions := make(map[string]net.PacketConn)
	var readers sync.WaitGroup
	var writer sync.Mutex
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, lastActive.Load())) >= packetAssociationIdle {
					cancel(context.DeadlineExceeded)
					return
				}
			}
		}
	}()
	stopDone := make(chan struct{})
	stopWatch := context.AfterFunc(ctx, func() {
		defer close(stopDone)
		interruptLink(link)
		sessionsMu.Lock()
		copySessions := make([]net.PacketConn, 0, len(sessions))
		for _, packet := range sessions {
			copySessions = append(copySessions, packet)
		}
		sessionsMu.Unlock()
		for _, packet := range copySessions {
			_ = packet.SetDeadline(time.Now())
			_ = packet.Close()
		}
	})
	defer func() {
		cancel(nil)
		if !stopWatch() {
			<-stopDone
		}
		sessionsMu.Lock()
		copySessions := make([]net.PacketConn, 0, len(sessions))
		for _, packet := range sessions {
			copySessions = append(copySessions, packet)
		}
		sessionsMu.Unlock()
		for _, packet := range copySessions {
			_ = packet.Close()
		}
		readers.Wait()
		<-idleDone
	}()
	destination := func(target xnet.Destination) (net.PacketConn, error) {
		if !target.IsValid() || target.Network != xnet.Network_UDP || target.Port == 0 {
			return nil, ErrInvalidTarget
		}
		if reservedTarget(target) {
			return nil, ErrReservedTarget
		}
		key := target.NetAddr()
		sessionsMu.Lock()
		packet := sessions[key]
		full := len(sessions) >= maxPacketDestinations
		sessionsMu.Unlock()
		if packet != nil {
			return packet, nil
		}
		if full {
			return nil, errors.New("xraybridge: UDP destination capacity reached")
		}
		current := request
		current.Target = target
		created, err := h.packetEgress.DialPacket(ctx, current)
		if err != nil {
			return nil, err
		}
		if created == nil {
			return nil, ErrNilConnection
		}
		if ctx.Err() != nil {
			_ = created.Close()
			return nil, ctx.Err()
		}
		if err := dispatch.addConnection(created); err != nil {
			return nil, err
		}
		sessionsMu.Lock()
		sessions[key] = created
		sessionsMu.Unlock()
		readers.Add(1)
		go func() {
			defer readers.Done()
			buffer := make([]byte, limit+1)
			for {
				n, remote, err := created.ReadFrom(buffer)
				if err != nil {
					cancel(err)
					return
				}
				if n > limit || remote == nil {
					cancel(errors.New("xraybridge: invalid UDP reply"))
					return
				}
				reply := xnet.DestinationFromAddr(remote)
				if reply.Network != xnet.Network_UDP || !reply.IsValid() {
					cancel(ErrInvalidTarget)
					return
				}
				packet := buf.FromBytes(append([]byte(nil), buffer[:n]...))
				packet.UDP = &reply
				lastActive.Store(time.Now().UnixNano())
				writer.Lock()
				err = link.Writer.WriteMultiBuffer(buf.MultiBuffer{packet})
				writer.Unlock()
				if err != nil {
					cancel(err)
					return
				}
			}
		}()
		return created, nil
	}
	for {
		packets, readErr := link.Reader.ReadMultiBuffer()
		for _, packet := range packets {
			if packet == nil {
				continue
			}
			if packet.Len() > int32(limit) {
				// Dropped whole and counted, never split; the association
				// and its sessions carry on (13 §9.6). No session is
				// opened for it.
				target := request.Target
				if packet.UDP != nil {
					target = *packet.UDP
				}
				sessionsMu.Lock()
				session := sessions[target.NetAddr()]
				sessionsMu.Unlock()
				h.packetEgress.DropOversizedPacket(session)
				continue
			}
			target := request.Target
			if packet.UDP != nil {
				target = *packet.UDP
			}
			connection, err := destination(target)
			if err != nil {
				buf.ReleaseMulti(packets)
				return err
			}
			written, err := connection.WriteTo(packet.Bytes(), nil)
			if err != nil {
				buf.ReleaseMulti(packets)
				return err
			}
			if written != int(packet.Len()) {
				buf.ReleaseMulti(packets)
				return io.ErrShortWrite
			}
			lastActive.Store(time.Now().UnixNano())
		}
		buf.ReleaseMulti(packets)
		if readErr != nil {
			if cause := context.Cause(ctx); cause != nil {
				return cause
			}
			return readErr
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
	}
}
