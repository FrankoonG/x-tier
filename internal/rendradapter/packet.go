package rendradapter

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/rendr"
)

// Verified through the pinned public generic-stream packet API: 32768 bytes
// is atomic and 32769 returns ErrPacketTooLarge. One byte is our DATA type.
const MaxPacketPayload = 32767
const PacketIdleTimeout = 60 * time.Second
const packetData byte = 3
const packetVersion byte = 1

var ErrPacketTooLarge = errors.New("rendradapter: UDP payload exceeds mesh limit")
var ErrPacketProtocol = errors.New("rendradapter: invalid packet session message")

type applicationSession interface {
	Close() error
	revokeApplicationIO()
}

// PacketEndpoint is a fixed, connected, authorized terminal UDP destination.
// Read/Write must preserve a datagram including empty payloads; Close releases
// concurrent operations promptly. RemoteAddr is the frozen resolved peer.
type PacketEndpoint interface{ net.Conn }
type PacketEgressDialer func(context.Context, EgressRequest) (PacketEndpoint, error)

func (r *Runtime) SetPacketEgressDialer(dialer PacketEgressDialer) error {
	if r == nil || dialer == nil {
		return errors.New("rendradapter: packet egress dialer required")
	}
	r.dialMu.Lock()
	defer r.dialMu.Unlock()
	if r.closing.Load() {
		return net.ErrClosed
	}
	r.packetEgressDialer = dialer
	return nil
}

func (r *Runtime) DialPacket(ctx context.Context, peerTag string, target Destination) (net.PacketConn, error) {
	return r.DialPacketWithCarrier(ctx, peerTag, target, nil)
}

func (r *Runtime) DialPacketWithCarrier(ctx context.Context, peerTag string, target Destination, binding *CarrierBinding) (_ net.PacketConn, resultErr error) {
	releaseBinding := carrierRelease(binding)
	frozen, freezeErr := cloneCarrierGroup(binding)
	if freezeErr != nil {
		releaseBinding()
		return nil, freezeErr
	}
	binding = frozen
	defer func() {
		if resultErr != nil {
			releaseBinding()
		}
	}()
	if r == nil || r.runtime == nil || ctx == nil || peerTag == "" {
		return nil, errors.New("rendradapter: incomplete packet dial")
	}
	if err := target.Validate(); err != nil {
		return nil, err
	}
	if err := r.beginClientAttempt(); err != nil {
		return nil, err
	}
	defer r.dialWG.Done()
	applicationOwned := true
	defer func() {
		if applicationOwned {
			r.finishSession(&r.activeClient)
		}
	}()
	root, releaseDescriptor, err := r.bindCarrierTarget(peerTag, binding, releaseBinding)
	if err != nil {
		return nil, err
	}
	retained := false
	defer func() {
		if !retained {
			releaseDescriptor()
		}
	}()
	dialCtx, cancel := carrierAuthority(ctx, binding)
	stopRuntime := context.AfterFunc(r.ctx, cancel)
	contextOwned := true
	defer func() {
		if contextOwned {
			stopRuntime()
			cancel()
		}
	}()
	packet, err := r.runtime.DialPacket(dialCtx, rendr.SessionConfig{Root: root})
	if err != nil {
		r.recordError(classifyRendrDialError(err))
		return nil, err
	}
	retire := func() { r.scheduleSessionTask(func() { _ = closeRendrConnection(packet, r) }) }
	if binding != nil && binding.ExpectedRuntime != ([16]byte{}) && [16]byte(packet.Status().Peer.InstanceID) != binding.ExpectedRuntime {
		retire()
		return nil, errors.New("rendradapter: terminal proof and Rendr packet HELLO runtime differ")
	}
	remote, err := r.openPacketSession(dialCtx, packet, target)
	if err != nil {
		r.recordError(classifyOpenError(err))
		retire()
		return nil, err
	}
	tracked := &trackedPacket{packet: packet, remote: remote, owner: r, ctx: dialCtx, cancel: cancel, stopRuntime: stopRuntime, done: make(chan struct{})}
	tracked.guard = &trackedConn{rendrOwner: r, applicationDone: make(chan struct{})}
	tracked.guard.finishApplication = func() { r.finishSession(&r.activeClient) }
	tracked.guard.interruptApplication = func() { cancel(); r.schedulePacketInterrupt(packet) }
	forget := func() {}
	tracked.release = func() { forget(); releaseDescriptor(); r.releaseClient(tracked) }
	r.admissionMu.Lock()
	r.clientsMu.Lock()
	if r.closing.Load() {
		r.clientsMu.Unlock()
		r.admissionMu.Unlock()
		retire()
		return nil, net.ErrClosed
	}
	forget = r.observe("client", packet)
	r.clients[tracked] = struct{}{}
	r.clientsWG.Add(1)
	r.totalClient.Add(1)
	applicationOwned = false
	contextOwned = false
	retained = true
	r.clientsMu.Unlock()
	r.admissionMu.Unlock()
	go func() {
		select {
		case <-dialCtx.Done():
			_ = tracked.Close()
		case <-tracked.done:
		}
	}()
	return tracked, nil
}

func (r *Runtime) schedulePacketInterrupt(packet net.PacketConn) {
	r.scheduleSessionTask(func() { _ = packet.SetDeadline(time.Now()) })
	r.scheduleSessionTask(func() { _ = closeRendrConnection(packet, r) })
}

func (r *Runtime) openPacketSession(ctx context.Context, packet net.PacketConn, target Destination) (*net.UDPAddr, error) {
	if r.handshakeTimeout <= 0 {
		return nil, errors.New("rendradapter: invalid packet handshake timeout")
	}
	handshake, cancel := context.WithTimeout(ctx, r.handshakeTimeout)
	defer cancel()
	var once sync.Once
	interrupt := func() { once.Do(func() { r.schedulePacketInterrupt(packet) }) }
	watcher := watchConnectionCancellation(handshake, r.ctx, interrupt)
	defer watcher.Stop()
	deadline, _ := handshake.Deadline()
	if err := packet.SetDeadline(deadline); err != nil {
		interrupt()
		return nil, err
	}
	if err := writePacketFrame(packet, encodePacketOpen(target)); err != nil {
		interrupt()
		return nil, errors.Join(err, handshake.Err())
	}
	response := make([]byte, 512)
	n, _, err := packet.ReadFrom(response)
	if err != nil {
		interrupt()
		return nil, errors.Join(err, handshake.Err())
	}
	remote, err := decodePacketAck(response[:n])
	if err != nil {
		interrupt()
		return nil, err
	}
	watcher.Stop()
	if err := handshake.Err(); err != nil {
		interrupt()
		return nil, err
	}
	if err := packet.SetDeadline(time.Time{}); err != nil {
		interrupt()
		return nil, err
	}
	return remote, nil
}

func encodePacketOpen(target Destination) []byte {
	frame := make([]byte, 9+len(target.Host))
	copy(frame, "XTP1")
	frame[4] = packetVersion
	binary.BigEndian.PutUint16(frame[5:7], target.Port)
	binary.BigEndian.PutUint16(frame[7:9], uint16(len(target.Host)))
	copy(frame[9:], target.Host)
	return frame
}
func decodePacketOpen(frame []byte) (Destination, error) {
	if len(frame) < 9 || string(frame[:4]) != "XTP1" || frame[4] != packetVersion {
		return Destination{}, ErrPacketProtocol
	}
	size := int(binary.BigEndian.Uint16(frame[7:9]))
	if size < 1 || size > maxTargetHost || len(frame) != 9+size {
		return Destination{}, ErrPacketProtocol
	}
	target := Destination{Host: string(frame[9:]), Port: binary.BigEndian.Uint16(frame[5:7])}
	return target, target.Validate()
}
func encodePacketAck(code ackCode, remote net.Addr) ([]byte, error) {
	if _, valid := ackMessage(code); !valid {
		return nil, ErrPacketProtocol
	}
	frame := []byte{'X', 'T', 'P', 'A', packetVersion, byte(code)}
	if code != ackOK {
		return frame, nil
	}
	udp, ok := remote.(*net.UDPAddr)
	if !ok || udp.IP == nil || udp.Port < 1 || udp.Port > 65535 {
		return nil, ErrPacketProtocol
	}
	ip := udp.IP.To16()
	if ip == nil {
		return nil, ErrPacketProtocol
	}
	if v4 := udp.IP.To4(); v4 != nil {
		ip = v4
	}
	frame = append(frame, byte(len(ip)))
	frame = binary.BigEndian.AppendUint16(frame, uint16(udp.Port))
	frame = append(frame, ip...)
	return frame, nil
}
func decodePacketAck(frame []byte) (*net.UDPAddr, error) {
	if len(frame) < 6 || string(frame[:4]) != "XTPA" || frame[4] != packetVersion {
		return nil, ErrPacketProtocol
	}
	if ackCode(frame[5]) != ackOK {
		if len(frame) != 6 {
			return nil, ErrPacketProtocol
		}
		switch ackCode(frame[5]) {
		case ackInvalidRequest:
			return nil, errTerminalInvalidRequest
		case ackEgressUnavailable:
			return nil, errTerminalUnavailable
		case ackEgressTimeout:
			return nil, errTerminalTimeout
		case ackSessionFailure:
			return nil, errTerminalSessionFailure
		default:
			return nil, ErrPacketProtocol
		}
	}
	if len(frame) < 9 || (frame[6] != 4 && frame[6] != 16) || len(frame) != 9+int(frame[6]) {
		return nil, ErrPacketProtocol
	}
	port := int(binary.BigEndian.Uint16(frame[7:9]))
	if port == 0 {
		return nil, ErrPacketProtocol
	}
	return &net.UDPAddr{IP: append(net.IP(nil), frame[9:]...), Port: port}, nil
}

type trackedPacket struct {
	packet      rendr.PacketConn
	remote      *net.UDPAddr
	owner       *Runtime
	guard       *trackedConn
	ctx         context.Context
	cancel      context.CancelFunc
	stopRuntime func() bool
	release     func()
	readMu      sync.Mutex
	once        sync.Once
	done        chan struct{}
	closeErr    error
}

func (c *trackedPacket) revokeApplicationIO() { c.guard.revokeApplicationIO() }
func (c *trackedPacket) ReadFrom(payload []byte) (int, net.Addr, error) {
	if !c.guard.beginApplicationIO() {
		return 0, nil, net.ErrClosed
	}
	defer c.guard.finishApplicationIO()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	buffer := make([]byte, MaxPacketPayload+1)
	n, _, err := c.packet.ReadFrom(buffer)
	if err != nil {
		return 0, nil, err
	}
	if n < 1 || buffer[0] != packetData {
		return 0, nil, ErrPacketProtocol
	}
	remote := &net.UDPAddr{IP: append(net.IP(nil), c.remote.IP...), Port: c.remote.Port}
	count := copy(payload, buffer[1:n])
	if count != n-1 {
		return count, remote, io.ErrShortBuffer
	}
	return count, remote, nil
}
func (c *trackedPacket) WriteTo(payload []byte, address net.Addr) (int, error) {
	if len(payload) > MaxPacketPayload {
		return 0, ErrPacketTooLarge
	}
	if address != nil && address.String() != c.remote.String() {
		return 0, ErrPacketProtocol
	}
	if !c.guard.beginApplicationIO() {
		return 0, net.ErrClosed
	}
	defer c.guard.finishApplicationIO()
	frame := make([]byte, len(payload)+1)
	frame[0] = packetData
	copy(frame[1:], payload)
	n, err := c.packet.WriteTo(frame, nil)
	if n == len(frame) {
		return len(payload), err
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	return 0, err
}
func (c *trackedPacket) Close() error {
	c.revokeApplicationIO()
	c.once.Do(func() {
		c.cancel()
		c.stopRuntime()
		c.closeErr = closeRendrConnection(c.packet, c.owner)
		if c.guard.applicationDone != nil {
			<-c.guard.applicationDone
		}
		c.release()
		close(c.done)
	})
	return c.closeErr
}
func (c *trackedPacket) LocalAddr() net.Addr                { return c.packet.LocalAddr() }
func (c *trackedPacket) SetDeadline(t time.Time) error      { return c.packet.SetDeadline(t) }
func (c *trackedPacket) SetReadDeadline(t time.Time) error  { return c.packet.SetReadDeadline(t) }
func (c *trackedPacket) SetWriteDeadline(t time.Time) error { return c.packet.SetWriteDeadline(t) }

func (r *Runtime) acceptPacketLoop() {
	defer r.wg.Done()
	for {
		select {
		case r.acceptedSlots <- struct{}{}:
		case <-r.ctx.Done():
			return
		}
		packet, err := r.listener.AcceptPacket(r.ctx)
		if err != nil {
			<-r.acceptedSlots
			if r.ctx.Err() == nil {
				r.recordError(runtimeErrorCarrier)
				r.acceptFailed.Store(true)
			}
			return
		}
		r.dialMu.RLock()
		dialer := r.packetEgressDialer
		r.dialMu.RUnlock()
		claim, claimErr := r.consumeCarrierClaim(packet)
		if dialer == nil || claimErr != nil {
			r.retireUnadmittedAccepted(packet)
			<-r.acceptedSlots
			r.recordError(runtimeErrorProtocol)
			continue
		}
		if err := r.adoptAcceptedClaim(claim); err != nil {
			r.retireUnadmittedAccepted(packet)
			<-r.acceptedSlots
			continue
		}
		go func() {
			defer finishSecureFlow(claim)
			defer r.wg.Done()
			defer func() { <-r.acceptedSlots }()
			defer r.finishSession(&r.activeAccepted)
			if err := r.servePacket(packet, claim, dialer); err != nil && r.ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, context.Canceled) {
				r.recordError(categoryOf(err))
			}
		}()
	}
}

func (r *Runtime) servePacket(packet rendr.PacketConn, origin OriginClaim, dialer PacketEgressDialer) error {
	forget := r.observe("accepted", packet)
	defer forget()
	flowCtx, releaseFlow := r.acceptedFlowContext(origin)
	defer releaseFlow()
	defer func() {
		closed := r.scheduleJoinedTask(func() { _ = closeRendrConnection(packet, r) })
		if origin.secure != nil {
			<-closed
		}
	}()
	ctx, cancel := context.WithTimeout(flowCtx, r.handshakeTimeout)
	defer cancel()
	if err := packet.SetDeadline(time.Now().Add(r.handshakeTimeout)); err != nil {
		return categorized(runtimeErrorInternal, err)
	}
	watcher := watchConnectionCancellation(ctx, r.ctx, func() { r.schedulePacketInterrupt(packet) })
	defer watcher.Stop()
	frame := make([]byte, 512)
	n, _, err := packet.ReadFrom(frame)
	if err != nil {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			return categorized(runtimeErrorHandshakeTimeout, err)
		}
		return categorized(runtimeErrorCarrier, err)
	}
	target, err := decodePacketOpen(frame[:n])
	if err != nil {
		return categorized(runtimeErrorProtocol, err)
	}
	request := EgressRequest{Claim: FlowClaim{Origin: origin, FlowID: packet.FlowID(), PeerInstanceID: PeerInstanceID(packet.Status().Peer.InstanceID)}, Destination: target}
	if err := request.Validate(); err != nil {
		return categorized(runtimeErrorProtocol, err)
	}
	endpoint, err := dialer(ctx, request)
	if err != nil {
		code, category := ackEgressUnavailable, runtimeErrorEgressUnavailable
		if errors.Is(err, context.DeadlineExceeded) {
			code, category = ackEgressTimeout, runtimeErrorEgressTimeout
		}
		ack, _ := encodePacketAck(code, nil)
		_ = writePacketFrame(packet, ack)
		return categorized(category, err)
	}
	if endpoint == nil {
		return categorized(runtimeErrorInternal, ErrPacketProtocol)
	}
	defer endpoint.Close()
	ack, err := encodePacketAck(ackOK, endpoint.RemoteAddr())
	if err != nil {
		return err
	}
	if err := writePacketFrame(packet, ack); err != nil {
		return err
	}
	watcher.Stop()
	if err := ctx.Err(); err != nil {
		return err
	}
	cancel()
	if err := packet.SetDeadline(time.Time{}); err != nil {
		return err
	}
	if err := endpoint.SetDeadline(time.Time{}); err != nil {
		return err
	}
	return categorized(runtimeErrorStream, pumpPacketSessionContext(flowCtx, r, packet, endpoint, PacketIdleTimeout))
}

func pumpPacketSession(owner *Runtime, packet rendr.PacketConn, endpoint PacketEndpoint, idleTimeout time.Duration) error {
	return pumpPacketSessionContext(owner.ctx, owner, packet, endpoint, idleTimeout)
}
func pumpPacketSessionContext(parent context.Context, owner *Runtime, packet rendr.PacketConn, endpoint PacketEndpoint, idleTimeout time.Duration) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	watcher := watchConnectionCancellation(ctx, owner.ctx, func() { owner.schedulePacketInterrupt(packet); _ = endpoint.Close() })
	defer watcher.Stop()
	var lastActive atomic.Int64
	lastActive.Store(time.Now().UnixNano())
	idleDone := make(chan struct{})
	go func() {
		defer close(idleDone)
		ticker := time.NewTicker(min(time.Second, idleTimeout))
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if now.Sub(time.Unix(0, lastActive.Load())) >= idleTimeout {
					cancel()
					return
				}
			}
		}
	}()
	defer func() { cancel(); <-idleDone }()
	completed := make(chan error, 2)
	go func() {
		buffer := make([]byte, MaxPacketPayload+1)
		for {
			n, _, err := packet.ReadFrom(buffer)
			if err != nil {
				completed <- err
				return
			}
			if n < 1 || buffer[0] != packetData {
				completed <- ErrPacketProtocol
				return
			}
			if err := ctx.Err(); err != nil {
				completed <- err
				return
			}
			written, err := endpoint.Write(buffer[1:n])
			if err != nil {
				completed <- err
				return
			}
			if written != n-1 {
				completed <- io.ErrShortWrite
				return
			}
			lastActive.Store(time.Now().UnixNano())
		}
	}()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, err := endpoint.Read(buffer)
			if err != nil {
				completed <- err
				return
			}
			if n > MaxPacketPayload {
				completed <- ErrPacketTooLarge
				return
			}
			frame := make([]byte, n+1)
			frame[0] = packetData
			copy(frame[1:], buffer[:n])
			if err := ctx.Err(); err != nil {
				completed <- err
				return
			}
			if err := writePacketFrame(packet, frame); err != nil {
				completed <- err
				return
			}
			lastActive.Store(time.Now().UnixNano())
		}
	}()
	err := <-completed
	owner.schedulePacketInterrupt(packet)
	_ = endpoint.Close()
	<-completed
	return err
}

func writePacketFrame(packet net.PacketConn, frame []byte) error {
	n, err := packet.WriteTo(frame, nil)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
