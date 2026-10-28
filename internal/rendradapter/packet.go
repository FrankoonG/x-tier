package rendradapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/FrankoonG/rendr/v2"
)

// MaxPacketPayload is the largest application datagram. Both directions
// configure Rendr's Packet.MaxPayload to MaxPacketPayload+packetHeader, and
// every packet session is refused unless the limit fixed at its OPEN is at
// least that large, so the advertised limit holds for every session.
const MaxPacketPayload = 32767
const PacketIdleTimeout = 60 * time.Second
const packetHeader = 1
const packetData byte = 3
const packetVersion byte = 1

// packetOpenRetry re-sends the in-band packet OPEN: Rendr packet sessions
// deliver datagrams at most once, so the handshake retransmits until the
// terminal's acknowledgement arrives or the handshake deadline expires. The
// terminal answers every copy of the identical OPEN with its single
// acknowledgement and never dials egress twice.
const packetOpenRetry = 250 * time.Millisecond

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
	if r == nil || r.rt == nil || ctx == nil || peerTag == "" {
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
	flow, err := r.prepareFlow(ctx, peerTag, binding)
	if err != nil {
		return nil, err
	}
	flowOwned := true
	defer func() {
		if flowOwned {
			flow.abandon()
		}
	}()
	peer, err := r.openPeer(flow)
	if err != nil {
		r.recordError(runtimeErrorInternal)
		return nil, err
	}
	packet, err := peer.DialPacket(flow.openCtx, rendr.DialOptions{Mode: flow.mode, Metadata: []byte(packetSessionMetadata)})
	_ = peer.Close()
	err = flow.opened(err)
	if err != nil {
		r.recordError(classifyRendrDialError(err))
		return nil, err
	}
	retire := func() { r.scheduleSessionTask(func() { _ = closeRendrConnection(packet, r) }) }
	if packet.MaxPayload() < MaxPacketPayload+packetHeader {
		// The advertised limit must hold for this session; never silently
		// lower it to whatever the OPEN negotiated.
		retire()
		r.recordError(runtimeErrorProtocol)
		return nil, errors.New("rendradapter: packet session limit is below the advertised payload limit")
	}
	remote, err := r.openPacketSession(flow.dialCtx, packet, target)
	if err != nil {
		r.recordError(classifyOpenError(err))
		retire()
		return nil, err
	}
	tracked := &trackedPacket{packet: packet, remote: remote, owner: r, flow: flow, drops: new(packetDrops), done: make(chan struct{})}
	tracked.guard = &trackedConn{rendrOwner: r, applicationDone: make(chan struct{})}
	tracked.guard.finishApplication = func() { r.finishSession(&r.activeClient) }
	tracked.guard.interruptApplication = func() { flow.stopRuntimeCancel(); flow.cancelDial(); r.schedulePacketInterrupt(packet) }
	forget := func() {}
	tracked.release = func() { flow.abandon(); forget(); releaseBinding(); r.releaseClient(tracked) }
	r.admissionMu.Lock()
	r.clientsMu.Lock()
	if r.closing.Load() {
		r.clientsMu.Unlock()
		r.admissionMu.Unlock()
		retire()
		return nil, net.ErrClosed
	}
	forget = r.observePacket("client", packet, tracked.drops, labelOf(binding))
	r.clients[tracked] = struct{}{}
	r.clientsWG.Add(1)
	r.totalClient.Add(1)
	applicationOwned = false
	flowOwned = false
	r.clientsMu.Unlock()
	r.admissionMu.Unlock()
	go watchFlow(flow, tracked, tracked.done)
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
	open := encodePacketOpen(target)
	response := make([]byte, 512)
	for {
		if err := writePacketFrame(packet, open); err != nil {
			interrupt()
			return nil, errors.Join(err, handshake.Err())
		}
		retry := time.Now().Add(packetOpenRetry)
		if retry.After(deadline) {
			retry = deadline
		}
		if err := packet.SetReadDeadline(retry); err != nil {
			interrupt()
			return nil, err
		}
		n, _, err := packet.ReadFrom(response)
		if err != nil {
			var timeout net.Error
			if errors.As(err, &timeout) && timeout.Timeout() && handshake.Err() == nil && watcher.Cause() == nil {
				continue
			}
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
}

// maxPacketOpen bounds a packet OPEN: its header, the longest host and the
// longest hand-off sequence.
const maxPacketOpen = 9 + maxTargetHost + 1 + MaxExitHops*(1+maxExitNodeID)

// encodePacketOpen writes the packet OPEN: header and host, then the
// hand-off sequence (appendExit) when the destination has one.
func encodePacketOpen(target Destination) []byte {
	frame := make([]byte, 9+len(target.Host))
	copy(frame, "XTP1")
	frame[4] = packetVersion
	binary.BigEndian.PutUint16(frame[5:7], target.Port)
	binary.BigEndian.PutUint16(frame[7:9], uint16(len(target.Host)))
	copy(frame[9:], target.Host)
	return appendExit(frame, target.Exit)
}
func decodePacketOpen(frame []byte) (Destination, error) {
	if len(frame) < 9 || string(frame[:4]) != "XTP1" || frame[4] != packetVersion {
		return Destination{}, ErrPacketProtocol
	}
	size := int(binary.BigEndian.Uint16(frame[7:9]))
	if size < 1 || size > maxTargetHost || len(frame) < 9+size {
		return Destination{}, ErrPacketProtocol
	}
	target := Destination{Host: string(frame[9 : 9+size]), Port: binary.BigEndian.Uint16(frame[5:7])}
	if rest := frame[9+size:]; len(rest) > 0 {
		reader := bytes.NewReader(rest)
		exit, err := readExit(reader)
		if err != nil || reader.Len() != 0 {
			return Destination{}, ErrPacketProtocol
		}
		target.Exit = exit
	}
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
func isPacketAck(frame []byte) bool {
	return len(frame) >= 4 && string(frame[:4]) == "XTPA"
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
	packet   *rendr.PacketConn
	remote   *net.UDPAddr
	owner    *Runtime
	guard    *trackedConn
	flow     *flowDial
	drops    *packetDrops
	release  func()
	readMu   sync.Mutex
	once     sync.Once
	done     chan struct{}
	closeErr error
}

func (c *trackedPacket) revokeApplicationIO() { c.guard.revokeApplicationIO() }
func (c *trackedPacket) ReadFrom(payload []byte) (int, net.Addr, error) {
	if !c.guard.beginApplicationIO() {
		return 0, nil, net.ErrClosed
	}
	defer c.guard.finishApplicationIO()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	buffer := make([]byte, MaxPacketPayload+packetHeader)
	for {
		n, _, err := c.packet.ReadFrom(buffer)
		if err != nil {
			return 0, nil, err
		}
		if isPacketAck(buffer[:n]) {
			// A late copy answering a retransmitted OPEN.
			continue
		}
		if n < packetHeader || buffer[0] != packetData {
			return 0, nil, ErrPacketProtocol
		}
		remote := &net.UDPAddr{IP: append(net.IP(nil), c.remote.IP...), Port: c.remote.Port}
		count := copy(payload, buffer[packetHeader:n])
		if count != n-packetHeader {
			return count, remote, io.ErrShortBuffer
		}
		return count, remote, nil
	}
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
	frame := make([]byte, len(payload)+packetHeader)
	frame[0] = packetData
	copy(frame[packetHeader:], payload)
	n, err := c.packet.WriteTo(frame, nil)
	if n == len(frame) {
		return len(payload), err
	}
	if err == nil {
		err = io.ErrShortWrite
	}
	return 0, err
}

// Close ends the packet session: Rendr sends what is queued (younger than
// Packet.MaxAge) and signals the end; the flow's carriers are released once
// Rendr ended the session or its authority ended.
func (c *trackedPacket) Close() error {
	c.guard.stopApplicationIO(false)
	c.once.Do(func() {
		c.closeErr = closeRendrConnection(c.packet, c.owner)
		if c.guard.applicationDone != nil {
			<-c.guard.applicationDone
		}
		end := func() {
			awaitSessionEnd(c.packet, c.flow.authority)
			c.release()
			close(c.done)
		}
		if sessionEnded(c.packet) {
			end()
		} else {
			c.owner.scheduleSessionTask(end)
		}
	})
	return c.closeErr
}
func (c *trackedPacket) LocalAddr() net.Addr                { return c.packet.LocalAddr() }
func (c *trackedPacket) SetDeadline(t time.Time) error      { return c.packet.SetDeadline(t) }
func (c *trackedPacket) SetReadDeadline(t time.Time) error  { return c.packet.SetReadDeadline(t) }
func (c *trackedPacket) SetWriteDeadline(t time.Time) error { return c.packet.SetWriteDeadline(t) }

// RemoteAddr is the frozen destination the terminal resolved and named in
// its acknowledgement; every datagram of the session comes from it. A
// hand-off node passes it on as its own endpoint's (PacketEndpoint).
func (c *trackedPacket) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: append(net.IP(nil), c.remote.IP...), Port: c.remote.Port}
}

// acceptedPacket is the part of a passive *rendr.PacketConn X-Tier serves.
type acceptedPacket interface {
	net.PacketConn
	ID() rendr.SessionID
	PeerInstance() rendr.InstanceID
}

func (r *Runtime) servePacket(packet acceptedPacket, origin OriginClaim, dialer PacketEgressDialer) error {
	drops := new(packetDrops)
	forget := r.observePacket("accepted", packet, drops)
	defer forget()
	flowCtx := r.ctx
	retirement := &sessionRetirement{owner: r, conn: packet}
	// A packet session has no reset: its Close signals the end after the
	// queued datagrams.
	defer retirement.retire(false)
	ctx, cancel := context.WithTimeout(flowCtx, r.handshakeTimeout)
	defer cancel()
	if err := packet.SetDeadline(time.Now().Add(r.handshakeTimeout)); err != nil {
		return categorized(runtimeErrorInternal, err)
	}
	watcher := watchConnectionCancellation(ctx, r.ctx, func() { r.schedulePacketInterrupt(packet) })
	defer watcher.Stop()
	frame := make([]byte, maxPacketOpen)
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
	open := append([]byte(nil), frame[:n]...)
	request := EgressRequest{Claim: FlowClaim{Origin: origin, FlowID: [16]byte(packet.ID()), PeerInstanceID: PeerInstanceID(packet.PeerInstance())}, Destination: target}
	if err := request.Validate(); err != nil {
		return categorized(runtimeErrorProtocol, err)
	}
	endpoint, err := dialer(ctx, request)
	if errors.Is(err, ErrRefused) {
		// No acknowledgement (12 §10.3); the session ends.
		return categorized(runtimeErrorProtocol, err)
	}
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
	return categorized(runtimeErrorStream, pumpPacketSessionContext(flowCtx, r, packet, endpoint, PacketIdleTimeout, packetReplay{open: open, ack: ack}, drops))
}

// packetReplay lets the terminal answer a retransmitted copy of the exact
// OPEN it accepted with the same acknowledgement.
type packetReplay struct {
	open, ack []byte
}

func pumpPacketSession(owner *Runtime, packet net.PacketConn, endpoint PacketEndpoint, idleTimeout time.Duration) error {
	return pumpPacketSessionContext(owner.ctx, owner, packet, endpoint, idleTimeout, packetReplay{}, nil)
}

// pumpPacketSessionContext carries an accepted packet session to its
// endpoint and back until either ends or the session idles out. drops, if
// not nil, is the session's flow's drop counter.
func pumpPacketSessionContext(parent context.Context, owner *Runtime, packet net.PacketConn, endpoint PacketEndpoint, idleTimeout time.Duration, replay packetReplay, drops *packetDrops) error {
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
			if replay.open != nil && bytes.Equal(buffer[:n], replay.open) {
				if err := writePacketFrame(packet, replay.ack); err != nil {
					completed <- err
					return
				}
				continue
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
				// A reply above the mesh limit is dropped whole and
				// counted, never split; the session carries on (13 §9.6).
				owner.oversize.download.Add(1)
				drops.addDownload()
				continue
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

// packetDrops counts the datagrams dropped for exceeding MaxPacketPayload
// (13 §9.6), per direction: upload is a user's datagram toward its
// destination, download a destination's reply. Only counts, never payload.
type packetDrops struct {
	upload, download atomic.Uint64
}

func (d *packetDrops) addUpload() {
	if d != nil {
		d.upload.Add(1)
	}
}
func (d *packetDrops) addDownload() {
	if d != nil {
		d.download.Add(1)
	}
}

// DropOversizedPacket counts a user's datagram above MaxPacketPayload that
// the inbound bridge dropped before it entered any packet session of this
// runtime (13 §9.6).
func (r *Runtime) DropOversizedPacket() {
	if r != nil {
		r.oversize.upload.Add(1)
	}
}

// DropOversizedPacket counts a user's datagram above MaxPacketPayload that
// the inbound bridge dropped instead of writing it into this session, on
// the session's flow and on its runtime (13 §9.6); the session carries on.
// It reports that the drop was counted.
func (c *trackedPacket) DropOversizedPacket() bool {
	c.drops.addUpload()
	c.owner.oversize.upload.Add(1)
	return true
}

func writePacketFrame(packet net.PacketConn, frame []byte) error {
	n, err := packet.WriteTo(frame, nil)
	if err == nil && n != len(frame) {
		return io.ErrShortWrite
	}
	return err
}
