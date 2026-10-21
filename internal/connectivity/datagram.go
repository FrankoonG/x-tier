package connectivity

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// transact borrows exclusive receive/deadline ownership of the caller's socket.
// It never closes it. Callers must demultiplex application data before using
// this primitive; concurrent ReadFrom consumers are not permitted.
func transact(ctx context.Context, conn net.PacketConn, remote netip.AddrPort, request []byte, initialRTO time.Duration, accept func([]byte) (bool, error)) (sent bool, err error) {
	if ctx == nil || conn == nil || !validEndpoint(remote) || len(request) > MaxDatagram {
		return false, ErrInvalid
	}
	operation, cancel := context.WithTimeout(ctx, MaxOperationTime)
	defer cancel()
	deadline, _ := operation.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return false, err
	}
	woken := make(chan struct{})
	stop := context.AfterFunc(operation, func() { defer close(woken); _ = conn.SetDeadline(time.Now()) })
	defer func() {
		if !stop() {
			<-woken
		}
		_ = conn.SetDeadline(time.Time{})
	}()
	buffer := make([]byte, MaxDatagram+1)
	reads := 0
	rto := initialRTO
	for attempt := 0; attempt < 4; attempt++ {
		if err = operation.Err(); err != nil {
			return sent, err
		}
		n, writeErr := conn.WriteTo(request, net.UDPAddrFromAddrPort(remote))
		if n > 0 {
			sent = true
		}
		if writeErr != nil {
			return sent, writeErr
		}
		if n != len(request) {
			return sent, ErrMalformed
		}
		until := time.Now().Add(rto)
		if until.After(deadline) {
			until = deadline
		}
		if err = conn.SetReadDeadline(until); err != nil {
			return sent, err
		}
		for {
			n, from, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				var timeout net.Error
				if errors.As(readErr, &timeout) && timeout.Timeout() {
					break
				}
				return sent, readErr
			}
			reads++
			if reads > 16 {
				return sent, ErrBudget
			}
			sender, parseErr := endpoint(from)
			if parseErr != nil || sender != remote {
				continue
			}
			if n > MaxDatagram {
				return sent, ErrMalformed
			}
			matched, parseErr := accept(buffer[:n])
			if matched {
				return sent, parseErr
			}
		}
		rto *= 2
	}
	if operation.Err() != nil {
		return sent, operation.Err()
	}
	return sent, context.DeadlineExceeded
}
