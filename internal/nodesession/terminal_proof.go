package nodesession

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"io"
	"time"
)

const (
	terminalProofVersion  byte = 1
	terminalProofFrame    byte = 21
	terminalAcceptFrame   byte = 22
	terminalReadyFrame    byte = 23
	terminalProofBodySize      = 73
	terminalProofWireSize      = terminalProofBodySize + sha256.Size
	terminalExporterLabel      = "EXPORTER-XTier-TerminalProof-v1"
)

type terminalProofState struct {
	started     bool
	ready       bool
	receipt     TerminalReceipt
	reservation [16]byte
}

// ClaimTerminalReservation transfers this terminal server connection to one
// ingress owner for its entire lifetime. A failed/released owner cannot lend
// the same TLS connection to another Runtime. Call after local capacity checks.
func (c *Conn) ClaimTerminalReservation(id [16]byte) error {
	if c == nil || id == ([16]byte{}) || c.side != serverRole || !c.cfg.RequireTerminalProof || c.cfg.Binding.Mode != Terminal || c.cfg.Binding.Service != Rendr {
		return ErrIngress
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.ctx.Err() != nil || c.terminal.started || c.terminal.reservation != ([16]byte{}) {
		return ErrIngress
	}
	c.terminal.reservation = id
	return nil
}

// TerminalReceipt is valid only on its exact live local Conn. It proves that
// the authenticated terminal asserted this reserved Runtime on that channel;
// the trusted server adapter must have obtained the values from an actual
// Runtime ingress reservation. This package cannot discover or attest a Runtime.
type TerminalReceipt struct {
	conn        *Conn
	runtime     [16]byte
	reservation [16]byte
	expires     time.Time
	transcript  [32]byte
	binding     [32]byte
}

func (TerminalReceipt) String() string               { return "[opaque terminal receipt]" }
func (TerminalReceipt) GoString() string             { return "[opaque terminal receipt]" }
func (TerminalReceipt) MarshalJSON() ([]byte, error) { return nil, ErrProof }
func (r TerminalReceipt) RuntimeInstance() [16]byte  { return r.runtime }
func (r TerminalReceipt) Reservation() [16]byte      { return r.reservation }
func (r TerminalReceipt) ValidUntil() time.Time      { return r.expires }
func (r TerminalReceipt) Current(conn *Conn) error {
	if conn == nil || r.conn != conn {
		return ErrProof
	}
	return conn.VerifyTerminalReceipt(r)
}

func (c *Conn) TerminalProofRequired() bool { return c != nil && c.cfg.RequireTerminalProof }

// TerminalProofDeadline returns the current verified proof's maximum lifetime.
// An application owner may only shorten an existing logical session to it;
// reconnecting on a fresh carrier is not permission to extend an old grant.
func (c *Conn) TerminalProofDeadline() (time.Time, error) {
	if c == nil {
		return time.Time{}, ErrProof
	}
	c.mu.Lock()
	receipt := c.terminal.receipt
	c.mu.Unlock()
	if err := receipt.Current(c); err != nil {
		return time.Time{}, err
	}
	return receipt.ValidUntil(), nil
}

func (c *Conn) terminalApplicationReady() error {
	if !c.cfg.RequireTerminalProof {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.terminal.ready {
		return ErrIngress
	}
	if !time.Now().Before(c.terminal.receipt.expires) {
		return ErrExpired
	}
	return nil
}

func (c *Conn) VerifyTerminalReceipt(receipt TerminalReceipt) error {
	if c == nil || receipt.conn != c || !c.cfg.RequireTerminalProof || c.cfg.Binding.Mode != Terminal || c.cfg.Binding.Service != Rendr {
		return ErrProof
	}
	if err := c.begin(); err != nil {
		return err
	}
	defer c.ops.Done()
	if err := c.authorize(ProofPhase); err != nil {
		c.stop(err)
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing {
		return c.cause
	}
	if !c.terminal.ready || c.terminal.receipt != receipt || subtle.ConstantTimeCompare(receipt.binding[:], c.proof.binding[:]) != 1 {
		return ErrProof
	}
	if !time.Now().Before(receipt.expires) || !time.Now().Before(c.expires) {
		return ErrExpired
	}
	return nil
}

// ServerTerminalProof may only be called after the trusted adapter reserved an
// ingress on the actual Runtime. runtime is its immutable InstanceID;
// reservation is the actual reservation's cryptographically random nonce.
// validUntil bounds that reservation's channel use and is clamped to the
// current secure session lifetime. The exchange's own timeout is independent.
func (c *Conn) ServerTerminalProof(ctx context.Context, runtime, reservation [16]byte, validUntil time.Time, checkReservation ...func(context.Context) error) (TerminalReceipt, error) {
	if len(checkReservation) > 1 || len(checkReservation) == 1 && checkReservation[0] == nil {
		return TerminalReceipt{}, ErrConfig
	}
	check := func(operation context.Context) error {
		if len(checkReservation) == 1 {
			return checkReservation[0](operation)
		}
		return nil
	}
	if ctx == nil || runtime == ([16]byte{}) || reservation == ([16]byte{}) || !validUntil.After(time.Now()) {
		return TerminalReceipt{}, ErrConfig
	}
	if c == nil {
		return TerminalReceipt{}, ErrConfig
	}
	proofContext, cancel := context.WithDeadline(ctx, validUntil)
	defer cancel()
	return c.exchangeTerminalProof(proofContext, serverRole, func(operation context.Context, key []byte) (terminalClaim, error) {
		if err := check(operation); err != nil {
			return terminalClaim{}, err
		}
		c.mu.Lock()
		reserved := c.terminal.reservation
		if reserved != ([16]byte{}) && reserved != reservation {
			c.mu.Unlock()
			return terminalClaim{}, ErrIngress
		}
		until := minTime(validUntil, c.expires).UTC().Round(0)
		c.mu.Unlock()
		claim := terminalClaim{runtime: runtime, reservation: reservation, expires: until}
		wire := make([]byte, terminalProofWireSize)
		wire[0] = terminalProofVersion
		copy(wire[1:17], runtime[:])
		copy(wire[17:33], reservation[:])
		copy(wire[33:65], c.proof.binding[:])
		binary.BigEndian.PutUint64(wire[65:73], uint64(until.UnixNano()))
		tag := terminalMAC(key, "server-proof", wire[:terminalProofBodySize])
		copy(wire[terminalProofBodySize:], tag[:])
		claim.transcript = sha256.Sum256(wire)
		if err := writeFrame(c.secure, terminalProofFrame, wire); err != nil {
			return terminalClaim{}, err
		}
		ack, err := readTerminalFrame(c.secure, terminalAcceptFrame, sha256.Size)
		if err != nil {
			return terminalClaim{}, err
		}
		want := terminalMAC(key, "client-accept", claim.transcript[:])
		if subtle.ConstantTimeCompare(ack, want[:]) != 1 {
			return terminalClaim{}, ErrProof
		}
		if err := c.authorize(ProofPhase); err != nil {
			return terminalClaim{}, err
		}
		ready := terminalMAC(key, "server-ready", claim.transcript[:])
		if err := check(operation); err != nil {
			return terminalClaim{}, err
		}
		if err := writeFrame(c.secure, terminalReadyFrame, ready[:]); err != nil {
			return terminalClaim{}, err
		}
		return claim, nil
	})
}

// ClientTerminalProof requires an exact Runtime expectation from the frozen
// authenticated route descriptor. It consumes all proof frames before returning
// a receipt; application/rendr reads remain gated until the final confirmation.
func (c *Conn) ClientTerminalProof(ctx context.Context, expectedRuntime [16]byte) (TerminalReceipt, error) {
	if expectedRuntime == ([16]byte{}) {
		return TerminalReceipt{}, ErrConfig
	}
	return c.exchangeTerminalProof(ctx, clientRole, func(operation context.Context, key []byte) (terminalClaim, error) {
		wire, err := readTerminalFrame(c.secure, terminalProofFrame, terminalProofWireSize)
		if err != nil {
			return terminalClaim{}, err
		}
		claim, err := c.decodeTerminalClaim(wire, key, expectedRuntime)
		if err != nil {
			return terminalClaim{}, err
		}
		proofContext, cancel := context.WithDeadline(ctx, claim.expires)
		defer cancel()
		stopExpiry := abortOnCancellation(proofContext, func() { c.stop(ErrExpired) })
		defer stopExpiry()
		if err := c.authorize(ProofPhase); err != nil {
			return terminalClaim{}, err
		}
		accept := terminalMAC(key, "client-accept", claim.transcript[:])
		if err := writeFrame(c.secure, terminalAcceptFrame, accept[:]); err != nil {
			return terminalClaim{}, err
		}
		ready, err := readTerminalFrame(c.secure, terminalReadyFrame, sha256.Size)
		if err != nil {
			return terminalClaim{}, err
		}
		want := terminalMAC(key, "server-ready", claim.transcript[:])
		if subtle.ConstantTimeCompare(ready, want[:]) != 1 {
			return terminalClaim{}, ErrProof
		}
		return claim, nil
	})
}

type terminalClaim struct {
	runtime, reservation [16]byte
	expires              time.Time
	transcript           [32]byte
}

func (c *Conn) decodeTerminalClaim(wire, key []byte, expected [16]byte) (terminalClaim, error) {
	if len(wire) != terminalProofWireSize || wire[0] != terminalProofVersion || subtle.ConstantTimeCompare(wire[1:17], expected[:]) != 1 || subtle.ConstantTimeCompare(wire[33:65], c.proof.binding[:]) != 1 {
		return terminalClaim{}, ErrProof
	}
	tag := terminalMAC(key, "server-proof", wire[:terminalProofBodySize])
	if subtle.ConstantTimeCompare(wire[terminalProofBodySize:], tag[:]) != 1 {
		return terminalClaim{}, ErrProof
	}
	claim := terminalClaim{runtime: expected, expires: time.Unix(0, int64(binary.BigEndian.Uint64(wire[65:73]))).UTC(), transcript: sha256.Sum256(wire)}
	copy(claim.reservation[:], wire[17:33])
	c.mu.Lock()
	expires := c.expires
	c.mu.Unlock()
	if claim.reservation == ([16]byte{}) || !claim.expires.After(time.Now()) || claim.expires.After(expires) {
		return terminalClaim{}, ErrProof
	}
	return claim, nil
}

func terminalMAC(key []byte, label string, payload []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("xtier/terminal-proof/" + label + "/v1\x00"))
	_, _ = mac.Write(payload)
	var tag [32]byte
	copy(tag[:], mac.Sum(nil))
	return tag
}

// A frame has exactly one permitted size; no peer-controlled allocation or
// extra read can consume the first Rendr byte after the final proof frame.
func readTerminalFrame(reader io.Reader, kind byte, size int) ([]byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return nil, ErrProof
	}
	if binary.BigEndian.Uint32(header[:]) != uint32(size+1) {
		return nil, ErrProof
	}
	body := make([]byte, size+1)
	if _, err := io.ReadFull(reader, body); err != nil || body[0] != kind {
		return nil, ErrProof
	}
	return body[1:], nil
}

func (c *Conn) exchangeTerminalProof(ctx context.Context, side role, exchange func(context.Context, []byte) (terminalClaim, error)) (receipt TerminalReceipt, resultErr error) {
	if c == nil || ctx == nil || !c.cfg.RequireTerminalProof || c.cfg.Binding.Mode != Terminal || c.cfg.Binding.Service != Rendr || c.side != side {
		return receipt, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return receipt, err
	}
	if err := c.begin(); err != nil {
		return receipt, err
	}
	defer c.ops.Done()
	c.mu.Lock()
	if c.terminal.started {
		c.mu.Unlock()
		return receipt, ErrProof
	}
	c.terminal.started = true
	deadline := minTime(c.expires, time.Now().Add(HandshakeTimeout))
	c.mu.Unlock()
	operation, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	deadline, _ = operation.Deadline()
	stopWatch := abortOnCancellation(operation, func() { c.stop(ErrProof) })
	defer stopWatch()
	defer func() {
		if resultErr != nil {
			c.stop(resultErr)
		}
	}()
	c.readMu.Lock()
	defer c.readMu.Unlock()
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if err := c.authorize(ProofPhase); err != nil {
		return receipt, err
	}
	if err := c.secure.SetDeadline(deadline); err != nil {
		return receipt, ErrTransport
	}
	state := c.secure.ConnectionState()
	key, err := state.ExportKeyingMaterial(terminalExporterLabel, c.proof.binding[:], sha256.Size)
	if err != nil {
		return receipt, ErrProof
	}
	defer clear(key)
	claim, err := exchange(operation, key)
	if err != nil {
		return receipt, err
	}
	if err := c.authorize(ProofPhase); err != nil {
		return receipt, err
	}
	// Join the deadline callback before clearing deadlines or publishing ready.
	stopWatch()
	if err := operation.Err(); err != nil {
		return receipt, err
	}
	if err := c.secure.SetDeadline(time.Time{}); err != nil {
		return receipt, ErrTransport
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.ctx.Err() != nil || c.cfg.Revocation.Err() != nil || !time.Now().Before(c.expires) || !time.Now().Before(claim.expires) {
		return receipt, ErrAuthorization
	}
	c.expires = minTime(c.expires, claim.expires)
	receipt = TerminalReceipt{conn: c, runtime: claim.runtime, reservation: claim.reservation, expires: c.expires, transcript: claim.transcript, binding: c.proof.binding}
	c.terminal.receipt = receipt
	c.terminal.ready = true
	return receipt, nil
}
