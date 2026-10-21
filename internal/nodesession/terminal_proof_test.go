package nodesession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"testing"
	"time"
)

func requiredTerminalFixture(t *testing.T) *pairFixture {
	t.Helper()
	f, _ := newTerminalFixture(t, IngressProtocolRelay)
	f.client.RequireTerminalProof, f.server.RequireTerminalProof = true, true
	return f
}

type terminalReceiptResult struct {
	receipt TerminalReceipt
	err     error
}

func exchangeTerminalFixture(t *testing.T, client, server *Conn, runtime, reservation [16]byte) (TerminalReceipt, TerminalReceipt, error, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	results := make(chan terminalReceiptResult, 1)
	go func() {
		receipt, err := server.ServerTerminalProof(ctx, runtime, reservation, time.Now().Add(MaxSessionLifetime))
		results <- terminalReceiptResult{receipt, err}
	}()
	clientReceipt, clientErr := client.ClientTerminalProof(ctx, runtime)
	select {
	case result := <-results:
		return clientReceipt, result.receipt, clientErr, result.err
	case <-ctx.Done():
		t.Fatal("terminal proof goroutine did not join")
		return TerminalReceipt{}, TerminalReceipt{}, ctx.Err(), ctx.Err()
	}
}

func TestTerminalProofGatesBytesAndConfirmsExactReservedRuntime(t *testing.T) {
	f := requiredTerminalFixture(t)
	client, server := connectedFixture(t, f)
	if !client.TerminalProofRequired() || !server.TerminalProofRequired() {
		t.Fatal("required proof flag was lost")
	}
	if n, err := client.Write([]byte("premature-rendr")); n != 0 || !errors.Is(err, ErrIngress) {
		t.Fatal("application bytes bypassed proof", n, err)
	}
	if n, err := server.Read(make([]byte, 20)); n != 0 || !errors.Is(err, ErrIngress) {
		t.Fatal("application reader consumed proof bytes", n, err)
	}
	if err := server.CloseWrite(); !errors.Is(err, ErrIngress) {
		t.Fatal("application FIN preceded proof", err)
	}
	runtime, reservation := [16]byte{1}, [16]byte{2}
	cr, sr, ce, se := exchangeTerminalFixture(t, client, server, runtime, reservation)
	if ce != nil || se != nil {
		t.Fatal(ce, se)
	}
	if cr.RuntimeInstance() != runtime || cr.Reservation() != reservation || sr.RuntimeInstance() != runtime || sr.Reservation() != reservation {
		t.Fatal("receipt changed trusted Runtime/reservation")
	}
	if cr.Current(client) != nil || sr.Current(server) != nil {
		t.Fatal("live local receipt rejected")
	}
	if !errors.Is(cr.Current(server), ErrProof) || !errors.Is(sr.Current(client), ErrProof) {
		t.Fatal("receipt crossed local connection ownership")
	}
	if _, err := json.Marshal(cr); !errors.Is(err, ErrProof) {
		t.Fatal("opaque receipt serialized", err)
	}
	if cr.ValidUntil().After(client.expires) || sr.ValidUntil().After(server.expires) {
		t.Fatal("receipt extends secure lease")
	}
	writeDone := make(chan error, 1)
	go func() { _, err := server.Write([]byte("RENDR-first-byte")); writeDone <- err }()
	payload := make([]byte, len("RENDR-first-byte"))
	if _, err := io.ReadFull(client, payload); err != nil || string(payload) != "RENDR-first-byte" {
		t.Fatal("proof framing leaked into Rendr stream", string(payload), err)
	}
	if err := <-writeDone; err != nil {
		t.Fatal(err)
	}
	if _, err := client.ClientTerminalProof(context.Background(), runtime); !errors.Is(err, ErrProof) {
		t.Fatal("second proof exchange was allowed", err)
	}
	if err := cr.Current(client); err != nil {
		t.Fatal("rejected repeat destroyed original receipt", err)
	}
}

func TestTerminalProofRequiresTerminalRendrAndCorrectRoles(t *testing.T) {
	f := newPairFixture(t)
	f.client.RequireTerminalProof = true
	if !errors.Is(validateConfig(f.client, clientRole), ErrConfig) {
		t.Fatal("hop admitted terminal proof mode")
	}
	f = requiredTerminalFixture(t)
	f.client.Binding.Service = Admin
	f.client.Owner, _ = NewOwner(Admin, 8)
	if !errors.Is(validateConfig(f.client, clientRole), ErrConfig) {
		t.Fatal("terminal non-Rendr service admitted proof")
	}
	f = requiredTerminalFixture(t)
	client, server := connectedFixture(t, f)
	if _, err := server.ClientTerminalProof(context.Background(), [16]byte{1}); !errors.Is(err, ErrConfig) {
		t.Fatal("server minted client receipt", err)
	}
	if _, err := client.ServerTerminalProof(context.Background(), [16]byte{1}, [16]byte{2}, time.Now().Add(time.Minute)); !errors.Is(err, ErrConfig) {
		t.Fatal("client asserted server Runtime", err)
	}
	legacy, _ := newTerminalFixture(t, IngressDirect)
	legacyClient, legacyServer := connectedFixture(t, legacy)
	if _, err := legacyClient.ClientTerminalProof(context.Background(), [16]byte{1}); !errors.Is(err, ErrConfig) {
		t.Fatal("ungated legacy client began proof", err)
	}
	if _, err := legacyServer.ServerTerminalProof(context.Background(), [16]byte{1}, [16]byte{2}, time.Now().Add(time.Minute)); !errors.Is(err, ErrConfig) {
		t.Fatal("ungated legacy server began proof", err)
	}
}

func TestTerminalProofWrongFrozenRuntimeRejectsBothEnds(t *testing.T) {
	f := requiredTerminalFixture(t)
	client, server := connectedFixture(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := server.ServerTerminalProof(ctx, [16]byte{1}, [16]byte{2}, time.Now().Add(time.Minute))
		result <- err
	}()
	if _, err := client.ClientTerminalProof(ctx, [16]byte{3}); err == nil {
		t.Fatal("different Runtime passed frozen expectation")
	}
	if err := <-result; err == nil {
		t.Fatal("server accepted a client that rejected its Runtime")
	}
	awaitDone(t, client.Done())
	awaitDone(t, server.Done())
	if f.client.Owner.InUse() != 0 || f.server.Owner.InUse() != 0 {
		t.Fatal("failed proof retained owner slots")
	}
}

func terminalWireFixture(t *testing.T, server *Conn, runtime, reservation [16]byte, until time.Time) ([]byte, []byte) {
	t.Helper()
	state := server.secure.ConnectionState()
	key, err := state.ExportKeyingMaterial(terminalExporterLabel, server.proof.binding[:], sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, terminalProofWireSize)
	raw[0] = terminalProofVersion
	copy(raw[1:17], runtime[:])
	copy(raw[17:33], reservation[:])
	copy(raw[33:65], server.proof.binding[:])
	binary.BigEndian.PutUint64(raw[65:73], uint64(until.UnixNano()))
	tag := terminalMAC(key, "server-proof", raw[:terminalProofBodySize])
	copy(raw[terminalProofBodySize:], tag[:])
	return raw, key
}

func TestTerminalProofCannotReplayWireOrReceiptAcrossConnections(t *testing.T) {
	f := requiredTerminalFixture(t)
	first, firstServer := connectedFixture(t, f)
	cr, _, ce, se := exchangeTerminalFixture(t, first, firstServer, [16]byte{1}, [16]byte{2})
	if ce != nil || se != nil {
		t.Fatal(ce, se)
	}
	second, secondServer := connectedFixture(t, f)
	if !errors.Is(cr.Current(second), ErrProof) {
		t.Fatal("receipt replayed across TLS connections")
	}
	until := minTime(first.expires, second.expires)
	wire, key := terminalWireFixture(t, firstServer, [16]byte{1}, [16]byte{2}, until)
	clear(key)
	sent := make(chan error, 1)
	go func() { sent <- writeFrame(secondServer.secure, terminalProofFrame, wire) }()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := second.ClientTerminalProof(ctx, [16]byte{1}); !errors.Is(err, ErrProof) {
		t.Fatal("old TLS exporter proof replayed on another channel", err)
	}
	if err := <-sent; err != nil {
		t.Fatal("replay test did not deliver a complete server frame", err)
	}
	awaitDone(t, second.Done())
}

func TestTerminalProofClaimRejectsSignedMismatchesAndTampering(t *testing.T) {
	f := requiredTerminalFixture(t)
	client, server := connectedFixture(t, f)
	raw, key := terminalWireFixture(t, server, [16]byte{1}, [16]byte{2}, minTime(client.expires, server.expires))
	defer clear(key)
	if _, err := client.decodeTerminalClaim(raw, key, [16]byte{1}); err != nil {
		t.Fatal("valid fixture rejected", err)
	}
	for name, mutate := range map[string]func([]byte){
		"manifest-binding": func(b []byte) { b[33] ^= 1 },
		"zero-reservation": func(b []byte) { clear(b[17:33]) },
		"expired":          func(b []byte) { binary.BigEndian.PutUint64(b[65:73], uint64(time.Now().Add(-time.Second).UnixNano())) },
		"beyond-secure-lease": func(b []byte) {
			binary.BigEndian.PutUint64(b[65:73], uint64(client.expires.Add(time.Second).UnixNano()))
		},
		"unknown-version": func(b []byte) { b[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			bad := bytes.Clone(raw)
			mutate(bad)
			tag := terminalMAC(key, "server-proof", bad[:terminalProofBodySize])
			copy(bad[terminalProofBodySize:], tag[:])
			if _, err := client.decodeTerminalClaim(bad, key, [16]byte{1}); !errors.Is(err, ErrProof) {
				t.Fatal("authenticated but mismatched Runtime claim accepted", err)
			}
		})
	}
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	if _, err := client.decodeTerminalClaim(bad, key, [16]byte{1}); !errors.Is(err, ErrProof) {
		t.Fatal("tampered HMAC accepted", err)
	}
}

func TestTerminalProofFrameSizeAndNextApplicationByte(t *testing.T) {
	for _, length := range []uint32{0, 1, terminalProofWireSize, terminalProofWireSize + 2, ^uint32(0)} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], length)
		reader := bytes.NewReader(append(header[:], bytes.Repeat([]byte{9}, 32)...))
		if _, err := readTerminalFrame(reader, terminalProofFrame, terminalProofWireSize); !errors.Is(err, ErrProof) || reader.Len() != 32 {
			t.Fatal("invalid frame length consumed payload or allocated peer length", length, err)
		}
	}
	frame := make([]byte, 5+terminalProofWireSize)
	binary.BigEndian.PutUint32(frame, uint32(terminalProofWireSize+1))
	frame[4] = terminalProofFrame
	reader := bytes.NewReader(append(frame, []byte("rendr")...))
	if _, err := readTerminalFrame(reader, terminalProofFrame, terminalProofWireSize); err != nil {
		t.Fatal(err)
	}
	remaining, _ := io.ReadAll(reader)
	if string(remaining) != "rendr" {
		t.Fatal("proof parser read application bytes")
	}
}

func TestTerminalProofCancellationAndCloseJoinIgnoringCarrierDeadlines(t *testing.T) {
	f := requiredTerminalFixture(t)
	f.ignoreDeadlines = true
	f.clientReadObserver = &readObserver{entered: make(chan struct{})}
	client, _ := connectedFixture(t, f)
	f.clientReadObserver.armed.Store(true)
	finished := make(chan error, 1)
	go func() { _, err := client.ClientTerminalProof(context.Background(), [16]byte{1}); finished <- err }()
	awaitDone(t, f.clientReadObserver.entered)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := client.CloseContext(ctx); err != nil {
		t.Fatal("Close did not join blocked terminal proof", err)
	}
	if err := <-finished; err == nil {
		t.Fatal("closed proof exchange succeeded")
	}
	if f.client.Owner.InUse() != 0 {
		t.Fatal("Close joined without releasing proof owner")
	}
	f = requiredTerminalFixture(t)
	f.ignoreDeadlines = true
	client, _ = connectedFixture(t, f)
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := client.ClientTerminalProof(ctx, [16]byte{1}); err == nil {
		t.Fatal("canceled stalled proof succeeded")
	}
	awaitDone(t, client.Done())
}

func TestTerminalReceiptRechecksAuthorityAndDeadline(t *testing.T) {
	f := requiredTerminalFixture(t)
	client, server := connectedFixture(t, f)
	cr, sr, ce, se := exchangeTerminalFixture(t, client, server, [16]byte{1}, [16]byte{2})
	if ce != nil || se != nil {
		t.Fatal(ce, se)
	}
	f.clientAuth.mu.Lock()
	f.clientAuth.deny = true
	f.clientAuth.mu.Unlock()
	if err := cr.Current(client); !errors.Is(err, ErrAuthorization) {
		t.Fatal("opaque receipt retained revoked authority", err)
	}
	awaitDone(t, client.Done())
	server.mu.Lock()
	server.expires = time.Now().Add(-time.Second)
	server.mu.Unlock()
	if err := sr.Current(server); !errors.Is(err, ErrExpired) {
		t.Fatal("receipt outlived shortened secure deadline", err)
	}
	awaitDone(t, server.Done())
}
