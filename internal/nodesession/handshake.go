package nodesession

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"time"
)

const exporterLabel = "EXPORTER-XTier-NodeSession-Binding-v1"

type wireBinding struct {
	Expected            ExpectedBinding       `json:"expected"`
	SourceKeyID         string                `json:"source_key_id"`
	SourceEpoch         uint64                `json:"source_key_epoch"`
	SourceKeySetDigest  string                `json:"source_keyset_digest"`
	TargetKeyID         string                `json:"target_key_id"`
	TargetEpoch         uint64                `json:"target_key_epoch"`
	TargetKeySetDigest  string                `json:"target_keyset_digest"`
	SourceAuthorization AuthorizationSnapshot `json:"source_authorization"`
	TargetAuthorization AuthorizationSnapshot `json:"target_authorization"`
	Version             uint32                `json:"version"`
}

func bindingBytes(cfg Config, view verifiedView, side role) ([]byte, error) {
	source, target := view.local, view.peer
	sourceKey, targetKey := view.localKey, view.peerKey
	sourceAuthorization, targetAuthorization := view.localAuthorization, view.peerAuthorization
	if side == serverRole {
		source, target = target, source
		sourceKey, targetKey = targetKey, sourceKey
		sourceAuthorization, targetAuthorization = targetAuthorization, sourceAuthorization
	}
	version := uint32(1)
	if cfg.IndependentViews {
		version = 2
	}
	if cfg.RoutedViews {
		version = 3
	}
	raw, err := json.Marshal(wireBinding{Expected: cfg.Binding, SourceKeyID: sourceKey.KeyID, SourceEpoch: source.Public().Epoch,
		SourceKeySetDigest: source.Digest(), TargetKeyID: targetKey.KeyID, TargetEpoch: target.Public().Epoch,
		TargetKeySetDigest: target.Digest(), SourceAuthorization: sourceAuthorization, TargetAuthorization: targetAuthorization, Version: version})
	if err != nil || len(raw) > MaxBindingBytes {
		return nil, ErrConfig
	}
	return raw, nil
}
func sameBinding(expected, received []byte) bool {
	a, b := sha256.Sum256(expected), sha256.Sum256(received)
	return len(expected) == len(received) && subtle.ConstantTimeCompare(a[:], b[:]) == 1
}
func confirmation(key []byte, label string, binding [32]byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("xtier/node-session/" + label + "/v1\x00"))
	_, _ = mac.Write(binding[:])
	var result [32]byte
	copy(result[:], mac.Sum(nil))
	return result
}
func writeFrame(conn *tls.Conn, kind byte, body []byte) error {
	if len(body) > MaxBindingBytes {
		return ErrBinding
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(body)+1))
	if err := writeAll(conn, size[:]); err != nil {
		return ErrBinding
	}
	if err := writeAll(conn, []byte{kind}); err != nil {
		return ErrBinding
	}
	return writeAll(conn, body)
}
func readFrame(conn io.Reader, want byte) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, ErrBinding
	}
	length := binary.BigEndian.Uint32(size[:])
	if length < 1 || length > MaxBindingBytes+1 {
		return nil, ErrBinding
	}
	body := make([]byte, int(length))
	if _, err := io.ReadFull(conn, body); err != nil || body[0] != want {
		return nil, ErrBinding
	}
	return body[1:], nil
}
func writeAll(writer io.Writer, body []byte) error {
	for len(body) > 0 {
		n, err := writer.Write(body)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		body = body[n:]
	}
	return nil
}

func connect(parent context.Context, raw net.Conn, cfg Config, side role) (result *Conn, err error) {
	if raw == nil {
		return nil, ErrConfig
	}
	if parent == nil || validateConfig(cfg, side) != nil {
		_ = raw.Close()
		return nil, ErrConfig
	}
	if parent.Err() != nil || cfg.Revocation.Err() != nil {
		_ = raw.Close()
		return nil, ErrAuthorization
	}
	// The known peer records are immutable for the lifetime of this connection.
	cfg.LocalKeySet = append([]byte(nil), cfg.LocalKeySet...)
	cfg.PeerKeySet = append([]byte(nil), cfg.PeerKeySet...)
	if cfg.ServerIngress != nil {
		ingress := *cfg.ServerIngress
		cfg.ServerIngress = &ingress
	}
	lease, err := cfg.Owner.reserve(parent, raw)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	stopParent := context.AfterFunc(lease.ctx, lease.abort)
	stopRevocation := context.AfterFunc(cfg.Revocation, lease.abort)
	succeeded := false
	defer func() {
		if !succeeded {
			stopParent()
			stopRevocation()
			lease.release()
		}
	}()
	budget := cfg.HandshakeBudget
	if budget == 0 {
		budget = HandshakeTimeout
	}
	budgetCtx, cancelBudget := context.WithTimeout(lease.ctx, budget)
	defer cancelBudget()
	deadline, _ := budgetCtx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return nil, ErrTransport
	}
	initial, err := verifyView(budgetCtx, cfg, side, HandshakePhase)
	if err != nil {
		return nil, err
	}
	if initial.expires.Before(deadline) {
		deadline = initial.expires
		if raw.SetDeadline(deadline) != nil {
			return nil, ErrTransport
		}
	}
	handshakeCtx, cancelHandshake := context.WithDeadline(budgetCtx, deadline)
	defer cancelHandshake()
	// Some carriers accept SetDeadline but never wake blocked IO. TLS context
	// cancellation does not cover the application binding exchange, so keep
	// an active Close watchdog through the entire ready exchange.
	stopHandshake := abortOnCancellation(handshakeCtx, lease.abort)
	defer stopHandshake()
	certificate, err := certificateFor(cfg, initial)
	if err != nil {
		return nil, err
	}
	latest := initial
	check := func(phase Phase) error {
		current, err := verifyView(handshakeCtx, cfg, side, phase)
		if err != nil {
			return err
		}
		if !sameVerifiedAuthority(current, initial) {
			return ErrAuthorization
		}
		current.expires = minTime(latest.expires, current.expires)
		latest = current
		return nil
	}
	alpn := ALPN
	if cfg.IndependentViews {
		alpn = IndependentALPN
	}
	if cfg.RoutedViews {
		alpn = RoutedALPN
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{alpn},
		Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true,
		ClientSessionCache: nil, Renegotiation: tls.RenegotiateNever,
		VerifyConnection: func(state tls.ConnectionState) error {
			if err := check(HandshakePhase); err != nil {
				return err
			}
			return verifyPeerWithALPN(state, latest, side, alpn)
		},
	}
	var secure *tls.Conn
	if side == clientRole {
		// Full pin/signature/lifetime/EKU/ALPN verification is mandatory above.
		tlsConfig.InsecureSkipVerify = true
		secure = tls.Client(raw, tlsConfig)
	} else {
		tlsConfig.ClientAuth = tls.RequireAnyClientCert
		secure = tls.Server(raw, tlsConfig)
	}
	if secure.HandshakeContext(handshakeCtx) != nil {
		return nil, ErrHandshake
	}
	state := secure.ConnectionState()
	if err := verifyPeerWithALPN(state, latest, side, alpn); err != nil {
		return nil, err
	}
	binding, err := bindingBytes(cfg, initial, side)
	if err != nil {
		return nil, err
	}
	var digest, proof [32]byte
	if cfg.IndependentViews || cfg.RoutedViews {
		proof, digest, err = exchangeIndependentViews(secure, binding, side, check, func(end time.Time) { latest.expires = minTime(latest.expires, end) })
		if err != nil {
			return nil, err
		}
	} else {
		digest = sha256.Sum256(binding)
		exported, err := state.ExportKeyingMaterial(exporterLabel, digest[:], 32)
		if err != nil {
			return nil, ErrHandshake
		}
		defer clear(exported)
		serverConfirm := confirmation(exported, "server-finished", digest)
		clientConfirm := confirmation(exported, "client-finished", digest)
		proof = confirmation(exported, "application-proof", digest)
		if side == clientRole {
			if writeFrame(secure, 1, binding) != nil {
				return nil, ErrBinding
			}
			reply, err := readFrame(secure, 2)
			if err != nil || subtle.ConstantTimeCompare(reply, serverConfirm[:]) != 1 {
				return nil, ErrBinding
			}
			// No client finished is sent if its current authorization is revoked.
			if err := check(ReadyPhase); err != nil {
				return nil, err
			}
			if writeFrame(secure, 3, clientConfirm[:]) != nil {
				return nil, ErrBinding
			}
		} else {
			request, err := readFrame(secure, 1)
			if err != nil || !sameBinding(binding, request) {
				return nil, ErrBinding
			}
			if err := check(ReadyPhase); err != nil {
				return nil, err
			}
			if writeFrame(secure, 2, serverConfirm[:]) != nil {
				return nil, ErrBinding
			}
			finished, err := readFrame(secure, 3)
			if err != nil || subtle.ConstantTimeCompare(finished, clientConfirm[:]) != 1 {
				return nil, ErrBinding
			}
			// Both ends passed ready authorization; recheck before publishing Conn.
			if err := check(ReadyPhase); err != nil {
				return nil, err
			}
		}
	}
	// Stop and join any started callback before publication. In particular,
	// the deferred handshake-only cancellation must never abort a ready Conn.
	stopHandshake()
	if handshakeCtx.Err() != nil || cfg.Revocation.Err() != nil {
		return nil, ErrAuthorization
	}
	latest.expires = minTime(initial.expires, latest.expires, certificate.Leaf.NotAfter, state.PeerCertificates[0].NotAfter)
	if !time.Now().Before(latest.expires) {
		return nil, ErrExpired
	}
	if raw.SetDeadline(time.Time{}) != nil {
		return nil, ErrTransport
	}
	result = newConn(secure, lease, cfg, side, initial, latest, proof, digest, stopParent, stopRevocation)
	succeeded = true
	return result, nil
}

// abortOnCancellation returns an idempotent stop-and-join function. AfterFunc's
// stop alone is insufficient: a false result can mean abort is still running.
func abortOnCancellation(ctx context.Context, abort func()) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		abort()
	})
	return func() {
		if stop() {
			close(done)
		}
		<-done
	}
}
