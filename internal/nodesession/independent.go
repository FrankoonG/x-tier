package nodesession

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"io"
	"time"
)

// The v2 profile uses authenticated TLS records for exchange and confirmation.
// Both decision views are bound because checkpoints may differ when a peer
// needs synchronization. Only the local Authorizer decides permission; received
// views are transcript metadata and never become local governance facts.
func compatibleIndependentBinding(local, peer []byte) error {
	decode := func(raw []byte) (wireBinding, error) {
		var v wireBinding
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if len(raw) > MaxBindingBytes || d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF || (v.Version != 2 && v.Version != 3) {
			return v, ErrBinding
		}
		canonical, err := json.Marshal(v)
		if err != nil || !bytes.Equal(raw, canonical) {
			return v, ErrBinding
		}
		for _, view := range []AuthorizationSnapshot{v.SourceAuthorization, v.TargetAuthorization} {
			if _, err := normalizeAuthorization(view); err != nil || !view.ValidUntil.After(time.Now()) {
				return v, ErrAuthorization
			}
		}
		return v, nil
	}
	a, err := decode(local)
	if err != nil {
		return err
	}
	b, err := decode(peer)
	if err != nil {
		return err
	}
	a.SourceAuthorization, a.TargetAuthorization = AuthorizationSnapshot{}, AuthorizationSnapshot{}
	b.SourceAuthorization, b.TargetAuthorization = AuthorizationSnapshot{}, AuthorizationSnapshot{}
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	if !sameBinding(left, right) {
		return ErrBinding
	}
	return nil
}
func exchangeIndependentViews(conn *tls.Conn, local []byte, side role, check func(Phase) error, restrict func(time.Time)) ([32]byte, [32]byte, error) {
	var peer []byte
	var err error
	var proof, digest [32]byte
	if side == clientRole {
		if err = writeFrame(conn, 11, local); err != nil {
			return proof, digest, err
		}
		peer, err = readFrame(conn, 12)
	} else {
		peer, err = readFrame(conn, 11)
		if err == nil {
			err = compatibleIndependentBinding(local, peer)
		}
		if err == nil {
			err = check(ReadyPhase)
		}
		if err == nil {
			err = writeFrame(conn, 12, local)
		}
	}
	if err != nil {
		return proof, digest, err
	}
	if err = compatibleIndependentBinding(local, peer); err != nil {
		return proof, digest, err
	}
	var peerView wireBinding
	if json.Unmarshal(peer, &peerView) != nil {
		return proof, digest, ErrBinding
	}
	restrict(minTime(peerView.SourceAuthorization.ValidUntil, peerView.TargetAuthorization.ValidUntil))
	client, server := local, peer
	if side == serverRole {
		client, server = peer, local
	}
	transcript, err := json.Marshal(struct {
		Version uint32          `json:"version"`
		Client  json.RawMessage `json:"client"`
		Server  json.RawMessage `json:"server"`
	}{peerView.Version, client, server})
	if err != nil {
		return proof, digest, ErrBinding
	}
	digest = sha256.Sum256(transcript)
	if side == clientRole {
		if err = check(ReadyPhase); err == nil {
			err = writeFrame(conn, 13, digest[:])
		}
		if err == nil {
			var ack []byte
			ack, err = readFrame(conn, 14)
			if err == nil && subtle.ConstantTimeCompare(ack, digest[:]) != 1 {
				err = ErrBinding
			}
		}
	} else {
		var ack []byte
		ack, err = readFrame(conn, 13)
		if err == nil && subtle.ConstantTimeCompare(ack, digest[:]) != 1 {
			err = ErrBinding
		}
		if err == nil {
			err = check(ReadyPhase)
		}
		if err == nil {
			err = writeFrame(conn, 14, digest[:])
		}
	}
	if err != nil {
		return proof, digest, err
	}
	if err = check(ReadyPhase); err != nil {
		return proof, digest, err
	}
	state := conn.ConnectionState()
	label := "EXPORTER-XTier-NodeSession-Views-v2"
	if peerView.Version == 3 {
		label = "EXPORTER-XTier-NodeSession-Views-v3"
	}
	key, err := state.ExportKeyingMaterial(label, digest[:], 32)
	if err != nil {
		return proof, digest, ErrProof
	}
	copy(proof[:], key)
	clear(key)
	return proof, digest, nil
}
