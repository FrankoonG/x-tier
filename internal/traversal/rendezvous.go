package traversal

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"time"
)

// Signal travels only inside the parent's authenticated/encrypted NodeSession
// control transport. Proof contains its signed ticket/TargetAccept evidence;
// parsing it never grants permission. ICE passwords are private control data.
type Signal struct {
	Ticket Ticket `json:"ticket"`
	Peer   Peer   `json:"peer"`
	Proof  []byte `json:"proof"`
}

func (Signal) String() string   { return "[private traversal rendezvous signal]" }
func (Signal) GoString() string { return "[private traversal rendezvous signal]" }

type Rendezvous interface {
	Exchange(context.Context, []byte) ([]byte, error)
}
type SignalVerifier func(context.Context, Signal) error

// ExchangeRendezvous performs no UDP IO, host discovery, or route rewriting.
// Both local issuance and remote signatures/acceptance are checked by the
// parent's verifier. Request construction and the durable replay fence follow.
func ExchangeRendezvous(ctx context.Context, transport Rendezvous, local Signal, verify SignalVerifier) (Signal, error) {
	if ctx == nil || transport == nil || verify == nil || len(local.Proof) == 0 || len(local.Proof) > 8192 {
		return Signal{}, ErrInvalid
	}
	operation, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := verify(operation, local); err != nil {
		return Signal{}, ErrDenied
	}
	raw, err := EncodeSignal(local)
	if err != nil {
		return Signal{}, err
	}
	defer clear(raw)
	received, err := transport.Exchange(operation, raw)
	if err != nil {
		return Signal{}, err
	}
	defer clear(received)
	remote, err := DecodeSignal(received)
	if err != nil {
		return Signal{}, err
	}
	if TicketDigest(remote.Ticket) != TicketDigest(local.Ticket) || remote.Peer.NodeID == local.Peer.NodeID || len(remote.Proof) == 0 || len(remote.Proof) > 8192 {
		return Signal{}, ErrDenied
	}
	initiator, target := local.Peer, remote.Peer
	if initiator.NodeID != local.Ticket.Initiator {
		initiator, target = target, initiator
	}
	if initiator.NodeID != local.Ticket.Initiator || target.NodeID != local.Ticket.Target {
		return Signal{}, ErrDenied
	}
	candidates, credentials := PeerDigests(initiator, target)
	if candidates != local.Ticket.CandidateDigest || credentials != local.Ticket.CredentialDigest || verify(operation, remote) != nil || operation.Err() != nil {
		return Signal{}, ErrDenied
	}
	return remote, nil
}
func EncodeSignal(signal Signal) ([]byte, error) {
	raw, err := json.Marshal(signal)
	if err != nil || len(raw) > MaxSignalBytes {
		return nil, ErrInvalid
	}
	return raw, nil
}
func DecodeSignal(raw []byte) (Signal, error) {
	if len(raw) == 0 || len(raw) > MaxSignalBytes {
		return Signal{}, ErrInvalid
	}
	var signal Signal
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&signal) != nil || decoder.Decode(new(any)) != io.EOF {
		return Signal{}, ErrInvalid
	}
	canonical, err := json.Marshal(signal)
	if err != nil || !bytes.Equal(canonical, raw) {
		return Signal{}, ErrInvalid
	}
	return signal, nil
}
