// Package addressbook supplies signed-record verification and monotonic record
// transitions. It is not a membership, governance, discovery or NodeSession
// implementation. Authorization and payload semantics are mandatory trusted
// inputs; possession of a signing key never creates admission here.
//
// Production persistence is supplied by TransactionStore. This package opens no
// files, and must be integrated with the host's protected statestore and durable
// rollback fence before use by a daemon.
package addressbook

import (
	"errors"
	"time"
)

var (
	ErrEncoding      = errors.New("addressbook: invalid or non-canonical encoding")
	ErrSchema        = errors.New("addressbook: invalid record schema")
	ErrLimit         = errors.New("addressbook: resource limit exceeded")
	ErrAuthority     = errors.New("addressbook: record signing authority is not established")
	ErrSignature     = errors.New("addressbook: invalid record signature")
	ErrLifetime      = errors.New("addressbook: record is not currently valid")
	ErrStale         = errors.New("addressbook: record version is stale")
	ErrPredecessor   = errors.New("addressbook: verified predecessor is required")
	ErrSequenceJump  = errors.New("addressbook: sequence advance exceeds policy")
	ErrQuarantined   = errors.New("addressbook: record scope is quarantined")
	ErrTombstoned    = errors.New("addressbook: deleted stream cannot be revived without recovery")
	ErrSnapshot      = errors.New("addressbook: invalid persisted record state")
	ErrRollback      = errors.New("addressbook: persisted state is below or differs from its trusted fence")
	ErrCommitUnknown = errors.New("addressbook: persistence result is unknown; read back before retrying")
)

type Limits struct {
	MaxEnvelopeBytes    int
	MaxPayloadBytes     int
	MaxSnapshotBytes    int
	MaxStreams          int
	MaxStreamsPerOwner  int
	MaxStreamsPerSigner int
	MaxSequenceAdvance  uint64
	MaxRecordLifetime   time.Duration
	MaxFutureSkew       time.Duration
}

func DefaultLimits() Limits {
	return Limits{
		MaxEnvelopeBytes: 128 << 10, MaxPayloadBytes: 64 << 10, MaxSnapshotBytes: 16 << 20,
		MaxStreams: 256, MaxStreamsPerOwner: 64, MaxStreamsPerSigner: 64,
		MaxSequenceAdvance: 1024, MaxRecordLifetime: 24 * time.Hour, MaxFutureSkew: time.Minute,
	}
}

func (l Limits) valid() bool {
	return l.MaxEnvelopeBytes > 0 && l.MaxEnvelopeBytes <= 128<<10 &&
		l.MaxPayloadBytes > 0 && l.MaxPayloadBytes <= 64<<10 &&
		l.MaxPayloadBytes <= l.MaxEnvelopeBytes &&
		l.MaxSnapshotBytes > 0 && l.MaxSnapshotBytes <= 32<<20 &&
		l.MaxStreams > 0 && l.MaxStreams <= 4096 &&
		l.MaxStreamsPerOwner > 0 && l.MaxStreamsPerOwner <= l.MaxStreams &&
		l.MaxStreamsPerSigner > 0 && l.MaxStreamsPerSigner <= l.MaxStreams &&
		l.MaxSequenceAdvance > 0 &&
		l.MaxRecordLifetime >= time.Second && l.MaxRecordLifetime <= 365*24*time.Hour &&
		l.MaxFutureSkew >= 0 && l.MaxFutureSkew <= 5*time.Minute
}
