// Package addressbook is the per-realm record engine of the realm directory
// (12 §3, §7): canonical signed envelopes, the epoch-bound record MAC,
// single-writer streams with per-epoch sequences, and immutable per-realm
// states with snapshots.
//
// It is not the directory. Which keys may write which records, which records
// flow into which view and what a record means are supplied by the caller
// through Authorizer and PayloadValidator (internal/realmdir). A valid
// signature alone never admits a record: the authorizer must also bind it to
// the home realm's current key (the MAC) or vouch for its source.
//
// The package opens no files. Persistence goes through TransactionStore or the
// caller's own object, which holds the snapshot and its fence together.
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
	ErrBinding       = errors.New("addressbook: record is not bound to the home realm's current key")
	ErrLifetime      = errors.New("addressbook: record is not currently valid")
	ErrStale         = errors.New("addressbook: record version is stale")
	ErrSequenceJump  = errors.New("addressbook: sequence advance exceeds policy")
	ErrSnapshot      = errors.New("addressbook: invalid persisted record state")
	ErrRollback      = errors.New("addressbook: persisted state differs from its fence")
	ErrCommitUnknown = errors.New("addressbook: persistence result is unknown; read back before retrying")
)

// Limits bounds one realm state. The defaults are the shared limits of
// 12 §6.2; valid() keeps the engine's hard ceilings.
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

// DefaultLimits returns the 12 §6.2 defaults: 16 KiB payloads, 4096 streams
// and a 32 MiB snapshot per realm state, 24 h record lifetime and 60 s skew.
// Sequence gaps up to 2^20 are accepted because sync moves stream heads only.
func DefaultLimits() Limits {
	return Limits{
		MaxEnvelopeBytes: 24 << 10, MaxPayloadBytes: 16 << 10, MaxSnapshotBytes: 32 << 20,
		MaxStreams: 4096, MaxStreamsPerOwner: 32, MaxStreamsPerSigner: 32,
		MaxSequenceAdvance: 1 << 20, MaxRecordLifetime: 24 * time.Hour, MaxFutureSkew: time.Minute,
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
