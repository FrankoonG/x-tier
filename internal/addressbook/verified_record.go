package addressbook

import (
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// VerifiedRecord attests one canonical signature, the caller's trusted writer
// scope and the record's lease at verification time. It is not acceptance of a
// sequence/epoch, a checkpoint's completeness, membership, or authorization_ready.
// It cannot clear local quarantine or replace Apply and its durable watermark.
// Bytes is the original signed artifact; a recipient must verify it again.
type VerifiedRecord struct {
	record      verifiedRecord
	initialized bool
}

func (v VerifiedRecord) Bytes() []byte {
	if !v.initialized {
		return nil
	}
	return append([]byte(nil), v.record.wire...)
}
func (v VerifiedRecord) Header() Header {
	if !v.initialized {
		return Header{}
	}
	return v.record.envelope.Header
}
func (v VerifiedRecord) Payload() json.RawMessage {
	if !v.initialized {
		return nil
	}
	return append(json.RawMessage(nil), v.record.envelope.Payload...)
}
func (v VerifiedRecord) Digest() Digest {
	if !v.initialized {
		return ""
	}
	return v.record.digest
}
func (v VerifiedRecord) SigningScope() SigningScope {
	if !v.initialized {
		return SigningScope{}
	}
	return v.record.scope
}

// A trusted in-process handle cannot be reconstructed by decoding a peer's
// JSON. Publish Bytes explicitly if the signed artifact needs transport.
func (VerifiedRecord) MarshalJSON() ([]byte, error) { return nil, ErrAuthority }
func (*VerifiedRecord) UnmarshalJSON([]byte) error  { return ErrAuthority }

// VerifyRecord verifies a record independently of local version acceptance.
// Authorizer and PayloadValidator have the same mandatory trust/semantic
// contract as Apply. In particular, the authorizer must select a previously
// trusted writer/key generation, not trust an incoming high epoch or digest.
// This function never invents AcceptedSnapshot, touches a State, compares a
// local watermark, accepts a fork, persists data, or confers membership.
// A first-join verifier can inspect a fresh high-sequence signed checkpoint,
// then separately verify its complete governance proof and exact-head anchor.
func VerifyRecord(ctx context.Context, expectedBook realm.RealmID, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (VerifiedRecord, error) {
	if !validDigest(string(expectedBook)) {
		return VerifiedRecord{}, ErrAuthority
	}
	record, err := verify(ctx, wire, authorizer, validator, now, limits)
	if err != nil {
		return VerifiedRecord{}, err
	}
	h := record.envelope.Header
	if h.RealmID != expectedBook {
		return VerifiedRecord{}, ErrAuthority
	}
	stamp := now.Unix()
	if stamp < 0 || h.ValidUntil <= uint64(stamp) || h.IssuedAt > uint64(stamp)+uint64(limits.MaxFutureSkew/time.Second) {
		return VerifiedRecord{}, ErrLifetime
	}
	return VerifiedRecord{record: record, initialized: true}, nil
}
