package addressbook

import (
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// VerifiedRecord attests one canonical signature, its binding (MAC or vouched
// source), the caller's writer scope and the record's lease at verification
// time. It is not acceptance of a stream position or membership, and it
// cannot replace Apply and its watermark. Bytes is the original signed
// artifact; a recipient must verify it again.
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
// Authorizer and PayloadValidator have the same mandatory contract as Apply:
// the authorizer binds the record to a key epoch this node already accepted,
// never to an epoch the record claims. This function never touches a State,
// compares a watermark, persists data or confers membership.
func VerifyRecord(ctx context.Context, expectedRealm realm.RealmID, wire []byte, authorizer Authorizer, validator PayloadValidator, now time.Time, limits Limits) (VerifiedRecord, error) {
	if !ValidRealmID(expectedRealm) {
		return VerifiedRecord{}, ErrAuthority
	}
	record, err := verify(ctx, wire, authorizer, validator, now, limits)
	if err != nil {
		return VerifiedRecord{}, err
	}
	h := record.envelope.Header
	if h.RealmID != expectedRealm {
		return VerifiedRecord{}, ErrAuthority
	}
	stamp := now.Unix()
	if stamp < 0 || h.ValidUntil <= uint64(stamp) || h.IssuedAt > uint64(stamp)+uint64(limits.MaxFutureSkew/time.Second) {
		return VerifiedRecord{}, ErrLifetime
	}
	return VerifiedRecord{record: record, initialized: true}, nil
}
