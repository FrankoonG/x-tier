package enrollment

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

const maxOperationalWireBytes = 8 << 10

func decodeOperationalWire(encoded string) ([]byte, error) {
	if encoded == "" || len(encoded) > base64.RawURLEncoding.EncodedLen(maxOperationalWireBytes) {
		return nil, fail(LimitExceeded)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > maxOperationalWireBytes || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, fail(Invalid)
	}
	return raw, nil
}

func operationalRecordLimits() addressbook.Limits {
	l := addressbook.DefaultLimits()
	l.MaxEnvelopeBytes = maxOperationalWireBytes
	l.MaxPayloadBytes = maxOperationalWireBytes
	l.MaxSequenceAdvance = 1
	// This is a structural hard cap, not a book-policy grant. The protected
	// applicant/sponsor owners must apply the verified book's stricter limits.
	l.MaxRecordLifetime = 365 * 24 * time.Hour
	l.MaxFutureSkew = 0
	return l
}

func operationalProfile(raw json.RawMessage) error {
	var profile struct {
		DisplayName string `json:"display_name"`
	}
	if strict(raw, &profile, 2048) != nil || profile.DisplayName == "" || strings.TrimSpace(profile.DisplayName) != profile.DisplayName || !utf8.ValidString(profile.DisplayName) || utf8.RuneCountInString(profile.DisplayName) > 128 {
		return fail(Invalid)
	}
	for _, r := range profile.DisplayName {
		if unicode.IsControl(r) {
			return fail(Invalid)
		}
	}
	return nil
}

func verifyOperationalRecords(body JoinBody, now time.Time) error {
	if body.Version != OperationalJoinVersion || body.OperationalRecords == nil {
		return fail(Unsupported)
	}
	keyWire, err := decodeOperationalWire(body.OperationalRecords.KeySet)
	if err != nil {
		return err
	}
	profileWire, err := decodeOperationalWire(body.OperationalRecords.Profile)
	if err != nil {
		return err
	}
	// This preview selects no authority: nodekeys.Verify independently anchors
	// the complete root-certified payload to the already verified Join identity.
	var preview struct {
		Payload json.RawMessage `json:"canonical_payload"`
	}
	if json.Unmarshal(keyWire, &preview) != nil {
		return fail(Invalid)
	}
	keys, err := nodekeys.Verify(preview.Payload, nodekeys.VerificationContext{TrustedRoot: body.Identity, ExpectedBookID: string(body.BookID), ExpectedNodeID: body.Identity.NodeID, Now: now})
	if err != nil {
		return fail(Invalid)
	}
	set := keys.Public()
	if set.Epoch != 1 || set.PreviousDigest != "" || set.NotBefore > body.IssuedAt || set.NotAfter < body.ExpiresAt || set.NotAfter >= 253402300799 {
		return fail(Expired)
	}
	for _, key := range set.Keys {
		if key.NotBefore > body.IssuedAt || key.ExpiresAt < body.ExpiresAt || key.ExpiresAt >= 253402300799 {
			return fail(Expired)
		}
	}
	rootRaw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(body.Identity.PublicKey))
	if err != nil || len(rootRaw) != ed25519.PublicKeySize {
		return fail(Invalid)
	}
	recordKey, ok := keys.Key(nodekeys.PurposeRecordSigning)
	if !ok {
		return fail(Invalid)
	}
	operationalPublic, err := keys.PublicKeyBytes(nodekeys.PurposeRecordSigning)
	if err != nil {
		return fail(Invalid)
	}
	for _, item := range []struct {
		wire                 []byte
		kind                 addressbook.Kind
		keyID                string
		public               ed25519.PublicKey
		notBefore, expiresAt uint64
	}{
		{keyWire, addressbook.NodeKeySet, "identity-root", ed25519.PublicKey(rootRaw), set.NotBefore, set.NotAfter},
		{profileWire, addressbook.NodeProfile, recordKey.KeyID, ed25519.PublicKey(operationalPublic), recordKey.NotBefore, recordKey.ExpiresAt},
	} {
		scope := addressbook.SigningScope{BookID: body.BookID, Kind: item.kind, LogicalOwner: string(body.Identity.NodeID), SignerNodeID: string(body.Identity.NodeID), SignerKeyID: item.keyID, KeyEpoch: 1, Purpose: addressbook.Purpose}
		stream, err := addressbook.StreamID(body.BookID, item.kind, string(body.Identity.NodeID), "")
		if err != nil {
			return fail(Invalid)
		}
		authority := addressbook.AuthorizerFunc(func(_ context.Context, r addressbook.AuthorizationRequest) (addressbook.AuthorizedKey, error) {
			h := r.Header
			if r.Scope != scope || r.Tombstone || h.StreamID != stream || h.Sequence != 1 || h.PreviousDigest != "" || h.IssuedAt > body.IssuedAt || h.ValidUntil < body.ExpiresAt {
				return addressbook.AuthorizedKey{}, fail(WrongBinding)
			}
			return addressbook.AuthorizedKey{Scope: scope, PublicKey: item.public, NotBefore: item.notBefore, ExpiresAt: item.expiresAt, MaxSequenceAdvance: 1}, nil
		})
		validator := addressbook.PayloadValidatorFunc(func(_ context.Context, _ addressbook.SigningScope, payload json.RawMessage, tombstone bool) error {
			if tombstone {
				return fail(Invalid)
			}
			if item.kind == addressbook.NodeKeySet {
				if !bytes.Equal(payload, keys.Bytes()) {
					return fail(WrongBinding)
				}
				return nil
			}
			return operationalProfile(payload)
		})
		if _, err := addressbook.VerifyRecord(context.Background(), body.BookID, item.wire, authority, validator, now, operationalRecordLimits()); err != nil {
			return fail(Invalid)
		}
	}
	return nil
}
