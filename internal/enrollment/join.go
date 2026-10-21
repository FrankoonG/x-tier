package enrollment

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

type joinWire struct {
	Join      JoinBody `json:"join"`
	Signature string   `json:"root_signature"`
}

func randomHex(size int) (string, error) {
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", fail(Invalid)
	}
	return hex.EncodeToString(raw), nil
}
func NewJoin(root *identity.Identity, book addressbook.BookID, group string, now, expires time.Time, limits Limits) (SignedJoin, *PrivateKey, error) {
	return newJoin(root, book, group, nil, now, expires, limits)
}

// NewOperationalJoin explicitly creates Join v2. The applicant's two public
// records are prepared under the known book policy by its protected owner;
// this component verifies their signatures/scope and full request-lifetime
// coverage, without creating operational secrets or granting membership.
func NewOperationalJoin(root *identity.Identity, book addressbook.BookID, group string, records OperationalRecords, now, expires time.Time, limits Limits) (SignedJoin, *PrivateKey, error) {
	if len(records.KeySet) == 0 || len(records.KeySet) > maxOperationalWireBytes || len(records.Profile) == 0 || len(records.Profile) > maxOperationalWireBytes {
		return SignedJoin{}, nil, fail(LimitExceeded)
	}
	wires := &OperationalRecordWires{KeySet: base64.RawURLEncoding.EncodeToString(records.KeySet), Profile: base64.RawURLEncoding.EncodeToString(records.Profile)}
	return newJoin(root, book, group, wires, now, expires, limits)
}

func newJoin(root *identity.Identity, book addressbook.BookID, group string, records *OperationalRecordWires, now, expires time.Time, limits Limits) (SignedJoin, *PrivateKey, error) {
	if root == nil || root.Public().Validate() != nil || !limits.valid() || !validTime(now) || !validTime(expires) {
		return SignedJoin{}, nil, fail(Invalid)
	}
	request, err := randomHex(16)
	if err != nil {
		return SignedJoin{}, nil, err
	}
	nonce, err := randomHex(32)
	if err != nil {
		return SignedJoin{}, nil, err
	}
	private, err := newPrivate(book, root.NodeID(), request)
	if err != nil {
		return SignedJoin{}, nil, err
	}
	body := JoinBody{Version: Version, Suite: fixedSuite, BookID: book, Identity: root.Public(), EnrollmentKey: private.public, RequestID: request, Nonce: nonce, Group: group, IssuedAt: uint64(now.Unix()), ExpiresAt: uint64(expires.Unix())}
	if records != nil {
		body.Version = OperationalJoinVersion
		body.OperationalRecords = records
	}
	if err := validateJoin(body, now, limits); err != nil {
		private.Destroy()
		return SignedJoin{}, nil, err
	}
	if records != nil {
		if err := verifyOperationalRecords(body, now); err != nil {
			private.Destroy()
			return SignedJoin{}, nil, err
		}
	}
	raw, err := canonical(body)
	if err != nil {
		private.Destroy()
		return SignedJoin{}, nil, err
	}
	purpose, domain := joinDomains(body.Version)
	signature, err := root.Sign(purpose, raw)
	if err != nil {
		private.Destroy()
		return SignedJoin{}, nil, fail(Invalid)
	}
	wire, err := canonical(joinWire{body, base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil || len(wire) > limits.MaxJoinBytes {
		private.Destroy()
		return SignedJoin{}, nil, fail(LimitExceeded)
	}
	return SignedJoin{body: body, wire: wire, digest: digest(domain, wire)}, private, nil
}

// VerifyJoin validates the self-certifying identity root but grants no book
// membership. Expected book/recipient are supplied by the receiving operation.
func VerifyJoin(raw []byte, book addressbook.BookID, node identity.NodeID, now time.Time, limits Limits) (VerifiedJoin, error) {
	var wire joinWire
	if err := strict(raw, &wire, limits.MaxJoinBytes); err != nil {
		return VerifiedJoin{}, err
	}
	if err := validateJoin(wire.Join, now, limits); err != nil {
		return VerifiedJoin{}, err
	}
	if wire.Join.BookID != book || wire.Join.Identity.NodeID != node {
		return VerifiedJoin{}, fail(WrongBinding)
	}
	signature, err := raw64(wire.Signature, ed25519.SignatureSize)
	if err != nil {
		return VerifiedJoin{}, err
	}
	body, _ := canonical(wire.Join)
	purpose, domain := joinDomains(wire.Join.Version)
	if !wire.Join.Identity.Verify(purpose, body, signature) {
		return VerifiedJoin{}, fail(Invalid)
	}
	// Only the now-verified outer identity root may establish the root of the
	// initial operational records. Peer-supplied envelope metadata is not trust.
	if wire.Join.Version == OperationalJoinVersion {
		if err := verifyOperationalRecords(wire.Join, now); err != nil {
			return VerifiedJoin{}, err
		}
	}
	return VerifiedJoin{SignedJoin: SignedJoin{body: wire.Join, wire: append([]byte(nil), raw...), digest: digest(domain, raw)}, verified: true}, nil
}

func joinDomains(version uint32) (identity.SignaturePurpose, string) {
	if version == OperationalJoinVersion {
		return operationalJoinPurpose, "xtier/enrollment/join/v2"
	}
	return joinPurpose, "xtier/enrollment/join/v1"
}
