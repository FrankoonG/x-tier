package enrollment

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
)

func validNode(node identity.NodeID) bool {
	_, err := identity.ParseNodeID(string(node))
	return err == nil
}
func validHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	var n byte
	for _, v := range decoded {
		n |= v
	}
	return n != 0
}
func token(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._:/-", r) {
			continue
		}
		return false
	}
	return true
}
func raw64(value string, size int) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, fail(Invalid)
	}
	return raw, nil
}
func validEnrollmentKey(value string) bool {
	raw, err := raw64(value, 32)
	if err != nil {
		return false
	}
	key, err := ecdh.X25519().NewPublicKey(raw)
	if err != nil {
		return false
	}
	scalar := make([]byte, 32)
	scalar[0] = 9
	private, _ := ecdh.X25519().NewPrivateKey(scalar)
	shared, err := private.ECDH(key)
	clear(shared)
	return err == nil
}
func canonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fail(Invalid)
	}
	raw, err = addressbook.CanonicalPayload(raw)
	if err != nil {
		return nil, fail(Invalid)
	}
	return raw, nil
}
func strict(raw []byte, value any, max int) error {
	if len(raw) == 0 || len(raw) > max {
		return fail(LimitExceeded)
	}
	canon, err := addressbook.CanonicalPayload(raw)
	if err != nil || !bytes.Equal(canon, raw) {
		return fail(Invalid)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return fail(Invalid)
	}
	again, err := canonical(value)
	if err != nil || !bytes.Equal(again, raw) {
		return fail(Invalid)
	}
	return nil
}
func digest(domain string, raw []byte) addressbook.Digest {
	h := sha256.New()
	_, _ = h.Write([]byte(domain + "\x00"))
	_, _ = h.Write(raw)
	return addressbook.Digest(hex.EncodeToString(h.Sum(nil)))
}
func BindingDigest(header InviteHeader) (addressbook.Digest, error) {
	raw, err := canonical(header)
	if err != nil {
		return "", err
	}
	return digest("xtier/enrollment/invite-binding/v1", raw), nil
}
func cloneHeader(h InviteHeader) InviteHeader {
	h.Helpers = append([]Helper(nil), h.Helpers...)
	h.Services = append([]string(nil), h.Services...)
	return h
}
func validTime(now time.Time) bool {
	return !now.IsZero() && now.Unix() > 0 && now.Unix() < 253402300799
}
func duration(d time.Duration) bool {
	return d >= time.Second && d <= 24*time.Hour && d%time.Second == 0
}
func (l Limits) valid() bool {
	return l.MaxJoinBytes >= 512 && l.MaxJoinBytes <= 8<<10 && l.MaxInviteBytes >= 1024 && l.MaxInviteBytes <= 64<<10 && l.MaxBootstrapBytes > 0 && l.MaxBootstrapBytes <= 16<<10 && l.MaxProofBytes > 0 && l.MaxProofBytes <= 16<<10 && l.MaxHelpers > 0 && l.MaxHelpers <= 32 && l.MaxPendingPerBook > 0 && l.MaxPendingPerBook <= 4096 && l.MaxPendingPerSponsor > 0 && l.MaxPendingPerSponsor <= l.MaxPendingPerBook && l.MaxRecordsPerBook >= l.MaxPendingPerBook && l.MaxRecordsPerBook <= 65536 && l.MaxRecordsPerSponsor >= l.MaxPendingPerSponsor && l.MaxRecordsPerSponsor <= l.MaxRecordsPerBook && duration(l.MaxJoinLifetime) && duration(l.MaxInviteLifetime) && l.MaxInviteLifetime <= l.MaxJoinLifetime && l.FutureSkew >= 0 && l.FutureSkew <= time.Minute && l.FutureSkew%time.Second == 0
}
func validLifetime(start, end uint64, now time.Time, maximum, skew time.Duration) bool {
	return validTime(now) && start > 0 && end > start && end < 253402300799 && end-start <= uint64(maximum/time.Second) && start <= uint64(now.Unix())+uint64(skew/time.Second) && uint64(now.Unix()) < end
}
func validateJoin(body JoinBody, now time.Time, limits Limits) error {
	if !limits.valid() || (body.Version != Version && body.Version != OperationalJoinVersion) || body.Suite != fixedSuite {
		return fail(Unsupported)
	}
	if body.Version == Version && body.OperationalRecords != nil || body.Version == OperationalJoinVersion && body.OperationalRecords == nil {
		return fail(Invalid)
	}
	if !validHex(string(body.BookID), 32) || body.Identity.Validate() != nil || !validEnrollmentKey(body.EnrollmentKey) || !validHex(body.RequestID, 16) || !validHex(body.Nonce, 32) || !token(body.Group) {
		return fail(Invalid)
	}
	if !validLifetime(body.IssuedAt, body.ExpiresAt, now, limits.MaxJoinLifetime, limits.FutureSkew) {
		return fail(Expired)
	}
	return nil
}
func validateHeader(header InviteHeader, join VerifiedJoin, now time.Time, limits Limits) error {
	if !limits.valid() || header.Version != Version || header.Suite != fixedSuite {
		return fail(Unsupported)
	}
	if !join.verified || header.BookID != join.body.BookID || header.IntendedNode != join.body.Identity.NodeID || header.EnrollmentKey != join.body.EnrollmentKey || header.RequestID != join.body.RequestID || header.JoinDigest != join.digest || header.Group != join.body.Group {
		return fail(WrongBinding)
	}
	if !validHex(header.InviteID, 16) || !validHex(header.Nonce, 32) || !validNode(header.Sponsor) || !token(header.SignerKeyID) || header.SignerEpoch == 0 || header.SignerEpoch > 1<<53-1 {
		return fail(Invalid)
	}
	if len(header.Services) != 1 || header.Services[0] != BootstrapService {
		return fail(Unsupported)
	}
	if len(header.Helpers) == 0 || len(header.Helpers) > limits.MaxHelpers {
		return fail(LimitExceeded)
	}
	previous := ""
	for _, helper := range header.Helpers {
		key := string(helper.NodeID) + "/" + helper.InboundID
		if !validNode(helper.NodeID) || !token(helper.InboundID) || key <= previous {
			return fail(Invalid)
		}
		previous = key
	}
	if !validLifetime(header.IssuedAt, header.ExpiresAt, now, limits.MaxInviteLifetime, limits.FutureSkew) || header.IssuedAt < join.body.IssuedAt || header.ExpiresAt > join.body.ExpiresAt {
		return fail(Expired)
	}
	return nil
}
