package enrollment

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/cloudflare/circl/hpke"
)

func challengeFixture(t *testing.T) (VerifiedJoin, *PrivateKey, *Secret, []byte) {
	t.Helper()
	limits := testLimits()
	now := time.Unix(1800000000, 0)
	root := testRoot(t, 87)
	book := addressbook.BookID(strings.Repeat("b", 64))
	request, key, err := NewJoin(root, book, "group-a", now, now.Add(time.Minute), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	join, err := VerifyJoin(request.Bytes(), book, root.NodeID(), now, limits)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := NewBootstrapSecret(bytes.Repeat([]byte{71}, 32), limits)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(secret.Destroy)
	body := map[string]any{"version": 1, "protocol": "xtier-bootstrap", "alpn": "xtier-bootstrap/1", "service": "bootstrap", "hpke_mode": 0, "hpke_kem": 32, "hpke_kdf": 1, "hpke_aead": 1, "book_id": book, "applicant_node_id": root.NodeID(), "request_id": join.body.RequestID, "join_digest": join.digest, "enrollment_public_key": join.body.EnrollmentKey, "join_nonce": join.body.Nonce, "group": join.body.Group, "channel_binding": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{31}, 32))}
	canonicalC, err := canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	return join, key, secret, canonicalC
}

func TestLiveChallengeUsesExactProfileInfoAndOpaqueRecipient(t *testing.T) {
	join, key, secret, canonicalC := challengeFixture(t)
	sealed, err := SealLiveChallenge(join, canonicalC, secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed.Encapsulated) != 32 || len(sealed.Ciphertext) != 48 {
		t.Fatal("challenge changed fixed HPKE framing")
	}
	opened, err := OpenLiveChallenge(join, key, canonicalC, sealed)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Destroy()
	got, _ := opened.CopyForBootstrap()
	defer clear(got)
	want, _ := secret.CopyForBootstrap()
	defer clear(want)
	if !bytes.Equal(got, want) {
		t.Fatal("recipient challenge did not roundtrip")
	}
	// Independently consume the public ciphertext with the literal wire spec.
	info := append([]byte("xtier/bootstrap-live-challenge/v1\x00"), binary.BigEndian.AppendUint32(nil, uint32(len(canonicalC)))...)
	info = append(info, canonicalC...)
	sk, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(key.seed[:])
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := hpkeSuite().NewReceiver(sk, info)
	if err != nil {
		t.Fatal(err)
	}
	opener, err := receiver.Setup(sealed.Encapsulated)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := opener.Open(sealed.Ciphertext, nil)
	defer clear(plain)
	if err != nil || !bytes.Equal(plain, want) {
		t.Fatal("live challenge info/AAD does not match the frozen profile", err)
	}
	second, err := SealLiveChallenge(join, canonicalC, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(second.Encapsulated, sealed.Encapsulated) || bytes.Equal(second.Ciphertext, sealed.Ciphertext) {
		t.Fatal("separate Seal calls reused an HPKE sender context")
	}
	copy := *opened
	opened.Destroy()
	if _, err := copy.CopyForBootstrap(); err == nil {
		t.Fatal("challenge value copy survived shared destruction")
	}
}

func TestLiveChallengeRejectsWrongBindingAndChangedTranscript(t *testing.T) {
	join, key, secret, canonicalC := challengeFixture(t)
	sealed, err := SealLiveChallenge(join, canonicalC, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"version", "protocol", "alpn", "service", "hpke_mode", "hpke_kem", "hpke_kdf", "hpke_aead", "book_id", "applicant_node_id", "request_id", "join_digest", "enrollment_public_key", "join_nonce", "group", "channel_binding", "missing-mode"} {
		t.Run(field, func(t *testing.T) {
			var changed map[string]any
			_ = json.Unmarshal(canonicalC, &changed)
			if field == "missing-mode" {
				delete(changed, "hpke_mode")
			} else {
				changed[field] = "wrong"
			}
			raw, err := canonical(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenLiveChallenge(join, key, raw, sealed); err == nil {
				t.Fatal("changed context decrypted a live challenge")
			}
			if field != "channel_binding" {
				if _, err := SealLiveChallenge(join, raw, secret); err == nil {
					t.Fatal("mismatched join/purpose context produced a live challenge")
				}
			}
		})
	}
	other, otherKey, _, _ := challengeFixture(t)
	if _, err := OpenLiveChallenge(join, otherKey, canonicalC, sealed); err == nil {
		t.Fatal("other local request key decrypted challenge")
	}
	if _, err := OpenLiveChallenge(other, key, canonicalC, sealed); err == nil {
		t.Fatal("other verified join borrowed the key")
	}
	for _, raw := range [][]byte{append(bytes.Clone(canonicalC), ' '), bytes.Repeat([]byte{'x'}, MaxLiveChallengeContextBytes+1), []byte(`{"version":1,"version":1}`)} {
		if _, err := SealLiveChallenge(join, raw, secret); err == nil {
			t.Fatal("noncanonical/oversize context accepted")
		}
	}
	key.Destroy()
	if _, err := OpenLiveChallenge(join, key, canonicalC, sealed); err == nil {
		t.Fatal("destroyed enrollment key decrypted challenge")
	}
}

func TestLiveChallengeRejectsLengthsAndCiphertextDamage(t *testing.T) {
	join, key, secret, canonicalC := challengeFixture(t)
	sealed, err := SealLiveChallenge(join, canonicalC, secret)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"enc-short", "enc-long", "enc-low-order", "enc-modified", "cipher-short", "cipher-long", "cipher-modified"} {
		t.Run(field, func(t *testing.T) {
			bad := LiveChallenge{bytes.Clone(sealed.Encapsulated), bytes.Clone(sealed.Ciphertext)}
			switch field {
			case "enc-short":
				bad.Encapsulated = bad.Encapsulated[:31]
			case "enc-long":
				bad.Encapsulated = append(bad.Encapsulated, 0)
			case "enc-low-order":
				clear(bad.Encapsulated)
			case "enc-modified":
				bad.Encapsulated[0] ^= 1
			case "cipher-short":
				bad.Ciphertext = bad.Ciphertext[:47]
			case "cipher-long":
				bad.Ciphertext = append(bad.Ciphertext, 0)
			case "cipher-modified":
				bad.Ciphertext[0] ^= 1
			}
			if _, err := OpenLiveChallenge(join, key, canonicalC, bad); err == nil {
				t.Fatal("invalid HPKE frame decrypted")
			}
		})
	}
	for _, size := range []int{1, 31, 33} {
		wrong, err := NewBootstrapSecret(bytes.Repeat([]byte{9}, size), testLimits())
		if err != nil {
			t.Fatal(err)
		}
		_, err = SealLiveChallenge(join, canonicalC, wrong)
		wrong.Destroy()
		if err == nil {
			t.Fatal("non-32-byte recipient challenge accepted")
		}
	}
	if _, err := SealLiveChallenge(join, canonicalC, nil); err == nil {
		t.Fatal("nil challenge accepted")
	}
	if _, err := OpenLiveChallenge(VerifiedJoin{}, key, canonicalC, sealed); err == nil {
		t.Fatal("unverified join accepted")
	}
}

func TestLiveChallengeCannotDecryptInvitationCiphertext(t *testing.T) {
	f := fixture(t)
	secret, err := NewBootstrapSecret(bytes.Repeat([]byte{13}, 32), f.limits)
	if err != nil {
		t.Fatal(err)
	}
	defer secret.Destroy()
	invite, err := Issue(context.Background(), f.cfg, f.join, f.auth.helpers, f.now.Add(time.Minute), secret)
	if err != nil {
		t.Fatal(err)
	}
	var wire inviteWire
	if json.Unmarshal(invite.Bytes(), &wire) != nil {
		t.Fatal("invite fixture")
	}
	enc, _ := base64.RawURLEncoding.DecodeString(wire.Encapsulated)
	ciphertext, _ := base64.RawURLEncoding.DecodeString(wire.Ciphertext)
	_, _, _, template := challengeFixture(t)
	var body map[string]any
	_ = json.Unmarshal(template, &body)
	body["book_id"] = f.join.body.BookID
	body["applicant_node_id"] = f.join.body.Identity.NodeID
	body["request_id"] = f.join.body.RequestID
	body["join_digest"] = f.join.digest
	body["enrollment_public_key"] = f.join.body.EnrollmentKey
	body["join_nonce"] = f.join.body.Nonce
	body["group"] = f.join.body.Group
	canonicalC, err := canonical(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenLiveChallenge(f.join, f.private, canonicalC, LiveChallenge{enc, ciphertext}); err == nil {
		t.Fatal("invite HPKE context crossed into live-recipient challenge purpose")
	}
}
