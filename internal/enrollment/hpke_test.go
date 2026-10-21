package enrollment

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

func unhex(t *testing.T, value string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func TestRFC9180AppendixA1BaseVector(t *testing.T) {
	// RFC 9180 Appendix A.1.1 (base mode), also present in the immutable
	// circl v1.6.3 vectors_rfc9180_5f503c5 fixture. Fixed published test keys.
	info := unhex(t, "4f6465206f6e2061204772656369616e2055726e")
	ephemeral := unhex(t, "7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234")
	private := unhex(t, "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
	public := unhex(t, "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d")
	wantEnc := unhex(t, "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
	plaintext := unhex(t, "4265617574792069732074727574682c20747275746820626561757479")
	aad := unhex(t, "436f756e742d30")
	wantCipher := unhex(t, "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a")
	scheme := hpke.KEM_X25519_HKDF_SHA256.Scheme()
	pk, err := scheme.UnmarshalBinaryPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := scheme.UnmarshalBinaryPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	sender, _ := hpkeSuite().NewSender(pk, info)
	enc, sealer, err := sender.Setup(bytes.NewReader(ephemeral))
	if err != nil || !bytes.Equal(enc, wantEnc) {
		t.Fatal("encapsulation vector mismatch", err)
	}
	ciphertext, err := sealer.Seal(plaintext, aad)
	if err != nil || !bytes.Equal(ciphertext, wantCipher) {
		t.Fatal("AEAD vector mismatch", err)
	}
	receiver, _ := hpkeSuite().NewReceiver(sk, info)
	opener, err := receiver.Setup(enc)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := opener.Open(ciphertext, aad)
	if err != nil || !bytes.Equal(decoded, plaintext) {
		t.Fatal("recipient vector mismatch", err)
	}
}

func TestAEADBindsSignedHeaderAndRejectsDamagedEncapsulation(t *testing.T) {
	for _, mode := range []string{"header", "enc", "ciphertext"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture(t)
			invite := f.issue()
			var wire inviteWire
			_ = json.Unmarshal(invite.Bytes(), &wire)
			switch mode {
			case "header":
				wire.Header.Nonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
			case "enc":
				enc, _ := raw64(wire.Encapsulated, 32)
				enc[0] ^= 1
				wire.Encapsulated = base64.RawURLEncoding.EncodeToString(enc)
			case "ciphertext":
				ciphertext, _ := base64.RawURLEncoding.DecodeString(wire.Ciphertext)
				ciphertext[0] ^= 1
				wire.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)
			}
			// Deliberately re-sign with the genuine fixture sponsor. This isolates
			// the HPKE recipient/AAD check from the outer signature rejection.
			frame, _ := inviteFrame(unsignedInvite{wire.Header, wire.Encapsulated, wire.Ciphertext})
			signature, err := f.cfg.Signer.SignRecord(frame)
			if err != nil {
				t.Fatal(err)
			}
			wire.Signature = base64.RawURLEncoding.EncodeToString(signature)
			raw, _ := canonical(wire)
			verified, err := VerifyInvite(context.Background(), raw, f.join, f.sponsor.NodeID(), f.auth, f.now, f.limits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := OpenBootstrap(context.Background(), verified, f.private, f.auth, f.now, f.limits); err == nil {
				t.Fatal("changed signed ciphertext/AAD decrypted")
			}
		})
	}
}
