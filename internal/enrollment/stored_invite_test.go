package enrollment

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
)

func TestStoredInviteIntegrityDoesNotRenewExpiredAuthority(t *testing.T) {
	f := fixture(t)
	invite := f.issue()
	h := invite.Header()
	stored, err := VerifyStoredInvite(invite.Bytes(), f.join, h.Sponsor, h.SignerKeyID, h.SignerEpoch, f.cfg.Signer.PublicKey(), invite.Digest(), f.now, f.limits)
	if err != nil || !bytes.Equal(stored.Bytes(), invite.Bytes()) || stored.Digest() != invite.Digest() {
		t.Fatal("historical integrity changed artifact", err)
	}
	if _, err = VerifyInvite(context.Background(), stored.Bytes(), f.join, h.Sponsor, f.cfg.Authority, f.now.Add(24*time.Hour), f.limits); err == nil {
		t.Fatal("historical decoding refreshed current invitation")
	}
	for _, variant := range []string{"digest", "time", "key", "epoch", "signer-id", "corruption"} {
		t.Run(variant, func(t *testing.T) {
			raw := invite.Bytes()
			public := append([]byte(nil), f.cfg.Signer.PublicKey()...)
			expected := invite.Digest()
			at := f.now
			epoch := h.SignerEpoch
			id := h.SignerKeyID
			switch variant {
			case "digest":
				expected = addressbook.Digest("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			case "time":
				at = at.Add(time.Second)
			case "key":
				public[0] ^= 1
			case "epoch":
				epoch++
			case "signer-id":
				id = "other-key"
			case "corruption":
				raw[len(raw)/2] ^= 1
			}
			if _, err := VerifyStoredInvite(raw, f.join, h.Sponsor, id, epoch, public, expected, at, f.limits); err == nil {
				t.Fatal("mismatched protected expectation accepted", variant)
			}
		})
	}
	copyWire := stored.Bytes()
	copyWire[0] = 'x'
	if stored.Bytes()[0] == 'x' {
		t.Fatal("artifact aliases caller")
	}
}
