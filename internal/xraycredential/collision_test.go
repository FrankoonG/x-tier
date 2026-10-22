package xraycredential

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/proxy/hysteria/account"
	"github.com/xtls/xray-core/proxy/trojan"
)

func mustSet(t *testing.T, proto string) *CollisionSet {
	t.Helper()
	set, err := NewCollisionSet(proto)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestCollisionSetMatchesXrayEquivalence(t *testing.T) {
	cases := []struct {
		protocol      string
		first, second string
		collide       bool
	}{
		{ProtocolVLESS, "66ad4540-b58c-4ad2-9926-ea63445a9b57", "66ad4540-b58c-4ead-9926-ea63445a9b57", true},
		{ProtocolVLESS, "66ad4540-b58c-4ad2-9926-ea63445a9b57", "66AD4540B58C4AD29926EA63445A9B57", true},
		{ProtocolVLESS, "66ad4540-b58c-4ad2-9926-ea63445a9b57", "f3c9805c-12ea-48f0-b762-5739f2365620", false},
		// VMess keeps bytes 6 and 7, but accepts the same spellings.
		{ProtocolVMess, "66ad4540-b58c-4ad2-9926-ea63445a9b57", "66ad4540-b58c-4ead-9926-ea63445a9b57", false},
		{ProtocolVMess, "66ad4540-b58c-4ad2-9926-ea63445a9b57", "66AD4540-B58C-4AD2-9926-EA63445A9B57", true},
		{ProtocolTrojan, "correct-horse", "correct-horse", true},
		{ProtocolTrojan, "correct-horse", "Correct-horse", false},
		{ProtocolTrojan, "correct-horse", "correct-horse ", false},
		{ProtocolHysteria2, "battery-staple", "battery-staple", true},
		{ProtocolHysteria, "battery-staple", "battery-staple", true},
		{ProtocolHysteria2, "battery-staple", "battery-stapler", false},
	}
	for _, tc := range cases {
		set := mustSet(t, tc.protocol)
		if err := set.Add("first-owner", tc.first); err != nil {
			t.Fatalf("%s add %q: %v", tc.protocol, tc.first, err)
		}
		err := set.Add("second-owner", tc.second)
		if tc.collide {
			var collision *CollisionError
			if !errors.As(err, &collision) || !errors.Is(err, ErrCredentialCollision) {
				t.Fatalf("%s %q vs %q: got %v, want a collision", tc.protocol, tc.first, tc.second, err)
			}
			if collision.First != "first-owner" || collision.Second != "second-owner" || collision.Protocol != tc.protocol {
				t.Fatalf("collision names %+v", collision)
			}
			if strings.Contains(err.Error(), tc.first) || strings.Contains(err.Error(), tc.second) {
				t.Fatalf("collision error carries a credential: %v", err)
			}
		} else if err != nil {
			t.Fatalf("%s %q vs %q: unexpected %v", tc.protocol, tc.first, tc.second, err)
		}
	}
}

// The password classes mirror Xray's own validators: two users with the same
// class leave one reachable account.
func TestPasswordClassesMirrorXrayValidators(t *testing.T) {
	trojanValidator := new(trojan.Validator)
	for _, email := range []string{"a", "b"} {
		memory, err := (&trojan.Account{Password: "same"}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		if err := trojanValidator.Add(&protocol.MemoryUser{Email: email, Account: memory}); err != nil {
			t.Fatal(err)
		}
	}
	if len(trojanValidator.GetAll()) != 2 {
		t.Fatal("trojan validator did not keep both emails")
	}
	set := mustSet(t, ProtocolTrojan)
	if err := set.Add("a", "same"); err != nil {
		t.Fatal(err)
	}
	if err := set.Add("b", "same"); !errors.Is(err, ErrCredentialCollision) {
		t.Fatalf("trojan duplicate password: %v", err)
	}

	hysteriaValidator := account.NewValidator()
	for _, email := range []string{"a", "b"} {
		memory, err := (&account.Account{Auth: "same"}).AsAccount()
		if err != nil {
			t.Fatal(err)
		}
		if err := hysteriaValidator.Add(&protocol.MemoryUser{Email: email, Account: memory}); err != nil {
			t.Fatal(err)
		}
	}
	if got := hysteriaValidator.Get("same"); got == nil || got.Email != "b" {
		t.Fatalf("hysteria validator lookup %+v; the first account should have been shadowed", got)
	}
}

func TestCollisionSetRejectsInvalidInput(t *testing.T) {
	for _, proto := range []string{"", "shadowsocks", "shadowsocks-2022", "wireguard", "VLESS"} {
		if _, err := NewCollisionSet(proto); !errors.Is(err, ErrUnsupportedProtocol) {
			t.Errorf("NewCollisionSet(%q): %v", proto, err)
		}
	}
	for proto, bad := range map[string][]string{
		ProtocolVLESS:     {"", "not a uuid at all, far too long to be an alias"},
		ProtocolVMess:     {""},
		ProtocolTrojan:    {"", strings.Repeat("x", maxPasswordBytes+1), "\xff\xfe"},
		ProtocolHysteria2: {"", "\xff"},
	} {
		set := mustSet(t, proto)
		for _, credential := range bad {
			if err := set.Add("owner", credential); !errors.Is(err, ErrCredentialFormat) {
				t.Errorf("%s Add(%q): %v, want ErrCredentialFormat", proto, credential, err)
			}
		}
		if set.Len() != 0 {
			t.Errorf("%s: rejected credentials were recorded", proto)
		}
	}
	var nilSet *CollisionSet
	if err := nilSet.Add("owner", "x"); err == nil {
		t.Fatal("nil set accepted an account")
	}
}

func TestCollisionSetKeepsNoCredential(t *testing.T) {
	const secret = "a-very-recognisable-password"
	set := mustSet(t, ProtocolTrojan)
	if err := set.Add("owner", secret); err != nil {
		t.Fatal(err)
	}
	for slot := range set.owners {
		if strings.Contains(slot, secret) {
			t.Fatal("set stores the credential")
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%p"} {
		out := fmt.Sprintf(verb, set)
		if strings.Contains(out, "owner") || strings.Contains(out, secret) {
			t.Errorf("%s printed the set's contents: %q", verb, out)
		}
	}
	if _, err := json.Marshal(set); err == nil {
		t.Fatal("collision set marshaled")
	}
	// Two sets key their slots independently.
	other := mustSet(t, ProtocolTrojan)
	if err := other.Add("owner", secret); err != nil {
		t.Fatal(err)
	}
	for slot := range set.owners {
		if _, shared := other.owners[slot]; shared {
			t.Fatal("two sets produced the same slot for one credential")
		}
	}
}
