package realmdir

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/realm"
)

func scopeFor(n *node, home realm.RealmID, payload Payload) addressbook.SigningScope {
	return addressbook.SigningScope{RealmID: home, Kind: payload.Kind(), LogicalOwner: string(n.id), ResourceID: payload.resource(),
		SignerNodeID: string(n.id), RealmEpoch: 1, Purpose: addressbook.Purpose}
}

func roundTrip(n *node, home realm.RealmID, payload Payload) error {
	raw, err := encodePayload(payload)
	if err != nil {
		return err
	}
	_, err = decodePayload(scopeFor(n, home, payload), raw, payload.tombstone())
	return err
}

func TestLocatorSchema(t *testing.T) {
	X := realmID("schema")
	n := newNode(t, "schema", X)
	good := n.locator("node-main", "203.0.113.5:443", "[2001:db8::1]:8443", "edge.example.com:443")
	if err := roundTrip(n, X, good); err != nil {
		t.Fatal("valid locator rejected", err)
	}
	tls := good
	tls.Security = LocatorSecurity{Kind: "tls", TLSCertSHA256: strings.Repeat("ab", 32), TLSServerName: "edge.example.com"}
	if err := roundTrip(n, X, tls); err != nil {
		t.Fatal("valid TLS locator rejected", err)
	}
	mutate := func(change func(*InboundLocator)) InboundLocator {
		copy := good
		copy.Locators = append([]Locator(nil), good.Locators...)
		change(&copy)
		return copy
	}
	for name, bad := range map[string]InboundLocator{
		"other node":         mutate(func(p *InboundLocator) { p.NodeID = newNode(t, "other", X).id }),
		"user purpose":       mutate(func(p *InboundLocator) { p.Purpose = "user" }),
		"shadowsocks":        mutate(func(p *InboundLocator) { p.Protocol = "shadowsocks" }),
		"no network":         mutate(func(p *InboundLocator) { p.Network = LocatorNetwork{} }),
		"unknown transport":  mutate(func(p *InboundLocator) { p.Transport.Type = "smtp" }),
		"no addresses":       mutate(func(p *InboundLocator) { p.Locators = []Locator{} }),
		"too many addresses": mutate(func(p *InboundLocator) { p.Locators = make([]Locator, MaxAddressesPerLocator+1) }),
		"port zero":          mutate(func(p *InboundLocator) { p.Locators[0].Address = "203.0.113.5:0" }),
		"zoned address":      mutate(func(p *InboundLocator) { p.Locators[0].Address = "[fe80::1%eth0]:443" }),
		"upper-case host":    mutate(func(p *InboundLocator) { p.Locators[0].Address = "Edge.example.com:443" }),
		"no port":            mutate(func(p *InboundLocator) { p.Locators[0].Address = "203.0.113.5" }),
		"padded port":        mutate(func(p *InboundLocator) { p.Locators[0].Address = "203.0.113.5:0443" }),
		"duplicate address":  mutate(func(p *InboundLocator) { p.Locators[1] = p.Locators[0] }),
		"control in path":    mutate(func(p *InboundLocator) { p.Transport.Path = "/a\nb" }),
		"reality and tls pin": mutate(func(p *InboundLocator) {
			p.Security.TLSCertSHA256 = strings.Repeat("ab", 32)
		}),
		"short reality key": mutate(func(p *InboundLocator) { p.Security.RealityPublicKey = "AAAA" }),
		"odd short id":      mutate(func(p *InboundLocator) { p.Security.RealityShortID = "abc" }),
		"reality hysteria2": mutate(func(p *InboundLocator) { p.Protocol = "hysteria2" }),
		"unknown security":  mutate(func(p *InboundLocator) { p.Security.Kind = "ssh" }),
		"tls without pin": mutate(func(p *InboundLocator) {
			p.Security = LocatorSecurity{Kind: "tls", TLSServerName: "edge.example.com"}
		}),
		"plaintext with pin": mutate(func(p *InboundLocator) {
			p.Security = LocatorSecurity{Kind: "none", TLSCertSHA256: strings.Repeat("ab", 32)}
		}),
	} {
		if err := roundTrip(n, X, bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Non-canonical spellings of a valid payload are refused.
	raw, _ := encodePayload(good)
	for _, variant := range []string{
		strings.Replace(string(raw), `"flow":"xtls-rprx-vision",`, ``, 1),
		strings.Replace(string(raw), `"flow":"xtls-rprx-vision"`, `"flow":"xtls-rprx-vision","extra":1`, 1),
	} {
		canonical, err := addressbook.CanonicalPayload([]byte(variant))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decodePayload(scopeFor(n, X, good), canonical, false); err == nil {
			t.Error("payload with a missing or unknown field accepted")
		}
	}
}

func TestProfileBindsItsIdentityKey(t *testing.T) {
	X := realmID("schema")
	n, other := newNode(t, "schema", X), newNode(t, "other", X)
	if err := roundTrip(n, X, n.profile()); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*MemberProfile){
		"foreign identity key": func(p *MemberProfile) { p.IdentityPublic = other.root.Public().PublicKey },
		"foreign node id":      func(p *MemberProfile) { p.NodeID = other.id },
		"zero agreement key": func(p *MemberProfile) {
			p.KeyAgreementPublic = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
		},
		"short agreement key": func(p *MemberProfile) { p.KeyAgreementPublic = "AAAA" },
		"empty name":          func(p *MemberProfile) { p.DisplayName = "" },
		"padded name":         func(p *MemberProfile) { p.DisplayName = " name" },
		"control in name":     func(p *MemberProfile) { p.DisplayName = "a\x1bb" },
		"long name":           func(p *MemberProfile) { p.DisplayName = strings.Repeat("n", 65) },
	} {
		profile := n.profile()
		change(&profile)
		if err := roundTrip(n, X, profile); err == nil {
			t.Errorf("profile with %s accepted", name)
		}
	}
}

func TestRealmLevelPayloads(t *testing.T) {
	P, C := realmID("schema-p"), realmID("schema-c")
	n := newNode(t, "schema", P)
	ciphertext := base64.RawURLEncoding.EncodeToString(make([]byte, 60))
	for name, test := range map[string]struct {
		home    realm.RealmID
		payload Payload
		ok      bool
	}{
		"info":                {P, RealmInfo{RealmID: P, DisplayName: "P", Version: 1}, true},
		"info for another":    {P, RealmInfo{RealmID: C, DisplayName: "C", Version: 1}, false},
		"info version zero":   {P, RealmInfo{RealmID: P, DisplayName: "P"}, false},
		"link":                {C, ChildLink{ParentRealmID: P, ChildRealmID: C, ChildDisplayName: "C", LastLayer: true, Version: 1}, true},
		"link elsewhere":      {P, ChildLink{ParentRealmID: P, ChildRealmID: C, ChildDisplayName: "C", Version: 1}, false},
		"self link":           {C, ChildLink{ParentRealmID: C, ChildRealmID: C, ChildDisplayName: "C", Version: 1}, false},
		"grant":               {C, ForwardGrant{Ancestor: P, AncestorEpoch: 1, GranteeEpoch: 1, Ciphertext: ciphertext}, true},
		"grant other epoch":   {C, ForwardGrant{Ancestor: P, AncestorEpoch: 1, GranteeEpoch: 2, Ciphertext: ciphertext}, false},
		"grant to itself":     {C, ForwardGrant{Ancestor: C, AncestorEpoch: 1, GranteeEpoch: 1, Ciphertext: ciphertext}, false},
		"grant oversized":     {C, ForwardGrant{Ancestor: P, AncestorEpoch: 1, GranteeEpoch: 1, Ciphertext: strings.Repeat("A", 200)}, false},
		"locator removal":     {P, LocatorRemoval{InboundID: "node-main", Tombstone: true}, true},
		"removal not deleted": {P, LocatorRemoval{InboundID: "node-main"}, false},
	} {
		err := roundTrip(n, test.home, test.payload)
		if (err == nil) != test.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

func TestDialableRefusesLocalAddresses(t *testing.T) {
	for address, want := range map[string]bool{
		"203.0.113.5:443":         true,
		"10.0.0.7:443":            true, // private: allowed, ordered after public by the planner
		"[2001:db8::1]:443":       true,
		"edge.example.com:443":    true,
		"127.0.0.1:443":           false,
		"[::1]:443":               false,
		"0.0.0.0:443":             false,
		"224.0.0.1:443":           false,
		"169.254.10.1:443":        false,
		"[fe80::1]:443":           false,
		"[::ffff:127.0.0.1]:443":  false,
		"localhost:443":           false,
		"node.localhost:443":      false,
		"carrier.xtier.invalid:1": false,
		"not an address":          false,
	} {
		if got := (Locator{Address: address}).Dialable(); got != want {
			t.Errorf("Dialable(%s) = %v", address, got)
		}
	}
}
