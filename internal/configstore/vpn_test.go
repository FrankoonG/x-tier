package configstore

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func vpnConfigFixture() Config {
	c := DefaultConfig()
	c.VPN = map[string]VPNService{"mobile": {Version: 1, ID: "mobile", Protocol: "ikev2", Enabled: true, Listen: "10.99.0.1", Pool: "10.99.1.1/24", Auth: "psk", LocalID: "vpn.example.test", Users: []VPNUserBinding{{UserID: "alice", Addresses: []string{"10.99.1.10/32"}}}}}
	c.Users = map[string]User{"alice": {Version: 1, ID: "alice", Username: "alice", Enabled: true, InboundIDs: []string{"mobile"}, Credentials: map[string]UserCredential{"ikev2": {Enabled: true, Kind: "password", Secret: "synthetic-ike-user-secret"}}}}
	return c
}
func TestVPNRejectsAddressIdentityAmbiguity(t *testing.T) {
	if err := ValidateVPN(vpnConfigFixture()); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"unknown-user", "unassigned-user", "overlap", "gateway", "network", "broadcast", "outside-pool", "network-selector", "invalid-version", "native-collision", "wrong-kind", "wildcard-principal", "credential-file", "authless-psk", "unscoped-listener", "unmasked-pool"} {
		t.Run(variant, func(t *testing.T) {
			c := vpnConfigFixture()
			s := c.VPN["mobile"]
			u := c.Users["alice"]
			switch variant {
			case "unknown-user":
				s.Users[0].UserID = "missing"
			case "unassigned-user":
				u.InboundIDs = nil
			case "overlap":
				other := cloneUser(u)
				other.ID = "bob"
				other.Username = "bob"
				c.Users["bob"] = other
				s.Users = append(s.Users, VPNUserBinding{UserID: "bob", Addresses: []string{"10.99.1.10/32"}})
			case "gateway":
				s.Users[0].Addresses = []string{"10.99.1.1/32"}
			case "network":
				s.Users[0].Addresses = []string{"10.99.1.0/32"}
			case "broadcast":
				s.Users[0].Addresses = []string{"10.99.1.255/32"}
			case "outside-pool":
				s.Users[0].Addresses = []string{"10.99.0.10/32"}
			case "network-selector":
				s.Users[0].Addresses = []string{"10.99.1.0/24"}
			case "invalid-version":
				s.Version = 2
			case "native-collision":
				c.NodeInbound = append(c.NodeInbound, InboundConfig{ID: "mobile"})
			case "wrong-kind":
				v := u.Credentials["ikev2"]
				v.Kind = "uuid"
				u.Credentials["ikev2"] = v
			case "wildcard-principal":
				u.Username = "*"
			case "credential-file":
				s.Protocol = "l2tp"
				s.Auth = "mschapv2"
				s.PSK = "synthetic-ipsec-secret"
				u.Credentials = map[string]UserCredential{"l2tp": {Enabled: true, Kind: "password", Secret: "@/etc/private"}}
			case "authless-psk":
				s.PSK = "one-shared-global-password"
			case "unscoped-listener":
				s.Listen = "0.0.0.0"
			case "unmasked-pool":
				s.Pool = "10.99.1.9/24"
			}
			c.VPN["mobile"] = s
			c.Users["alice"] = u
			if ValidateVPN(c) == nil {
				t.Fatal("accepted ambiguous VPN configuration")
			}
		})
	}
}
func TestVPNPublicationAddsAssignmentsAtomicallyAndDetachesInput(t *testing.T) {
	c := vpnConfigFixture()
	s := c.VPN["mobile"]
	delete(c.VPN, "mobile")
	u := c.Users["alice"]
	u.InboundIDs = nil
	c.Users["alice"] = u
	next, err := PutVPN(c, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Users["alice"].InboundIDs) != 0 || len(c.VPN) != 0 || len(next.Users["alice"].InboundIDs) != 1 {
		t.Fatal("publication aliased the source or missed assignment")
	}
	// Callers must not be able to mutate already accepted address authorization.
	s.Users[0].Addresses[0] = "10.99.1.99/32"
	if next.VPN["mobile"].Users[0].Addresses[0] != "10.99.1.10/32" {
		t.Fatal("published binding aliases input")
	}
	if _, err = RemoveVPN(next, "mobile"); err == nil {
		t.Fatal("removed assigned service")
	}
}
func TestVPNPublicViewNeverContainsPSKAndDoesNotAlias(t *testing.T) {
	s := vpnConfigFixture().VPN["mobile"]
	s.Protocol = "l2tp"
	s.Auth = "mschapv2"
	s.PSK = "synthetic-secret-do-not-display"
	v := PublicVPN(s)
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), s.PSK) || !v.PSKConfigured {
		t.Fatal("public VPN exposed credential or lost configured state")
	}
	v.Users[0].Addresses[0] = "changed"
	if s.Users[0].Addresses[0] == "changed" {
		t.Fatal("public view aliases private authorization")
	}
}
func TestVPNWireGuardKeysAreExactCanonicalKeys(t *testing.T) {
	u := User{Username: "alice"}
	key := base64.StdEncoding.EncodeToString(append([]byte{7}, make([]byte, 31)...))
	for _, value := range []string{key, "", strings.TrimRight(key, "="), base64.StdEncoding.EncodeToString(make([]byte, 32)), key + "\n"} {
		_, err := ValidateVPNCredential(u, "wireguard", UserCredential{Enabled: true, Kind: "wireguard-key", Secret: value})
		if (err == nil) != (value == key) {
			t.Fatal("wrong key validation result")
		}
	}
}
