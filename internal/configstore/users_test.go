package configstore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func managedUsersFixture() Config {
	cfg := DefaultConfig()
	cfg.Revision = 40
	cfg.NodeInbound = []InboundConfig{{ID: "managed-socks", Protocol: "socks", Purpose: "user", Listen: "127.0.0.1:18100", Enabled: true, ManagedUsers: true, Native: &NativeInbound{Settings: json.RawMessage(`{"auth":"password","udp":false}`)}}}
	cfg.Users = map[string]User{"alice": {Version: UserVersion, ID: "alice", Username: "Alice", Enabled: true, Comment: "Private account metadata", InboundIDs: []string{"managed-socks"}, Credentials: map[string]UserCredential{"socks": {Enabled: true, Kind: "password", Secret: "synthetic-alice-password"}}}}
	return cfg
}
func userConfigBytes(t *testing.T, cfg Config) []byte {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestManagedUserValidationRejectsAmbiguousResources(t *testing.T) {
	for _, variant := range []string{"version", "id-mismatch", "id-invalid", "username-empty", "username-case-conflict", "username-colon", "comment-control", "unknown-protocol", "wrong-kind", "empty-active-secret", "method-on-password", "missing-inbound", "duplicate-inbound", "unmanaged-inbound", "node-inbound", "credential-missing", "route-missing", "expiry-overflow", "traffic-overflow", "upload-overflow", "download-overflow", "sessions-overflow", "reset-overflow"} {
		t.Run(variant, func(t *testing.T) {
			cfg := managedUsersFixture()
			u := cfg.Users["alice"]
			c := u.Credentials["socks"]
			switch variant {
			case "version":
				u.Version = 2
			case "id-mismatch":
				u.ID = "other"
			case "id-invalid":
				u.ID = "space id"
			case "username-empty":
				u.Username = ""
			case "username-case-conflict":
				other := cloneUser(u)
				other.ID = "other"
				other.Username = "ALICE"
				other.Credentials = map[string]UserCredential{}
				other.InboundIDs = nil
				cfg.Users["other"] = other
			case "username-colon":
				u.Username = "alice:realm"
			case "comment-control":
				u.Comment = "line\nbreak"
			case "unknown-protocol":
				u.Credentials["opaque"] = c
			case "wrong-kind":
				c.Kind = "uuid"
			case "empty-active-secret":
				c.Secret = ""
			case "method-on-password":
				c.Method = "aes-128-gcm"
			case "missing-inbound":
				u.InboundIDs = []string{"missing"}
			case "duplicate-inbound":
				u.InboundIDs = append(u.InboundIDs, "managed-socks")
			case "unmanaged-inbound":
				cfg.NodeInbound[0].ManagedUsers = false
			case "node-inbound":
				cfg.NodeInbound[0].Purpose = "node"
			case "credential-missing":
				u.Credentials = nil
			case "route-missing":
				u.RouteIntentID = "unknown"
			case "expiry-overflow":
				u.ExpiresAt = 253402300799
			case "traffic-overflow":
				u.TrafficLimitBytes = MaxUserNumeric + 1
			case "upload-overflow":
				u.UploadBytesPerSecond = MaxUserNumeric + 1
			case "download-overflow":
				u.DownloadBytesPerSecond = MaxUserNumeric + 1
			case "sessions-overflow":
				u.MaxSessions = 65536
			case "reset-overflow":
				u.TrafficResetGeneration = MaxUserNumeric + 1
			}
			if u.Credentials != nil {
				u.Credentials["socks"] = c
			}
			cfg.Users["alice"] = u
			if err := ValidateUsers(cfg); err == nil {
				t.Fatal("invalid managed user accepted", variant)
			} else if strings.Contains(err.Error(), "synthetic-alice-password") {
				t.Fatal("credential value leaked in validation error")
			}
		})
	}
}

func TestManagedUserCredentialConflictsUseActualXrayIdentity(t *testing.T) {
	for _, protocol := range []string{"vless", "vmess", "trojan", "hysteria", "shadowsocks", "shadowsocks-2022"} {
		t.Run(protocol, func(t *testing.T) {
			cfg := managedUsersFixture()
			cfg.NodeInbound = nil
			u := cfg.Users["alice"]
			u.InboundIDs = nil
			c := UserCredential{Enabled: true, Kind: userCredentialKind(protocol), Secret: "synthetic-bearer"}
			if protocol == "vless" || protocol == "vmess" {
				c.Secret = "66ad4540-b58c-4ad2-9926-ea63445a9b57"
			}
			if protocol == "shadowsocks" {
				c.Method = "chacha20-ietf-poly1305"
			}
			if protocol == "shadowsocks-2022" {
				c.Method = "2022-blake3-aes-128-gcm"
				c.Secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
			}
			u.Credentials = map[string]UserCredential{protocol: c}
			cfg.Users["alice"] = u
			other := cloneUser(u)
			other.ID = "bob"
			other.Username = "Bob"
			other.Enabled = false
			if protocol == "vless" {
				alias := other.Credentials[protocol]
				alias.Secret = "66ad4540-b58c-4ead-9926-ea63445a9b57"
				other.Credentials[protocol] = alias
			}
			cfg.Users["bob"] = other
			if ValidateUsers(cfg) == nil {
				t.Fatal("equivalent credential assigned to distinct users")
			}
		})
	}
	cfg := managedUsersFixture()
	u := cfg.Users["alice"]
	u.InboundIDs = nil
	u.Credentials = map[string]UserCredential{"vless": {Enabled: true, Kind: "uuid", Secret: "66ad4540-b58c-4ad2-9926-ea63445a9b57"}}
	cfg.Users["alice"] = u
	cfg.XrayProfiles["node"] = XrayProfile{ID: "node", Kind: "vless", VLESS: &VLESSProfile{UUID: "66ad4540-b58c-4ead-9926-ea63445a9b57", Transport: "tcp", Security: "none", AllowInsecurePlaintext: true}}
	if ValidateUsers(cfg) == nil {
		t.Fatal("product user reused equivalent node carrier credential")
	}
	for _, family := range []string{"socks", "vmess", "trojan", "hysteria"} {
		other := u
		other.Credentials = map[string]UserCredential{family: {Enabled: true, Kind: userCredentialKind(family), Secret: "66ad4540-b58c-4ad2-9926-ea63445a9b57"}}
		cfg.Users["alice"] = other
		if ValidateUsers(cfg) == nil {
			t.Fatal("protocol switch copied node carrier credential into product user", family)
		}
	}
}

func TestManagedUserSecretViewsAndPureMutations(t *testing.T) {
	cfg := managedUsersFixture()
	u := cfg.Users["alice"]
	before := userConfigBytes(t, cfg)
	for _, value := range []any{u, &u, u.Credentials["socks"]} {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			output := fmt.Sprintf(format, value)
			if strings.Contains(output, "synthetic-alice-password") || !strings.Contains(output, "REDACTED") {
				t.Fatal("private user formatting was not redacted")
			}
		}
	}
	view := PublicUserView(u)
	raw, err := json.Marshal(view)
	if err != nil || bytes.Contains(raw, []byte("synthetic-alice-password")) || bytes.Contains(raw, []byte(`"secret"`)) || !view.Credentials["socks"].Configured {
		t.Fatal("public user did not preserve secret boundary")
	}
	view.InboundIDs[0] = "different"
	view.Credentials["socks"] = PublicUserCredential{}
	changed := cloneUser(u)
	changed.Comment = "Updated"
	next, err := PutUser(cfg, changed)
	if err != nil {
		t.Fatal(err)
	}
	changed.InboundIDs[0] = "caller-changed"
	changed.Credentials["socks"] = UserCredential{}
	stored := next.Users["alice"]
	stored.InboundIDs[0] = "result-changed"
	stored.Credentials["socks"] = UserCredential{}
	next.Users["alice"] = stored
	if !bytes.Equal(before, userConfigBytes(t, cfg)) {
		t.Fatal("user mutation/public view exposed aliases")
	}
	disabled, err := SetUserEnabled(cfg, "alice", false)
	if err != nil || disabled.Users["alice"].Enabled || !cfg.Users["alice"].Enabled {
		t.Fatal("disable changed source or failed", err)
	}
	removed, err := RemoveUser(cfg, "alice")
	if err != nil || len(removed.Users) != 0 || len(cfg.Users) != 1 {
		t.Fatal("remove changed source", err)
	}
}

func TestUserTrafficResetUsesConfigurationGenerationAndCannotBeSmuggled(t *testing.T) {
	cfg := managedUsersFixture()
	u := cfg.Users["alice"]
	u.TrafficResetGeneration = 7
	cfg.Users["alice"] = u
	reset, err := ResetUserTraffic(cfg, "alice")
	if err != nil || reset.Users["alice"].TrafficResetGeneration != 41 || reset.Revision != 40 || cfg.Users["alice"].TrafficResetGeneration != 7 {
		t.Fatal("reset must bind next configuration revision", err)
	}
	u.TrafficResetGeneration = 8
	if _, err := PutUser(cfg, u); err == nil {
		t.Fatal("ordinary upsert reset traffic")
	}
	newUser := cloneUser(u)
	newUser.ID = "new"
	newUser.Username = "New"
	newUser.InboundIDs = nil
	newUser.Credentials = nil
	if _, err := PutUser(cfg, newUser); err == nil {
		t.Fatal("new user selected a reset generation")
	}
	newUser.TrafficResetGeneration = 0
	if _, err := PutUser(cfg, newUser); err != nil {
		t.Fatal("new resource could not start at zero ledger marker", err)
	}
	rolledBack := cfg
	rolledBack.Revision = 5
	lower, err := ResetUserTraffic(rolledBack, "alice")
	if err != nil || lower.Users["alice"].TrafficResetGeneration != 6 {
		t.Fatal("config helper invented higher counter instead of runtime high-water contract", err)
	}
}

func TestManagedMarkerRejectsIdentityGapsAndMixedAccountSources(t *testing.T) {
	for _, variant := range []string{"socks-udp-non-boolean", "raw-accounts", "raw-users", "raw-clients", "unknown-template", "transparent", "wireguard", "tun", "tunnel", "dokodemo-door", "ss2022-chacha"} {
		t.Run(variant, func(t *testing.T) {
			in := managedUsersFixture().NodeInbound[0]
			switch variant {
			case "socks-udp-non-boolean":
				// Managed SOCKS UDP is a supported mode (one authenticated
				// association per TCP ASSOCIATE); only a malformed switch is
				// rejected.
				in.Native.Settings = json.RawMessage(`{"udp":"true"}`)
			case "raw-accounts":
				in.Native.Settings = json.RawMessage(`{"accounts":[]}`)
			case "raw-users":
				in.Native.Settings = json.RawMessage(`{"users":[]}`)
			case "raw-clients":
				in.Native.Settings = json.RawMessage(`{"clients":[]}`)
			case "unknown-template":
				in.Native.Settings = json.RawMessage(`{"hidden_override":true}`)
			case "transparent":
				in.Protocol = "http"
				in.Native.Settings = json.RawMessage(`{"allowTransparent":true}`)
			case "ss2022-chacha":
				in.Protocol = "shadowsocks"
				in.Native.Settings = json.RawMessage(`{"method":"2022-blake3-chacha20-poly1305","password":"unused"}`)
			default:
				in.Protocol = variant
			}
			if ValidateManagedInbound(in) == nil {
				t.Fatal("managed marker accepted unsupported identity semantics")
			}
		})
	}
	in := managedUsersFixture().NodeInbound[0]
	in.Native.Settings = json.RawMessage(`{"auth":"password","udp":true}`)
	if err := ValidateManagedInbound(in); err != nil {
		t.Fatal("managed SOCKS UDP association was rejected", err)
	}
	in = managedUsersFixture().NodeInbound[0]
	in.ManagedUsers = false
	in.Native.Settings = json.RawMessage(`{"auth":"password","accounts":[{"user":"raw","pass":"raw-secret"}],"udp":true}`)
	if ValidateManagedInbound(in) != nil {
		t.Fatal("unmanaged native configuration was reinterpreted")
	}
}

func TestManagedUserEligibilityRequiresBothSwitchesAndCurrentExpiry(t *testing.T) {
	u := managedUsersFixture().Users["alice"]
	now := time.Unix(1800000000, 0)
	u.ExpiresAt = uint64(now.Unix() + 1)
	if !UserEligible(u, "socks", now) || UserEligible(u, "socks", now.Add(time.Second)) {
		t.Fatal("expiry did not bound admission")
	}
	c := u.Credentials["socks"]
	c.Enabled = false
	u.Credentials["socks"] = c
	if UserEligible(u, "socks", now) {
		t.Fatal("protocol disable ignored")
	}
	c.Enabled = true
	u.Credentials["socks"] = c
	u.Enabled = false
	if UserEligible(u, "socks", now) {
		t.Fatal("user disable ignored")
	}
	if UserEligible(u, "socks", time.Time{}) {
		t.Fatal("invalid clock accepted")
	}
}
