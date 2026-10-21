package xrayconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/http"
	"github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/proxy/shadowsocks"
	ss2022 "github.com/xtls/xray-core/proxy/shadowsocks_2022"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/trojan"
	vlessin "github.com/xtls/xray-core/proxy/vless/inbound"
	vmessin "github.com/xtls/xray-core/proxy/vmess/inbound"
	"google.golang.org/protobuf/proto"
)

func managedCompilationFixture(family string) (configstore.Config, configstore.InboundConfig) {
	cfg := configstore.DefaultConfig()
	in := configstore.InboundConfig{ID: "managed", Protocol: family, Purpose: "user", Listen: "127.0.0.1:18200", Enabled: true, ManagedUsers: true, Native: &configstore.NativeInbound{Settings: json.RawMessage(`{}`)}}
	c := configstore.UserCredential{Enabled: true, Kind: "password", Secret: "synthetic-user-password"}
	switch family {
	case "socks", "mixed":
		in.Native.Settings = json.RawMessage(`{"auth":"password","udp":false}`)
	case "vless", "vmess":
		c.Kind = "uuid"
		c.Secret = "66ad4540-b58c-4ad2-9926-ea63445a9b57"
		if family == "vless" {
			in.Native.Settings = json.RawMessage(`{"decryption":"none"}`)
		}
	case "shadowsocks":
		c.Method = "chacha20-ietf-poly1305"
		in.Native.Settings = json.RawMessage(`{"method":"chacha20-ietf-poly1305","network":"tcp,udp"}`)
	case "shadowsocks-2022":
		in.Protocol = "shadowsocks"
		c.Kind = "shadowsocks-key"
		c.Method = "2022-blake3-aes-128-gcm"
		c.Secret = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16))
		raw, _ := json.Marshal(map[string]any{"method": c.Method, "password": base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16)), "network": "tcp,udp"})
		in.Native.Settings = raw
	case "hysteria":
		in.Native.Settings = json.RawMessage(`{"version":2}`)
		in.Native.StreamSettings = json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}`)
		in.CertificateID = "managed-cert"
	}
	cfg.NodeInbound = []configstore.InboundConfig{in}
	cfg.Users = map[string]configstore.User{"alice": {Version: configstore.UserVersion, ID: "alice", Username: "Alice", Enabled: true, InboundIDs: []string{"managed"}, Credentials: map[string]configstore.UserCredential{family: c}}}
	return cfg, in
}

type userBuilder interface{ Build() (proto.Message, error) }

func accountBuilder(family string) userBuilder {
	switch family {
	case "socks", "mixed":
		return &conf.SocksServerConfig{}
	case "http":
		return &conf.HTTPServerConfig{}
	case "vless":
		return &conf.VLessInboundConfig{}
	case "vmess":
		return &conf.VMessInboundConfig{}
	case "trojan":
		return &conf.TrojanServerConfig{}
	case "shadowsocks", "shadowsocks-2022":
		return &conf.ShadowsocksServerConfig{}
	case "hysteria":
		return &conf.HysteriaServerConfig{}
	}
	return nil
}
func TestManagedAccountsCompileToPinnedProtocolPrincipals(t *testing.T) {
	for _, family := range []string{"socks", "http", "mixed", "vless", "vmess", "trojan", "shadowsocks", "shadowsocks-2022", "hysteria"} {
		t.Run(family, func(t *testing.T) {
			cfg, in := managedCompilationFixture(family)
			before := bytes.Clone(in.Native.Settings)
			derived, actors, err := BuildManagedInbound(cfg, in, time.Unix(1800000000, 0))
			if err != nil || !derived.Enabled || len(actors) != 1 {
				t.Fatal("managed account compilation failed", err)
			}
			if !bytes.Equal(in.Native.Settings, before) {
				t.Fatal("compiler changed stored template")
			}
			builder := accountBuilder(family)
			if err := json.Unmarshal(derived.Native.Settings, builder); err != nil {
				t.Fatal(err)
			}
			built, err := builder.Build()
			if err != nil {
				t.Fatal(err)
			}
			var users []*protocol.User
			switch server := built.(type) {
			case *socks.ServerConfig:
				if server.AuthType != socks.AuthType_PASSWORD || len(server.Accounts) != 1 || server.Accounts["Alice"] != "synthetic-user-password" || server.UdpEnabled || actors["Alice"] != "alice" {
					t.Fatal("SOCKS account principal/auth semantics changed")
				}
				return
			case *http.ServerConfig:
				if len(server.Accounts) != 1 || server.Accounts["Alice"] != "synthetic-user-password" || actors["Alice"] != "alice" {
					t.Fatal("HTTP account principal/auth semantics changed")
				}
				return
			case *vlessin.Config:
				users = server.Users
			case *vmessin.Config:
				users = server.User
			case *trojan.ServerConfig:
				users = server.Users
			case *shadowsocks.ServerConfig:
				users = server.Users
			case *ss2022.MultiUserServerConfig:
				users = server.Users
			case *hysteria.ServerConfig:
				users = server.Users
			default:
				t.Fatal("unexpected pinned server account representation")
			}
			if len(users) != 1 || users[0].Email == "" || actors[users[0].Email] != "alice" {
				t.Fatal("compiled Xray email cannot map to stable product user")
			}
			if _, err := users[0].ToMemoryUser(); err != nil {
				t.Fatal("compiled account rejected by pinned protocol", err)
			}
		})
	}
}

func TestManagedAccountFilteringCannotCreateAnonymousOrServerKeyFallback(t *testing.T) {
	for _, family := range []string{"socks", "http", "mixed", "vless", "vmess", "trojan", "shadowsocks", "shadowsocks-2022", "hysteria"} {
		t.Run(family, func(t *testing.T) {
			for _, mode := range []string{"disabled", "protocol-disabled", "expired", "unbound"} {
				cfg, in := managedCompilationFixture(family)
				u := cfg.Users["alice"]
				switch mode {
				case "disabled":
					u.Enabled = false
				case "protocol-disabled":
					c := u.Credentials[family]
					c.Enabled = false
					u.Credentials[family] = c
				case "expired":
					u.ExpiresAt = 1800000000
				case "unbound":
					u.InboundIDs = nil
				}
				cfg.Users["alice"] = u
				derived, actors, err := BuildManagedInbound(cfg, in, time.Unix(1800000000, 0))
				if err != nil || derived.Enabled || len(actors) != 0 {
					t.Fatal("no eligible users left a listener that could fall back to anonymous/server-key auth", mode, err)
				}
				if !in.Enabled {
					t.Fatal("derived inactivity was persisted to caller config")
				}
			}
		})
	}
}

func TestManagedAccountIdentityOrderingAndRawInboundPreservation(t *testing.T) {
	cfg, in := managedCompilationFixture("trojan")
	alice := cfg.Users["alice"]
	bob := alice
	bob.ID = "bob"
	bob.Username = "Bob"
	bob.Credentials = map[string]configstore.UserCredential{"trojan": {Enabled: true, Kind: "password", Secret: "other-synthetic-secret"}}
	cfg.Users["bob"] = bob
	first, actors, err := BuildManagedInbound(cfg, in, time.Unix(1800000000, 0))
	if err != nil || len(actors) != 2 {
		t.Fatal(err)
	}
	second, _, err := BuildManagedInbound(cfg, in, time.Unix(1800000000, 0))
	if err != nil || !bytes.Equal(first.Native.Settings, second.Native.Settings) {
		t.Fatal("generated accounts were reordered")
	}
	in.ManagedUsers = false
	in.Native.Settings = json.RawMessage(`{"clients":[{"password":"raw-secret","email":"raw"}]}`)
	rawBefore := bytes.Clone(in.Native.Settings)
	untouched, empty, err := BuildManagedInbound(cfg, in, time.Unix(1800000000, 0))
	if err != nil || len(empty) != 0 || !bytes.Equal(untouched.Native.Settings, rawBefore) {
		t.Fatal("unmanaged accounts reinterpreted", err)
	}
	untouched.Native.Settings[0] = '!'
	if !bytes.Equal(in.Native.Settings, rawBefore) {
		t.Fatal("raw passthrough leaked mutable alias")
	}
}
