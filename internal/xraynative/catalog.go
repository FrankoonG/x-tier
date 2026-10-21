// Package xraynative adapts one user-owned inbound to the pinned Xray builder.
// It does not own routing, a core instance, or X-Tier configuration persistence.
package xraynative

import (
	"encoding/json"
	"reflect"

	"github.com/xtls/xray-core/infra/conf"
)

type Protocol struct {
	Name                  string          `json:"name"`
	Label                 string          `json:"label"`
	Aliases               []string        `json:"aliases,omitempty"`
	ListenRequired        bool            `json:"listen_required"`
	DefaultSettings       json.RawMessage `json:"default_settings"`
	DefaultStreamSettings json.RawMessage `json:"default_stream_settings,omitempty"`
	Note                  string          `json:"note,omitempty"`
}

// All twelve identifiers in pinned infra/conf/xray.go's inbound registry.
// Templates deliberately contain empty credentials, never reusable secrets.
var catalog = []Protocol{
	{Name: "socks", Label: "SOCKS", ListenRequired: true, DefaultSettings: json.RawMessage(`{"auth":"password","accounts":[{"user":"","pass":""}],"udp":true}`)},
	{Name: "mixed", Label: "Mixed SOCKS / HTTP", ListenRequired: true, DefaultSettings: json.RawMessage(`{"auth":"password","accounts":[{"user":"","pass":""}],"udp":true}`)},
	{Name: "http", Label: "HTTP proxy", ListenRequired: true, DefaultSettings: json.RawMessage(`{"accounts":[{"user":"","pass":""}]}`)},
	{Name: "vless", Label: "VLESS", ListenRequired: true, DefaultSettings: json.RawMessage(`{"clients":[{"id":"","email":""}],"decryption":"none"}`)},
	{Name: "vmess", Label: "VMess", ListenRequired: true, DefaultSettings: json.RawMessage(`{"clients":[{"id":"","email":""}]}`)},
	{Name: "trojan", Label: "Trojan", ListenRequired: true, DefaultSettings: json.RawMessage(`{"clients":[{"password":"","email":""}]}`)},
	{Name: "shadowsocks", Label: "Shadowsocks", ListenRequired: true, DefaultSettings: json.RawMessage(`{"method":"chacha20-ietf-poly1305","password":"","network":"tcp,udp"}`)},
	{Name: "tunnel", Label: "Tunnel", Aliases: []string{"dokodemo-door"}, ListenRequired: true, DefaultSettings: json.RawMessage(`{"address":"127.0.0.1","port":80,"network":"tcp,udp"}`)},
	{Name: "dokodemo-door", Label: "Dokodemo-door", Aliases: []string{"tunnel"}, ListenRequired: true, DefaultSettings: json.RawMessage(`{"address":"127.0.0.1","port":80,"network":"tcp,udp"}`)},
	{Name: "wireguard", Label: "WireGuard", ListenRequired: true, DefaultSettings: json.RawMessage(`{"secretKey":"","address":["10.99.0.1/32"],"peers":[{"publicKey":"","allowedIPs":["10.99.0.2/32"]}],"noKernelTun":true}`), Note: "Encrypted UDP listener; configure keys and tunnel addresses. MTU: 576–8160 (default 1420)."},
	{Name: "hysteria", Label: "Hysteria 2", ListenRequired: true, DefaultSettings: json.RawMessage(`{"version":2,"users":[{"auth":"","email":""}]}`), DefaultStreamSettings: json.RawMessage(`{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}`), Note: "Requires a managed TLS certificate and UDP reachability."},
	{Name: "tun", Label: "TUN", ListenRequired: false, DefaultSettings: json.RawMessage(`{"name":"xtier-tun0","mtu":1500,"gateway":[],"dns":[]}`), Note: "Creates a host network interface; requires OS support and privileges. Routing is explicit."},
}

func Protocols() []Protocol {
	result := make([]Protocol, len(catalog))
	for i, protocol := range catalog {
		result[i] = protocol
		result[i].Aliases = append([]string(nil), protocol.Aliases...)
		result[i].DefaultSettings = append(json.RawMessage(nil), protocol.DefaultSettings...)
		result[i].DefaultStreamSettings = append(json.RawMessage(nil), protocol.DefaultStreamSettings...)
	}
	return result
}

func protocolType(protocol string) reflect.Type {
	switch protocol {
	case "tunnel", "dokodemo-door":
		return reflect.TypeFor[conf.DokodemoConfig]()
	case "http":
		return reflect.TypeFor[conf.HTTPServerConfig]()
	case "shadowsocks":
		return reflect.TypeFor[conf.ShadowsocksServerConfig]()
	case "socks", "mixed":
		return reflect.TypeFor[conf.SocksServerConfig]()
	case "vless":
		return reflect.TypeFor[conf.VLessInboundConfig]()
	case "vmess":
		return reflect.TypeFor[conf.VMessInboundConfig]()
	case "trojan":
		return reflect.TypeFor[conf.TrojanServerConfig]()
	case "wireguard":
		return reflect.TypeFor[conf.WireGuardConfig]()
	case "hysteria":
		return reflect.TypeFor[conf.HysteriaServerConfig]()
	case "tun":
		return reflect.TypeFor[conf.TunConfig]()
	default:
		return nil
	}
}

func Supported(protocol string) bool { return protocolType(protocol) != nil }
