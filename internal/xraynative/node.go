package xraynative

import (
	"encoding/json"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// nodeProtocol reports whether protocol may carry node accounts (11 §8.1).
// Shadowsocks 2022 is not one (12 §11); configuration validation refuses it
// for node and both inbounds and this check refuses it again.
func nodeProtocol(protocol string) bool {
	switch protocol {
	case "vless", "vmess", "trojan", "hysteria":
		return true
	}
	return false
}

// nodeAccountField is the account list a node account joins: the one the
// user accounts already use, or the protocol's usual list.
func nodeAccountField(protocol string, settings map[string]json.RawMessage) string {
	for _, field := range []string{"clients", "users"} {
		if _, ok := settings[field]; ok {
			return field
		}
	}
	if protocol == "hysteria" {
		return "users"
	}
	return "clients"
}

// nodeSettings applies the node listener rules to an already strict-checked
// settings block and appends the node accounts beside any user accounts in
// the same list. The managed-user builder writes the whole account list, so
// node accounts are injected here, after it, rather than through it.
//
// A fallback hands a connection that failed authentication to another
// service, which a node listener must never do (12 §8); VLESS gets an
// explicit "decryption":"none" when the block has none, since a node-only
// listener has no user settings to carry it.
func nodeSettings(protocol string, raw json.RawMessage, accounts []json.RawMessage) (json.RawMessage, error) {
	if !nodeProtocol(protocol) {
		return nil, invalid("protocol", "this protocol cannot carry node accounts")
	}
	var settings map[string]json.RawMessage
	if json.Unmarshal(raw, &settings) != nil || settings == nil {
		return nil, invalid("settings", "settings must be an object")
	}
	for _, field := range []string{"fallbacks", "fallback"} {
		if _, ok := settings[field]; ok {
			return nil, invalid("settings", "node listeners cannot use fallbacks")
		}
	}
	if protocol == "vless" {
		if _, ok := settings["decryption"]; !ok {
			settings["decryption"] = json.RawMessage(`"none"`)
		}
	}
	if len(accounts) == 0 {
		out, err := json.Marshal(settings)
		if err != nil {
			return nil, invalid("settings", "settings could not be encoded")
		}
		return out, nil
	}
	field := nodeAccountField(protocol, settings)
	var list []json.RawMessage
	if existing, ok := settings[field]; ok && json.Unmarshal(existing, &list) != nil {
		return nil, invalid("settings", "account list must be an array")
	}
	for _, account := range accounts {
		var entry map[string]json.RawMessage
		if json.Unmarshal(account, &entry) != nil || entry == nil {
			return nil, invalid("settings", "node account entry is not an object")
		}
		list = append(list, account)
	}
	merged, err := json.Marshal(list)
	if err != nil {
		return nil, invalid("settings", "node accounts could not be encoded")
	}
	settings[field] = merged
	out, err := json.Marshal(settings)
	clear(merged)
	if err != nil {
		return nil, invalid("settings", "node accounts could not be encoded")
	}
	return out, nil
}

// nodeStream applies the node listener transport rules to the effective
// stream settings, after a managed certificate has selected TLS (11 §8.4,
// 12 §8):
//
//   - TLS 1.3 only (an unset minimum becomes 1.3), REALITY for VLESS only,
//     or Hysteria 2's QUIC-TLS. Plaintext only when the caller has found
//     Listen to be an isolated test endpoint.
//   - No TLS or REALITY key log, no REALITY debug output.
//   - No PROXY protocol: it lets whatever sits in front claim any source
//     address, and per-source limits key on it.
//   - No Hysteria masquerade: like a fallback, it answers connections that
//     failed authentication, and its proxy form forwards them.
func nodeStream(protocol string, stream *conf.StreamConfig, plaintextAllowed bool) error {
	switch strings.ToLower(stream.Security) {
	case "tls":
		if stream.TLSSettings == nil {
			stream.TLSSettings = &conf.TLSConfig{}
		}
		tls := stream.TLSSettings
		if tls.MinVersion == "" {
			tls.MinVersion = "1.3"
		}
		if tls.MinVersion != "1.3" || tls.MaxVersion != "" && tls.MaxVersion != "1.3" {
			return invalid("streamSettings", "node listeners require TLS 1.3")
		}
		if tls.MasterKeyLog != "" {
			return invalid("streamSettings", "node listeners cannot log TLS keys")
		}
	case "reality":
		if protocol != "vless" {
			return invalid("streamSettings", "REALITY node listeners must use VLESS")
		}
		if stream.REALITYSettings == nil || stream.REALITYSettings.MasterKeyLog != "" || stream.REALITYSettings.Show {
			return invalid("streamSettings", "node listeners cannot log REALITY keys or debug output")
		}
	case "", "none":
		if !plaintextAllowed {
			return invalid("streamSettings", "node listeners need TLS or REALITY outside isolated test endpoints")
		}
	default:
		return invalid("streamSettings", "unsupported node listener security")
	}
	if stream.SocketSettings != nil && stream.SocketSettings.AcceptProxyProtocol ||
		stream.TCPSettings != nil && stream.TCPSettings.AcceptProxyProtocol ||
		stream.RAWSettings != nil && stream.RAWSettings.AcceptProxyProtocol ||
		stream.WSSettings != nil && stream.WSSettings.AcceptProxyProtocol ||
		stream.HTTPUPGRADESettings != nil && stream.HTTPUPGRADESettings.AcceptProxyProtocol {
		return invalid("streamSettings", "node listeners cannot accept the PROXY protocol")
	}
	if h := stream.HysteriaSettings; h != nil && (h.Masquerade.Type != "" || h.Masquerade.Url != "" || h.Masquerade.Dir != "" || h.Masquerade.Content != "") {
		return invalid("streamSettings", "node listeners cannot masquerade")
	}
	return nil
}
