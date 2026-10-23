package configstore

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"strconv"
	"strings"
)

// Node listener security kinds (12 §8, §11): a node or both inbound is
// authenticated-encrypted by TLS 1.3 (a managed certificate, or Hysteria 2's
// QUIC-TLS) or by REALITY, or it is plaintext on an isolated test endpoint.
const (
	NodeSecurityTLS     = "tls"
	NodeSecurityREALITY = "reality"
	NodeSecurityNone    = "none"
)

// realityShortIDBytes is the length of a generated REALITY short ID, the
// longest Xray accepts (16 hex digits).
const realityShortIDBytes = 8

// NodeListenerSecurity reports how a node or both inbound protects its
// listener. A managed certificate selects TLS whatever the stream block
// says, as it does when the listener is built; Hysteria 2 is always
// QUIC-TLS. Anything other than tls or reality in the stream block is
// reported as written, lower-cased, so validation can refuse it.
func NodeListenerSecurity(in InboundConfig) string {
	if in.CertificateID != "" || EffectiveInboundProtocol(in) == "hysteria" {
		return NodeSecurityTLS
	}
	security := ""
	if in.Native != nil && len(in.Native.StreamSettings) > 0 {
		var stream map[string]json.RawMessage
		if json.Unmarshal(in.Native.StreamSettings, &stream) == nil {
			if key, ok := foldKey(stream, "security"); ok {
				_ = json.Unmarshal(stream[key], &security)
			}
		}
	}
	switch security = strings.ToLower(security); security {
	case "", "none":
		return NodeSecurityNone
	}
	return security
}

// foldKey finds name among the keys of an object the way encoding/json
// (and so Xray) matches a field: exactly, else case-insensitively.
func foldKey(object map[string]json.RawMessage, name string) (string, bool) {
	if _, ok := object[name]; ok {
		return name, true
	}
	for key := range object {
		if strings.EqualFold(key, name) {
			return key, true
		}
	}
	return "", false
}

// realityServer is the server half of a REALITY block, as Xray reads it.
type realityServer struct {
	Target       json.RawMessage `json:"target"`
	Dest         json.RawMessage `json:"dest"`
	ServerNames  []string        `json:"serverNames"`
	PrivateKey   string          `json:"privateKey"`
	ShortIDs     []string        `json:"shortIds"`
	Show         bool            `json:"show"`
	MasterKeyLog string          `json:"masterKeyLog"`
}

func readRealityServer(in InboundConfig) (realityServer, bool) {
	var block struct {
		Reality *realityServer `json:"realitySettings"`
	}
	if in.Native == nil || len(in.Native.StreamSettings) == 0 || json.Unmarshal(in.Native.StreamSettings, &block) != nil || block.Reality == nil {
		return realityServer{}, false
	}
	return *block.Reality, true
}

// realityTarget returns the camouflage target of a REALITY block (Xray
// accepts "target" or its older name "dest", as a string or a port).
func realityTarget(r realityServer) string {
	raw := r.Target
	if len(bytes.TrimSpace(raw)) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		raw = r.Dest
	}
	var text string
	if json.Unmarshal(raw, &text) == nil {
		return strings.TrimSpace(text)
	}
	var port uint16
	if json.Unmarshal(raw, &port) == nil && port != 0 {
		return strconv.Itoa(int(port))
	}
	return ""
}

// validRealityPrivateKey accepts an X25519 private key in Xray's encoding
// (unpadded base64url, canonical).
func validRealityPrivateKey(encoded string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	defer clear(raw)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return false
	}
	_, err = ecdh.X25519().NewPrivateKey(raw)
	return err == nil
}

func validRealityShortID(id string) bool {
	if len(id) > 2*realityShortIDBytes || len(id)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

// validateNodeREALITY checks that a REALITY node or both inbound carries its
// complete server material. The material is generated per inbound when the
// inbound is written (ProvisionNodeREALITY); a configuration without it was
// written some other way and is refused rather than built half-configured.
// Errors never echo the material.
func validateNodeREALITY(in InboundConfig) error {
	if EffectiveInboundProtocol(in) != "vless" {
		return configErrorf("config.inbound_reality_protocol_invalid: %s: REALITY node listeners use VLESS", EffectiveInboundID(in))
	}
	reality, ok := readRealityServer(in)
	if !ok {
		return configErrorf("config.inbound_reality_incomplete: %s: realitySettings are required", EffectiveInboundID(in))
	}
	if reality.Show || reality.MasterKeyLog != "" {
		return configErrorf("config.inbound_reality_invalid: %s: node listeners cannot log REALITY keys or debug output", EffectiveInboundID(in))
	}
	if realityTarget(reality) == "" {
		return configErrorf("config.inbound_reality_target_required: %s", EffectiveInboundID(in))
	}
	if len(reality.ServerNames) == 0 {
		return configErrorf("config.inbound_reality_server_names_required: %s", EffectiveInboundID(in))
	}
	for _, name := range reality.ServerNames {
		if !validTLSServerName(name) {
			return configErrorf("config.inbound_reality_invalid: %s: server name", EffectiveInboundID(in))
		}
	}
	if !validRealityPrivateKey(reality.PrivateKey) {
		return configErrorf("config.inbound_reality_incomplete: %s: private key", EffectiveInboundID(in))
	}
	if len(reality.ShortIDs) == 0 {
		return configErrorf("config.inbound_reality_incomplete: %s: short ID", EffectiveInboundID(in))
	}
	for _, id := range reality.ShortIDs {
		if !validRealityShortID(id) {
			return configErrorf("config.inbound_reality_invalid: %s: short ID", EffectiveInboundID(in))
		}
	}
	return nil
}

// ProvisionNodeREALITY completes the REALITY server material of a node or
// both inbound that is being created or updated (11 §8.2, 12 §11): the
// X25519 private key and a short ID are generated here, at random, from
// crypto/rand, never derived from a realm key, so no other member can
// impersonate this server and exported user links survive every realm
// rotation. previous is the inbound as it was before an update (nil on
// create): material the request leaves out is kept from it, because no read
// view ever returns the private key and an editor therefore never resends
// it. The camouflage target is the operator's choice and is never invented;
// the server names default to the target's host name.
//
// Inbounds that are not VLESS REALITY node or both inbounds are returned
// unchanged. The generated key appears only in the returned configuration,
// never in an error.
func ProvisionNodeREALITY(in InboundConfig, previous *InboundConfig) (InboundConfig, error) {
	if (in.Purpose != "node" && in.Purpose != "both") || EffectiveInboundProtocol(in) != "vless" || in.CertificateID != "" ||
		NodeListenerSecurity(in) != NodeSecurityREALITY {
		return in, nil
	}
	var stream map[string]json.RawMessage
	if json.Unmarshal(in.Native.StreamSettings, &stream) != nil || stream == nil {
		return in, configErrorf("config.inbound_native_invalid")
	}
	realityKey, ok := foldKey(stream, "realitySettings")
	if !ok {
		realityKey = "realitySettings"
	}
	reality := map[string]json.RawMessage{}
	if raw, exists := stream[realityKey]; exists && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if json.Unmarshal(raw, &reality) != nil || reality == nil {
			return in, configErrorf("config.inbound_native_invalid")
		}
	}
	var current realityServer
	if raw, err := json.Marshal(reality); err != nil || json.Unmarshal(raw, &current) != nil {
		return in, configErrorf("config.inbound_native_invalid")
	}
	var kept realityServer
	if previous != nil && (previous.Purpose == "node" || previous.Purpose == "both") && EffectiveInboundProtocol(*previous) == "vless" &&
		NodeListenerSecurity(*previous) == NodeSecurityREALITY {
		kept, _ = readRealityServer(*previous)
	}
	changed := false
	set := func(name string, value any) error {
		changed = true
		key, exists := foldKey(reality, name)
		if !exists {
			key = name
		}
		raw, err := json.Marshal(value)
		if err != nil {
			return configErrorf("config.inbound_native_invalid")
		}
		reality[key] = raw
		return nil
	}

	target := realityTarget(current)
	if target == "" {
		if target = realityTarget(kept); target == "" {
			return in, configErrorf("config.inbound_reality_target_required: %s: name the site this listener presents as", EffectiveInboundID(in))
		}
		if err := set("target", target); err != nil {
			return in, err
		}
		if key, hasDest := foldKey(reality, "dest"); hasDest {
			delete(reality, key)
		}
	}
	if len(current.ServerNames) == 0 {
		names := realityTargetNames(target)
		if len(names) == 0 && realityTarget(kept) == target {
			names = kept.ServerNames
		}
		if len(names) == 0 {
			return in, configErrorf("config.inbound_reality_server_names_required: %s: the target is not a host name", EffectiveInboundID(in))
		}
		if err := set("serverNames", names); err != nil {
			return in, err
		}
	}
	if current.PrivateKey == "" {
		private := kept.PrivateKey
		if !validRealityPrivateKey(private) {
			key, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				return in, configErrorf("config.inbound_server_material_unavailable")
			}
			raw := key.Bytes()
			private = base64.RawURLEncoding.EncodeToString(raw)
			clear(raw)
		}
		if err := set("privateKey", private); err != nil {
			return in, err
		}
	}
	if len(current.ShortIDs) == 0 {
		ids := kept.ShortIDs
		if len(ids) == 0 || current.PrivateKey != "" && current.PrivateKey != kept.PrivateKey {
			short := make([]byte, realityShortIDBytes)
			if _, err := rand.Read(short); err != nil {
				return in, configErrorf("config.inbound_server_material_unavailable")
			}
			ids = []string{hex.EncodeToString(short)}
		}
		if err := set("shortIds", ids); err != nil {
			return in, err
		}
	}
	if !changed {
		return in, nil
	}
	encoded, err := json.Marshal(reality)
	if err != nil {
		return in, configErrorf("config.inbound_native_invalid")
	}
	stream[realityKey] = encoded
	merged, err := json.Marshal(stream)
	clear(encoded)
	if err != nil {
		return in, configErrorf("config.inbound_native_invalid")
	}
	native := *in.Native
	native.StreamSettings = merged
	in.Native = &native
	return in, nil
}

// realityTargetNames is the default server name list of a REALITY target:
// its host, when that is a DNS name (an IP or a bare port names nothing).
func realityTargetNames(target string) []string {
	host, _, err := net.SplitHostPort(target)
	if err != nil || host == "" || net.ParseIP(host) != nil || !validTLSServerName(host) {
		return nil
	}
	return []string{strings.ToLower(host)}
}
