package userlinks

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/infra/conf"
)

func jsonPort(port uint16) string { return strconv.Itoa(int(port)) }

// Export returns private bytes only. The caller owns clearing them and writing
// them exclusively to an explicitly selected protected output file.
func Export(cfg configstore.Config, userID, inboundID string, endpoint Endpoint, format Format) ([]byte, error) {
	if format != URL && format != ClientJSON {
		return nil, ErrInvalid
	}
	user, ok := cfg.Users[userID]
	inbound, protocol, err := inboundFor(cfg, inboundID)
	if err != nil {
		return nil, err
	}
	if !ok || !inbound.Enabled || !slices.Contains(user.InboundIDs, inboundID) || !configstore.UserEligible(user, protocol, time.Now()) {
		return nil, ErrUnavailable
	}
	if configstore.ValidateUsers(cfg) != nil {
		return nil, ErrUnavailable
	}
	draft, err := prepare(user, inbound, protocol, endpoint)
	if err != nil {
		return nil, err
	}
	if format == ClientJSON {
		return clientJSON(draft)
	}
	return shareURL(draft)
}

func prepare(user configstore.User, inbound configstore.InboundConfig, protocol string, endpoint Endpoint) (Draft, error) {
	endpoint, err := validEndpoint(endpoint)
	if err != nil {
		return Draft{}, err
	}
	clientProtocol := protocol
	if protocol == "mixed" {
		if endpoint.MixedClient == "" {
			return Draft{}, ErrInvalid
		}
		clientProtocol = endpoint.MixedClient
	} else if endpoint.MixedClient != "" {
		return Draft{}, ErrInvalid
	}
	if protocol == "shadowsocks-2022" {
		clientProtocol = "shadowsocks"
	}
	if endpoint.Name == "" {
		endpoint.Name = user.Username
	}
	credential, ok := user.Credentials[protocol]
	if !ok || !credential.Enabled || credential.Secret == "" {
		return Draft{}, ErrUnavailable
	}
	account, _, err := configstore.ManagedUserAccount(user, protocol)
	clear(account)
	if err != nil {
		return Draft{}, ErrUnavailable
	}
	settings, err := object(inbound.Native.Settings)
	if err != nil {
		return Draft{}, err
	}
	draft := Draft{Protocol: protocol, ClientProtocol: clientProtocol, Credential: credential, Username: user.Username, Endpoint: endpoint}
	if protocol == "vless" {
		decryption, err := stringValue(settings["decryption"])
		if err != nil || decryption != "none" || meaningful(settings["testseed"]) {
			return Draft{}, ErrUnsupported
		}
		draft.Flow, err = stringValue(settings["flow"])
		if err != nil || (draft.Flow != "" && draft.Flow != "xtls-rprx-vision") {
			return Draft{}, ErrUnsupported
		}
	}
	if protocol == "shadowsocks-2022" {
		draft.ServerKey, err = stringValue(settings["password"])
		if err != nil || draft.ServerKey == "" {
			return Draft{}, ErrUnavailable
		}
	}
	draft.StreamSettings, err = clientStream(inbound, &draft.Endpoint, protocol, credential.Secret)
	if err != nil {
		return Draft{}, err
	}
	return draft, nil
}

func clientStream(inbound configstore.InboundConfig, endpoint *Endpoint, protocol, secret string) (json.RawMessage, error) {
	server, err := object(inbound.Native.StreamSettings)
	if err != nil {
		return nil, err
	}
	if err := knownFields(server, "network", "security", "tlsSettings", "realitySettings", "tcpSettings", "rawSettings", "wsSettings", "httpupgradeSettings", "grpcSettings", "xhttpSettings", "splithttpSettings", "hysteriaSettings", "sockopt", "finalmask"); err != nil {
		return nil, err
	}
	if meaningful(server["sockopt"]) {
		return nil, ErrUnsupported
	}
	network, err := stringValue(server["network"])
	if err != nil {
		return nil, err
	}
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if network == "splithttp" {
		network = "xhttp"
	}
	blockNames := map[string]string{"tcp": "tcpSettings", "ws": "wsSettings", "httpupgrade": "httpupgradeSettings", "grpc": "grpcSettings", "xhttp": "xhttpSettings", "hysteria": "hysteriaSettings"}
	blockName, ok := blockNames[network]
	if !ok {
		return nil, ErrUnsupported
	}
	if network == "hysteria" && protocol != "hysteria" || protocol == "hysteria" && network != "hysteria" {
		return nil, ErrUnsupported
	}
	for netName, key := range blockNames {
		if netName != network && meaningful(server[key]) {
			return nil, ErrUnsupported
		}
	}
	blockRaw := server[blockName]
	if network == "tcp" && len(server["rawSettings"]) != 0 {
		if len(blockRaw) != 0 {
			return nil, ErrUnsupported
		}
		blockRaw = server["rawSettings"]
	} else if meaningful(server["rawSettings"]) {
		return nil, ErrUnsupported
	}
	if network == "xhttp" && len(server["splithttpSettings"]) != 0 {
		if len(blockRaw) != 0 {
			return nil, ErrUnsupported
		}
		blockRaw = server["splithttpSettings"]
	} else if meaningful(server["splithttpSettings"]) {
		return nil, ErrUnsupported
	}
	block, err := object(blockRaw)
	if err != nil {
		return nil, err
	}
	if meaningful(block["acceptProxyProtocol"]) {
		return nil, ErrUnsupported
	}
	delete(block, "acceptProxyProtocol")
	switch network {
	case "tcp":
		if err := knownFields(block, "header"); err != nil {
			return nil, err
		}
		if meaningful(block["header"]) {
			header, e := object(block["header"])
			kind, se := stringValue(header["type"])
			if e != nil || se != nil || len(header) != 1 || kind != "none" {
				return nil, ErrUnsupported
			}
			delete(block, "header")
		}
	case "ws", "httpupgrade":
		fields := []string{"host", "path", "headers"}
		if network == "ws" {
			fields = append(fields, "heartbeatPeriod")
		}
		if err := knownFields(block, fields...); err != nil {
			return nil, err
		}
	case "grpc":
		if err := knownFields(block, "authority", "serviceName", "multiMode", "idle_timeout", "health_check_timeout", "permit_without_stream", "initial_windows_size", "user_agent"); err != nil {
			return nil, err
		}
	case "xhttp":
		if err := knownFields(block, "host", "path", "mode", "headers", "xPaddingBytes", "xPaddingObfsMode", "xPaddingKey", "xPaddingHeader", "xPaddingPlacement", "xPaddingMethod", "uplinkHTTPMethod", "sessionPlacement", "sessionKey", "seqPlacement", "seqKey", "uplinkDataPlacement", "uplinkDataKey", "uplinkChunkSize", "noGRPCHeader", "noSSEHeader", "scMaxEachPostBytes", "scMinPostsIntervalMs", "scMaxBufferedPosts", "scStreamUpServerSecs", "serverMaxHeaderBytes", "xmux"); err != nil {
			return nil, err
		}
	case "hysteria":
		if err := knownFields(block, "version", "auth", "udpIdleTimeout", "masquerade"); err != nil {
			return nil, err
		}
		if string(block["version"]) != "2" || meaningful(block["auth"]) {
			return nil, ErrUnsupported
		}
		delete(block, "masquerade") // Server fallback content is not a client option.
		block["auth"] = encode(secret)
	}
	client := map[string]json.RawMessage{"network": encode(network)}
	if len(block) != 0 {
		client[blockName] = encode(block)
	}
	security, err := stringValue(server["security"])
	if err != nil {
		return nil, err
	}
	if inbound.CertificateID != "" {
		if security != "" && security != "none" && security != "tls" {
			return nil, ErrUnsupported
		}
		security = "tls"
	}
	if security == "" {
		security = "none"
	}
	client["security"] = encode(security)
	switch security {
	case "none":
		if meaningful(server["tlsSettings"]) || meaningful(server["realitySettings"]) || endpoint.ServerName != "" || endpoint.Fingerprint != "" || len(endpoint.RootCertificatePEM) != 0 || protocol == "hysteria" {
			return nil, ErrUnsupported
		}
	case "tls":
		if meaningful(server["realitySettings"]) {
			return nil, ErrUnsupported
		}
		client["tlsSettings"], err = tlsClientSettings(server["tlsSettings"], endpoint, protocol)
	case "reality":
		if meaningful(server["tlsSettings"]) || len(endpoint.RootCertificatePEM) != 0 {
			return nil, ErrUnsupported
		}
		client["realitySettings"], err = realityClientSettings(server["realitySettings"], endpoint)
	default:
		return nil, ErrUnsupported
	}
	if err != nil {
		return nil, err
	}
	if security != "reality" && (endpoint.RealityPublicKey != "" || endpoint.RealityShortID != "") {
		return nil, ErrUnsupported
	}
	if meaningful(server["finalmask"]) {
		mask, err := salamanderMask(server["finalmask"])
		if err != nil || protocol != "hysteria" {
			return nil, ErrUnsupported
		}
		client["finalmask"] = mask
	}
	return encode(client), nil
}

func tlsClientSettings(raw json.RawMessage, endpoint *Endpoint, protocol string) (json.RawMessage, error) {
	settings, err := object(raw)
	if err != nil {
		return nil, err
	}
	if err := knownFields(settings, "serverName", "alpn", "minVersion", "maxVersion", "cipherSuites", "curvePreferences", "enableSessionResumption", "fingerprint", "rejectUnknownSni", "allowInsecure"); err != nil {
		return nil, err
	}
	if meaningful(settings["allowInsecure"]) {
		return nil, ErrUnsupported
	}
	delete(settings, "rejectUnknownSni")
	delete(settings, "allowInsecure")
	if endpoint.ServerName == "" {
		endpoint.ServerName, err = stringValue(settings["serverName"])
		if err != nil {
			return nil, err
		}
	}
	if endpoint.ServerName == "" {
		endpoint.ServerName = endpoint.Host
	}
	settings["serverName"] = encode(endpoint.ServerName)
	if endpoint.Fingerprint == "" {
		endpoint.Fingerprint, err = stringValue(settings["fingerprint"])
		if err != nil {
			return nil, err
		}
	}
	if endpoint.Fingerprint != "" {
		settings["fingerprint"] = encode(endpoint.Fingerprint)
	}
	if protocol == "hysteria" && !meaningful(settings["alpn"]) {
		settings["alpn"] = encode([]string{"h3"})
	}
	if len(endpoint.RootCertificatePEM) != 0 {
		block, rest := pem.Decode(endpoint.RootCertificatePEM)
		if block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, ErrInvalid
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, ErrInvalid
		}
		settings["certificates"] = encode([]any{map[string]any{"certificate": strings.Split(strings.TrimSpace(string(endpoint.RootCertificatePEM)), "\n"), "usage": "verify"}})
	}
	return encode(settings), nil
}

func realityClientSettings(raw json.RawMessage, endpoint *Endpoint) (json.RawMessage, error) {
	settings, err := object(raw)
	if err != nil {
		return nil, err
	}
	if err := knownFields(settings, "show", "target", "dest", "type", "xver", "serverNames", "privateKey", "shortIds", "minClientVer", "maxClientVer", "maxTimeDiff", "mldsa65Seed", "limitFallbackUpload", "limitFallbackDownload"); err != nil {
		return nil, err
	}
	if meaningful(settings["mldsa65Seed"]) || meaningful(settings["minClientVer"]) || meaningful(settings["maxClientVer"]) || meaningful(settings["maxTimeDiff"]) {
		return nil, ErrUnsupported
	}
	var names, ids []string
	if json.Unmarshal(settings["serverNames"], &names) != nil || json.Unmarshal(settings["shortIds"], &ids) != nil || len(names) == 0 || len(ids) == 0 {
		return nil, ErrInvalid
	}
	if endpoint.ServerName == "" && len(names) == 1 {
		endpoint.ServerName = names[0]
	}
	if !slices.Contains(names, endpoint.ServerName) {
		return nil, ErrInvalid
	}
	if endpoint.RealityShortID == "" && len(ids) == 1 {
		endpoint.RealityShortID = ids[0]
	}
	if !slices.Contains(ids, endpoint.RealityShortID) || len(endpoint.RealityShortID) > 16 {
		return nil, ErrInvalid
	}
	if _, err := hex.DecodeString(endpoint.RealityShortID); err != nil {
		return nil, ErrInvalid
	}
	private, err := stringValue(settings["privateKey"])
	if err != nil {
		return nil, err
	}
	key, err := base64.RawURLEncoding.DecodeString(private)
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(key)
	secret, err := ecdh.X25519().NewPrivateKey(key)
	if err != nil {
		return nil, ErrInvalid
	}
	public := base64.RawURLEncoding.EncodeToString(secret.PublicKey().Bytes())
	if endpoint.RealityPublicKey != "" && endpoint.RealityPublicKey != public {
		return nil, ErrMismatch
	}
	endpoint.RealityPublicKey = public
	if endpoint.Fingerprint == "" {
		endpoint.Fingerprint = "chrome"
	}
	return encode(map[string]any{"serverName": endpoint.ServerName, "fingerprint": endpoint.Fingerprint, "publicKey": public, "shortId": endpoint.RealityShortID}), nil
}

func salamanderMask(raw json.RawMessage) (json.RawMessage, error) {
	mask, err := object(raw)
	if err != nil || len(mask) != 1 {
		return nil, ErrUnsupported
	}
	var entries []json.RawMessage
	if json.Unmarshal(mask["udp"], &entries) != nil || len(entries) != 1 {
		return nil, ErrUnsupported
	}
	entry, err := object(entries[0])
	kind, se := stringValue(entry["type"])
	if err != nil || se != nil || kind != "salamander" || len(entry) != 2 {
		return nil, ErrUnsupported
	}
	settings, err := object(entry["settings"])
	password, se := stringValue(settings["password"])
	if err != nil || se != nil || len(settings) != 1 || !text(password, 4096, false) {
		return nil, ErrUnsupported
	}
	return encode(mask), nil
}

func clientJSON(draft Draft) ([]byte, error) {
	settings := map[string]any{"address": draft.Endpoint.Host, "port": draft.Endpoint.Port}
	switch draft.ClientProtocol {
	case "socks", "http":
		settings["user"], settings["pass"] = draft.Username, draft.Credential.Secret
	case "vless":
		settings["id"], settings["encryption"], settings["flow"] = draft.Credential.Secret, "none", draft.Flow
	case "vmess":
		settings["id"], settings["security"] = draft.Credential.Secret, "auto"
	case "trojan":
		settings["password"] = draft.Credential.Secret
	case "shadowsocks":
		settings["method"], settings["password"] = draft.Credential.Method, draft.Credential.Secret
		if draft.ServerKey != "" {
			settings["password"] = draft.ServerKey + ":" + draft.Credential.Secret
		}
	case "hysteria":
		settings["version"] = 2
	default:
		return nil, ErrUnsupported
	}
	raw := encode(settings)
	var stream conf.StreamConfig
	if json.Unmarshal(draft.StreamSettings, &stream) != nil {
		return nil, ErrInvalid
	}
	outbound := conf.OutboundDetourConfig{Protocol: draft.ClientProtocol, Tag: "managed-user", Settings: &raw, StreamSetting: &stream}
	// Validate through the pinned client builder; discard its detailed errors,
	// which can contain credentials. This never creates a core or opens sockets.
	if _, err := outbound.Build(); err != nil {
		return nil, ErrUnsupported
	}
	document := map[string]any{"outbounds": []any{map[string]any{"tag": "managed-user", "protocol": draft.ClientProtocol, "settings": settings, "streamSettings": draft.StreamSettings}}}
	result, err := json.MarshalIndent(document, "", "  ")
	if err != nil || len(result) > MaxBytes {
		return nil, ErrInvalid
	}
	return append(result, '\n'), nil
}
