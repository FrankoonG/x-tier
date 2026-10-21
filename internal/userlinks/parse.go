package userlinks

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/uuid"
)

// Parse accepts one supported sharing URL. Unknown options and unsupported
// variants fail explicitly; nothing is applied or fetched from its endpoint.
func Parse(raw []byte, maximum int) (Draft, error) {
	if maximum < 1 || maximum > MaxBytes || len(raw) == 0 || len(raw) > maximum {
		return Draft{}, ErrInvalid
	}
	value := strings.TrimSpace(string(raw))
	if !text(value, maximum, false) {
		return Draft{}, ErrInvalid
	}
	if len(value) >= len("vmess://") && strings.EqualFold(value[:len("vmess://")], "vmess://") {
		return parseVMess(value[len("vmess://"):])
	}
	u, err := url.Parse(value)
	if err != nil || u.Opaque != "" || u.User == nil || u.Host == "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return Draft{}, ErrInvalid
	}
	u.Scheme = strings.ToLower(u.Scheme)
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return Draft{}, ErrInvalid
	}
	endpoint, err := validEndpoint(Endpoint{Host: u.Hostname(), Port: uint16(port), Name: u.Fragment})
	if err != nil {
		return Draft{}, err
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return Draft{}, ErrInvalid
	}
	for _, values := range query {
		if len(values) != 1 {
			return Draft{}, ErrInvalid
		}
	}
	draft := Draft{Endpoint: endpoint, StreamSettings: encode(map[string]any{"network": "tcp", "security": "none"})}
	password, hasPassword := u.User.Password()
	switch u.Scheme {
	case "socks5", "http", "https":
		if len(query) != 0 || !hasPassword || !text(u.User.Username(), 255, false) || !credentialText(password, 255) {
			return Draft{}, ErrInvalid
		}
		draft.Protocol = "http"
		if u.Scheme == "socks5" {
			draft.Protocol = "socks"
		}
		draft.ClientProtocol, draft.Username = draft.Protocol, u.User.Username()
		draft.Credential = configstore.UserCredential{Enabled: true, Kind: "password", Secret: password}
		if u.Scheme == "https" {
			draft.Endpoint.ServerName = endpoint.Host
			draft.StreamSettings = encode(map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{"serverName": endpoint.Host}})
		}
	case "ss":
		if len(query) != 0 {
			return Draft{}, ErrUnsupported
		}
		method := u.User.Username()
		if !hasPassword {
			decoded, err := decodeBase64(method)
			if err != nil {
				return Draft{}, ErrInvalid
			}
			defer clear(decoded)
			var found bool
			method, password, found = strings.Cut(string(decoded), ":")
			if !found {
				return Draft{}, ErrInvalid
			}
		}
		draft.Protocol, draft.ClientProtocol = "shadowsocks", "shadowsocks"
		if strings.HasPrefix(method, "2022-") {
			if !hasPassword {
				return Draft{}, ErrUnsupported
			} // SIP002 2022 requires percent-encoded userinfo.
			draft.Protocol = "shadowsocks-2022"
			parts := strings.Split(password, ":")
			if len(parts) > 2 {
				return Draft{}, ErrUnsupported
			}
			if len(parts) == 2 {
				draft.ServerKey, password = parts[0], parts[1]
			}
		}
		draft.Credential = configstore.UserCredential{Enabled: true, Kind: credentialKind(draft.Protocol), Method: method, Secret: password}
	case "vless", "trojan":
		if hasPassword {
			return Draft{}, ErrInvalid
		}
		draft.Protocol, draft.ClientProtocol = u.Scheme, u.Scheme
		draft.Credential = configstore.UserCredential{Enabled: true, Kind: credentialKind(u.Scheme), Secret: u.User.Username()}
		allowed := []string{"type", "security", "sni", "fp", "alpn", "host", "path", "serviceName", "authority", "mode", "pbk", "sid"}
		if u.Scheme == "vless" {
			allowed = append(allowed, "encryption", "flow")
		}
		if !knownQuery(query, allowed...) {
			return Draft{}, ErrUnsupported
		}
		if u.Scheme == "vless" {
			if encryption := query.Get("encryption"); encryption != "" && encryption != "none" {
				return Draft{}, ErrUnsupported
			}
			draft.Flow = query.Get("flow")
			if draft.Flow != "" && draft.Flow != "xtls-rprx-vision" {
				return Draft{}, ErrUnsupported
			}
		}
		if u.Scheme == "trojan" && query.Get("security") == "" {
			query.Set("security", "tls")
		}
		draft.StreamSettings, err = streamFromQuery(query, &draft.Endpoint)
		if err != nil {
			return Draft{}, err
		}
	case "hysteria2", "hy2":
		if !knownQuery(query, "sni", "obfs", "obfs-password", "insecure") {
			return Draft{}, ErrUnsupported
		}
		if insecure := query.Get("insecure"); insecure != "" && insecure != "0" {
			return Draft{}, ErrUnsupported
		}
		secret := u.User.Username()
		if hasPassword {
			secret += ":" + password
		}
		draft.Protocol, draft.ClientProtocol = "hysteria", "hysteria"
		draft.Credential = configstore.UserCredential{Enabled: true, Kind: "password", Secret: secret}
		draft.Endpoint.ServerName = query.Get("sni")
		if draft.Endpoint.ServerName == "" {
			draft.Endpoint.ServerName = endpoint.Host
		}
		stream := map[string]any{"network": "hysteria", "security": "tls", "tlsSettings": map[string]any{"serverName": draft.Endpoint.ServerName, "alpn": []string{"h3"}}, "hysteriaSettings": map[string]any{"version": 2, "auth": secret}}
		if query.Get("obfs") != "" || query.Get("obfs-password") != "" {
			if query.Get("obfs") != "salamander" || !text(query.Get("obfs-password"), 4096, false) {
				return Draft{}, ErrUnsupported
			}
			stream["finalmask"] = map[string]any{"udp": []any{map[string]any{"type": "salamander", "settings": map[string]any{"password": query.Get("obfs-password")}}}}
		}
		draft.StreamSettings = encode(stream)
	default:
		return Draft{}, ErrUnsupported
	}
	return validateDraft(draft)
}

func knownQuery(values url.Values, keys ...string) bool {
	for key := range values {
		if !slices.Contains(keys, key) {
			return false
		}
	}
	return true
}

func streamFromQuery(query url.Values, endpoint *Endpoint) (json.RawMessage, error) {
	network, security := query.Get("type"), query.Get("security")
	if network == "" || network == "raw" {
		network = "tcp"
	}
	if security == "" {
		security = "none"
	}
	stream := map[string]any{"network": network, "security": security}
	switch network {
	case "tcp":
		if query.Get("path") != "" || query.Get("host") != "" || query.Get("serviceName") != "" || query.Get("authority") != "" || query.Get("mode") != "" {
			return nil, ErrUnsupported
		}
	case "ws", "httpupgrade":
		if query.Get("serviceName") != "" || query.Get("authority") != "" || query.Get("mode") != "" {
			return nil, ErrUnsupported
		}
		key := "wsSettings"
		if network == "httpupgrade" {
			key = "httpupgradeSettings"
		}
		stream[key] = map[string]any{"host": query.Get("host"), "path": query.Get("path")}
	case "grpc":
		if query.Get("host") != "" || query.Get("path") != "" || query.Get("mode") != "" && query.Get("mode") != "gun" && query.Get("mode") != "multi" {
			return nil, ErrUnsupported
		}
		stream["grpcSettings"] = map[string]any{"serviceName": query.Get("serviceName"), "authority": query.Get("authority"), "multiMode": query.Get("mode") == "multi"}
	default:
		return nil, ErrUnsupported
	}
	endpoint.ServerName, endpoint.Fingerprint = query.Get("sni"), query.Get("fp")
	switch security {
	case "none":
		if endpoint.ServerName != "" || endpoint.Fingerprint != "" || query.Get("alpn") != "" || query.Get("pbk") != "" || query.Get("sid") != "" {
			return nil, ErrUnsupported
		}
	case "tls":
		if query.Get("pbk") != "" || query.Get("sid") != "" {
			return nil, ErrUnsupported
		}
		if endpoint.ServerName == "" {
			endpoint.ServerName = endpoint.Host
		}
		settings := map[string]any{"serverName": endpoint.ServerName}
		if endpoint.Fingerprint != "" {
			settings["fingerprint"] = endpoint.Fingerprint
		}
		if alpn := query.Get("alpn"); alpn != "" {
			settings["alpn"] = strings.Split(alpn, ",")
		}
		stream["tlsSettings"] = settings
	case "reality":
		if query.Get("alpn") != "" || endpoint.ServerName == "" || endpoint.Fingerprint == "" || query.Get("pbk") == "" {
			return nil, ErrUnsupported
		}
		endpoint.RealityPublicKey, endpoint.RealityShortID = query.Get("pbk"), query.Get("sid")
		stream["realitySettings"] = map[string]any{"serverName": endpoint.ServerName, "fingerprint": endpoint.Fingerprint, "publicKey": endpoint.RealityPublicKey, "shortId": endpoint.RealityShortID}
	default:
		return nil, ErrUnsupported
	}
	return encode(stream), nil
}

func decodeBase64(value string) ([]byte, error) {
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if raw, err := encoding.Strict().DecodeString(value); err == nil {
			return raw, nil
		}
	}
	return nil, ErrInvalid
}

func parseVMess(value string) (Draft, error) {
	raw, err := decodeBase64(value)
	if err != nil {
		return Draft{}, err
	}
	defer clear(raw)
	fields, err := object(raw)
	if err != nil || knownFields(fields, "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni", "alpn", "fp") != nil {
		return Draft{}, ErrUnsupported
	}
	values := map[string]string{}
	for key, raw := range fields {
		value, err := stringValue(raw)
		if err != nil && (key == "port" || key == "aid" || key == "v") {
			var number uint16
			if json.Unmarshal(raw, &number) == nil {
				value, err = strconv.Itoa(int(number)), nil
			}
		}
		if err != nil {
			return Draft{}, ErrInvalid
		}
		values[key] = value
	}
	if values["v"] != "2" || values["aid"] != "" && values["aid"] != "0" || values["scy"] != "" && values["scy"] != "auto" {
		return Draft{}, ErrUnsupported
	}
	port, err := strconv.ParseUint(values["port"], 10, 16)
	if err != nil {
		return Draft{}, ErrInvalid
	}
	endpoint, err := validEndpoint(Endpoint{Host: values["add"], Port: uint16(port), Name: values["ps"]})
	if err != nil {
		return Draft{}, err
	}
	query := url.Values{"type": []string{values["net"]}, "security": []string{values["tls"]}, "host": []string{values["host"]}, "path": []string{values["path"]}, "sni": []string{values["sni"]}, "alpn": []string{values["alpn"]}, "fp": []string{values["fp"]}}
	if values["net"] == "grpc" {
		if values["host"] != "" || values["type"] != "gun" && values["type"] != "multi" && values["type"] != "" {
			return Draft{}, ErrUnsupported
		}
		query.Set("serviceName", values["path"])
		query.Set("mode", values["type"])
		query.Del("path")
	} else if values["type"] != "" && values["type"] != "none" {
		return Draft{}, ErrUnsupported
	}
	stream, err := streamFromQuery(query, &endpoint)
	if err != nil {
		return Draft{}, err
	}
	return validateDraft(Draft{Protocol: "vmess", ClientProtocol: "vmess", Credential: configstore.UserCredential{Enabled: true, Kind: "uuid", Secret: values["id"]}, Endpoint: endpoint, StreamSettings: stream})
}

func validateDraft(draft Draft) (Draft, error) {
	if !credentialText(draft.Credential.Secret, 4096) || !text(draft.Username, 255, true) || credentialKind(draft.Protocol) != draft.Credential.Kind {
		return Draft{}, ErrInvalid
	}
	expectedClient := draft.Protocol
	if draft.Protocol == "shadowsocks-2022" {
		expectedClient = "shadowsocks"
	}
	if draft.Protocol == "mixed" {
		expectedClient = draft.Endpoint.MixedClient
		if expectedClient != "socks" && expectedClient != "http" {
			return Draft{}, ErrInvalid
		}
	}
	if draft.ClientProtocol != expectedClient || !draft.Credential.Enabled {
		return Draft{}, ErrInvalid
	}
	if draft.Protocol == "vless" || draft.Protocol == "vmess" {
		parsed, err := uuid.ParseString(draft.Credential.Secret)
		if err != nil || parsed.String() != draft.Credential.Secret {
			return Draft{}, ErrInvalid
		}
	}
	if draft.Protocol != "shadowsocks" && draft.Protocol != "shadowsocks-2022" && draft.Credential.Method != "" {
		return Draft{}, ErrInvalid
	}
	if draft.Protocol == "shadowsocks" && !slices.Contains([]string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"}, draft.Credential.Method) {
		return Draft{}, ErrUnsupported
	}
	if (draft.ClientProtocol == "socks" || draft.ClientProtocol == "http") && (draft.Username == "" || len(draft.Credential.Secret) > 255) {
		return Draft{}, ErrInvalid
	}
	endpoint, err := validEndpoint(draft.Endpoint)
	if err != nil {
		return Draft{}, err
	}
	draft.Endpoint = endpoint
	if draft.ServerKey != "" && draft.Protocol != "shadowsocks-2022" {
		return Draft{}, ErrInvalid
	}
	if draft.Protocol == "shadowsocks-2022" {
		keySize := 32
		if draft.Credential.Method == "2022-blake3-aes-128-gcm" {
			keySize = 16
		} else if draft.Credential.Method != "2022-blake3-aes-256-gcm" {
			return Draft{}, ErrUnsupported
		}
		for _, key := range []string{draft.Credential.Secret, draft.ServerKey} {
			if key == "" {
				continue
			}
			raw, err := base64.StdEncoding.Strict().DecodeString(key)
			valid := err == nil && len(raw) == keySize && base64.StdEncoding.EncodeToString(raw) == key
			clear(raw)
			if !valid {
				return Draft{}, ErrInvalid
			}
		}
	}
	json, err := clientJSON(draft)
	clear(json)
	if err != nil {
		return Draft{}, err
	}
	return draft, nil
}
