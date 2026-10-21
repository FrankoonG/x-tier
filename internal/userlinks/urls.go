package userlinks

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
)

func shareURL(draft Draft) ([]byte, error) {
	checked, err := clientJSON(draft)
	clear(checked)
	if err != nil {
		return nil, err
	}
	stream, err := object(draft.StreamSettings)
	if err != nil {
		return nil, err
	}
	network, _ := stringValue(stream["network"])
	security, _ := stringValue(stream["security"])
	u := &url.URL{Host: endpointAddress(draft.Endpoint), Fragment: draft.Endpoint.Name}
	switch draft.ClientProtocol {
	case "socks", "http", "shadowsocks":
		if network != "tcp" || meaningful(stream["tcpSettings"]) || meaningful(stream["finalmask"]) {
			return nil, ErrUnsupported
		}
		if draft.ClientProtocol != "http" && security != "none" {
			return nil, ErrUnsupported
		}
		switch draft.ClientProtocol {
		case "socks":
			u.Scheme, u.User = "socks5", url.UserPassword(draft.Username, draft.Credential.Secret)
		case "http":
			u.Scheme = "http"
			if security == "tls" {
				tls, err := object(stream["tlsSettings"])
				if err != nil {
					return nil, err
				}
				if err := knownFields(tls, "serverName"); err != nil {
					return nil, ErrUnsupported
				}
				name, _ := stringValue(tls["serverName"])
				if name != draft.Endpoint.Host {
					return nil, ErrUnsupported
				}
				u.Scheme = "https"
			} else if security != "none" {
				return nil, ErrUnsupported
			}
			u.User = url.UserPassword(draft.Username, draft.Credential.Secret)
		case "shadowsocks":
			u.Scheme = "ss"
			password := draft.Credential.Secret
			if draft.Protocol == "shadowsocks-2022" {
				if draft.ServerKey != "" {
					password = draft.ServerKey + ":" + password
				}
				u.User = url.UserPassword(draft.Credential.Method, password)
			} else {
				u.User = url.User(base64.RawURLEncoding.EncodeToString([]byte(draft.Credential.Method + ":" + password)))
			}
		}
	case "vless", "trojan", "vmess":
		query, err := standardStreamQuery(stream)
		if err != nil {
			return nil, err
		}
		if draft.ClientProtocol == "vmess" {
			return vmessURL(draft, query)
		}
		if draft.ClientProtocol == "trojan" && security != "tls" {
			return nil, ErrUnsupported
		}
		u.Scheme, u.User = draft.ClientProtocol, url.User(draft.Credential.Secret)
		if draft.ClientProtocol == "vless" {
			query.Set("encryption", "none")
			if draft.Flow != "" {
				query.Set("flow", draft.Flow)
			}
		}
		u.RawQuery = query.Encode()
	case "hysteria":
		if network != "hysteria" || security != "tls" {
			return nil, ErrUnsupported
		}
		hysteria, err := object(stream["hysteriaSettings"])
		if err != nil || knownFields(hysteria, "version", "auth") != nil {
			return nil, ErrUnsupported
		}
		tls, err := object(stream["tlsSettings"])
		if err != nil || knownFields(tls, "serverName", "alpn") != nil {
			return nil, ErrUnsupported
		}
		var alpn []string
		if json.Unmarshal(tls["alpn"], &alpn) != nil || len(alpn) != 1 || alpn[0] != "h3" {
			return nil, ErrUnsupported
		}
		query := url.Values{"sni": []string{draft.Endpoint.ServerName}}
		if meaningful(stream["finalmask"]) {
			mask, err := salamanderMask(stream["finalmask"])
			if err != nil {
				return nil, err
			}
			var parsed struct {
				UDP []struct {
					Settings struct {
						Password string `json:"password"`
					} `json:"settings"`
				} `json:"udp"`
			}
			_ = json.Unmarshal(mask, &parsed)
			query.Set("obfs", "salamander")
			query.Set("obfs-password", parsed.UDP[0].Settings.Password)
		}
		u.Scheme, u.User, u.Path, u.RawQuery = "hysteria2", url.User(draft.Credential.Secret), "/", query.Encode()
	default:
		return nil, ErrUnsupported
	}
	result := []byte(u.String() + "\n")
	if len(result) > MaxBytes {
		clear(result)
		return nil, ErrInvalid
	}
	return result, nil
}

func standardStreamQuery(stream map[string]json.RawMessage) (url.Values, error) {
	network, _ := stringValue(stream["network"])
	security, _ := stringValue(stream["security"])
	query := url.Values{"type": []string{network}, "security": []string{security}}
	if meaningful(stream["finalmask"]) {
		return nil, ErrUnsupported
	}
	switch network {
	case "tcp":
		if meaningful(stream["tcpSettings"]) {
			return nil, ErrUnsupported
		}
	case "ws", "httpupgrade":
		key := "wsSettings"
		if network == "httpupgrade" {
			key = "httpupgradeSettings"
		}
		settings, err := object(stream[key])
		if err != nil || knownFields(settings, "host", "path", "headers", "heartbeatPeriod") != nil || meaningful(settings["heartbeatPeriod"]) {
			return nil, ErrUnsupported
		}
		host, err := stringValue(settings["host"])
		if err != nil {
			return nil, err
		}
		if meaningful(settings["headers"]) {
			var headers map[string]string
			if json.Unmarshal(settings["headers"], &headers) != nil {
				return nil, ErrInvalid
			}
			for name, value := range headers {
				if !strings.EqualFold(name, "Host") || network == "httpupgrade" || host != "" && host != value {
					return nil, ErrUnsupported
				}
				host = value
			}
		}
		if host != "" {
			query.Set("host", host)
		}
		path, err := stringValue(settings["path"])
		if err != nil {
			return nil, err
		}
		if path != "" {
			query.Set("path", path)
		}
	case "grpc":
		settings, err := object(stream["grpcSettings"])
		if err != nil || knownFields(settings, "serviceName", "multiMode", "authority") != nil {
			return nil, ErrUnsupported
		}
		for _, key := range []string{"serviceName", "authority"} {
			value, e := stringValue(settings[key])
			if e != nil {
				return nil, e
			}
			if value != "" {
				query.Set(key, value)
			}
		}
		if string(settings["multiMode"]) == "true" {
			query.Set("mode", "multi")
		}
	default:
		return nil, ErrUnsupported
	}
	switch security {
	case "none":
	case "tls":
		settings, err := object(stream["tlsSettings"])
		if err != nil || knownFields(settings, "serverName", "alpn", "fingerprint") != nil {
			return nil, ErrUnsupported
		}
		for key, parameter := range map[string]string{"serverName": "sni", "fingerprint": "fp"} {
			value, e := stringValue(settings[key])
			if e != nil {
				return nil, e
			}
			if value != "" {
				query.Set(parameter, value)
			}
		}
		if meaningful(settings["alpn"]) {
			var protocols []string
			if json.Unmarshal(settings["alpn"], &protocols) != nil {
				return nil, ErrInvalid
			}
			for _, protocol := range protocols {
				if protocol == "" || strings.Contains(protocol, ",") {
					return nil, ErrUnsupported
				}
			}
			query.Set("alpn", strings.Join(protocols, ","))
		}
	case "reality":
		settings, err := object(stream["realitySettings"])
		if err != nil || knownFields(settings, "serverName", "fingerprint", "publicKey", "shortId") != nil {
			return nil, ErrUnsupported
		}
		for key, parameter := range map[string]string{"serverName": "sni", "fingerprint": "fp", "publicKey": "pbk", "shortId": "sid"} {
			value, e := stringValue(settings[key])
			if e != nil {
				return nil, e
			}
			query.Set(parameter, value)
		}
	default:
		return nil, ErrUnsupported
	}
	return query, nil
}

func vmessURL(draft Draft, query url.Values) ([]byte, error) {
	if query.Get("security") == "reality" || query.Get("type") == "httpupgrade" {
		return nil, ErrUnsupported
	}
	value := map[string]string{"v": "2", "ps": draft.Endpoint.Name, "add": draft.Endpoint.Host, "port": jsonPort(draft.Endpoint.Port), "id": draft.Credential.Secret, "aid": "0", "scy": "auto", "net": query.Get("type"), "type": "none", "host": query.Get("host"), "path": query.Get("path"), "tls": "", "sni": query.Get("sni"), "alpn": query.Get("alpn"), "fp": query.Get("fp")}
	if query.Get("security") == "tls" {
		value["tls"] = "tls"
	}
	if query.Get("type") == "grpc" {
		if query.Get("authority") != "" {
			return nil, ErrUnsupported
		}
		value["path"] = query.Get("serviceName")
		value["type"] = "gun"
		if query.Get("mode") == "multi" {
			value["type"] = "multi"
		}
	}
	raw := encode(value)
	defer clear(raw)
	return []byte("vmess://" + base64.StdEncoding.EncodeToString(raw) + "\n"), nil
}
