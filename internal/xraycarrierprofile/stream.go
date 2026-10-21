package xraycarrierprofile

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

type streamSpec struct {
	Network, Security string
	Config            *conf.StreamConfig
}

func parseStream(p Profile, raw json.RawMessage, inbound bool) (streamSpec, error) {
	bad := func() (streamSpec, error) { return streamSpec{}, ErrProfile }
	object, err := strictObject(raw, []string{"network", "security", "tlsSettings", "realitySettings", "tcpSettings", "wsSettings", "grpcSettings", "httpupgradeSettings", "hysteriaSettings"})
	if err != nil {
		return bad()
	}
	var network, security string
	if json.Unmarshal(object["network"], &network) != nil || json.Unmarshal(object["security"], &security) != nil {
		return bad()
	}
	if p.Protocol == "hysteria" {
		if network != "hysteria" || security != "tls" {
			return bad()
		}
	} else if network != "tcp" && network != "ws" && network != "grpc" && network != "httpupgrade" {
		return bad()
	}
	if security != "tls" && !(security == "reality" && p.Protocol == "vless") && !(security == "none" && p.Protocol == "shadowsocks-2022" && network == "tcp") {
		return bad()
	}
	settingsKeys := map[string]string{"tcp": "tcpSettings", "ws": "wsSettings", "grpc": "grpcSettings", "httpupgrade": "httpupgradeSettings", "hysteria": "hysteriaSettings"}
	for name := range object {
		if strings.HasSuffix(name, "Settings") && name != "tlsSettings" && name != "realitySettings" && name != settingsKeys[network] {
			return bad()
		}
	}
	if security != "tls" && object["tlsSettings"] != nil || security != "reality" && object["realitySettings"] != nil {
		return bad()
	}
	if security == "tls" {
		tls, err := strictObject(object["tlsSettings"], []string{"allowInsecure", "serverName", "alpn", "minVersion", "maxVersion", "fingerprint", "enableSessionResumption", "disableSystemRoot", "rejectUnknownSni", "pinnedPeerCertSha256"})
		if err != nil {
			return bad()
		}
		var insecure bool
		if v, ok := tls["allowInsecure"]; ok && (json.Unmarshal(v, &insecure) != nil || insecure) {
			return bad()
		}
		var minimum, maximum, serverName string
		_ = json.Unmarshal(tls["minVersion"], &minimum)
		_ = json.Unmarshal(tls["maxVersion"], &maximum)
		_ = json.Unmarshal(tls["serverName"], &serverName)
		if minimum != "" && minimum != "1.3" || maximum != "" && maximum != "1.3" || !inbound && !validText(serverName, 255) {
			return bad()
		}
		if p.Protocol == "hysteria" {
			var alpn []string
			if json.Unmarshal(tls["alpn"], &alpn) != nil || len(alpn) != 1 || alpn[0] != "h3" {
				return bad()
			}
		}
	}
	if security == "reality" {
		allowed := []string{"fingerprint", "serverName", "publicKey", "shortId"}
		if inbound {
			allowed = []string{"dest", "type", "serverNames", "privateKey", "shortIds", "maxTimeDiff"}
		}
		reality, err := strictObject(object["realitySettings"], allowed)
		if err != nil {
			return bad()
		}
		if inbound {
			var target, typ, key string
			_ = json.Unmarshal(reality["dest"], &target)
			_ = json.Unmarshal(reality["type"], &typ)
			_ = json.Unmarshal(reality["privateKey"], &key)
			if key == "" || typ != "" && typ != "tcp" || !endpoint(target) {
				return bad()
			}
		} else {
			var public, name, fingerprint string
			_ = json.Unmarshal(reality["publicKey"], &public)
			_ = json.Unmarshal(reality["serverName"], &name)
			_ = json.Unmarshal(reality["fingerprint"], &fingerprint)
			if public == "" || !validText(name, 255) || fingerprint == "" {
				return bad()
			}
		}
	}
	if v := object[settingsKeys[network]]; v != nil {
		var allowed []string
		switch network {
		case "tcp":
			allowed = []string{"header", "acceptProxyProtocol"}
		case "ws":
			allowed = []string{"path", "host", "headers", "heartbeatPeriod", "acceptProxyProtocol"}
		case "httpupgrade":
			allowed = []string{"path", "host", "headers", "acceptProxyProtocol"}
		case "grpc":
			allowed = []string{"serviceName", "multiMode", "idle_timeout", "health_check_timeout", "permit_without_stream", "initial_windows_size", "user_agent"}
		case "hysteria":
			allowed = []string{"version", "udpIdleTimeout"}
		}
		settings, err := strictObject(v, allowed)
		if err != nil {
			return bad()
		}
		var proxy bool
		if raw, exists := settings["acceptProxyProtocol"]; exists && (json.Unmarshal(raw, &proxy) != nil || proxy) {
			return bad()
		}
		if h := settings["header"]; h != nil {
			header, e := strictObject(h, []string{"type"})
			var typ string
			if e != nil || json.Unmarshal(header["type"], &typ) != nil || typ != "none" {
				return bad()
			}
		}
		if network == "hysteria" {
			var version int
			if json.Unmarshal(settings["version"], &version) != nil || version != 2 {
				return bad()
			}
		}
	} else if network == "hysteria" {
		return bad()
	}
	var config conf.StreamConfig
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&config) != nil {
		return bad()
	}
	if security == "tls" {
		if config.TLSSettings == nil {
			return bad()
		}
		config.TLSSettings.MinVersion = "1.3"
		config.TLSSettings.MaxVersion = "1.3"
	}
	return streamSpec{Network: network, Security: security, Config: &config}, nil
}

func strictObject(raw []byte, allowed []string) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 64<<10 || validateJSON(raw) != nil {
		return nil, ErrProfile
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return nil, ErrProfile
	}
	for key := range object {
		found := false
		for _, name := range allowed {
			if name == key {
				found = true
				break
			}
		}
		if !found {
			return nil, ErrProfile
		}
	}
	return object, nil
}
func validateJSON(raw []byte) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var visit func(int) error
	visit = func(depth int) error {
		if depth > 16 {
			return ErrProfile
		}
		token, err := d.Token()
		if err != nil {
			return ErrProfile
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delimiter {
		case '{':
			keys := map[string]bool{}
			for d.More() {
				key, e := d.Token()
				name, ok := key.(string)
				if e != nil || !ok || keys[name] {
					return ErrProfile
				}
				keys[name] = true
				if visit(depth+1) != nil {
					return ErrProfile
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return ErrProfile
			}
		case '[':
			for d.More() {
				if visit(depth+1) != nil {
					return ErrProfile
				}
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return ErrProfile
			}
		default:
			return ErrProfile
		}
		return nil
	}
	if visit(0) != nil {
		return ErrProfile
	}
	if _, err := d.Token(); err != io.EOF {
		return ErrProfile
	}
	return nil
}
func endpoint(raw string) bool {
	host, port, e := net.SplitHostPort(raw)
	if e != nil || host == "" || strings.ContainsAny(host, "\x00\r\n /\\") {
		return false
	}
	n, e := strconv.ParseUint(port, 10, 16)
	return e == nil && n != 0
}
