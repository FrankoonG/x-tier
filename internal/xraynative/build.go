package xraynative

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"reflect"
	"strconv"
	"strings"

	"github.com/FrankoonG/x-tier/internal/xraysocks"
	"github.com/FrankoonG/x-tier/internal/xraytun"
	"github.com/FrankoonG/x-tier/internal/xraywg"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/tun"
	"github.com/xtls/xray-core/proxy/wireguard"
)

type Config struct {
	Protocol, Listen, Tag string
	// ManagedUsers selects owned adapters where upstream account attribution
	// is insufficient (SOCKS UDP associations and dedicated local TUN devices).
	ManagedUsers                       bool
	Settings, StreamSettings, Sniffing json.RawMessage
	// Loaded and validated by the parent's managed certificate inventory.
	// Never accepted as raw JSON or returned by this package as metadata.
	TLSCertificate, TLSPrivateKey []byte
	// Node marks a node or both listener, one that carries (or will carry)
	// node accounts derived from realm keys. Its build applies the node
	// listener rules of nodeSettings and nodeStream: node protocols only, no
	// fallbacks, TLS 1.3 or REALITY, no PROXY protocol, no key logs.
	Node bool
	// NodePlaintext is the caller's verdict that Listen is an isolated test
	// endpoint (configstore.ValidateIsolatedPlaintextEndpoint). Only then may
	// a node listener run without TLS or REALITY.
	NodePlaintext bool
	// NodeAccounts are node account entries (from
	// xraycarrierprofile.NodeAccountSettings) placed beside the user accounts
	// already in Settings. They hold credentials: the caller clears them after
	// Build and never logs them. They require Node.
	NodeAccounts []json.RawMessage
}

// Validate checks shapes and calls the real upstream builders, but never
// creates runtime objects or opens sockets/interfaces. Certificate material is
// supplied only at Build time, so managed TLS references work in dry runs.
func Validate(protocol, listen string, settings, streamSettings, sniffing json.RawMessage) error {
	_, err := build(Config{Protocol: protocol, Listen: listen, Tag: "native-validation", Settings: settings, StreamSettings: streamSettings, Sniffing: sniffing}, true)
	return err
}

func Build(config Config) (*core.InboundHandlerConfig, error) { return build(config, false) }

// RequiresCertificate shares the managed-TLS requirement with configuration
// validation. The compiler still performs the actual certificate injection.
func RequiresCertificate(protocol string, streamSettings json.RawMessage) (bool, error) {
	stream, err := strictBlock(streamSettings, reflect.TypeFor[conf.StreamConfig](), "streamSettings", protocol)
	if err != nil {
		return false, err
	}
	var settings conf.StreamConfig
	if json.Unmarshal(stream, &settings) != nil {
		return false, invalid("streamSettings", "invalid field type or range")
	}
	return protocol == "hysteria" || settings.Security == "tls", nil
}

func build(config Config, shapeOnly bool) (result *core.InboundHandlerConfig, err error) {
	// Upstream builders process caller JSON and may panic on malformed nested
	// configurations. Neither panic values nor upstream error strings are public.
	defer func() {
		if recover() != nil {
			result, err = nil, invalid("configuration", "upstream builder rejected the configuration")
		}
	}()
	typ := protocolType(config.Protocol)
	if typ == nil {
		return nil, invalid("protocol", "unsupported inbound protocol")
	}
	if config.Tag == "" || len(config.Tag) > 128 || strings.ContainsAny(config.Tag, "\x00\r\n") {
		return nil, invalid("tag", "invalid managed tag")
	}
	settings, err := strictBlock(config.Settings, typ, "settings", config.Protocol)
	if err != nil {
		return nil, err
	}
	if config.Node {
		merged, err := nodeSettings(config.Protocol, settings, config.NodeAccounts)
		if err != nil {
			return nil, err
		}
		clear(settings)
		settings, err = strictBlock(merged, typ, "settings", config.Protocol)
		clear(merged)
		if err != nil {
			return nil, err
		}
		// The block now holds node credentials; wipe it once Xray has built
		// its own copy.
		defer clear(settings)
	} else if len(config.NodeAccounts) != 0 {
		return nil, invalid("settings", "node accounts need a node listener")
	}
	if config.Protocol == "socks" || config.Protocol == "mixed" {
		var socks conf.SocksServerConfig
		_ = json.Unmarshal(settings, &socks)
		if socks.AuthMethod != "" && socks.AuthMethod != "noauth" && socks.AuthMethod != "password" {
			return nil, invalid("settings", "unknown SOCKS authentication method")
		}
		if socks.AuthMethod == "password" {
			accounts := socks.Users
			if socks.Accounts != nil {
				accounts = socks.Accounts
			}
			if len(accounts) == 0 {
				return nil, invalid("settings", "password authentication requires an account")
			}
			for _, account := range accounts {
				if account.Username == "" || account.Password == "" {
					return nil, invalid("settings", "username and password are required")
				}
			}
		}
	}
	if config.Protocol == "hysteria" {
		var hysteria conf.HysteriaServerConfig
		_ = json.Unmarshal(settings, &hysteria)
		if hysteria.Version != 2 {
			return nil, invalid("settings", "Hysteria version must be 2")
		}
	}
	stream, err := strictBlock(config.StreamSettings, reflect.TypeFor[conf.StreamConfig](), "streamSettings", config.Protocol)
	if err != nil {
		return nil, err
	}
	sniffing, err := strictBlock(config.Sniffing, reflect.TypeFor[conf.SniffingConfig](), "sniffing", config.Protocol)
	if err != nil {
		return nil, err
	}
	inbound := conf.InboundDetourConfig{Protocol: config.Protocol, Tag: config.Tag, Settings: &settings}
	if config.Protocol == "tun" {
		if config.Listen != "" {
			return nil, invalid("listen", "TUN uses an interface instead of a socket")
		}
	} else {
		host, portText, err := net.SplitHostPort(config.Listen)
		if err != nil || (net.ParseIP(host) == nil && host != "localhost") {
			return nil, invalid("listen", "an IP address and port are required")
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			return nil, invalid("listen", "port is outside 1–65535")
		}
		address, _ := json.Marshal(host)
		inbound.ListenOn = &conf.Address{}
		if json.Unmarshal(address, inbound.ListenOn) != nil {
			return nil, invalid("listen", "invalid address")
		}
		inbound.PortList = &conf.PortList{Range: []conf.PortRange{{From: uint32(port), To: uint32(port)}}}
	}
	inbound.StreamSetting = &conf.StreamConfig{}
	if json.Unmarshal(stream, inbound.StreamSetting) != nil {
		return nil, invalid("streamSettings", "invalid field type or range")
	}
	// Upstream transport names are case-insensitive. Normalize before our
	// protocol/transport compatibility checks so they inspect the same value.
	if inbound.StreamSetting.Network != nil {
		network := conf.TransportProtocol(strings.ToLower(string(*inbound.StreamSetting.Network)))
		inbound.StreamSetting.Network = &network
	}
	inbound.SniffingConfig = &conf.SniffingConfig{}
	if json.Unmarshal(sniffing, inbound.SniffingConfig) != nil {
		return nil, invalid("sniffing", "invalid field type or range")
	}
	if len(config.TLSCertificate) != 0 || len(config.TLSPrivateKey) != 0 {
		if _, err := tls.X509KeyPair(config.TLSCertificate, config.TLSPrivateKey); err != nil {
			return nil, invalid("certificate", "managed certificate and key do not match")
		}
		if inbound.StreamSetting.Security != "" && inbound.StreamSetting.Security != "none" && inbound.StreamSetting.Security != "tls" {
			return nil, invalid("certificate", "managed TLS conflicts with selected stream security")
		}
		inbound.StreamSetting.Security = "tls"
		if inbound.StreamSetting.TLSSettings == nil {
			inbound.StreamSetting.TLSSettings = &conf.TLSConfig{}
		}
		inbound.StreamSetting.TLSSettings.Certs = []*conf.TLSCertConfig{{CertStr: strings.Split(string(config.TLSCertificate), "\n"), KeyStr: strings.Split(string(config.TLSPrivateKey), "\n"), Usage: "encipherment", OneTimeLoading: true}}
	}
	if config.Node {
		if err := nodeStream(config.Protocol, inbound.StreamSetting, config.NodePlaintext); err != nil {
			return nil, err
		}
	}
	if inbound.StreamSetting.Security == "tls" {
		if !shapeOnly && (len(config.TLSCertificate) == 0 || len(config.TLSPrivateKey) == 0) {
			return nil, invalid("certificate", "select a managed TLS certificate")
		}
		if inbound.StreamSetting.TLSSettings == nil {
			inbound.StreamSetting.TLSSettings = &conf.TLSConfig{}
		}
		tlsConfig := inbound.StreamSetting.TLSSettings
		if tlsConfig.MinVersion == "" {
			tlsConfig.MinVersion = "1.2"
		}
		if tlsConfig.MinVersion != "1.2" && tlsConfig.MinVersion != "1.3" {
			return nil, invalid("streamSettings", "TLS minimum version must be 1.2 or 1.3")
		}
		if tlsConfig.MaxVersion != "" && tlsConfig.MaxVersion != "1.2" && tlsConfig.MaxVersion != "1.3" {
			return nil, invalid("streamSettings", "TLS maximum version must be 1.2 or 1.3")
		}
	}
	if config.Protocol == "hysteria" {
		if inbound.StreamSetting.Network == nil || string(*inbound.StreamSetting.Network) != "hysteria" || inbound.StreamSetting.Security != "tls" || inbound.StreamSetting.HysteriaSettings == nil || inbound.StreamSetting.HysteriaSettings.Version != 2 {
			return nil, invalid("streamSettings", "Hysteria 2 requires its transport and managed TLS")
		}
		settings := inbound.StreamSetting.TLSSettings
		if settings.ALPN == nil || len(*settings.ALPN) == 0 {
			settings.ALPN = conf.NewStringList([]string{"h3"})
		} else {
			found := false
			for _, protocol := range *settings.ALPN {
				if protocol == "h3" {
					found = true
				}
			}
			if !found {
				return nil, invalid("streamSettings", "Hysteria 2 requires the h3 ALPN")
			}
		}
	}
	result, err = inbound.Build()
	if err != nil {
		return nil, invalid("configuration", "upstream builder rejected the configuration")
	}
	if config.Protocol == "wireguard" {
		message, decodeErr := result.ProxySettings.GetInstance()
		if decodeErr != nil {
			return nil, invalid("configuration", "WireGuard configuration could not be decoded")
		}
		device, ok := message.(*wireguard.DeviceConfig)
		if !ok {
			return nil, invalid("configuration", "WireGuard configuration type is invalid")
		}
		managed, wrapErr := xraywg.Wrap(device)
		if wrapErr != nil {
			return nil, invalid("configuration", "WireGuard server settings are invalid")
		}
		result.ProxySettings = serial.ToTypedMessage(managed)
	}
	if config.ManagedUsers && (config.Protocol == "socks" || config.Protocol == "mixed") {
		message, decodeErr := result.ProxySettings.GetInstance()
		if decodeErr != nil {
			return nil, invalid("configuration", "SOCKS configuration could not be decoded")
		}
		server, ok := message.(*socks.ServerConfig)
		if !ok {
			return nil, invalid("configuration", "SOCKS configuration type is invalid")
		}
		if server.UdpEnabled {
			managed, wrapErr := xraysocks.Wrap(server)
			if wrapErr != nil {
				return nil, invalid("configuration", "managed SOCKS UDP requires password accounts")
			}
			result.ProxySettings = serial.ToTypedMessage(managed)
		}
	}
	if config.ManagedUsers && config.Protocol == "tun" {
		message, decodeErr := result.ProxySettings.GetInstance()
		if decodeErr != nil {
			return nil, invalid("configuration", "TUN configuration could not be decoded")
		}
		device, ok := message.(*tun.Config)
		if !ok {
			return nil, invalid("configuration", "TUN configuration type is invalid")
		}
		managed, wrapErr := xraytun.Wrap(device)
		if wrapErr != nil {
			return nil, invalid("configuration", "managed TUN requires an exclusive named device with explicit routes and no DNS changes")
		}
		result.ProxySettings = serial.ToTypedMessage(managed)
	}
	return result, nil
}

func strictBlock(raw json.RawMessage, typ reflect.Type, section, protocol string) (json.RawMessage, error) {
	object, err := parseObject(raw, section)
	if err != nil {
		return nil, err
	}
	if err := checkShape(object, typ, section, protocol, nil, "", nil, false); err != nil {
		return nil, err
	}
	for _, pair := range [][2]string{{"users", "clients"}, {"users", "accounts"}, {"clients", "accounts"}} {
		_, first := object[pair[0]]
		_, second := object[pair[1]]
		if first && second {
			return nil, invalid(section, "use one account-list field")
		}
	}
	encoded, err := json.Marshal(object)
	if err != nil || json.Unmarshal(encoded, reflect.New(typ).Interface()) != nil {
		return nil, invalid(section, "invalid field type or range")
	}
	return encoded, nil
}
