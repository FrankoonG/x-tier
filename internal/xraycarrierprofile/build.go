package xraycarrierprofile

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"maps"
	"net"
	"strconv"
	"time"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
)

type CertificateSource interface {
	LoadCertificate(string) ([]byte, []byte, error)
	LoadTrustAnchors(string) ([]byte, error)
}
type InboundOptions struct {
	Tag, Listen  string
	Nodes, Users []Account
	Certificates CertificateSource
}
type OutboundOptions struct {
	Tag, Endpoint string
	Account       Account
	Certificates  CertificateSource
}

type Inbound struct {
	Config  *core.InboundHandlerConfig
	classes map[string]AccountClass
}

// Class returns the account class of handle on this listener.
func (i *Inbound) Class(handle string) (AccountClass, bool) {
	if i == nil {
		return "", false
	}
	class, ok := i.classes[handle]
	return class, ok
}
func (i *Inbound) Principals() map[string]AccountClass {
	if i == nil {
		return nil
	}
	return maps.Clone(i.classes)
}

// BuildInbound keeps node and user credentials independent, with no anonymous
// account or protocol fallback. Parent routing must resolve a handle through
// the compiled principal table of the exact listener generation and deny
// every unknown handle; Class only says which list an account came from.
func BuildInbound(p Profile, options InboundOptions) (result *Inbound, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = ErrProfile
		}
	}()
	if Validate(p) != nil || !validText(options.Tag, 128) || !endpoint(options.Listen) {
		return nil, ErrProfile
	}
	host, portText, _ := net.SplitHostPort(options.Listen)
	if net.ParseIP(host) == nil {
		return nil, ErrProfile
	}
	port, _ := strconv.ParseUint(portText, 10, 16)
	count := len(options.Nodes) + len(options.Users)
	if count == 0 || count > MaxAccounts {
		return nil, ErrAccount
	}
	if len(options.Nodes) > 0 && !NodeProtocol(p.Protocol) {
		return nil, ErrNodeProtocol
	}
	classes := map[string]AccountClass{}
	credentials := map[[32]byte]bool{}
	accounts := make([]any, 0, count)
	for _, group := range []struct {
		class    AccountClass
		accounts []Account
	}{{NodeAccount, options.Nodes}, {UserAccount, options.Users}} {
		for _, account := range group.accounts {
			if ValidateAccount(p, account) != nil {
				return nil, ErrAccount
			}
			fingerprint := sha256.Sum256([]byte(account.Secret))
			if _, exists := classes[account.Handle]; exists || credentials[fingerprint] {
				return nil, ErrAccount
			}
			classes[account.Handle] = group.class
			credentials[fingerprint] = true
			accounts = append(accounts, accountSettings(p.Protocol, account))
		}
	}
	settings := map[string]any{"clients": accounts}
	switch p.Protocol {
	case "vless":
		settings["decryption"] = "none"
	case "hysteria":
		settings = map[string]any{"version": 2, "users": accounts}
	case "shadowsocks-2022":
		settings["method"] = p.Method
		settings["password"] = p.ServerKey
		settings["network"] = "tcp"
	}
	raw, e := json.Marshal(settings)
	if e != nil {
		return nil, ErrProfile
	}
	defer clear(raw)
	stream, e := parseStream(p, p.InboundStreamSettings, true)
	if e != nil {
		return nil, e
	}
	carrierQUICIdle(p, stream.Config)
	if e = serverCertificate(p, &stream, options.Certificates); e != nil {
		return nil, e
	}
	address := &conf.Address{}
	hostJSON, _ := json.Marshal(host)
	if address.UnmarshalJSON(hostJSON) != nil {
		return nil, ErrProfile
	}
	protocolName := p.Protocol
	if protocolName == "shadowsocks-2022" {
		protocolName = "shadowsocks"
	}
	c := conf.InboundDetourConfig{Tag: options.Tag, Protocol: protocolName, ListenOn: address, PortList: &conf.PortList{Range: []conf.PortRange{{From: uint32(port), To: uint32(port)}}}, Settings: (*json.RawMessage)(&raw), StreamSetting: stream.Config}
	built, e := c.Build()
	if e != nil {
		return nil, ErrProfile
	}
	return &Inbound{Config: built, classes: classes}, nil
}

// BuildOutbound creates a true Xray ordered stream carrier. Hysteria carries a
// stream over QUIC; no datagram-to-net.Conn adapter is created here. Outbound
// target, credentials, stream security and transport are one immutable config.
func BuildOutbound(p Profile, options OutboundOptions) (result *core.OutboundHandlerConfig, err error) {
	defer func() {
		if recover() != nil {
			result = nil
			err = ErrProfile
		}
	}()
	if Validate(p) != nil || !validText(options.Tag, 128) || !endpoint(options.Endpoint) || ValidateAccount(p, options.Account) != nil {
		return nil, ErrProfile
	}
	host, portText, _ := net.SplitHostPort(options.Endpoint)
	port, _ := strconv.ParseUint(portText, 10, 16)
	settings := map[string]any{"address": host, "port": port}
	account := options.Account
	switch p.Protocol {
	case "vless":
		settings["id"] = account.Secret
		settings["encryption"] = "none"
	case "vmess":
		settings["id"] = account.Secret
		settings["security"] = "chacha20-poly1305"
	case "trojan":
		settings["password"] = account.Secret
	case "hysteria":
		settings["version"] = 2
	case "shadowsocks-2022":
		settings["method"] = p.Method
		settings["password"] = p.ServerKey + ":" + account.Secret
	}
	stream, e := parseStream(p, p.OutboundStreamSettings, false)
	if e != nil {
		return nil, e
	}
	carrierQUICIdle(p, stream.Config)
	if p.Protocol == "hysteria" {
		if stream.Config.HysteriaSettings == nil {
			return nil, ErrProfile
		}
		stream.Config.HysteriaSettings.Auth = account.Secret
	}
	if e = clientTrust(p, &stream, options.Certificates); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(settings)
	if e != nil {
		return nil, ErrProfile
	}
	defer clear(raw)
	protocolName := p.Protocol
	if protocolName == "shadowsocks-2022" {
		protocolName = "shadowsocks"
	}
	c := conf.OutboundDetourConfig{Tag: options.Tag, Protocol: protocolName, Settings: (*json.RawMessage)(&raw), StreamSetting: stream.Config}
	result, e = c.Build()
	if e != nil {
		return nil, ErrProfile
	}
	return result, nil
}

// QUICIdleTimeoutSeconds is the QUIC idle timeout of a Hysteria 2 inbound
// or outbound. QUIC uses the smaller of both ends' values, and Xray's own
// default of 30 s is shorter than rendr keeps a session waiting for a
// carrier (34 s): a carrier through an outage must outlive that (13 §9.5).
const QUICIdleTimeoutSeconds = 120

// carrierQUICIdle sets the QUIC idle timeout of a Hysteria 2 stream.
// Profiles cannot carry their own QUIC parameters (parseStream refuses
// finalmask), so nothing is overridden.
func carrierQUICIdle(p Profile, stream *conf.StreamConfig) {
	if p.Protocol != "hysteria" || stream == nil {
		return
	}
	stream.FinalMask = &conf.FinalMask{QuicParams: &conf.QuicParamsConfig{MaxIdleTimeout: QUICIdleTimeoutSeconds}}
}

func accountSettings(protocol string, a Account) map[string]any {
	account := map[string]any{"email": a.Handle, "level": 0}
	switch protocol {
	case "vless", "vmess":
		account["id"] = a.Secret
	case "trojan", "shadowsocks-2022":
		account["password"] = a.Secret
	case "hysteria":
		account["auth"] = a.Secret
	}
	return account
}
func serverCertificate(p Profile, stream *streamSpec, source CertificateSource) error {
	if stream.Security != "tls" {
		return nil
	}
	if source == nil || p.CertificateID == "" {
		return ErrCertificate
	}
	certificate, key, err := source.LoadCertificate(p.CertificateID)
	if err != nil {
		return ErrCertificate
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || len(pair.Certificate) == 0 {
		return ErrCertificate
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return ErrCertificate
	}
	usage := len(leaf.ExtKeyUsage) == 0
	for _, u := range leaf.ExtKeyUsage {
		if u == x509.ExtKeyUsageAny || u == x509.ExtKeyUsageServerAuth {
			usage = true
		}
	}
	if !usage {
		return ErrCertificate
	}
	stream.Config.TLSSettings.Certs = []*conf.TLSCertConfig{{CertStr: []string{string(certificate)}, KeyStr: []string{string(key)}, Usage: "encipherment", OneTimeLoading: true}}
	return nil
}
func clientTrust(p Profile, stream *streamSpec, source CertificateSource) error {
	if stream.Security != "tls" || p.CACertificateID == "" {
		return nil
	}
	if source == nil {
		return ErrCertificate
	}
	roots, err := source.LoadTrustAnchors(p.CACertificateID)
	if err != nil || !x509.NewCertPool().AppendCertsFromPEM(roots) {
		return ErrCertificate
	}
	stream.Config.TLSSettings.Certs = []*conf.TLSCertConfig{{CertStr: []string{string(roots)}, Usage: "verify", OneTimeLoading: true}}
	return nil
}
