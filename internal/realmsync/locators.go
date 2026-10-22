package realmsync

import (
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// LocalAddresses lists the addresses an inbound listening on an unspecified
// address is reachable at. The daemon passes the host's interface
// addresses; tests pass fixed ones.
type LocalAddresses func() []netip.Addr

// InterfaceAddresses returns the host's unicast interface addresses that a
// peer could dial: no loopback, link-local or multicast addresses.
func InterfaceAddresses() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		out = append(out, ip)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

// LocalFromConfig describes this node for the directory (12 §2.2): the
// display name and every enabled node or both inbound with its public
// transport parameters, addresses and server pin. Inbounds it cannot
// describe (no pin, an unsupported transport, a certificate it cannot
// read) are left out rather than published wrong. Nothing secret is read
// into the result: the certificate private key is never parsed, and the
// REALITY private key only yields its public key.
func LocalFromConfig(cfg configstore.Config, certificates configstore.CertificateSource, addresses LocalAddresses, software realmdir.Software) LocalInfo {
	local := LocalInfo{DisplayName: cfg.Node.DisplayName, Software: software}
	for _, in := range cfg.Inbounds {
		if !in.Enabled || (in.Purpose != "node" && in.Purpose != "both") {
			continue
		}
		locator, ok := describeInbound(in, certificates, addresses)
		if !ok {
			continue
		}
		local.Inbounds = append(local.Inbounds, locator)
		if len(local.Inbounds) == realmdir.MaxLocatorsPerNode {
			break
		}
	}
	return local
}

type streamFields struct {
	Network  string `json:"network"`
	Security string `json:"security"`
	TLS      *struct {
		ServerName string `json:"serverName"`
	} `json:"tlsSettings"`
	Reality *struct {
		PrivateKey  string   `json:"privateKey"`
		ShortIDs    []string `json:"shortIds"`
		ServerNames []string `json:"serverNames"`
	} `json:"realitySettings"`
	WS *struct {
		Path    string            `json:"path"`
		Host    string            `json:"host"`
		Headers map[string]string `json:"headers"`
	} `json:"wsSettings"`
	HTTPUpgrade *struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"httpupgradeSettings"`
	XHTTP *struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"xhttpSettings"`
	SplitHTTP *struct {
		Path string `json:"path"`
		Host string `json:"host"`
	} `json:"splithttpSettings"`
	GRPC *struct {
		ServiceName string `json:"serviceName"`
	} `json:"grpcSettings"`
}

func describeInbound(in configstore.InboundConfig, certificates configstore.CertificateSource, addresses LocalAddresses) (realmdir.InboundLocator, bool) {
	protocol := configstore.EffectiveInboundProtocol(in)
	locator := realmdir.InboundLocator{InboundID: configstore.EffectiveInboundID(in), Purpose: in.Purpose,
		Network: realmdir.LocatorNetwork{Stream: true}}
	switch protocol {
	case "vless", "vmess", "trojan":
		locator.Protocol = protocol
	case "hysteria":
		locator.Protocol = "hysteria2"
	default:
		return realmdir.InboundLocator{}, false
	}
	var stream streamFields
	if in.Native != nil && len(in.Native.StreamSettings) > 0 {
		if json.Unmarshal(in.Native.StreamSettings, &stream) != nil {
			return realmdir.InboundLocator{}, false
		}
	}
	network := strings.ToLower(stream.Network)
	switch network {
	case "", "tcp", "raw":
		locator.Transport.Type = "tcp"
	case "ws":
		locator.Transport.Type = "ws"
		if stream.WS != nil {
			locator.Transport.Path, locator.Transport.Host = stream.WS.Path, stream.WS.Host
			if locator.Transport.Host == "" {
				locator.Transport.Host = stream.WS.Headers["Host"]
			}
		}
	case "httpupgrade":
		locator.Transport.Type = "httpupgrade"
		if stream.HTTPUpgrade != nil {
			locator.Transport.Path, locator.Transport.Host = stream.HTTPUpgrade.Path, stream.HTTPUpgrade.Host
		}
	case "xhttp", "splithttp":
		locator.Transport.Type = "xhttp"
		if stream.XHTTP != nil {
			locator.Transport.Path, locator.Transport.Host = stream.XHTTP.Path, stream.XHTTP.Host
		} else if stream.SplitHTTP != nil {
			locator.Transport.Path, locator.Transport.Host = stream.SplitHTTP.Path, stream.SplitHTTP.Host
		}
	case "grpc":
		locator.Transport.Type = "grpc"
		if stream.GRPC != nil {
			locator.Transport.ServiceName = stream.GRPC.ServiceName
		}
	case "hysteria":
		locator.Transport.Type = "quic"
	default:
		return realmdir.InboundLocator{}, false
	}
	locator.Transport.Host = strings.ToLower(locator.Transport.Host)
	if (locator.Protocol == "hysteria2") != (locator.Transport.Type == "quic") {
		return realmdir.InboundLocator{}, false
	}
	security := strings.ToLower(stream.Security)
	if in.CertificateID != "" {
		security = "tls"
	}
	switch security {
	case "tls":
		if in.CertificateID == "" || certificates == nil {
			return realmdir.InboundLocator{}, false
		}
		pin, ok := certificatePin(certificates, in.CertificateID)
		if !ok {
			return realmdir.InboundLocator{}, false
		}
		locator.Security = realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: pin}
		if stream.TLS != nil && stream.TLS.ServerName != "" {
			locator.Security.TLSServerName = strings.ToLower(stream.TLS.ServerName)
		}
	case "reality":
		if stream.Reality == nil || len(stream.Reality.ServerNames) == 0 {
			return realmdir.InboundLocator{}, false
		}
		public, ok := realityPublicKey(stream.Reality.PrivateKey)
		if !ok {
			return realmdir.InboundLocator{}, false
		}
		shortID := ""
		if len(stream.Reality.ShortIDs) > 0 {
			shortID = strings.ToLower(stream.Reality.ShortIDs[0])
		}
		locator.Security = realmdir.LocatorSecurity{Kind: "reality", RealityPublicKey: public, RealityShortID: shortID,
			RealityServerName: strings.ToLower(stream.Reality.ServerNames[0]), Fingerprint: "chrome"}
	case "", "none":
		if configstore.ValidateIsolatedPlaintextEndpoint(in.Listen) != nil {
			return realmdir.InboundLocator{}, false
		}
		locator.Security = realmdir.LocatorSecurity{Kind: "none"}
	default:
		return realmdir.InboundLocator{}, false
	}
	for _, address := range listenAddresses(in.Listen, addresses) {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
		if len(locator.Locators) == realmdir.MaxAddressesPerLocator {
			break
		}
	}
	if len(locator.Locators) == 0 {
		return realmdir.InboundLocator{}, false
	}
	return locator, true
}

// listenAddresses turns a listen address into the addresses peers dial: the
// address itself, or for an unspecified host the local addresses of the
// same family.
func listenAddresses(listen string, addresses LocalAddresses) []string {
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return nil
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	if !ip.IsUnspecified() {
		return []string{netip.AddrPortFrom(ip, uint16(port)).String()}
	}
	if addresses == nil {
		return nil
	}
	var out []string
	for _, local := range addresses() {
		local = local.Unmap()
		if ip.Is4() && !local.Is4() {
			continue
		}
		out = append(out, netip.AddrPortFrom(local, uint16(port)).String())
	}
	return out
}

// certificatePin returns the SHA-256 of the leaf certificate's DER, which
// xray's pinnedPeerCertSha256 compares (11 §8.3). Only the certificate
// chain is parsed; the private key returned by the source is cleared
// unread.
func certificatePin(source configstore.CertificateSource, id string) (string, bool) {
	certificate, key, err := source.LoadCertificate(id)
	clear(key)
	if err != nil {
		return "", false
	}
	var leaf []byte
	for rest := certificate; leaf == nil; {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			leaf = block.Bytes
		}
		rest = remaining
	}
	if leaf == nil {
		return "", false
	}
	sum := sha256.Sum256(leaf)
	return hex.EncodeToString(sum[:]), true
}

// realityPublicKey derives the REALITY X25519 public key from the private
// key in Xray's encoding (unpadded base64url).
func realityPublicKey(private string) (string, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(private)
	if err != nil || len(raw) != 32 {
		return "", false
	}
	defer clear(raw)
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), true
}
