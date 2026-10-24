package realmsync

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"

	// Protocols and transports a published inbound may use (12 §11).
	_ "github.com/xtls/xray-core/proxy/hysteria"
	_ "github.com/xtls/xray-core/proxy/trojan"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
	_ "github.com/xtls/xray-core/proxy/vmess/outbound"
	_ "github.com/xtls/xray-core/transport/internet/grpc"
	_ "github.com/xtls/xray-core/transport/internet/httpupgrade"
	_ "github.com/xtls/xray-core/transport/internet/hysteria"
	_ "github.com/xtls/xray-core/transport/internet/reality"
	_ "github.com/xtls/xray-core/transport/internet/splithttp"
	_ "github.com/xtls/xray-core/transport/internet/tcp"
	_ "github.com/xtls/xray-core/transport/internet/tls"
	_ "github.com/xtls/xray-core/transport/internet/websocket"
)

// ErrDial reports that a peer inbound could not be dialled. It never
// carries the outbound builder's text, which may quote the account.
var ErrDial = errors.New("realmsync: peer inbound could not be dialled")

// Target is one peer inbound to dial: the inbound as its owner published it
// (or as a join token describes it), the address to use and the credential
// derived for it. The credential stays in its redacting carrier until the
// outbound is built in memory.
type Target struct {
	Node       identity.NodeID
	Locator    realmdir.InboundLocator
	Address    string
	Credential realmkey.InboundCredential
}

// Dialer opens a realm-channel stream to a peer inbound, naming the
// reserved target of service (12 §10.2).
type Dialer interface {
	DialService(ctx context.Context, target Target, service string) (net.Conn, error)
}

// ServiceTarget is the reserved target of a realm-channel service.
func ServiceTarget(service string) string {
	return service + xraybridge.ReservedTargetSuffix + ":" + strconv.Itoa(xraybridge.ReservedTargetPort)
}

// XrayDialer dials through a private Xray instance that has no inbound and
// only the one outbound being dialled. It is separate from the data plane's
// instance on purpose: peers come from the directory, and directory changes
// must not touch the data plane's generations (12 §6.1).
type XrayDialer struct {
	mu      sync.Mutex
	runtime *xrayrt.Runtime
	next    uint64
}

// NewXrayDialer starts the private instance.
func NewXrayDialer(ctx context.Context) (*XrayDialer, error) {
	runtime, err := xrayrt.StartRuntime(ctx)
	if err != nil {
		return nil, err
	}
	return &XrayDialer{runtime: runtime}, nil
}

// Close stops the private instance.
func (d *XrayDialer) Close() error {
	if d == nil || d.runtime == nil {
		return nil
	}
	return d.runtime.Close()
}

// DialService builds the outbound for target, installs it as the only
// handler of a new generation and dials the reserved target through it. The
// previous generation drains once its connections close.
func (d *XrayDialer) DialService(ctx context.Context, target Target, service string) (net.Conn, error) {
	return d.dial(ctx, target, ServiceTarget(service))
}

// DialAddress dials address, an ordinary host:port, through target's node
// inbound: what that node takes as the inner dial of protocol nesting
// (13 §6.2) and checks by its transit target rules. Only the test probe
// (internal/testtools/xtierprobe) asks a node for one this way; nesting
// itself is compiled into route outbounds.
func (d *XrayDialer) DialAddress(ctx context.Context, target Target, address string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(address); err != nil {
		return nil, ErrDial
	}
	return d.dial(ctx, target, address)
}

// reachTimeout bounds the TCP check a dial starts with.
const reachTimeout = 3 * time.Second

// reachAddress opens and closes a TCP connection to address. Xray dials an
// outbound's server only once a stream's first bytes flow, so the stream it
// hands back says nothing about the address: without this check a caller
// trying a peer's addresses in turn (public before private) would settle on
// the first, fail at its first request and never try the next (15
// fault/relay-kicked: a relay reached only on its site card got no push).
// It carries no credential and sends nothing.
func reachAddress(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, reachTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (d *XrayDialer) dial(ctx context.Context, target Target, destination string) (net.Conn, error) {
	if d == nil || d.runtime == nil {
		return nil, ErrDial
	}
	if err := dialableAddress(target.Locator, target.Address); err != nil {
		return nil, err
	}
	// A QUIC inbound answers no TCP connection; only its own handshake
	// tests it.
	if target.Locator.Transport.Type != "quic" {
		if err := reachAddress(ctx, target.Address); err != nil {
			return nil, ErrDial
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.next++
	tag := "realm-channel-" + strconv.FormatUint(d.next, 10)
	outbound, err := buildPeerOutbound(tag, target)
	if err != nil {
		return nil, err
	}
	generation, err := xrayrt.NewGenerationConfig([]*core.OutboundHandlerConfig{outbound})
	if err != nil {
		return nil, ErrDial
	}
	if _, err := d.runtime.Apply(ctx, generation); err != nil {
		return nil, ErrDial
	}
	// Xray ties the stream to the dial context, so the connection gets a
	// context of its own: ctx bounds the dial only, Close ends the stream.
	connCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	stop := context.AfterFunc(ctx, cancel)
	conn, err := d.runtime.Dial(connCtx, tag, destination)
	if !stop() || err != nil {
		cancel()
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ErrDial
	}
	return &ownedConn{Conn: conn, cancel: cancel}, nil
}

// ownedConn ends its stream's context when closed.
type ownedConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *ownedConn) Close() error {
	err := c.Conn.Close()
	c.cancel()
	return err
}

// DialableAddress is the client rule of 12 §14.2 for anything else that
// connects to an address a member published (link sampling): see
// dialableAddress.
func DialableAddress(locator realmdir.InboundLocator, address string) error {
	return dialableAddress(locator, address)
}

// dialableAddress applies the client rule of 12 §14.2: a member may publish
// any address, so never dial unspecified, multicast, loopback or link-local
// addresses, except towards an isolated plaintext test endpoint, which the
// server side accepts on loopback and private addresses only. The address
// must be one the locator lists.
func dialableAddress(locator realmdir.InboundLocator, address string) error {
	if !slices.ContainsFunc(locator.Locators, func(l realmdir.Locator) bool { return l.Address == address }) {
		return ErrDial
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" {
		return ErrDial
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// A DNS name; the pin decides whether the server is the right one.
		return nil
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return ErrDial
	}
	if (ip.IsLoopback() || ip.IsLinkLocalUnicast()) && locator.Security.Kind != "none" {
		return ErrDial
	}
	return nil
}

// buildPeerOutbound builds the Xray client of one published inbound
// (12 §2.2, 11 §8.3): the inbound's protocol with the derived account, its
// transport, and the server pinned by the certificate hash or REALITY key
// its owner signed. Plaintext only towards an isolated test endpoint, as
// the server side requires (12 §8). It mirrors xrayconfig's route outbound
// builder, which is not exported; both must change together.
func buildPeerOutbound(tag string, target Target) (built *core.OutboundHandlerConfig, err error) {
	locator := target.Locator
	if target.Credential.IsZero() || target.Credential.Target().Node != locator.NodeID ||
		target.Credential.Target().InboundID != locator.InboundID || string(target.Credential.Target().Protocol) != locator.Protocol {
		return nil, ErrDial
	}
	host, portText, err := net.SplitHostPort(target.Address)
	if err != nil {
		return nil, ErrDial
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, ErrDial
	}
	err = target.Credential.WithAccount(func(account string) error {
		built, err = buildOutbound(tag, locator, host, port, target.Address, account)
		return err
	})
	if err != nil || built == nil {
		return nil, ErrDial
	}
	return built, nil
}

func buildOutbound(tag string, locator realmdir.InboundLocator, host string, port uint64, address, account string) (*core.OutboundHandlerConfig, error) {
	settings := map[string]any{"address": host, "port": port}
	stream := map[string]any{}
	protocol := locator.Protocol
	switch realmkey.Protocol(locator.Protocol) {
	case realmkey.ProtocolVLESS:
		settings["id"], settings["encryption"] = account, "none"
		if locator.Flow != "" {
			settings["flow"] = locator.Flow
		}
	case realmkey.ProtocolVMess:
		settings["id"], settings["security"] = account, "auto"
	case realmkey.ProtocolTrojan:
		settings["password"] = account
	case realmkey.ProtocolHysteria2:
		protocol = "hysteria"
		settings["version"] = 2
		if locator.Transport.Type != "quic" || locator.Security.Kind != "tls" {
			return nil, ErrDial
		}
		stream["network"] = "hysteria"
		stream["hysteriaSettings"] = map[string]any{"version": 2, "auth": account}
	default:
		return nil, ErrDial
	}
	if protocol != "hysteria" {
		switch locator.Transport.Type {
		case "tcp":
			stream["network"] = "tcp"
		case "ws":
			stream["network"] = "ws"
			stream["wsSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "httpupgrade":
			stream["network"] = "httpupgrade"
			stream["httpupgradeSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "xhttp":
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]any{"path": locator.Transport.Path, "host": locator.Transport.Host}
		case "grpc":
			stream["network"] = "grpc"
			stream["grpcSettings"] = map[string]any{"serviceName": locator.Transport.ServiceName}
		default:
			return nil, ErrDial
		}
	}
	security := locator.Security
	switch security.Kind {
	case "tls":
		if len(security.TLSCertSHA256) != 64 {
			return nil, ErrDial
		}
		tls := map[string]any{"pinnedPeerCertSha256": security.TLSCertSHA256, "minVersion": "1.3"}
		if security.TLSServerName != "" {
			tls["serverName"] = security.TLSServerName
		}
		if security.Fingerprint != "" {
			tls["fingerprint"] = security.Fingerprint
		}
		stream["security"], stream["tlsSettings"] = "tls", tls
	case "reality":
		if security.RealityPublicKey == "" || security.RealityServerName == "" {
			return nil, ErrDial
		}
		fingerprint := security.Fingerprint
		if fingerprint == "" {
			fingerprint = "chrome"
		}
		stream["security"] = "reality"
		stream["realitySettings"] = map[string]any{"serverName": security.RealityServerName, "publicKey": security.RealityPublicKey,
			"shortId": security.RealityShortID, "fingerprint": fingerprint, "spiderX": "/"}
	case "none":
		if configstore.ValidateIsolatedPlaintextEndpoint(address) != nil {
			return nil, ErrDial
		}
		stream["security"] = "none"
	default:
		return nil, ErrDial
	}
	raw, err := json.Marshal(map[string]any{"tag": tag, "protocol": protocol, "settings": settings, "streamSettings": stream})
	if err != nil {
		return nil, ErrDial
	}
	defer clear(raw)
	var detour conf.OutboundDetourConfig
	if json.Unmarshal(raw, &detour) != nil {
		return nil, ErrDial
	}
	defer func() {
		if detour.Settings != nil {
			clear(*detour.Settings)
		}
	}()
	return buildDetour(&detour)
}

// buildDetour runs Xray's builder, which may panic on malformed input.
func buildDetour(detour *conf.OutboundDetourConfig) (result *core.OutboundHandlerConfig, err error) {
	defer func() {
		if recover() != nil {
			result, err = nil, ErrDial
		}
	}()
	result, err = detour.Build()
	if err != nil || result == nil {
		return nil, ErrDial
	}
	return result, nil
}
