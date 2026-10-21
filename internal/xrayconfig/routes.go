package xrayconfig

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

const DirectRouteAssurance = "xray_bearer"

// DirectRouteBinding describes the exact configured outbound and configuration
// revision. Runtime publication must still succeed before it is applied.
// TerminalNodeID is the configured expectation: neither
// a target inbound identity nor a NodeSession/TerminalProof is authenticated by
// this legacy bearer transport. Networks select user TCP/UDP sessions; both use
// the same ordered TCP carrier, including SourceIP's physical socket binding.
type DirectRouteBinding struct {
	ID                 string   `json:"id"`
	Revision           int64    `json:"revision"`
	DescriptorDigest   string   `json:"descriptor_digest"`
	TerminalNodeID     string   `json:"terminal_node_id"`
	Locator            string   `json:"locator"`
	SourceIP           string   `json:"source_ip,omitempty"`
	Networks           []string `json:"networks"`
	OutboundTag        string   `json:"outbound_tag"`
	Assurance          string   `json:"assurance"`
	NodeSecurityID     string   `json:"node_security_id,omitempty"`
	NodeSecurityDigest string   `json:"node_security_digest,omitempty"`
	// SecurityDigest is an internal lifetime comparison, never a public proof.
	// Locator/source/config revision do not change authorization of old pins.
	SecurityDigest string      `json:"-"`
	Strategy       string      `json:"strategy,omitempty"`
	Lanes          []RouteLane `json:"lanes,omitempty"`
	PeakTargets    []string    `json:"peak_targets,omitempty"`
}

type RouteLane struct {
	ID               string                `json:"id"`
	OutboundTag      string                `json:"outbound_tag"`
	DescriptorDigest string                `json:"descriptor_digest"`
	EntryNodeID      string                `json:"entry_node_id"`
	Path             configstore.RoutePath `json:"path"`
}

func directRouteTag(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "route-" + hex.EncodeToString(sum[:])
}

func compileDirectRoute(cfg configstore.Config, id string, certificates CertificateSource) (*core.OutboundHandlerConfig, DirectRouteBinding, error) {
	intent, peer, err := configstore.ResolveRouteIntent(cfg, id)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	locator, err := netip.ParseAddrPort(intent.Locator)
	if err != nil || locator.Port() == 0 || locator.Addr().Zone() != "" || locator.Addr().Unmap().IsUnspecified() || locator.Addr().Unmap().IsMulticast() {
		return nil, DirectRouteBinding{}, errors.New("xrayconfig: route locator must be an explicit unicast IP and nonzero port")
	}
	var source netip.Addr
	if intent.SourceIP != "" {
		source, err = netip.ParseAddr(intent.SourceIP)
		if err != nil || source.Zone() != "" || source.Unmap().IsUnspecified() || source.Unmap().IsMulticast() || source.Unmap().Is4() != locator.Addr().Unmap().Is4() {
			return nil, DirectRouteBinding{}, errors.New("xrayconfig: route source IP does not match the locator family")
		}
		if !localRouteSource(source.Unmap()) {
			return nil, DirectRouteBinding{}, errors.New("xrayconfig: route source IP is not assigned to an active local interface")
		}
	}
	profile, exists := cfg.XrayProfiles[peer.XrayProfileID]
	if !exists {
		return nil, DirectRouteBinding{}, errors.New("xrayconfig: route peer profile is unavailable")
	}
	// Override only this detached compilation input. A RouteIntent never rewrites
	// the legacy peer's locator, credentials, TLS identity or other route lanes.
	peer.GatewayAddr, peer.Addr = intent.Locator, intent.Locator
	outbound, _, err := compileVLESSOutbound(peer, profile, certificates)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	outbound.Tag = directRouteTag(intent.ID)
	if source.IsValid() {
		sender := new(proxyman.SenderConfig)
		if outbound.SenderSettings != nil {
			message, err := outbound.SenderSettings.GetInstance()
			var ok bool
			if err != nil {
				return nil, DirectRouteBinding{}, errors.New("xrayconfig: route sender settings are invalid")
			}
			sender, ok = message.(*proxyman.SenderConfig)
			if !ok {
				return nil, DirectRouteBinding{}, errors.New("xrayconfig: route sender settings have an unexpected type")
			}
		}
		sender.Via = xnet.NewIPOrDomain(xnet.IPAddress(net.IP(source.AsSlice())))
		outbound.SenderSettings = serial.ToTypedMessage(sender)
	}
	binding := DirectRouteBinding{ID: intent.ID, Revision: cfg.Revision, TerminalNodeID: intent.TerminalNodeID, Locator: intent.Locator, SourceIP: intent.SourceIP, Networks: append([]string(nil), intent.Networks...), OutboundTag: outbound.Tag, Assurance: DirectRouteAssurance}
	binding.SecurityDigest, err = directRouteSecurityDigest(outbound, intent.TerminalNodeID)
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	if err := bindRouteNodeSecurity(cfg, peer, &binding); err != nil {
		return nil, DirectRouteBinding{}, err
	}
	// Include the carrier's canonical configuration digest so a profile/TLS or
	// credential change cannot retain the old descriptor merely by reusing IDs.
	carrier, err := xrayrt.NewGenerationConfig([]*core.OutboundHandlerConfig{outbound})
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	info, err := carrier.Info()
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	wire, err := json.Marshal(struct {
		Version uint32             `json:"version"`
		Binding DirectRouteBinding `json:"binding"`
		Carrier string             `json:"carrier_sha256"`
	}{1, binding, info.SHA256})
	if err != nil {
		return nil, DirectRouteBinding{}, err
	}
	sum := sha256.Sum256(append([]byte("xtier/direct-route-descriptor/v1\x00"), wire...))
	binding.DescriptorDigest = hex.EncodeToString(sum[:])
	return outbound, binding, nil
}

func directRouteSecurityDigest(outbound *core.OutboundHandlerConfig, terminal string) (string, error) {
	copy := proto.Clone(outbound).(*core.OutboundHandlerConfig)
	copy.Tag = "route-security"
	message, err := copy.ProxySettings.GetInstance()
	if err != nil {
		return "", errors.New("xrayconfig: route security proxy settings are invalid")
	}
	proxy, ok := message.(*vlessoutbound.Config)
	if !ok || proxy.Vnext == nil {
		return "", errors.New("xrayconfig: route security proxy settings have an unexpected type")
	}
	proxy.Vnext.Address, proxy.Vnext.Port = nil, 0
	copy.ProxySettings = serial.ToTypedMessage(proxy)
	if copy.SenderSettings != nil {
		message, err := copy.SenderSettings.GetInstance()
		if err != nil {
			return "", errors.New("xrayconfig: route security sender settings are invalid")
		}
		sender, ok := message.(*proxyman.SenderConfig)
		if !ok {
			return "", errors.New("xrayconfig: route security sender settings have an unexpected type")
		}
		sender.Via = nil
		if proto.Equal(sender, new(proxyman.SenderConfig)) {
			copy.SenderSettings = nil
		} else {
			copy.SenderSettings = serial.ToTypedMessage(sender)
		}
	}
	wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(copy)
	if err != nil {
		return "", err
	}
	defer clear(wire)
	hash := sha256.New()
	_, _ = hash.Write([]byte("xtier/direct-route-security/v1\x00"))
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(terminal)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(terminal))
	_, _ = hash.Write(wire)
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func localRouteSource(source netip.Addr) bool {
	interfaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Unmap() == source {
				return true
			}
		}
	}
	return false
}
