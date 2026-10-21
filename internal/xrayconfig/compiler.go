package xrayconfig

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	stdnet "net"
	"slices"
	"strconv"
	"time"

	"github.com/FrankoonG/x-tier/internal/carrierauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/routingpolicy"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
	"github.com/FrankoonG/x-tier/internal/xraynative"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/app/proxyman"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/proxy/socks"
	"github.com/xtls/xray-core/proxy/vless"
	vlessinbound "github.com/xtls/xray-core/proxy/vless/inbound"
	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
	"github.com/xtls/xray-core/transport/internet"
	xraytls "github.com/xtls/xray-core/transport/internet/tls"

	_ "github.com/xtls/xray-core/transport/internet/tcp"
)

const (
	EgressOutboundTag  = "xtier-egress"
	GenerationGuardTag = "xtier-generation-guard"
	UserSOCKSTag       = "xtier-user-socks"
	NodeVLESSTag       = "xtier-node-vless"
)

type RouteKind string

const (
	RouteUser         RouteKind = "user"
	RouteCarrier      RouteKind = "carrier"
	RouteNativeDirect RouteKind = "native-direct"
	RouteNativePeer   RouteKind = "native-peer"
	RouteManagedUser  RouteKind = "managed-user"
)

type InboundRoute struct {
	Kind          RouteKind
	PeerTag       string
	InboundTag    string
	RouteIntentID string
	ManagedUsers  bool
}

type Compiled struct {
	AuthDigest        string
	AuthDeadline      time.Time
	VPNConfig         *configstore.Config
	NodeSecurity      *NodeSecurityPlan
	Inbounds          []*core.InboundHandlerConfig
	Outbound          xrayrt.GenerationConfig
	Routes            map[string]InboundRoute
	PeerTags          map[string]string
	CarrierPeers      map[string]string
	Listeners         map[string]string
	RequiredListeners map[string]bool
	RouteIntents      map[string]DirectRouteBinding
	ManagedPrincipals map[string]map[string]string
	InboundIDs        map[string]string
	Users             map[string]configstore.User
	Policy            *routingpolicy.Router
}

type inboundPeerCredential struct {
	NodeID  string
	Profile configstore.XrayProfile
}

type CertificateSource = configstore.CertificateSource

func Compile(cfg configstore.Config) (Compiled, error) {
	return CompileWithCertificates(cfg, nil)
}

func CompileWithCertificates(cfg configstore.Config, certificates CertificateSource) (Compiled, error) {
	return compileWithAuthentication(cfg, certificates, nil)
}
func compileWithAuthentication(cfg configstore.Config, certificates CertificateSource, credentials *carrierauth.CompilationCredentials) (Compiled, error) {
	if err := configstore.Validate(cfg); err != nil {
		return Compiled{}, err
	}
	if err := configstore.ValidateCertificateReferences(cfg, certificates); err != nil {
		return Compiled{}, err
	}
	original := cfg
	working, authentication, err := prepareCarrierCompilation(cfg, credentials)
	if err != nil {
		return Compiled{}, err
	}
	cfg = working
	result := Compiled{
		Routes:            make(map[string]InboundRoute),
		PeerTags:          make(map[string]string),
		CarrierPeers:      make(map[string]string),
		Listeners:         make(map[string]string),
		RequiredListeners: make(map[string]bool),
		RouteIntents:      make(map[string]DirectRouteBinding),
		ManagedPrincipals: make(map[string]map[string]string),
		InboundIDs:        make(map[string]string),
		Users:             maps.Clone(cfg.Users),
	}
	outbounds := []*core.OutboundHandlerConfig{{
		Tag:           GenerationGuardTag,
		ProxySettings: serial.ToTypedMessage(&blackhole.Config{}),
	}}
	for _, peer := range cfg.Peers {
		if !peer.Enabled || !peer.Direction.CanDialOutbound() {
			continue
		}
		profile, ok := cfg.XrayProfiles[peer.XrayProfileID]
		if !ok {
			return Compiled{}, fmt.Errorf("xrayconfig: peer %q profile is missing", peer.Name)
		}
		outbound, tag, err := compileVLESSOutbound(peer, profile, certificates)
		if err != nil {
			return Compiled{}, err
		}
		outbounds = append(outbounds, outbound)
		if previous := result.PeerTags[peer.Name]; previous != "" && previous != tag {
			return Compiled{}, fmt.Errorf("xrayconfig: peer identifier %q is ambiguous", peer.Name)
		}
		if previous := result.PeerTags[peer.NodeID]; previous != "" && previous != tag {
			return Compiled{}, fmt.Errorf("xrayconfig: peer identifier %q is ambiguous", peer.NodeID)
		}
		result.PeerTags[peer.Name] = tag
		result.PeerTags[peer.NodeID] = tag
	}
	// User defaults and rule targets also create real outbounds even when the
	// target is not an inbound's own default route.
	references := map[string]bool{}
	for _, u := range cfg.Users {
		if u.Enabled && u.RouteIntentID != "" {
			references[u.RouteIntentID] = true
		}
	}
	for _, rule := range cfg.Rules {
		if rule.Enabled && rule.Action == "route" {
			references[rule.RouteIntentID] = true
		}
	}
	ids := make([]string, 0, len(references))
	for id := range references {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if intent, ok := cfg.RouteIntents[id]; !ok || !intent.Enabled {
			continue
		}
		intent := cfg.RouteIntents[id]
		if peer, _, ok := configstore.FindPeer(cfg.Peers, intent.TerminalNodeID); ok && (!peer.Enabled || configstore.IsPeerCredentialQuarantined(peer)) {
			continue
		}
		outbound, binding, err := compileRouteIntent(cfg, id, certificates)
		if err != nil {
			return Compiled{}, err
		}
		result.RouteIntents[id] = binding
		outbounds = append(outbounds, outbound...)
	}
	for _, inbound := range cfg.NodeInbound {
		tag := configstore.InboundRuntimeTag(inbound)
		result.InboundIDs[tag] = configstore.EffectiveInboundID(inbound)
		vpnService, isVPN := cfg.VPN[configstore.EffectiveInboundID(inbound)]
		if isVPN && (vpnService.Protocol == "wireguard" || vpnService.Protocol == "tun") {
			if !vpnService.Enabled {
				inbound.Enabled = false
			}
			inbound.ManagedUsers = true
			principals := map[string]string{}
			for _, assignment := range vpnService.Users {
				user := cfg.Users[assignment.UserID]
				if configstore.UserEligible(user, vpnService.Protocol, time.Now()) {
					principals[configstore.ManagedUserPrincipal(user, vpnService.Protocol)] = user.ID
				}
			}
			result.ManagedPrincipals[tag] = principals
			inbound, err = deriveVPNInbound(cfg, inbound, vpnService)
			if err != nil {
				return Compiled{}, err
			}
			if len(principals) == 0 {
				inbound.Enabled = false
			}
		} else if inbound.ManagedUsers {
			derived, principals, err := BuildManagedInbound(cfg, inbound, time.Now().UTC())
			if err != nil {
				return Compiled{}, err
			}
			inbound = derived
			result.ManagedPrincipals[tag] = principals
		}
		result.Listeners[tag] = inbound.Listen
		result.RequiredListeners[tag] = inbound.Enabled
		if !inbound.Enabled {
			continue
		}
		switch inbound.Purpose {
		case "user":
			peerTag := result.PeerTags[inbound.ExitPeer]
			if inbound.RouteIntentID != "" {
				binding, exists := result.RouteIntents[inbound.RouteIntentID]
				if !exists {
					outbound, resolved, err := compileRouteIntent(cfg, inbound.RouteIntentID, certificates)
					if err != nil {
						return Compiled{}, err
					}
					outbounds = append(outbounds, outbound...)
					binding = resolved
					result.RouteIntents[inbound.RouteIntentID] = binding
				}
				peerTag = binding.OutboundTag
			}
			if inbound.Native != nil {
				compiled, err := compileNativeInbound(inbound, tag, certificates)
				if err != nil {
					return Compiled{}, err
				}
				route := InboundRoute{Kind: RouteNativeDirect, InboundTag: tag, RouteIntentID: inbound.RouteIntentID, ManagedUsers: inbound.ManagedUsers}
				if inbound.ExitPeer != "" || inbound.RouteIntentID != "" {
					route.Kind, route.PeerTag = RouteNativePeer, peerTag
					if route.PeerTag == "" {
						return Compiled{}, errors.New("xrayconfig: inbound exit peer is unavailable")
					}
				}
				if inbound.ManagedUsers || len(cfg.Rules) != 0 || cfg.DNS != nil {
					route.Kind = RouteManagedUser
				}
				result.Inbounds = append(result.Inbounds, compiled)
				result.Routes[tag] = route
				continue
			}
			profile := cfg.XrayProfiles[inbound.XrayProfileID]
			compiled, err := compileSOCKSInbound(inbound, profile)
			if err != nil {
				return Compiled{}, err
			}
			if peerTag == "" {
				return Compiled{}, fmt.Errorf("xrayconfig: user SOCKS exit peer is unavailable")
			}
			result.Inbounds = append(result.Inbounds, compiled)
			compiled.Tag = tag
			result.Routes[tag] = InboundRoute{Kind: RouteUser, PeerTag: peerTag, InboundTag: tag, RouteIntentID: inbound.RouteIntentID}
			if len(cfg.Rules) != 0 || cfg.DNS != nil {
				chosen := result.Routes[tag]
				chosen.Kind = RouteManagedUser
				result.Routes[tag] = chosen
			}
		case "node":
			credentials, err := authentication.inboundCredentials(inbound)
			if err != nil {
				return Compiled{}, err
			}
			compiled, carrierPeers, err := compileVLESSInbound(inbound, credentials, certificates)
			if err != nil {
				return Compiled{}, err
			}
			compiled.Tag = tag
			if len(carrierPeers) != 0 {
				result.Inbounds = append(result.Inbounds, compiled)
			}
			result.Routes[tag] = InboundRoute{Kind: RouteCarrier, InboundTag: tag}
			for account, nodeID := range carrierPeers {
				result.CarrierPeers[CarrierAccountKey(tag, account)] = nodeID
			}
		default:
			return Compiled{}, fmt.Errorf("xrayconfig: inbound %q has unsupported purpose %q", inbound.Kind, inbound.Purpose)
		}
	}
	authentication.finalizeOutbounds(&result, outbounds)
	generation, err := xrayrt.NewGenerationConfig(outbounds)
	if err != nil {
		return Compiled{}, err
	}
	result.Outbound = generation
	policy, err := BuildRoutingPolicy(context.Background(), cfg, certificates)
	if err != nil {
		return Compiled{}, err
	}
	result.Policy = policy
	rawVPN, _ := json.Marshal(original)
	defer clear(rawVPN)
	var detachedVPN configstore.Config
	if json.Unmarshal(rawVPN, &detachedVPN) != nil {
		_ = policy.Close(context.Background())
		return Compiled{}, errors.New("xrayconfig: invalid VPN snapshot")
	}
	result.VPNConfig = &detachedVPN
	result.NodeSecurity, err = compileNodeSecurity(original, &result)
	if err != nil {
		if result.Policy != nil {
			_ = result.Policy.Close(context.Background())
		}
		return Compiled{}, err
	}
	authentication.finalizePlan(result.NodeSecurity)
	return result, nil
}

func BuildRoutingPolicy(ctx context.Context, cfg configstore.Config, source CertificateSource) (*routingpolicy.Router, error) {
	options := routingpolicy.Options{}
	if len(cfg.GeoData) != 0 {
		store, ok := source.(*statestore.Store)
		if !ok {
			return nil, errors.New("xrayconfig: protected geodata store required")
		}
		assets, err := geoassets.New(store)
		if err != nil {
			return nil, err
		}
		provider, err := assets.Provider(cfg.GeoData)
		if err != nil {
			return nil, err
		}
		options.Assets = provider
	}
	return routingpolicy.Build(ctx, cfg, options)
}

// Legacy handles retain their old key so existing sessions and snapshots keep
// their identity. Named listeners scope the account to their inbound tag.
func CarrierAccountKey(tag, account string) string {
	if tag == NodeVLESSTag {
		return account
	}
	return tag + "\x00" + account
}

func compileNativeInbound(inbound configstore.InboundConfig, tag string, source CertificateSource) (*core.InboundHandlerConfig, error) {
	config := xraynative.Config{Protocol: configstore.EffectiveInboundProtocol(inbound), Listen: inbound.Listen, Tag: tag,
		ManagedUsers: inbound.ManagedUsers,
		Settings:     inbound.Native.Settings, StreamSettings: inbound.Native.StreamSettings, Sniffing: inbound.Native.Sniffing}
	if inbound.CertificateID != "" {
		if source == nil {
			return nil, errors.New("xrayconfig: certificate source is unavailable")
		}
		var err error
		config.TLSCertificate, config.TLSPrivateKey, err = source.LoadCertificate(inbound.CertificateID)
		if err != nil {
			return nil, errors.New("xrayconfig: inbound certificate is unavailable")
		}
		defer clear(config.TLSPrivateKey)
	}
	compiled, err := xraynative.Build(config)
	if err != nil {
		return nil, fmt.Errorf("xrayconfig: inbound %s configuration is invalid: %w", configstore.EffectiveInboundID(inbound), err)
	}
	return compiled, nil
}

func ValidateProfile(profile configstore.XrayProfile) error {
	switch profile.Kind {
	case "vless":
		if profile.VLESS == nil {
			return errors.New("xrayconfig: vless settings required")
		}
		if _, err := xraycredential.VLESSKey(profile.VLESS.UUID); err != nil {
			return fmt.Errorf("xrayconfig: invalid vless credential: %w", err)
		}
		if err := configstore.ValidateVLESSTransport(*profile.VLESS); err != nil {
			return fmt.Errorf("xrayconfig: %w", err)
		}
	case "socks":
		if profile.SOCKS == nil {
			return errors.New("xrayconfig: socks settings required")
		}
		if (profile.SOCKS.Username == "") != (profile.SOCKS.Password == "") {
			return errors.New("xrayconfig: SOCKS username and password must be set together")
		}
	default:
		return fmt.Errorf("xrayconfig: profile kind %q is unavailable", profile.Kind)
	}
	return nil
}

// CompileProfile validates a supported profile with the same protobuf builders
// used by the live data plane, without opening any listeners or connections.
func CompileProfile(profile configstore.XrayProfile) error {
	return CompileProfileWithCertificates(profile, nil)
}

func CompileProfileWithCertificates(profile configstore.XrayProfile, certificates CertificateSource) error {
	if profile.Kind == "vless" && profile.VLESS != nil && profile.VLESS.CredentialMode == "pairwise" {
		if profile.VLESS.UUID != "" {
			return errors.New("xrayconfig: pairwise transport profile contains static credentials")
		}
		copy := *profile.VLESS
		copy.CredentialMode = ""
		copy.UUID = pairwiseCompilationPlaceholder("validation-only")
		profile.VLESS = &copy
	}
	if err := ValidateProfile(profile); err != nil {
		return err
	}
	switch profile.Kind {
	case "vless":
		inbound := configstore.InboundConfig{
			Kind:    "node-vless",
			Purpose: "node",
			Listen:  "127.0.0.1:1",
			Enabled: true,
		}
		if _, _, err := compileVLESSInbound(inbound, []inboundPeerCredential{{
			NodeID: "profile-validation-peer", Profile: profile,
		}}); err != nil {
			return err
		}
		peer := configstore.PeerConfig{
			Name:          "profile-validation",
			NodeID:        "profile-validation-node",
			GatewayAddr:   "127.0.0.1:1",
			XrayProfileID: profile.ID,
		}
		_, _, err := compileVLESSOutbound(peer, profile, certificates)
		return err
	case "socks":
		_, err := compileSOCKSInbound(configstore.InboundConfig{
			Kind:          "socks",
			Purpose:       "user",
			Listen:        "127.0.0.1:1",
			Enabled:       true,
			XrayProfileID: profile.ID,
		}, profile)
		return err
	default:
		return fmt.Errorf("xrayconfig: profile kind %q is unavailable", profile.Kind)
	}
}

func compileSOCKSInbound(inbound configstore.InboundConfig, profile configstore.XrayProfile) (*core.InboundHandlerConfig, error) {
	if inbound.Kind != "socks" || profile.Kind != "socks" {
		return nil, errors.New("xrayconfig: incompatible SOCKS inbound")
	}
	if err := ValidateProfile(profile); err != nil {
		return nil, err
	}
	if profile.SOCKS.Username == "" || profile.SOCKS.Password == "" {
		return nil, errors.New("xrayconfig: SOCKS authentication is required")
	}
	if err := configstore.ValidateIsolatedPlaintextEndpoint(inbound.Listen); err != nil {
		return nil, fmt.Errorf("xrayconfig: SOCKS plaintext listen scope: %w", err)
	}
	receiver, err := receiverConfig(inbound.Listen)
	if err != nil {
		return nil, fmt.Errorf("xrayconfig: SOCKS listen: %w", err)
	}
	server := &socks.ServerConfig{
		AuthType:   socks.AuthType_PASSWORD,
		Accounts:   map[string]string{profile.SOCKS.Username: profile.SOCKS.Password},
		UdpEnabled: false,
	}
	return &core.InboundHandlerConfig{
		Tag:              UserSOCKSTag,
		ReceiverSettings: serial.ToTypedMessage(receiver),
		ProxySettings:    serial.ToTypedMessage(server),
	}, nil
}

func compileVLESSInbound(inbound configstore.InboundConfig, peers []inboundPeerCredential, sources ...CertificateSource) (*core.InboundHandlerConfig, map[string]string, error) {
	if configstore.EffectiveInboundProtocol(inbound) != "vless" || inbound.Purpose != "node" || inbound.XrayProfileID != "" {
		return nil, nil, errors.New("xrayconfig: incompatible node VLESS inbound")
	}
	if inbound.CertificateID == "" {
		if err := configstore.ValidateIsolatedPlaintextEndpoint(inbound.Listen); err != nil {
			return nil, nil, fmt.Errorf("xrayconfig: VLESS plaintext listen scope: %w", err)
		}
	}
	receiver, err := receiverConfig(inbound.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("xrayconfig: VLESS listen: %w", err)
	}
	if inbound.CertificateID != "" {
		source := firstCertificateSource(sources)
		if source == nil {
			return nil, nil, errors.New("xrayconfig: TLS certificate source is unavailable")
		}
		certificate, key, err := source.LoadCertificate(inbound.CertificateID)
		if err != nil {
			return nil, nil, errors.New("xrayconfig: TLS certificate is unavailable")
		}
		if err := configstore.ValidateServerCertificate(certificate, key, time.Now()); err != nil {
			clear(key)
			return nil, nil, errors.New("xrayconfig: TLS server certificate is invalid")
		}
		receiver.StreamSettings = tlsStream(&xraytls.Config{
			MinVersion:  "1.2",
			Certificate: []*xraytls.Certificate{{Certificate: certificate, Key: key, Usage: xraytls.Certificate_ENCIPHERMENT, OneTimeLoading: true}},
		})
	}
	users := make([]*protocol.User, 0, len(peers))
	identities := make(map[string]string, len(peers))
	credentials := make(map[string]string, len(peers))
	for _, peer := range peers {
		if peer.NodeID == "" {
			return nil, nil, errors.New("xrayconfig: inbound peer node identity is required")
		}
		if err := ValidateProfile(peer.Profile); err != nil {
			return nil, nil, fmt.Errorf("xrayconfig: inbound peer %q: %w", peer.NodeID, err)
		}
		credentialKey, err := xraycredential.VLESSKey(peer.Profile.VLESS.UUID)
		if err != nil {
			return nil, nil, fmt.Errorf("xrayconfig: inbound peer %q credential: %w", peer.NodeID, err)
		}
		if previous := credentials[credentialKey]; previous != "" && previous != peer.NodeID {
			return nil, nil, fmt.Errorf("xrayconfig: inbound peers %q and %q reuse a VLESS credential", previous, peer.NodeID)
		}
		credentials[credentialKey] = peer.NodeID
		handle := accountHandle("peer", peer.NodeID+"\x00"+credentialKey)
		identities[handle] = peer.NodeID
		users = append(users, &protocol.User{
			Email: handle,
			Account: serial.ToTypedMessage(&vless.Account{
				Id: peer.Profile.VLESS.UUID, Encryption: "none",
			}),
		})
	}
	return &core.InboundHandlerConfig{
		Tag:              NodeVLESSTag,
		ReceiverSettings: serial.ToTypedMessage(receiver),
		ProxySettings:    serial.ToTypedMessage(&vlessinbound.Config{Users: users}),
	}, identities, nil
}

func inboundPeerCredentials(cfg configstore.Config) ([]inboundPeerCredential, error) {
	result := make([]inboundPeerCredential, 0)
	for _, peer := range cfg.Peers {
		if !peer.Enabled || !peer.Direction.CanAcceptInbound() {
			continue
		}
		profile, ok := cfg.XrayProfiles[peer.XrayProfileID]
		if !ok || profile.Kind != "vless" || profile.VLESS == nil {
			return nil, fmt.Errorf("xrayconfig: inbound peer %q profile is missing or incompatible", peer.Name)
		}
		result = append(result, inboundPeerCredential{NodeID: peer.NodeID, Profile: profile})
	}
	return result, nil
}

func compileVLESSOutbound(peer configstore.PeerConfig, profile configstore.XrayProfile, sources ...CertificateSource) (*core.OutboundHandlerConfig, string, error) {
	if profile.Kind != "vless" || profile.VLESS == nil {
		return nil, "", fmt.Errorf("xrayconfig: peer %q: incompatible VLESS profile", peer.Name)
	}
	if err := ValidateProfile(profile); err != nil {
		return nil, "", fmt.Errorf("xrayconfig: peer %q: %w", peer.Name, err)
	}
	credentialKey, err := xraycredential.VLESSKey(profile.VLESS.UUID)
	if err != nil {
		return nil, "", fmt.Errorf("xrayconfig: peer %q credential: %w", peer.Name, err)
	}
	address := peer.GatewayAddr
	if address == "" {
		address = peer.Addr
	}
	if profile.VLESS.Security == "none" {
		if err := configstore.ValidateIsolatedPlaintextEndpoint(address); err != nil {
			return nil, "", fmt.Errorf("xrayconfig: peer %q plaintext scope: %w", peer.Name, err)
		}
	}
	host, port, err := splitEndpoint(address)
	if err != nil {
		return nil, "", fmt.Errorf("xrayconfig: peer %q address: %w", peer.Name, err)
	}
	tag := peerTag(peer.NodeID)
	var sender *proxyman.SenderConfig
	if profile.VLESS.Security == "tls" {
		settings := &xraytls.Config{ServerName: profile.VLESS.ServerName, MinVersion: "1.2"}
		if id := profile.VLESS.CACertificateID; id != "" {
			source := firstCertificateSource(sources)
			if source == nil {
				return nil, "", errors.New("xrayconfig: TLS trust source is unavailable")
			}
			certificate, err := source.LoadTrustAnchors(id)
			if err != nil {
				return nil, "", errors.New("xrayconfig: TLS trust certificate is unavailable")
			}
			if err := configstore.ValidateTrustCertificates(certificate, time.Now()); err != nil {
				return nil, "", errors.New("xrayconfig: TLS trust certificate is invalid")
			}
			settings.DisableSystemRoot = true
			settings.Certificate = []*xraytls.Certificate{{Certificate: certificate, Usage: xraytls.Certificate_AUTHORITY_VERIFY, OneTimeLoading: true}}
		}
		sender = &proxyman.SenderConfig{StreamSettings: tlsStream(settings)}
	}
	outbound := &core.OutboundHandlerConfig{
		Tag: tag,
		ProxySettings: serial.ToTypedMessage(&vlessoutbound.Config{Vnext: &protocol.ServerEndpoint{
			Address: xnet.NewIPOrDomain(xnet.ParseAddress(host)),
			Port:    uint32(port),
			User: &protocol.User{
				Email: accountHandle("node", peer.NodeID+"\x00"+credentialKey),
				Account: serial.ToTypedMessage(&vless.Account{
					Id:         profile.VLESS.UUID,
					Encryption: "none",
				}),
			},
		}}),
	}
	if sender != nil {
		outbound.SenderSettings = serial.ToTypedMessage(sender)
	}
	return outbound, tag, nil
}

func firstCertificateSource(sources []CertificateSource) CertificateSource {
	if len(sources) == 0 {
		return nil
	}
	return sources[0]
}

func tlsStream(settings *xraytls.Config) *internet.StreamConfig {
	security := serial.ToTypedMessage(settings)
	return &internet.StreamConfig{ProtocolName: "tcp", SecurityType: security.Type, SecuritySettings: []*serial.TypedMessage{security}}
}

func receiverConfig(address string) (*proxyman.ReceiverConfig, error) {
	host, port, err := splitEndpoint(address)
	if err != nil {
		return nil, err
	}
	ip := stdnet.ParseIP(host)
	if ip == nil {
		return nil, errors.New("listen host must be an IP literal")
	}
	return &proxyman.ReceiverConfig{
		PortList: &xnet.PortList{Range: []*xnet.PortRange{xnet.SinglePortRange(xnet.Port(port))}},
		Listen:   xnet.NewIPOrDomain(xnet.IPAddress(ip)),
	}, nil
}

func splitEndpoint(address string) (string, uint16, error) {
	host, rawPort, err := stdnet.SplitHostPort(address)
	if err != nil || host == "" {
		return "", 0, errors.New("host:port required")
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return "", 0, errors.New("port is out of range")
	}
	return host, uint16(port), nil
}

func peerTag(nodeID string) string {
	digest := sha256.Sum256([]byte(nodeID))
	return "peer-" + hex.EncodeToString(digest[:12])
}

func accountHandle(kind, id string) string {
	digest := sha256.Sum256([]byte(kind + "\x00" + id))
	return "x" + kind[:1] + "." + hex.EncodeToString(digest[:12])
}
