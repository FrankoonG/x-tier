package xrayconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/xraycredential"
)

// NodeSecurityPlan is immutable compilation input for the direct TLS gate. It
// contains no credentials and asserts required policy, not verified readiness.
type NodeSecurityPlan struct {
	AuthDigest          string
	AuthDeadline        time.Time
	LocalNodeID         string
	Revision            int64
	SourceDigest        [32]byte
	OutboundDescriptors map[string]string
	Peers               map[string]NodeSecurityPeer
	Outbounds           map[string]string
	Inbounds            map[string]bool
	Paths               map[string]configstore.RoutePath
}

type NodeSecurityPeer struct {
	ID                               string
	Binding                          configstore.NodeSecurityBinding
	PeerNodeID                       string
	CanDial, CanAccept               bool
	LocalInboundTag                  string
	ClientPrincipal, ServerPrincipal string
	Locator                          string
	OutboundTag                      string
}

// NodeCarrierPrincipal returns the same opaque account handle used by the
// VLESS inbound compiler. It neither authenticates a node nor exposes its UUID.
func NodeCarrierPrincipal(nodeID string, profile configstore.XrayProfile) (string, error) {
	if _, err := identity.ParseNodeID(nodeID); err != nil {
		return "", errors.New("xrayconfig: canonical node identity required")
	}
	if profile.Kind != "vless" || profile.VLESS == nil {
		return "", errors.New("xrayconfig: node security requires a VLESS carrier")
	}
	key, err := xraycredential.VLESSKey(profile.VLESS.UUID)
	if err != nil {
		return "", errors.New("xrayconfig: node carrier credential unavailable")
	}
	return accountHandle("peer", nodeID+"\x00"+key), nil
}

func compileNodeSecurity(cfg configstore.Config, compiled *Compiled) (*NodeSecurityPlan, error) {
	plan := &NodeSecurityPlan{Paths: map[string]configstore.RoutePath{}, LocalNodeID: cfg.Node.NodeID, Revision: cfg.Revision, Peers: map[string]NodeSecurityPeer{}, Outbounds: map[string]string{}, Inbounds: map[string]bool{}}
	digest, err := configstore.ContentDigest(cfg)
	if err != nil {
		return nil, err
	}
	plan.SourceDigest = digest
	plan.OutboundDescriptors = map[string]string{}
	info, err := compiled.Outbound.Info()
	if err != nil {
		return nil, err
	}
	for id, binding := range cfg.NodeSecurity {
		var peer configstore.PeerConfig
		for _, candidate := range cfg.Peers {
			if candidate.Name == binding.PeerName {
				peer = candidate
				break
			}
		}
		if peer.NodeID == "" {
			return nil, errors.New("xrayconfig: node security peer unavailable")
		}
		if _, exists := plan.Peers[peer.NodeID]; exists {
			return nil, errors.New("xrayconfig: ambiguous node security identity")
		}
		spec := NodeSecurityPeer{Locator: peer.GatewayAddr, OutboundTag: peerTag(peer.NodeID), ID: id, Binding: binding, PeerNodeID: peer.NodeID, CanDial: peer.Direction.CanDialOutbound(), CanAccept: peer.Direction.CanAcceptInbound()}
		if spec.Locator == "" {
			spec.Locator = peer.Addr
		}
		if !peer.Enabled || configstore.IsPeerCredentialQuarantined(peer) {
			spec.Binding.Enabled = false
		}
		if spec.CanAccept {
			inbound, err := configstore.ResolveNodeSecurityLocalInbound(cfg, binding.LocalInboundID)
			if err != nil {
				return nil, err
			}
			spec.LocalInboundTag = configstore.InboundRuntimeTag(inbound)
			plan.Inbounds[spec.LocalInboundTag] = true
		}
		// Missing local identity must leave a deny-only plan that can later be
		// repaired through the daemon's identity and book control commands.
		profile := cfg.XrayProfiles[peer.XrayProfileID]
		spec.ClientPrincipal, _ = NodeCarrierPrincipal(cfg.Node.NodeID, profile)
		spec.ServerPrincipal, _ = NodeCarrierPrincipal(peer.NodeID, profile)
		plan.Peers[peer.NodeID] = spec
		if spec.CanDial {
			tag := peerTag(peer.NodeID)
			plan.Outbounds[tag] = peer.NodeID
			raw, _ := json.Marshal(struct {
				Tag, Generation string
				Security        configstore.NodeSecurityBinding
			}{tag, info.SHA256, binding})
			ref := sha256.Sum256(append([]byte("xtier/secure-direct-carrier-ref/v1\x00"), raw...))
			plan.OutboundDescriptors[tag] = hex.EncodeToString(ref[:])
			for _, route := range compiled.RouteIntents {
				for _, lane := range route.Lanes {
					if lane.EntryNodeID == peer.NodeID {
						plan.Outbounds[lane.OutboundTag] = peer.NodeID
						plan.OutboundDescriptors[lane.OutboundTag] = lane.DescriptorDigest
						plan.Paths[lane.OutboundTag] = lane.Path
					}
				}
				if len(route.Lanes) == 0 && route.TerminalNodeID == peer.NodeID {
					plan.Outbounds[route.OutboundTag] = peer.NodeID
					plan.OutboundDescriptors[route.OutboundTag] = route.DescriptorDigest
				}
			}
		}
	}
	return plan, nil
}

func bindRouteNodeSecurity(cfg configstore.Config, peer configstore.PeerConfig, binding *DirectRouteBinding) error {
	for id, security := range cfg.NodeSecurity {
		if security.PeerName != peer.Name {
			continue
		}
		raw, err := json.Marshal(security)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(append([]byte("xtier/direct-node-security-policy/v1\x00"), raw...))
		binding.NodeSecurityID = id
		binding.NodeSecurityDigest = hex.EncodeToString(sum[:])
		binding.Assurance = "node_session_required"
		merged := sha256.Sum256([]byte("xtier/direct-route-secure-lifetime/v1\x00" + binding.SecurityDigest + "\x00" + binding.NodeSecurityDigest))
		binding.SecurityDigest = hex.EncodeToString(merged[:])
		return nil
	}
	return nil
}
