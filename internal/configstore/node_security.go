package configstore

import (
	"encoding/hex"
	"slices"
	"strings"

	"github.com/FrankoonG/x-tier/internal/identity"
)

const NodeSecurityVersion uint32 = 1
const NodeSecurityDirectV1 = "direct-v1"
const MaxNodeSecurityBindings = 4096

// NodeSecurityBinding selects required security for one directly managed peer.
// This is configuration, not book membership, a grant, verified Presence, or
// runtime readiness. An enabled binding must never permit bearer fallback when
// its required runtime verification is unavailable or fails.
//
// Inbound references are resource IDs (EffectiveInboundID), not runtime tags.
// LocalInboundID is required only for inbound-capable peers. RemoteInboundID
// and ExpectedRuntimeInstanceID are required only for outbound-capable peers.
type NodeSecurityBinding struct {
	CredentialMode            string `json:"credential_mode,omitempty"`
	Version                   uint32 `json:"version"`
	Mode                      string `json:"mode"`
	BookID                    string `json:"book_id"`
	PeerName                  string `json:"peer_name"`
	LocalInboundID            string `json:"local_inbound_id,omitempty"`
	RemoteInboundID           string `json:"remote_inbound_id,omitempty"`
	ExpectedRuntimeInstanceID string `json:"expected_runtime_instance_id,omitempty"`
	Enabled                   bool   `json:"enabled"`
	AllowRelay                bool   `json:"allow_relay,omitempty"`
}

type PublicNodeSecurityBinding struct {
	ID      string              `json:"id"`
	Binding NodeSecurityBinding `json:"binding"`
}

func canonicalNodeSecurityHex(value string, size int) bool {
	if len(value) != size*2 || strings.ToLower(value) != value {
		return false
	}
	raw, err := hex.DecodeString(value)
	if err != nil {
		return false
	}
	var nonzero byte
	for _, v := range raw {
		nonzero |= v
	}
	return nonzero != 0
}

// ResolveNodeSecurityLocalInbound returns the actual configured carrier, which
// runtime code can translate with InboundRuntimeTag. A disabled carrier remains
// a valid reference: administrative disable must not require removing security.
func ResolveNodeSecurityLocalInbound(cfg Config, id string) (InboundConfig, error) {
	if !ValidInboundID(id) {
		return InboundConfig{}, configErrorf("config.node_security_inbound_invalid")
	}
	var found InboundConfig
	count := 0
	for _, inbound := range cfg.NodeInbound {
		if EffectiveInboundID(inbound) != id {
			continue
		}
		count++
		found = inbound
	}
	if count != 1 || found.Purpose != "node" || EffectiveInboundProtocol(found) != "vless" || found.Native != nil || found.ManagedUsers || found.XrayProfileID != "" || found.ExitPeer != "" || found.RouteIntentID != "" {
		return InboundConfig{}, configErrorf("config.node_security_inbound_invalid")
	}
	if found.ID == "" && found.Kind != "node-vless" {
		return InboundConfig{}, configErrorf("config.node_security_inbound_invalid")
	}
	if validateInbound(found, cfg.XrayProfiles, cfg.Peers) != nil {
		return InboundConfig{}, configErrorf("config.node_security_inbound_invalid")
	}
	return found, nil
}

// ValidateNodeSecurity checks only durable shape and configured references.
// It deliberately does not query the book store or claim that expected runtime
// IDs have been authenticated. Runtime must compare them with accepted Presence.
func ValidateNodeSecurity(cfg Config) error {
	if len(cfg.NodeSecurity) > MaxNodeSecurityBindings {
		return configErrorf("config.node_security_limit")
	}
	peers := map[string]PeerConfig{}
	duplicate := map[string]bool{}
	for _, peer := range cfg.Peers {
		if _, exists := peers[peer.Name]; exists {
			duplicate[peer.Name] = true
		}
		peers[peer.Name] = peer
	}
	seenPeers := map[string]bool{}
	ids := make([]string, 0, len(cfg.NodeSecurity))
	for id := range cfg.NodeSecurity {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		binding := cfg.NodeSecurity[id]
		if binding.CredentialMode != "" && binding.CredentialMode != "static" && binding.CredentialMode != "pairwise" {
			return configErrorf("config.node_security_credential_mode_invalid")
		}
		if !ValidInboundID(id) || binding.Version != NodeSecurityVersion || binding.Mode != NodeSecurityDirectV1 || !canonicalNodeSecurityHex(binding.BookID, 32) || binding.PeerName == "" {
			return configErrorf("config.node_security_invalid")
		}
		peer, exists := peers[binding.PeerName]
		if !exists || duplicate[binding.PeerName] || peer.Name != binding.PeerName {
			return configErrorf("config.node_security_peer_required")
		}
		if _, err := identity.ParseNodeID(peer.NodeID); err != nil {
			return configErrorf("config.node_security_peer_identity_required")
		}
		if !peer.Direction.CanAcceptInbound() && !peer.Direction.CanDialOutbound() {
			return configErrorf("config.node_security_direction_invalid")
		}
		if seenPeers[binding.PeerName] {
			return configErrorf("config.node_security_peer_conflict")
		}
		seenPeers[binding.PeerName] = true
		if peer.Direction.CanAcceptInbound() {
			if _, err := ResolveNodeSecurityLocalInbound(cfg, binding.LocalInboundID); err != nil {
				return err
			}
		} else if binding.LocalInboundID != "" {
			return configErrorf("config.node_security_unused_direction")
		}
		if peer.Direction.CanDialOutbound() {
			if !ValidInboundID(binding.RemoteInboundID) || !canonicalNodeSecurityHex(binding.ExpectedRuntimeInstanceID, 16) {
				return configErrorf("config.node_security_remote_required")
			}
		} else if binding.RemoteInboundID != "" || binding.ExpectedRuntimeInstanceID != "" {
			return configErrorf("config.node_security_unused_direction")
		}
	}
	return validatePairwiseProfileReferences(cfg)
}

func validatePairwiseProfileReferences(cfg Config) error {
	mode := map[string]string{}
	for _, binding := range cfg.NodeSecurity {
		mode[binding.PeerName] = binding.CredentialMode
	}
	var walk func([]PeerConfig, bool) error
	walk = func(peers []PeerConfig, direct bool) error {
		for _, peer := range peers {
			profile := cfg.XrayProfiles[peer.XrayProfileID]
			if profile.Kind == "vless" && profile.VLESS != nil && profile.VLESS.CredentialMode == "pairwise" && (!direct || mode[peer.Name] != "pairwise") {
				return configErrorf("config.pairwise_profile_binding_required")
			}
			if err := walk(peer.Children, false); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(cfg.Peers, true); err != nil {
		return err
	}
	for _, inbound := range cfg.NodeInbound {
		if profile := cfg.XrayProfiles[inbound.XrayProfileID]; profile.VLESS != nil && profile.VLESS.CredentialMode == "pairwise" {
			return configErrorf("config.pairwise_profile_node_only")
		}
	}
	return nil
}

func PublicNodeSecurityBindings(cfg Config) []PublicNodeSecurityBinding {
	ids := make([]string, 0, len(cfg.NodeSecurity))
	for id := range cfg.NodeSecurity {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	result := make([]PublicNodeSecurityBinding, 0, len(ids))
	for _, id := range ids {
		result = append(result, PublicNodeSecurityBinding{ID: id, Binding: cfg.NodeSecurity[id]})
	}
	return result
}

func PutNodeSecurity(source Config, id string, binding NodeSecurityBinding) (Config, error) {
	if !ValidInboundID(id) {
		return Config{}, configErrorf("config.node_security_invalid")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	if candidate.NodeSecurity == nil {
		candidate.NodeSecurity = map[string]NodeSecurityBinding{}
	}
	candidate.NodeSecurity[id] = binding
	if err := ValidateNodeSecurity(candidate); err != nil {
		return Config{}, err
	}
	if err := Validate(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}

func RemoveNodeSecurity(source Config, id string) (Config, error) {
	if _, exists := source.NodeSecurity[id]; !exists {
		return Config{}, configErrorf("config.node_security_unknown")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	delete(candidate.NodeSecurity, id)
	if err := ValidateNodeSecurity(candidate); err != nil {
		return Config{}, err
	}
	if err := Validate(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
