package configstore

import (
	"crypto/sha256"
	"maps"
	"net"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/xraycarrierprofile"
)

const MaxCarrierProfiles = 4096

func ValidateCarrierProfiles(cfg Config) error {
	if len(cfg.CarrierProfiles) > MaxCarrierProfiles {
		return configErrorf("config.carrier_profile_limit")
	}
	for id, profile := range cfg.CarrierProfiles {
		if !ValidInboundID(id) || xraycarrierprofile.Validate(profile) != nil {
			return configErrorf("config.carrier_profile_invalid")
		}
		if _, exists := cfg.XrayProfiles[id]; exists {
			return configErrorf("config.carrier_profile_namespace_conflict")
		}
	}
	bindings := map[string]NodeSecurityBinding{}
	for _, binding := range cfg.NodeSecurity {
		bindings[binding.PeerName] = binding
	}
	secrets := map[[32]byte]string{}
	for _, profile := range cfg.XrayProfiles {
		if profile.Kind == "vless" && profile.VLESS != nil && profile.VLESS.UUID != "" {
			secrets[sha256.Sum256([]byte(profile.VLESS.UUID))] = "legacy-node"
		}
	}
	for _, peer := range cfg.Peers {
		profile, ok := cfg.CarrierProfiles[peer.XrayProfileID]
		if !ok {
			continue
		}
		if validateCarrierPeer(peer, profile) != nil {
			return configErrorf("config.carrier_peer_invalid")
		}
		if peer.Enabled {
			binding, exists := bindings[peer.Name]
			if !exists || !binding.Enabled || binding.Mode != NodeSecurityDirectV1 || binding.CredentialMode != profile.CredentialMode {
				return configErrorf("config.carrier_node_security_required")
			}
			if _, err := identity.ParseNodeID(peer.NodeID); err != nil {
				return configErrorf("config.carrier_node_identity_required")
			}
		}
		if profile.Credential != "" {
			key := sha256.Sum256([]byte(profile.Credential))
			if owner, exists := secrets[key]; exists && owner != peer.NodeID {
				return configErrorf("config.carrier_credential_conflict")
			}
			secrets[key] = peer.NodeID
		}
	}
	for _, profile := range cfg.CarrierProfiles {
		for _, secret := range []string{profile.Credential, profile.ServerKey} {
			if secret != "" {
				key := sha256.Sum256([]byte(secret))
				if _, exists := secrets[key]; !exists {
					secrets[key] = "reserved-node"
				}
			}
		}
	}
	for _, user := range cfg.Users {
		for _, credential := range user.Credentials {
			if credential.Secret != "" {
				if _, collision := secrets[sha256.Sum256([]byte(credential.Secret))]; collision {
					return configErrorf("config.carrier_user_credential_conflict")
				}
			}
		}
	}
	for _, in := range cfg.NodeInbound {
		if in.CarrierProfileID != "" {
			if err := validateCarrierInbound(in, cfg.CarrierProfiles, cfg.Peers); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateCarrierPeer(peer PeerConfig, profile xraycarrierprofile.Profile) error {
	if xraycarrierprofile.Validate(profile) != nil {
		return configErrorf("config.carrier_profile_invalid")
	}
	if peer.Enabled && profile.CredentialMode == "static" && profile.Credential == "" {
		return configErrorf("config.carrier_static_credential_required")
	}
	if peer.Enabled && peer.Direction.CanDialOutbound() {
		endpoint := peer.GatewayAddr
		if endpoint == "" {
			endpoint = peer.Addr
		}
		if ValidateTLSRemoteEndpoint(endpoint) != nil {
			return configErrorf("config.carrier_endpoint_invalid")
		}
	}
	return nil
}
func validateCarrierInbound(in InboundConfig, profiles map[string]xraycarrierprofile.Profile, peers []PeerConfig) error {
	profile, ok := profiles[in.CarrierProfileID]
	if !ok {
		return configErrorf("config.carrier_profile_unknown")
	}
	if !ValidInboundID(in.ID) || in.Kind != "" && in.Kind != profile.Protocol || in.Protocol != profile.Protocol || in.Native != nil || in.XrayProfileID != "" || in.CertificateID != "" {
		return configErrorf("config.carrier_inbound_invalid")
	}
	if in.Purpose != "node" && in.Purpose != "user" && in.Purpose != "both" {
		return configErrorf("config.carrier_inbound_purpose_invalid")
	}
	if in.Purpose == "both" && profile.Protocol == "shadowsocks-2022" {
		return configErrorf("config.carrier_mixed_realm_unsupported")
	}
	if in.Purpose == "node" && (in.ManagedUsers || in.ExitPeer != "" || in.RouteIntentID != "") {
		return configErrorf("config.carrier_node_routing_forbidden")
	}
	if in.Purpose != "node" && !in.ManagedUsers {
		return configErrorf("config.carrier_user_management_required")
	}
	if in.Listen != "" {
		host, _, err := net.SplitHostPort(in.Listen)
		if err != nil || net.ParseIP(host) == nil || ValidateTLSListenEndpoint(in.Listen) != nil {
			return configErrorf("config.carrier_listen_invalid")
		}
	}
	if in.Enabled && in.Listen == "" {
		return configErrorf("config.carrier_listen_required")
	}
	if xraycarrierprofile.Public(profile).Security == "tls" && profile.CertificateID == "" {
		return configErrorf("config.carrier_certificate_required")
	}
	if in.ExitPeer != "" {
		peer, _, found := FindPeer(peers, in.ExitPeer)
		if !found || in.Enabled && (!peer.Enabled || !peer.Direction.CanDialOutbound()) {
			return configErrorf("config.carrier_exit_unavailable")
		}
	}
	return nil
}

// ValidateCarrierUserBinding is a shape/reference check for managed users on a
// carrier listener. Actual credentials are compiled into a separate user realm.
func ValidateCarrierUserBinding(cfg Config, in InboundConfig, user User) error {
	profile, ok := cfg.CarrierProfiles[in.CarrierProfileID]
	if !ok || in.Purpose == "node" || !in.ManagedUsers {
		return configErrorf("config.carrier_user_inbound_invalid")
	}
	credential, ok := user.Credentials[profile.Protocol]
	if !ok || credential.Kind != xraycarrierprofile.CredentialKind(profile.Protocol) {
		return configErrorf("config.carrier_user_credential_required")
	}
	if profile.Protocol == "shadowsocks-2022" && credential.Method != profile.Method {
		return configErrorf("config.carrier_user_method_mismatch")
	}
	if !credential.Enabled && credential.Secret == "" {
		return nil
	}
	if xraycarrierprofile.ValidateAccount(profile, xraycarrierprofile.Account{Handle: ManagedUserPrincipal(user, profile.Protocol), Kind: credential.Kind, Secret: credential.Secret}) != nil {
		return configErrorf("config.carrier_user_credential_invalid")
	}
	return nil
}

type PublicCarrierProfile struct {
	ID      string                           `json:"id"`
	Profile xraycarrierprofile.PublicProfile `json:"profile"`
}

func PublicCarrierProfiles(cfg Config) []PublicCarrierProfile {
	ids := make([]string, 0, len(cfg.CarrierProfiles))
	for id := range cfg.CarrierProfiles {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]PublicCarrierProfile, 0, len(ids))
	for _, id := range ids {
		out = append(out, PublicCarrierProfile{ID: id, Profile: xraycarrierprofile.Public(cfg.CarrierProfiles[id])})
	}
	return out
}
func PutCarrierProfile(source Config, id string, profile xraycarrierprofile.Profile) (Config, error) {
	if !ValidInboundID(id) {
		return Config{}, configErrorf("config.carrier_profile_invalid")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	candidate.CarrierProfiles = maps.Clone(candidate.CarrierProfiles)
	if candidate.CarrierProfiles == nil {
		candidate.CarrierProfiles = map[string]xraycarrierprofile.Profile{}
	}
	candidate.CarrierProfiles[id] = xraycarrierprofile.Clone(profile)
	if err = Validate(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
func RemoveCarrierProfile(source Config, id string) (Config, error) {
	if _, exists := source.CarrierProfiles[id]; !exists {
		return Config{}, configErrorf("config.carrier_profile_unknown")
	}
	if LocalProfileInUse(source, id) {
		return Config{}, configErrorf("config.carrier_profile_in_use")
	}
	candidate, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	candidate.CarrierProfiles = maps.Clone(candidate.CarrierProfiles)
	delete(candidate.CarrierProfiles, id)
	if err = Validate(candidate); err != nil {
		return Config{}, err
	}
	return candidate, nil
}
