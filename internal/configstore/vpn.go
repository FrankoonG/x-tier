package configstore

import (
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
)

const VPNVersion uint32 = 1
const MaxVPNs = 64

// VPNService is private configuration. ID is also its managed-user inbound ID.
// WireGuard/TUN reference an existing native inbound of the same ID. IPsec
// services own their Linux processes and interfaces separately from Xray.
type VPNService struct {
	Version       uint32           `json:"version"`
	ID            string           `json:"id"`
	Enabled       bool             `json:"enabled"`
	Protocol      string           `json:"protocol"`
	Listen        string           `json:"listen,omitempty"`
	Pool          string           `json:"pool,omitempty"`
	MTU           uint16           `json:"mtu,omitempty"`
	DNS           []string         `json:"dns,omitempty"`
	LocalID       string           `json:"local_id,omitempty"`
	Auth          string           `json:"auth,omitempty"`
	CertificateID string           `json:"certificate_id,omitempty"`
	PSK           string           `json:"psk,omitempty"`
	Users         []VPNUserBinding `json:"users"`
}

// Addresses constrain packets only after authentication has identified UserID.
// They never grant authority to packets arriving from an arbitrary interface.
type VPNUserBinding struct {
	UserID    string   `json:"user_id"`
	Addresses []string `json:"addresses"`
}

func (VPNService) String() string   { return "[REDACTED VPN service]" }
func (VPNService) GoString() string { return "[REDACTED VPN service]" }

type PublicVPNService struct {
	Version       uint32           `json:"version"`
	ID            string           `json:"id"`
	Enabled       bool             `json:"enabled"`
	Protocol      string           `json:"protocol"`
	Listen        string           `json:"listen,omitempty"`
	Pool          string           `json:"pool,omitempty"`
	MTU           uint16           `json:"mtu,omitempty"`
	DNS           []string         `json:"dns,omitempty"`
	LocalID       string           `json:"local_id,omitempty"`
	Auth          string           `json:"auth,omitempty"`
	CertificateID string           `json:"certificate_id,omitempty"`
	PSKConfigured bool             `json:"psk_configured"`
	Users         []VPNUserBinding `json:"users"`
}

func PublicVPN(s VPNService) PublicVPNService {
	u := make([]VPNUserBinding, len(s.Users))
	for i, b := range s.Users {
		u[i] = VPNUserBinding{UserID: b.UserID, Addresses: slices.Clone(b.Addresses)}
	}
	return PublicVPNService{Version: s.Version, ID: s.ID, Enabled: s.Enabled, Protocol: s.Protocol, Listen: s.Listen, Pool: s.Pool, MTU: s.MTU, DNS: slices.Clone(s.DNS), LocalID: s.LocalID, Auth: s.Auth, CertificateID: s.CertificateID, PSKConfigured: s.PSK != "", Users: u}
}

func PublicVPNs(cfg Config) []PublicVPNService {
	ids := make([]string, 0, len(cfg.VPN))
	for id := range cfg.VPN {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]PublicVPNService, 0, len(ids))
	for _, id := range ids {
		out = append(out, PublicVPN(cfg.VPN[id]))
	}
	return out
}

func VPNCredentialKind(protocol string) string {
	switch protocol {
	case "l2tp", "ikev2":
		return "password"
	case "wireguard":
		return "wireguard-key"
	case "tun":
		return "local-binding"
	}
	return ""
}

// ValidateVPNCredential is used before native-Xray account validation: these
// credentials are consumed by their authenticated VPN stack, not an L7 account.
func ValidateVPNCredential(u User, protocol string, c UserCredential) (string, error) {
	if VPNCredentialKind(protocol) == "" || c.Kind != VPNCredentialKind(protocol) || c.Method != "" {
		return "", configErrorf("config.vpn_credential_kind_invalid")
	}
	if c.Secret == "" && !c.Enabled {
		return "", nil
	}
	if !userText(c.Secret, 255, false) {
		return "", configErrorf("config.vpn_credential_invalid")
	}
	if protocol == "l2tp" || protocol == "ikev2" {
		// Avoid PPP wildcard names and strongSwan identity-type/wildcard syntax.
		// Configuring a VPN account deliberately uses one exact simple identity.
		if len(u.Username) == 0 || len(u.Username) > 128 {
			return "", configErrorf("config.vpn_principal_invalid")
		}
		for _, r := range u.Username {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-') {
				return "", configErrorf("config.vpn_principal_invalid")
			}
		}
		// pppd interprets a leading @ as a secret-file reference even when quoted.
		if protocol == "l2tp" && strings.HasPrefix(c.Secret, "@") {
			return "", configErrorf("config.vpn_credential_invalid")
		}
	}
	switch protocol {
	case "wireguard":
		key, err := base64.StdEncoding.DecodeString(c.Secret)
		if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != c.Secret {
			return "", configErrorf("config.vpn_wireguard_key_invalid")
		}
		var n byte
		for _, b := range key {
			n |= b
		}
		if n == 0 {
			return "", configErrorf("config.vpn_wireguard_key_invalid")
		}
		return c.Secret, nil
	case "tun":
		if !ValidInboundID(c.Secret) {
			return "", configErrorf("config.vpn_local_binding_invalid")
		}
		return c.Secret, nil
	default:
		return u.Username, nil
	}
}

func ValidateVPNUserBinding(cfg Config, id string, u User) error {
	s, ok := cfg.VPN[id]
	if !ok || s.ID != id {
		return configErrorf("config.vpn_unknown")
	}
	for _, binding := range s.Users {
		if binding.UserID == u.ID {
			c, ok := u.Credentials[s.Protocol]
			if !ok {
				return configErrorf("config.vpn_credential_required")
			}
			_, err := ValidateVPNCredential(u, s.Protocol, c)
			return err
		}
	}
	return configErrorf("config.vpn_user_binding_required")
}

func ValidateVPN(cfg Config) error {
	if len(cfg.VPN) > MaxVPNs {
		return configErrorf("config.vpn_limit")
	}
	listen := map[string]bool{}
	localIDs := map[string]bool{}
	for id, s := range cfg.VPN {
		if !ValidInboundID(id) || s.ID != id || s.Version != VPNVersion || VPNCredentialKind(s.Protocol) == "" || len(s.Users) > MaxUsers || s.MTU != 0 && (s.MTU < 576 || s.MTU > 9000) {
			return configErrorf("config.vpn_invalid")
		}
		ipsec := s.Protocol == "l2tp" || s.Protocol == "ikev2"
		var pool netip.Prefix
		if ipsec {
			for _, inbound := range cfg.NodeInbound {
				if EffectiveInboundID(inbound) == id {
					return configErrorf("config.vpn_inbound_conflict")
				}
			}
			addr, e := netip.ParseAddr(s.Listen)
			if e != nil || !addr.Is4() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback() {
				return configErrorf("config.vpn_listen_invalid")
			}
			pool, e = netip.ParsePrefix(s.Pool)
			if e != nil || !pool.Addr().Is4() || pool.Bits() < 16 || pool.Bits() > 30 || pool.Addr() != pool.Masked().Addr().Next() || !pool.Addr().IsPrivate() {
				return configErrorf("config.vpn_pool_invalid")
			}
			// IKEv1/L2TP and IKEv2 share the owned charon but each protocol has one
			// service at an address, so selectors and PPP listeners cannot collide.
			listenKey := s.Protocol + "/" + s.Listen
			if s.Enabled && listen[listenKey] {
				return configErrorf("config.vpn_listen_conflict")
			}
			if s.Enabled {
				listen[listenKey] = true
			}
			if !userText(s.LocalID, 255, false) {
				return configErrorf("config.vpn_local_id_invalid")
			}
			if strings.ContainsAny(s.LocalID, "%*?=\"\\") || s.Enabled && localIDs[s.LocalID] {
				return configErrorf("config.vpn_local_id_invalid")
			}
			if s.Enabled {
				localIDs[s.LocalID] = true
			}
			if s.Protocol == "l2tp" {
				if s.Auth != "mschapv2" || !userText(s.PSK, 255, false) || s.CertificateID != "" {
					return configErrorf("config.vpn_l2tp_auth_invalid")
				}
			} else if s.Auth == "eap-mschapv2" {
				if !ValidInboundID(s.CertificateID) || s.PSK != "" {
					return configErrorf("config.vpn_ike_auth_invalid")
				}
			} else if s.Auth != "psk" || s.PSK != "" || s.CertificateID != "" {
				return configErrorf("config.vpn_ike_auth_invalid")
			}
		} else {
			if s.Protocol == "tun" && len(s.Users) > 1 {
				return configErrorf("config.vpn_tun_dedicated_user_required")
			}
			if s.Listen != "" || s.Pool != "" || s.LocalID != "" || s.Auth != "" || s.CertificateID != "" || s.PSK != "" || len(s.DNS) != 0 || s.MTU != 0 {
				return configErrorf("config.vpn_native_fields_invalid")
			}
			found := false
			for _, in := range cfg.NodeInbound {
				if EffectiveInboundID(in) == id && in.Purpose == "user" && in.Native != nil && EffectiveInboundProtocol(in) == s.Protocol {
					found = true
				}
			}
			if !found {
				return configErrorf("config.vpn_native_inbound_required")
			}
		}
		if len(s.DNS) > 2 {
			return configErrorf("config.vpn_dns_invalid")
		}
		for _, d := range s.DNS {
			a, e := netip.ParseAddr(d)
			if e != nil || !a.Is4() || a.IsUnspecified() || a.IsMulticast() {
				return configErrorf("config.vpn_dns_invalid")
			}
		}
		seen := map[string]bool{}
		prefixes := []netip.Prefix{}
		for _, b := range s.Users {
			u, ok := cfg.Users[b.UserID]
			if !ok || seen[b.UserID] || !slices.Contains(u.InboundIDs, id) || len(b.Addresses) == 0 || len(b.Addresses) > 32 {
				return configErrorf("config.vpn_user_invalid")
			}
			seen[b.UserID] = true
			if err := ValidateVPNUserBinding(cfg, id, u); err != nil {
				return err
			}
			for _, raw := range b.Addresses {
				p, e := netip.ParsePrefix(raw)
				if e != nil || p != p.Masked() || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() || p.Addr().Is4In6() || strings.Contains(raw, "%") {
					return configErrorf("config.vpn_address_invalid")
				}
				if ipsec && (!p.Addr().Is4() || p.Bits() != 32 || !pool.Contains(p.Addr()) || p.Addr() == pool.Addr() || p.Addr() == pool.Masked().Addr() || !pool.Contains(p.Addr().Next())) {
					return configErrorf("config.vpn_address_invalid")
				}
				for _, old := range prefixes {
					if p.Overlaps(old) {
						return configErrorf("config.vpn_address_conflict")
					}
				}
				prefixes = append(prefixes, p)
			}
			if ipsec && len(b.Addresses) != 1 {
				return configErrorf("config.vpn_address_invalid")
			}
		}
	}
	return nil
}

func PutVPN(source Config, s VPNService) (Config, error) {
	c, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	if c.VPN == nil {
		c.VPN = map[string]VPNService{}
	}
	s.DNS = slices.Clone(s.DNS)
	s.Users = slices.Clone(s.Users)
	for i := range s.Users {
		s.Users[i].Addresses = slices.Clone(s.Users[i].Addresses)
	}
	c.VPN[s.ID] = s
	// Publishing the service and its assignments is one configuration mutation,
	// so the CLI can add a VPN to existing users without an invalid intermediate.
	assigned := map[string]bool{}
	for _, b := range s.Users {
		assigned[b.UserID] = true
	}
	for id, u := range c.Users {
		u.InboundIDs = slices.DeleteFunc(u.InboundIDs, func(v string) bool { return v == s.ID })
		if assigned[id] {
			u.InboundIDs = append(u.InboundIDs, s.ID)
		}
		c.Users[id] = u
	}
	if err := ValidateVPN(c); err != nil {
		return Config{}, err
	}
	if err := Validate(c); err != nil {
		return Config{}, err
	}
	return c, nil
}
func RemoveVPN(source Config, id string) (Config, error) {
	if _, ok := source.VPN[id]; !ok {
		return Config{}, configErrorf("config.vpn_unknown")
	}
	for _, u := range source.Users {
		if slices.Contains(u.InboundIDs, id) {
			return Config{}, configErrorf("config.vpn_in_use")
		}
	}
	c, err := cloneRouteConfig(source)
	if err != nil {
		return Config{}, err
	}
	delete(c.VPN, id)
	if err := Validate(c); err != nil {
		return Config{}, err
	}
	return c, nil
}
