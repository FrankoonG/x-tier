package configstore

import (
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const RoutingRuleVersion uint32 = 1
const DNSPolicyVersion uint32 = 1
const MaxRoutingRules = 256
const MaxRuleTargets = 256

type RoutingRule struct {
	Version       uint32   `json:"version"`
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	Priority      int      `json:"priority"`
	Type          string   `json:"type"`
	Targets       []string `json:"targets"`
	Ingress       []string `json:"ingress,omitempty"`
	Users         []string `json:"users,omitempty"`
	Networks      []string `json:"networks,omitempty"`
	Action        string   `json:"action"`
	RouteIntentID string   `json:"route_intent_id,omitempty"`
}

// DNSPolicy governs local rule evaluation. It does not replace the terminal's
// independently authorized destination resolver. Empty Nameservers uses the
// system resolver; empty DomainStrategy is as_is and TimeoutMS defaults to 3000.
type DNSPolicy struct {
	Version        uint32              `json:"version"`
	DomainStrategy string              `json:"domain_strategy"`
	NameServers    []string            `json:"nameservers,omitempty"`
	Hosts          map[string][]string `json:"hosts,omitempty"`
	TimeoutMS      int                 `json:"timeout_ms,omitempty"`
}

func ruleText(s string, limit int) bool {
	if s == "" || strings.TrimSpace(s) != s || !utf8.ValidString(s) || len(s) > limit {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) {
			return false
		}
	}
	return true
}

// ValidateRoutingPolicy checks durable resource structure and references only.
// Syntax, geodata assets and the native Xray matcher are checked by routingpolicy.
func ValidateRoutingPolicy(cfg Config) error {
	if len(cfg.Rules) > MaxRoutingRules {
		return configErrorf("config.rules_limit")
	}
	inbounds := map[string]bool{}
	for _, in := range cfg.Inbounds {
		if in.Purpose == "user" {
			inbounds[EffectiveInboundID(in)] = true
		}
	}
	for id, rule := range cfg.Rules {
		if id != rule.ID || !ValidInboundID(id) || rule.Version != RoutingRuleVersion || !ruleText(rule.Name, 512) || rule.Priority < 0 || rule.Priority > 1000000 {
			return configErrorf("config.rule_invalid")
		}
		if len(rule.Targets) > MaxRuleTargets {
			return configErrorf("config.rule_targets_limit")
		}
		switch rule.Type {
		case "all":
			if len(rule.Targets) != 0 {
				return configErrorf("config.rule_match_all_targets")
			}
		case "ip", "domain":
			if len(rule.Targets) == 0 {
				return configErrorf("config.rule_targets_required")
			}
		default:
			return configErrorf("config.rule_type_invalid")
		}
		for _, target := range rule.Targets {
			if !ruleText(target, 2048) {
				return configErrorf("config.rule_target_invalid")
			}
		}
		for _, selector := range []struct {
			values []string
			kind   string
		}{{rule.Ingress, "ingress"}, {rule.Users, "user"}, {rule.Networks, "network"}} {
			if len(selector.values) > 256 {
				return configErrorf("config.rule_selectors_limit")
			}
			seen := map[string]bool{}
			for _, value := range selector.values {
				if seen[value] {
					return configErrorf("config.rule_selector_duplicate")
				}
				seen[value] = true
				switch selector.kind {
				case "ingress":
					if !inbounds[value] {
						return configErrorf("config.rule_inbound_unknown")
					}
				case "user":
					if !ValidInboundID(value) {
						return configErrorf("config.rule_user_invalid")
					}
					if _, exists := cfg.Users[value]; !exists {
						return configErrorf("config.rule_user_unknown")
					}
				case "network":
					if value != "tcp" && value != "udp" {
						return configErrorf("config.rule_network_invalid")
					}
				}
			}
		}
		switch rule.Action {
		case "route":
			intent, ok := cfg.RouteIntents[rule.RouteIntentID]
			if !ok {
				return configErrorf("config.rule_route_unknown")
			}
			if rule.Enabled {
				// A disabled route remains an explicit deny-at-runtime selection;
				// disabling a peer/path must not be blocked by a rule reference or
				// silently replace the selected route with Direct.
				networks := rule.Networks
				if len(networks) == 0 {
					networks = []string{"tcp", "udp"}
				}
				for _, network := range networks {
					if !slices.Contains(intent.Networks, network) {
						return configErrorf("config.rule_route_network_denied")
					}
				}
			}
		case "direct", "block":
			if rule.RouteIntentID != "" {
				return configErrorf("config.rule_route_forbidden")
			}
		default:
			return configErrorf("config.rule_action_invalid")
		}
	}
	return ValidateDNSPolicy(cfg.DNS)
}

func DNSHostName(name string) bool {
	if !ruleText(name, 253) || name != strings.ToLower(name) || strings.HasSuffix(name, ".") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func ValidateDNSPolicy(policy *DNSPolicy) error {
	if policy == nil {
		return nil
	}
	if policy.Version != DNSPolicyVersion || policy.TimeoutMS < 0 || policy.TimeoutMS > 10000 || policy.TimeoutMS > 0 && policy.TimeoutMS < 10 || len(policy.NameServers) > 8 || len(policy.Hosts) > 1024 {
		return configErrorf("config.dns_invalid")
	}
	switch policy.DomainStrategy {
	case "", "as_is", "ip_if_non_match", "ip_on_demand":
	default:
		return configErrorf("config.dns_strategy_invalid")
	}
	seen := map[string]bool{}
	for _, server := range policy.NameServers {
		if seen[server] {
			return configErrorf("config.dns_server_duplicate")
		}
		seen[server] = true
		if server == "system" {
			if len(policy.NameServers) != 1 {
				return configErrorf("config.dns_system_mixed")
			}
			continue
		}
		parsed, err := url.Parse(server)
		if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Scheme != "udp" && parsed.Scheme != "tcp" {
			return configErrorf("config.dns_server_invalid")
		}
		endpoint, err := netip.ParseAddrPort(parsed.Host)
		if err != nil || endpoint.Port() == 0 || !routeLiteral(endpoint.Addr()) || endpoint.String() != parsed.Host {
			return configErrorf("config.dns_server_invalid")
		}
	}
	for host, addresses := range policy.Hosts {
		if !DNSHostName(host) || len(addresses) == 0 || len(addresses) > 32 {
			return configErrorf("config.dns_host_invalid")
		}
		seen := map[string]bool{}
		for _, raw := range addresses {
			ip, err := netip.ParseAddr(raw)
			if err != nil || ip.Zone() != "" || ip.Is4In6() || ip.String() != raw || seen[raw] {
				return configErrorf("config.dns_host_ip_invalid")
			}
			seen[raw] = true
		}
	}
	return nil
}

func PutRoutingRule(cfg Config, rule RoutingRule) (Config, error) {
	next, err := cloneRouteConfig(cfg)
	if err != nil {
		return Config{}, err
	}
	if next.Rules == nil {
		next.Rules = map[string]RoutingRule{}
	}
	rule.Targets = slices.Clone(rule.Targets)
	rule.Ingress = slices.Clone(rule.Ingress)
	rule.Users = slices.Clone(rule.Users)
	rule.Networks = slices.Clone(rule.Networks)
	next.Rules[rule.ID] = rule
	if err = ValidateRoutingPolicy(next); err != nil {
		return Config{}, err
	}
	return next, nil
}
func RemoveRoutingRule(cfg Config, id string) (Config, error) {
	next, err := cloneRouteConfig(cfg)
	if err != nil {
		return Config{}, err
	}
	if _, ok := next.Rules[id]; !ok {
		return Config{}, configErrorf("config.rule_unknown")
	}
	delete(next.Rules, id)
	return next, ValidateRoutingPolicy(next)
}
func SetRoutingRuleEnabled(cfg Config, id string, enabled bool) (Config, error) {
	rule, ok := cfg.Rules[id]
	if !ok {
		return Config{}, configErrorf("config.rule_unknown")
	}
	rule.Enabled = enabled
	return PutRoutingRule(cfg, rule)
}
func SetDNSPolicy(cfg Config, policy *DNSPolicy) (Config, error) {
	next, err := cloneRouteConfig(cfg)
	if err != nil {
		return Config{}, err
	}
	if err = ValidateDNSPolicy(policy); err != nil {
		return Config{}, err
	}
	if policy == nil {
		next.DNS = nil
		return next, nil
	}
	copy := *policy
	copy.NameServers = slices.Clone(policy.NameServers)
	copy.Hosts = map[string][]string{}
	for host, ips := range policy.Hosts {
		copy.Hosts[host] = slices.Clone(ips)
	}
	next.DNS = &copy
	return next, nil
}

func routeLiteral(ip netip.Addr) bool {
	return ip.IsValid() && ip.Zone() == "" && !ip.Is4In6() && !ip.IsUnspecified() && !ip.IsMulticast()
}
