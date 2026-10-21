package routingpolicy

import (
	"context"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/infra/conf"
	"go4.org/netipx"
)

func compile(ctx context.Context, cfg configstore.Config, assets *assetSet) (*router.Config, []configstore.RoutingRule, error) {
	rules := make([]configstore.RoutingRule, 0, len(cfg.Rules))
	for _, rule := range cfg.Rules {
		if rule.Enabled {
			rules = append(rules, rule)
		}
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Priority != rules[j].Priority {
			return rules[i].Priority < rules[j].Priority
		}
		return rules[i].ID < rules[j].ID
	})
	strategy := "AsIs"
	if cfg.DNS != nil {
		switch cfg.DNS.DomainStrategy {
		case "ip_if_non_match":
			strategy = "IPIfNonMatch"
		case "ip_on_demand":
			strategy = "IPOnDemand"
		}
	}
	result, err := (&conf.RouterConfig{DomainStrategy: &strategy}).Build()
	if err != nil {
		return nil, nil, ErrRule
	}
	expanded := 0
	for _, rule := range rules {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		// Native conf builder owns selector/network decoding; match literals are
		// compiled below so its global asset-directory reader is never invoked.
		networks := rule.Networks
		if len(networks) == 0 {
			networks = []string{"tcp", "udp"}
		}
		base, _ := json.Marshal(map[string]any{"type": "field", "ruleTag": rule.ID, "outboundTag": "policy/" + rule.ID, "network": strings.Join(networks, ","), "inboundTag": rule.Ingress, "user": rule.Users})
		built, err := (&conf.RouterConfig{RuleList: []json.RawMessage{base}}).Build()
		if err != nil || len(built.Rule) != 1 {
			return nil, nil, ErrRule
		}
		native := built.Rule[0]
		for _, target := range rule.Targets {
			var n int
			if rule.Type == "domain" {
				items, err := compileDomain(ctx, assets, target)
				if err != nil {
					return nil, nil, err
				}
				native.Domain = append(native.Domain, items...)
				n = len(items)
			} else {
				items, err := compileIP(ctx, assets, target)
				if err != nil {
					return nil, nil, err
				}
				native.Ip = append(native.Ip, items...)
				n = len(items)
			}
			expanded += n
			if expanded > maxExpandedEntries {
				return nil, nil, ErrLimit
			}
		}
		// all has a positive tcp/udp condition, and must have been explicitly
		// requested in durable schema; an empty ordinary match is never global.
		if rule.Type == "all" && len(native.Networks) == 0 {
			native.Networks = []xnet.Network{xnet.Network_TCP, xnet.Network_UDP}
		}
		result.Rule = append(result.Rule, native)
	}
	return result, rules, nil
}
func geoTarget(target string) bool {
	value := strings.TrimPrefix(target, "!")
	return strings.HasPrefix(value, "geoip:") || strings.HasPrefix(value, "geosite:") || strings.HasPrefix(value, "ext:")
}
func compileDomain(ctx context.Context, assets *assetSet, target string) ([]*geodata.DomainRule, error) {
	if geoTarget(target) {
		return assets.domains(ctx, target)
	}
	if strings.HasPrefix(target, "*.") {
		domain := strings.TrimPrefix(target, "*.")
		if !configstore.DNSHostName(strings.ToLower(domain)) {
			return nil, ErrRule
		}
		target = "regexp:^(?:[^.]+\\.)+" + regexp.QuoteMeta(strings.ToLower(domain)) + "$"
	} else if !strings.Contains(target, ":") {
		if !configstore.DNSHostName(strings.ToLower(target)) {
			return nil, ErrRule
		}
		target = "domain:" + strings.ToLower(target)
	} else {
		prefix, value, _ := strings.Cut(target, ":")
		switch prefix {
		case "domain", "full":
			if !configstore.DNSHostName(strings.ToLower(value)) {
				return nil, ErrRule
			}
			target = prefix + ":" + strings.ToLower(value)
		case "keyword":
			if value == "" {
				return nil, ErrRule
			}
		case "regexp":
			if value == "" {
				return nil, ErrRule
			}
			if _, err := regexp.Compile(value); err != nil {
				return nil, ErrRule
			}
		default:
			return nil, ErrRule
		}
	}
	rules, err := geodata.ParseDomainRules([]string{target}, geodata.Domain_Domain)
	if err != nil {
		return nil, ErrRule
	}
	return rules, nil
}
func compileIP(ctx context.Context, assets *assetSet, target string) ([]*geodata.IPRule, error) {
	if geoTarget(target) {
		return assets.ips(ctx, target)
	}
	reverse := false
	if strings.HasPrefix(target, "!") {
		reverse = true
		target = target[1:]
	}
	var prefixes []netip.Prefix
	if first, last, rangeMatch := strings.Cut(target, "-"); rangeMatch {
		a, e1 := netip.ParseAddr(first)
		b, e2 := netip.ParseAddr(last)
		if e1 != nil || e2 != nil || a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() || a.Is4() != b.Is4() || a.Compare(b) > 0 {
			return nil, ErrRule
		}
		prefixes = netipx.IPRangeFrom(a, b).Prefixes()
	} else if strings.Contains(target, "/") {
		prefix, err := netip.ParsePrefix(target)
		if err != nil || prefix.Addr().Is4In6() {
			return nil, ErrRule
		}
		prefixes = []netip.Prefix{prefix.Masked()}
	} else {
		ip, err := netip.ParseAddr(target)
		if err != nil || ip.Zone() != "" || ip.Is4In6() {
			return nil, ErrRule
		}
		prefixes = []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}
	}
	values := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		value := prefix.String()
		if reverse {
			value = "!" + value
		}
		values = append(values, value)
	}
	rules, err := geodata.ParseIPRules(values)
	if err != nil {
		return nil, ErrRule
	}
	return rules, nil
}
