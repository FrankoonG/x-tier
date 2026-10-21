package legacyimport

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
)

type builder struct {
	plan        *Plan
	source      *Source
	changes     map[string]FieldChange
	usedOptions map[string]bool
	bindings    []listenerBinding
}
type listenerBinding struct{ id, protocol, legacyKey, method, route, field string }

func Preview(raw []byte, base configstore.Config, options Options) (*Plan, Report, error) {
	if validateOptions(options) != nil || configstore.Validate(base) != nil {
		return nil, Report{}, ErrPlan
	}
	source, err := Parse(raw, MaxSourceBytes)
	if err != nil {
		return nil, Report{}, err
	}
	draft, err := cloneConfig(base)
	if err != nil {
		return nil, Report{}, err
	}
	baseDigest, err := configstore.ContentDigest(base)
	if err != nil {
		return nil, Report{}, ErrPlan
	}
	optionsRaw := encode(options)
	defer clear(optionsRaw)
	var detached Options
	if json.Unmarshal(optionsRaw, &detached) != nil {
		return nil, Report{}, ErrPlan
	}
	document := planDocument{Version: PlanVersion, SourceSchema: "hy2scale-persisted-app-v1", Source: source.raw, SourceSHA256: hash(raw), TargetRevision: base.Revision, TargetSHA256: hex.EncodeToString(baseDigest[:]), Options: detached, Candidate: draft, ImportUsage: map[string]int64{}}
	plan := &Plan{document: document}
	b := &builder{plan: plan, source: source, changes: map[string]FieldChange{}, usedOptions: map[string]bool{}}
	for _, field := range source.fields {
		b.changes[field] = FieldChange{Field: field, State: "preserved", Code: "source_archived_private"}
	}
	b.mapSystem()
	b.mapInbounds()
	b.mapUsers()
	b.mapRules()
	b.mapDNS()
	b.inventoryUnsupported()
	for kind, values := range map[string]map[string]string{"ids": options.IDs, "certificates": options.CertificateBindings, "routes": options.RouteBindings, "exclusions": options.Exclusions} {
		for field := range values {
			if !b.usedOptions[kind+":"+field] {
				b.block("options", "unused_resolution", false)
			}
		}
	}
	if configstore.Validate(plan.document.Candidate) != nil {
		b.block("candidate", "target_validation_failed", false)
	}
	report := &plan.document.Report
	report.Version = PlanVersion
	report.SourceSHA256 = document.SourceSHA256
	report.TargetRevision = base.Revision
	for _, change := range b.changes {
		report.Fields = append(report.Fields, change)
	}
	slices.SortFunc(report.Fields, func(a, b FieldChange) int { return strings.Compare(a.Field, b.Field) })
	slices.SortFunc(report.Blockers, issueOrder)
	report.Blockers = slices.Compact(report.Blockers)
	slices.SortFunc(report.Warnings, issueOrder)
	report.Warnings = slices.Compact(report.Warnings)
	report.Status = "ready_for_apply"
	if len(report.Blockers) != 0 {
		report.Status = "blocked"
	}
	report.PlanSHA256 = planHash(plan.document)
	return plan, plan.PublicReport(), nil
}

func issueOrder(a, b Issue) int {
	if result := strings.Compare(a.Field, b.Field); result != 0 {
		return result
	}
	return strings.Compare(a.Code, b.Code)
}
func (b *builder) change(field, target, state, code string) {
	b.changes[field] = FieldChange{Field: field, Target: target, State: state, Code: code}
}
func (b *builder) warning(field, code string) {
	b.plan.document.Report.Warnings = append(b.plan.document.Report.Warnings, Issue{Field: field, Code: code})
}
func (b *builder) block(field, code string, resolvable bool) bool {
	if resolvable && b.plan.document.Options.Exclusions[field] != "" {
		b.usedOptions["exclusions:"+field] = true
		b.change(field, "", "excluded", code)
		b.warning(field, "administrator_explicit_exclusion")
		return false
	}
	b.change(field, "", "blocked", code)
	b.plan.document.Report.Blockers = append(b.plan.document.Report.Blockers, Issue{Field: field, Code: code})
	return true
}
func (b *builder) id(field, source string) string {
	if selected := b.plan.document.Options.IDs[field]; selected != "" {
		b.usedOptions["ids:"+field] = true
		source = selected
	}
	if !configstore.ValidInboundID(source) {
		b.block(field, "target_id_required", false)
		return ""
	}
	return source
}
func (b *builder) excluded(field string) bool {
	if b.plan.document.Options.Exclusions[field] == "" {
		return false
	}
	b.block(field, "administrator_selected_exclusion", true)
	return true
}

func (b *builder) mapSystem() {
	source := b.source.config
	target := &b.plan.document.Candidate
	name := source.NodeID
	if source.Name != "" && source.Name != source.NodeID {
		name = source.Name
		b.warning("name", "legacy_name_overrides_node_id")
	}
	if name != "" {
		if target.Node.DisplayName != "" && target.Node.DisplayName != name {
			b.block("node_id", "target_display_name_conflict", true)
		} else {
			target.Node.DisplayName = name
			b.change("node_id", "node.display_name", "mapped", "legacy_name_is_not_cryptographic_identity")
		}
	}
	for _, field := range []struct {
		name     string
		value    int
		target   *int
		fallback int
	}{
		{"max_nested_depth", source.MaxNestedDepth, &target.System.MaxNestedDepth, 5}, {"max_response_nodes", source.MaxResponseNodes, &target.System.MaxResponseNodes, 1024},
		{"max_cache_entries", source.MaxCacheEntries, &target.System.MaxCacheEntries, 5000}, {"max_response_bytes", source.MaxResponseBytes, &target.System.MaxResponseBytes, 1048576}, {"max_fetch_fan_out", source.MaxFetchFanOut, &target.System.MaxFetchFanOut, 8},
	} {
		if b.excluded(field.name) {
			continue
		}
		if field.value != 0 {
			*field.target = field.value
		} else {
			*field.target = field.fallback
		}
		b.change(field.name, "system."+field.name, "mapped", "effective_default_preserved")
	}
}

func (b *builder) route(field, via string, paths []string, mode string) string {
	filled := []string{}
	if via != "" {
		filled = append(filled, via)
	}
	for _, path := range paths {
		if path != "" && !slices.Contains(filled, path) {
			filled = append(filled, path)
		}
	}
	if len(filled) == 0 && mode == "" {
		return ""
	}
	if len(filled) != 1 || strings.Contains(filled[0], "/") || mode != "" {
		b.block(field, "legacy_multipath_strategy_not_supported", true)
		return ""
	}
	selected := b.plan.document.Options.RouteBindings[field]
	if selected == "" {
		b.block(field, "verified_route_binding_required", true)
		return ""
	}
	b.usedOptions["routes:"+field] = true
	intent, _, err := configstore.ResolveRouteIntent(b.plan.document.Candidate, selected)
	if err != nil || intent.Strategy != route.StrategySelector {
		b.block(field, "verified_route_binding_invalid", false)
		return ""
	}
	b.plan.document.Report.Counts.RouteBindings++
	b.change(field, "route_intents", "mapped", "administrator_existing_route_binding")
	return selected
}

func listenAddress(raw string) (string, error) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", ErrSource
	}
	if host == "" {
		host = "0.0.0.0"
	}
	if host != "localhost" {
		ip, e := netip.ParseAddr(host)
		if e != nil || ip.Zone() != "" {
			return "", ErrSource
		}
		host = ip.String()
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil || number == 0 {
		return "", ErrSource
	}
	return net.JoinHostPort(host, strconv.Itoa(int(number))), nil
}

func (b *builder) addInbound(field, id, protocol, legacyKey, listen, method, certificate string, enabled bool, via string, paths []string, mode string) {
	if b.excluded(field) {
		return
	}
	id = b.id(field, id)
	if id == "" {
		return
	}
	for _, existing := range b.plan.document.Candidate.NodeInbound {
		if configstore.EffectiveInboundID(existing) == id {
			b.block(field, "target_inbound_conflict", false)
			return
		}
	}
	address, err := listenAddress(listen)
	if err != nil {
		b.block(field+".listen", "listener_address_not_supported", false)
		return
	}
	settings := map[string]any{}
	stream := map[string]any{"network": "tcp", "security": "none"}
	switch protocol {
	case "socks":
		settings["auth"] = "password"
	case "http":
	case "shadowsocks":
		if !slices.Contains([]string{"aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305"}, method) {
			b.block(field+".method", "legacy_cipher_not_supported", false)
			return
		}
		settings["method"] = method
		if field == "ss" {
			settings["network"] = "tcp,udp"
		} else {
			settings["network"] = "tcp"
		}
	case "hysteria":
		settings["version"] = 2
		stream = map[string]any{"network": "hysteria", "security": "tls", "hysteriaSettings": map[string]any{"version": 2}, "tlsSettings": map[string]any{"alpn": []string{"h3"}}, "finalmask": map[string]any{"quicParams": map[string]any{"initStreamReceiveWindow": 8388608, "maxStreamReceiveWindow": 8388608, "initConnectionReceiveWindow": 16777216, "maxConnectionReceiveWindow": 16777216, "maxIncomingStreams": 4096}}}
	default:
		b.block(field+".protocol", "legacy_protocol_not_supported", false)
		return
	}
	certificateID := ""
	if certificate != "" || protocol == "hysteria" {
		certificateID = b.plan.document.Options.CertificateBindings[field]
		if certificateID == "" {
			b.block(field+".tls_cert", "managed_certificate_binding_required", false)
		} else {
			b.usedOptions["certificates:"+field] = true
			b.warning(field+".tls_cert", "certificate_material_validation_required")
		}
		stream["security"] = "tls"
		if protocol == "hysteria" && certificateID == "" {
			return
		}
	}
	selectedRoute := b.route(field+".exit", via, paths, mode)
	managed := len(b.source.config.Users) > 0
	if !managed && (protocol == "socks" || protocol == "http") {
		if protocol == "socks" {
			settings["auth"] = "noauth"
		}
		b.warning(field, "legacy_anonymous_listener_preserved")
	}
	if !managed && protocol == "shadowsocks" {
		b.block(field, "legacy_empty_ss_user_set", true)
		return
	}
	if !managed && protocol == "hysteria" {
		b.block(field, "legacy_hy2_user_credentials_missing", true)
		return
	}
	inbound := configstore.InboundConfig{ID: id, Name: id, Protocol: protocol, Purpose: "user", Enabled: enabled, Listen: address, ManagedUsers: managed, CertificateID: certificateID, RouteIntentID: selectedRoute, Native: &configstore.NativeInbound{Settings: encode(settings), StreamSettings: encode(stream)}}
	if protocol == "socks" || protocol == "http" {
		inbound.Native.Sniffing = encode(map[string]any{"enabled": true, "destOverride": []string{"http", "tls"}})
		b.warning(field, "legacy_sniff_timeout_implementation_changed")
	}
	b.plan.document.Candidate.NodeInbound = append(b.plan.document.Candidate.NodeInbound, inbound)
	b.bindings = append(b.bindings, listenerBinding{id: id, protocol: protocol, legacyKey: legacyKey, method: method, route: selectedRoute, field: field})
	b.plan.document.Report.Counts.Inbounds++
	b.change(field, "node_inbound", "mapped", "native_listener_created")
}

func (b *builder) mapInbounds() {
	for index, proxy := range b.source.config.Proxies {
		field := fmt.Sprintf("proxies[%d]", index)
		if b.excluded(field) {
			continue
		}
		protocol, key := proxy.Protocol, proxy.Protocol
		switch protocol {
		case "socks5":
			protocol, key = "socks", "socks5"
		case "http":
		case "shadowsocks", "ss":
			protocol, key = "shadowsocks", "ss"
		default:
			b.block(field+".protocol", "legacy_unknown_protocol_falls_back_to_socks", false)
			continue
		}
		method := proxy.Method
		if protocol == "shadowsocks" && method == "" {
			method = "aes-256-gcm"
			b.change(field+".method", "node_inbound.native.settings.method", "mapped", "legacy_aes256gcm_default")
		}
		if protocol == "shadowsocks" && (proxy.ExitVia != "" || len(proxy.ExitPaths) != 0 || proxy.ExitMode != "") {
			b.warning(field+".exit", "legacy_ss_proxy_exit_fields_were_unused")
			proxy.ExitVia, proxy.ExitPaths, proxy.ExitMode = "", nil, ""
		}
		b.addInbound(field, proxy.ID, protocol, key, proxy.Listen, method, proxy.TLSCert, proxy.Enabled, proxy.ExitVia, proxy.ExitPaths, proxy.ExitMode)
	}
	if ss := b.source.config.SS; ss != nil {
		b.addInbound("ss", "legacy-ss", "shadowsocks", "ss", ss.Listen, ss.Method, "", ss.Enabled, "", nil, "")
	}
	if server := b.source.config.Server; server != nil {
		if b.excluded("server") {
			return
		}
		b.block("server.relay", "legacy_hy2_relay_is_not_node_session", true)
		if server.Password != "" {
			b.block("server.password", "system_relay_password_requires_retirement", true)
		}
		b.addInbound("server", "legacy-hy2", "hysteria", "hy2", server.Listen, "", server.TLSCert, server.Listen != "", "", nil, "")
		b.warning("hy2_user_auth", "legacy_flag_not_consulted_by_hy2_authenticator")
	}
}

func (b *builder) mapUsers() {
	target := &b.plan.document.Candidate
	if target.Users == nil {
		target.Users = map[string]configstore.User{}
	}
	for index, old := range b.source.config.Users {
		field := fmt.Sprintf("users[%d]", index)
		if b.excluded(field) {
			if old.TrafficUsed != 0 {
				id := b.id(field, old.ID)
				if id != "" {
					if _, exists := target.Users[id]; exists {
						b.block(field, "target_user_conflict", false)
					} else {
						b.plan.document.ImportUsage[id] = old.TrafficUsed
						b.plan.document.Report.Counts.UsageEntries++
						if old.TrafficUsed < 0 || uint64(old.TrafficUsed) > configstore.MaxUserNumeric {
							b.block(field+".traffic_used", "legacy_usage_out_of_range", false)
						} else {
							b.block(field+".traffic_used", "usage_adoption_required", false)
						}
					}
				}
			}
			continue
		}
		id := b.id(field, old.ID)
		if id == "" {
			continue
		}
		if _, exists := target.Users[id]; exists {
			b.block(field, "target_user_conflict", false)
			continue
		}
		user := configstore.User{Version: configstore.UserVersion, ID: id, Username: old.Username, Enabled: old.Enabled, Credentials: map[string]configstore.UserCredential{}}
		b.plan.document.ImportUsage[id] = old.TrafficUsed
		b.plan.document.Report.Counts.UsageEntries++
		if old.TrafficUsed < 0 || uint64(old.TrafficUsed) > configstore.MaxUserNumeric {
			b.block(field+".traffic_used", "legacy_usage_out_of_range", false)
		} else if old.TrafficUsed != 0 {
			b.block(field+".traffic_used", "usage_adoption_required", false)
		} else {
			b.change(field+".traffic_used", "usage_ledger", "mapped", "zero_usage_preserved")
		}
		if old.TrafficLimit < 0 || uint64(old.TrafficLimit) > configstore.MaxUserNumeric {
			b.block(field+".traffic_limit", "legacy_limit_out_of_range", false)
		} else {
			user.TrafficLimitBytes = uint64(old.TrafficLimit)
		}
		if old.ExpiryDate != "" {
			expiry, err := time.Parse("2006-01-02", old.ExpiryDate)
			if err != nil || expiry.Unix() <= 0 {
				b.block(field+".expiry_date", "legacy_expiry_invalid", false)
			} else {
				user.ExpiresAt = uint64(expiry.Unix())
				b.change(field+".expiry_date", "users.expires_at", "mapped", "utc_midnight_expiry_preserved")
			}
		}
		user.RouteIntentID = b.route(field+".exit", old.ExitVia, old.ExitPaths, old.ExitMode)
		for _, binding := range b.bindings {
			secret := old.Password
			if binding.legacyKey == "hy2" || binding.legacyKey == "ss" {
				if override := old.ProxyPasswords[binding.legacyKey]; override != "" {
					secret = override
				}
			}
			credential := configstore.UserCredential{Kind: "password", Secret: secret, Enabled: !slices.Contains(old.ProxyDisabled, binding.legacyKey), Method: binding.method}
			if binding.legacyKey == "hy2" && b.source.config.Server != nil && secret != "" && secret == b.source.config.Server.Password {
				b.block(field+".password", "legacy_user_system_credential_conflict", false)
			}
			if previous, exists := user.Credentials[binding.protocol]; exists && previous != credential {
				b.block(field+".proxy_passwords", "same_protocol_listener_credential_conflict", false)
				continue
			}
			user.Credentials[binding.protocol] = credential
			user.InboundIDs = append(user.InboundIDs, binding.id)
			if binding.route != "" && user.RouteIntentID != "" && binding.route != user.RouteIntentID {
				b.block(field+".exit", "legacy_proxy_overrides_user_route_precedence", true)
			}
		}
		if user.RouteIntentID != "" && len(b.bindings) != 0 {
			allOverridden := true
			for _, binding := range b.bindings {
				if binding.route == "" || binding.route != user.RouteIntentID {
					allOverridden = false
				}
			}
			if allOverridden {
				user.RouteIntentID = ""
				b.change(field+".exit", "node_inbound.route_intent_id", "mapped", "equivalent_listener_override_preserved")
			}
		}
		if len(user.Credentials) == 0 {
			b.block(field+".password", "no_supported_credential_listener", false)
		}
		for key, value := range old.ProxyPasswords {
			if key == "hy2" || key == "ss" {
				found := false
				for _, binding := range b.bindings {
					found = found || binding.legacyKey == key
				}
				if !found && value != "" {
					b.block(field+".proxy_passwords", "unused_protocol_credential_preserved", true)
				}
			} else if value != "" {
				b.warning(field+".proxy_passwords", "legacy_override_not_used_for_username_protocol")
			}
		}
		target.Users[id] = user
		b.plan.document.Report.Counts.Users++
		b.change(field, "users", "mapped", "managed_user_auth_and_limits_created")
	}
}

func (b *builder) mapRules() {
	if b.plan.document.Candidate.Rules == nil {
		b.plan.document.Candidate.Rules = map[string]configstore.RoutingRule{}
	}
	for index, old := range b.source.config.Rules {
		field := fmt.Sprintf("rules[%d]", index)
		if b.excluded(field) {
			continue
		}
		id := b.id(field, old.ID)
		if id == "" {
			continue
		}
		if _, exists := b.plan.document.Candidate.Rules[id]; exists {
			b.block(field, "target_rule_conflict", false)
			continue
		}
		if old.Type != "ip" && old.Type != "domain" {
			b.block(field+".type", "legacy_rule_type_not_supported", false)
			continue
		}
		intent := b.route(field+".exit", old.ExitVia, old.ExitPaths, old.ExitMode)
		mapped := configstore.RoutingRule{Version: configstore.RoutingRuleVersion, ID: id, Name: old.Name, Enabled: old.Enabled, Priority: old.Priority, Type: old.Type, Targets: slices.Clone(old.Targets), Action: "direct"}
		if intent != "" {
			mapped.Action, mapped.RouteIntentID = "route", intent
		}
		for _, target := range old.Targets {
			if old.Type == "ip" {
				if _, err := netip.ParseAddr(target); err != nil {
					if _, err := netip.ParsePrefix(target); err != nil {
						b.block(field+".targets", "legacy_ip_range_requires_conversion", false)
					}
				}
			} else if strings.HasPrefix(target, "geosite:") || strings.HasPrefix(target, "regexp:") || strings.HasPrefix(target, "domain:") || strings.HasPrefix(target, "full:") {
				b.block(field+".targets", "legacy_domain_semantics_require_resolution", false)
			}
		}
		b.plan.document.Candidate.Rules[id] = mapped
		b.plan.document.Report.Counts.Rules++
		b.change(field, "rules", "mapped", "destination_match_fields_created")
		if old.Enabled {
			b.block(field+".capture", "legacy_system_capture_scope_requires_resolution", true)
		}
		if old.UseTun || b.source.config.TunMode != nil && b.source.config.TunMode.Enabled && old.Type == "ip" {
			b.block(field+".use_tun", "legacy_tun_forwarding_not_mapped", true)
		}
	}
}

func (b *builder) mapDNS() {
	old := b.source.config.DNSResolver
	if b.plan.document.Candidate.DNS != nil {
		b.block("dns_resolver", "target_dns_conflict", false)
		return
	}
	timeout := old.QueryTimeoutMS
	if timeout <= 0 {
		timeout = 3000
	}
	policy := &configstore.DNSPolicy{Version: configstore.DNSPolicyVersion, DomainStrategy: "as_is", TimeoutMS: timeout, NameServers: []string{"system"}}
	b.plan.document.Candidate.DNS = policy
	b.change("dns_resolver.enabled", "dns", "mapped", "direct_legacy_lookup_uses_system_resolver")
	remoteRules := false
	for _, rule := range b.source.config.Rules {
		if rule.Enabled && rule.ExitVia != "" && rule.Type == "domain" {
			remoteRules = true
		}
	}
	if old.Enabled == nil || *old.Enabled {
		if remoteRules {
			b.block("dns_resolver", "legacy_exit_routed_dns_cache_not_mapped", true)
			servers := b.source.config.DNS
			if strings.TrimSpace(servers) == "" {
				servers = "1.1.1.1, 8.8.8.8"
			}
			policy.NameServers = nil
			for _, server := range strings.Split(servers, ",") {
				server = strings.TrimSpace(server)
				if server == "" {
					continue
				}
				if _, _, err := net.SplitHostPort(server); err != nil {
					server = net.JoinHostPort(server, "53")
				}
				policy.NameServers = append(policy.NameServers, "tcp://"+server)
			}
			b.change("dns", "dns.nameservers", "mapped", "legacy_tcp_upstreams_preserved_with_scope_blocker")
		}
	}
	if b.source.config.DNS != "" && !remoteRules {
		b.warning("dns", "legacy_vpn_dns_push_retained_only_in_source")
	}
	if old.CacheTTL != 0 || old.NegativeTTL != 0 || old.CacheSize != 0 {
		b.block("dns_resolver.cache", "legacy_cache_policy_not_mapped", true)
	}
}

func (b *builder) inventoryUnsupported() {
	source := b.source.config
	if len(source.Clients) != 0 {
		b.block("clients", "legacy_peer_transport_and_identity_not_mapped", true)
	}
	if len(source.Peers) != 0 {
		b.block("peers", "legacy_nested_peer_governance_not_mapped", true)
	}
	if source.ExitNode {
		b.block("exit_node", "legacy_relay_exit_capability_not_mapped", true)
	}
	if source.RelayAdminPassthrough {
		b.block("relay_admin_passthrough", "legacy_admin_bypass_cannot_be_preserved", true)
	}
	if source.SOCKS5 != nil {
		b.warning("socks5", "legacy_field_unused_by_persisted_app_runtime")
	}
	if source.L2TP != nil {
		b.block("l2tp", "legacy_vpn_feature_not_mapped", true)
	}
	if source.IKEv2 != nil {
		b.block("ikev2", "legacy_vpn_feature_not_mapped", true)
	}
	if source.WireGuard != nil {
		b.block("wireguard", "legacy_vpn_user_routes_not_mapped", true)
	}
	if source.UIListen != "" || source.UIBasePath != "" || source.WebUsername != "" || source.WebPassword != "" || source.ForceHTTPS || source.HTTPSCertID != "" || source.SessionTimeoutH != 0 {
		b.block("web", "legacy_web_account_and_listener_not_mapped", true)
	}
	if len(source.GraphLayout) != 0 {
		b.warning("graph_layout", "presentation_metadata_retained_in_source")
	}
	if len(source.KnownInboundIDs) != 0 {
		b.warning("known_inbound_ids", "legacy_observed_identity_is_not_trust")
	}
}
