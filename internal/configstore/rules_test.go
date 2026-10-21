package configstore

import (
	"encoding/json"
	"testing"
)

func TestRoutingRuleSchemaRequiresExplicitGlobalAndValidSelectors(t *testing.T) {
	base := DefaultConfig()
	base.NodeInbound = []InboundConfig{{ID: "entry", Purpose: "user"}}
	base.Users = map[string]User{"alice": {ID: "alice"}}
	valid := RoutingRule{Version: 1, ID: "rule-one", Name: "First", Enabled: true, Type: "domain", Targets: []string{"example.com"}, Action: "block", Ingress: []string{"entry"}, Users: []string{"alice"}, Networks: []string{"tcp"}}
	for _, variant := range []string{"valid", "empty-targets", "unknown-type", "unknown-inbound", "unknown-user", "network", "action", "route-on-direct", "match-all-with-targets", "match-all"} {
		t.Run(variant, func(t *testing.T) {
			r := valid
			switch variant {
			case "empty-targets":
				r.Targets = nil
			case "unknown-type":
				r.Type = "automatic"
			case "unknown-inbound":
				r.Ingress = []string{"missing"}
			case "unknown-user":
				r.Users = []string{"missing"}
			case "network":
				r.Networks = []string{"icmp"}
			case "action":
				r.Action = "fallback"
			case "route-on-direct":
				r.Action = "direct"
				r.RouteIntentID = "route"
			case "match-all-with-targets":
				r.Type = "all"
			case "match-all":
				r.Type = "all"
				r.Targets = nil
			}
			cfg := base
			cfg.Rules = map[string]RoutingRule{r.ID: r}
			err := ValidateRoutingPolicy(cfg)
			if (err == nil) != (variant == "valid" || variant == "match-all") {
				t.Fatal("unexpected rule validation result", err)
			}
		})
	}
}
func TestRoutingRuleMutationsDetachAndDoNotAdvanceRevision(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Revision = 4
	rule := RoutingRule{Version: 1, ID: "block", Name: "Block", Enabled: true, Type: "domain", Targets: []string{"full:example.com"}, Action: "block"}
	next, err := PutRoutingRule(cfg, rule)
	if err != nil {
		t.Fatal(err)
	}
	rule.Targets[0] = "other.example"
	if cfg.Rules != nil || next.Revision != 4 || next.Rules["block"].Targets[0] != "full:example.com" {
		t.Fatal("mutation aliased input or advanced CAS")
	}
	disabled, err := SetRoutingRuleEnabled(next, "block", false)
	if err != nil || !next.Rules["block"].Enabled || disabled.Rules["block"].Enabled {
		t.Fatal(err)
	}
	removed, err := RemoveRoutingRule(disabled, "block")
	if err != nil || len(removed.Rules) != 0 || len(disabled.Rules) != 1 {
		t.Fatal(err)
	}
}
func TestDNSPolicyBoundsAndExplicitServerSemantics(t *testing.T) {
	for _, server := range []string{"system", "udp://127.0.0.1:53", "tcp://[::1]:5353"} {
		if err := ValidateDNSPolicy(&DNSPolicy{Version: 1, DomainStrategy: "ip_on_demand", NameServers: []string{server}, Hosts: map[string][]string{"example.com": {"127.0.0.1", "::1"}}}); err != nil {
			t.Fatal(server, err)
		}
	}
	for _, policy := range []*DNSPolicy{{Version: 2}, {Version: 1, DomainStrategy: "guess"}, {Version: 1, TimeoutMS: 1}, {Version: 1, NameServers: []string{"https://resolver.example/dns-query"}}, {Version: 1, NameServers: []string{"system", "udp://127.0.0.1:53"}}, {Version: 1, NameServers: []string{"udp://resolver.example:53"}}, {Version: 1, Hosts: map[string][]string{"*.example.com": {"127.0.0.1"}}}, {Version: 1, Hosts: map[string][]string{"example.com": {"not-an-ip"}}}} {
		if ValidateDNSPolicy(policy) == nil {
			t.Fatal("invalid DNS policy accepted")
		}
	}
}
func TestRulesAndDNSRejectUnknownDurableFields(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Rules = map[string]RoutingRule{"all": {Version: 1, ID: "all", Name: "All", Type: "all", Targets: []string{}, Action: "block"}}
	raw, _ := json.Marshal(cfg)
	var doc map[string]json.RawMessage
	_ = json.Unmarshal(raw, &doc)
	doc["dns"] = json.RawMessage(`{"version":1,"domain_strategy":"as_is","fallback_to_system":true}`)
	bad, _ := json.Marshal(doc)
	if _, err := DecodeDocument(bad); err == nil {
		t.Fatal("unknown DNS setting silently accepted")
	}
	delete(doc, "dns")
	doc["rules"] = json.RawMessage(`{"all":{"version":1,"id":"all","name":"All","enabled":true,"priority":0,"type":"all","targets":[],"action":"block","webhook":"https://example.com"}}`)
	bad, _ = json.Marshal(doc)
	if _, err := DecodeDocument(bad); err == nil {
		t.Fatal("unknown route side effect silently accepted")
	}
}
