package router

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/common/geodata"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
)

func TestImmutableRouterRejectsMutationAndDynamicSideEffects(t *testing.T) {
	config := &Config{Rule: []*RoutingRule{{RuleTag: "all-tcp", TargetTag: &RoutingRule_Tag{Tag: "direct"}, Networks: []xnet.Network{xnet.Network_TCP}}}}
	r := new(Router)
	if err := r.InitImmutable(context.Background(), config, nil); err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	config.Rule[0].Networks[0] = xnet.Network_UDP
	config.Rule[0].TargetTag = &RoutingRule_Tag{Tag: "changed"}
	if r.rules[0].Tag != "direct" {
		t.Fatal("immutable router retained mutable input")
	}
	if r.ReloadRules(config, false) == nil || r.RemoveRule("all-tcp") == nil || r.AddRule(serial.ToTypedMessage(config), true) == nil || r.Init(context.Background(), config, nil, nil, nil) == nil {
		t.Fatal("immutable generation changed rules")
	}
	for _, bad := range []*Config{nil, {BalancingRule: []*BalancingRule{{Tag: "dynamic"}}}, {Rule: []*RoutingRule{{Webhook: &WebhookConfig{Url: "http://example.test"}}}}} {
		if new(Router).InitImmutable(context.Background(), bad, nil) == nil {
			t.Fatal("dynamic immutable config accepted")
		}
	}
}
func TestImmutableRouterFailedConditionsHaveNoBackgroundOwner(t *testing.T) {
	ips, err := geodata.ParseIPRules([]string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	config := &Config{Rule: []*RoutingRule{{RuleTag: "invalid", TargetTag: &RoutingRule_Tag{Tag: "block"}, Ip: ips, Domain: []*geodata.DomainRule{{Value: &geodata.DomainRule_Custom{Custom: &geodata.Domain{Type: geodata.Domain_Regex, Value: "("}}}}}}}
	r := new(Router)
	if err := r.InitImmutable(context.Background(), config, nil); err == nil {
		t.Fatal("invalid domain after IP build accepted")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}
