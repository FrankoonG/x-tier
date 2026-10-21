// Package routingpolicy builds immutable, locally owned Xray routing snapshots.
// Rules choose an action; existing ingress, route and terminal egress authority
// remain independent and must be enforced by the caller.
package routingpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"github.com/FrankoonG/x-tier/internal/configstore"
	nativerouter "github.com/xtls/xray-core/app/router"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
)

var (
	ErrRule               = errors.New("routingpolicy: invalid routing rule")
	ErrAsset              = errors.New("routingpolicy: controlled geodata asset or tag is unavailable")
	ErrLimit              = errors.New("routingpolicy: resource limit exceeded")
	ErrDNS                = errors.New("routingpolicy: DNS policy or lookup failed")
	ErrClosed             = errors.New("routingpolicy: router is closed")
	ErrRequest            = errors.New("routingpolicy: invalid routing request")
	ErrShutdownIncomplete = errors.New("routingpolicy: evaluator shutdown is incomplete")
)

type Options struct {
	Assets   AssetProvider
	Resolver Resolver
}
type Request struct {
	InboundID string `json:"inbound_id"`
	UserID    string `json:"user_id,omitempty"`
	Network   string `json:"network"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
}
type Decision struct {
	Matched       bool         `json:"matched"`
	RuleID        string       `json:"rule_id,omitempty"`
	Action        string       `json:"action,omitempty"`
	RouteIntentID string       `json:"route_intent_id,omitempty"`
	Revision      int64        `json:"revision"`
	ResolvedIPs   []netip.Addr `json:"resolved_ips,omitempty"`
}
type Description struct {
	Revision       int64                     `json:"revision"`
	Digest         string                    `json:"digest"`
	Engine         string                    `json:"engine"`
	Rules          []configstore.RoutingRule `json:"rules"`
	DNS            *configstore.DNSPolicy    `json:"dns,omitempty"`
	DNSMode        string                    `json:"dns_mode"`
	Assets         map[string]string         `json:"asset_sha256,omitempty"`
	DomainStrategy string                    `json:"domain_strategy"`
}
type Router struct {
	native      *nativerouter.Router
	dns         *dnsBridge
	rules       map[string]configstore.RoutingRule
	description Description
	gate        chan struct{}
	ctx         context.Context
	cancel      context.CancelFunc
	closed      atomic.Bool
}

func Build(ctx context.Context, cfg configstore.Config, options Options) (*Router, error) {
	if ctx == nil {
		return nil, ErrRequest
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := configstore.ValidateRoutingPolicy(cfg); err != nil {
		return nil, err
	}
	// Detach every slice/map once. A caller's later config edits cannot change
	// matching, action projection or Describe while this generation serves flows.
	raw, err := json.Marshal(struct {
		Rules map[string]configstore.RoutingRule
		DNS   *configstore.DNSPolicy
	}{cfg.Rules, cfg.DNS})
	if err != nil {
		return nil, ErrRule
	}
	var detached struct {
		Rules map[string]configstore.RoutingRule
		DNS   *configstore.DNSPolicy
	}
	if json.Unmarshal(raw, &detached) != nil {
		return nil, ErrRule
	}
	cfg.Rules, cfg.DNS = detached.Rules, detached.DNS
	assets := &assetSet{provider: options.Assets, files: map[string][]byte{}, hashes: map[string]string{}}
	nativeConfig, ordered, err := compile(ctx, cfg, assets)
	if err != nil {
		return nil, err
	}
	resolver, err := newResolver(cfg.DNS, options.Resolver)
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	r := &Router{ctx: owned, cancel: cancel, gate: make(chan struct{}, 1), rules: map[string]configstore.RoutingRule{}, dns: &dnsBridge{resolver: resolver}, native: new(nativerouter.Router)}
	r.gate <- struct{}{}
	if err = r.native.InitImmutable(owned, nativeConfig, r.dns); err != nil {
		cancel()
		_ = r.native.Close()
		return nil, errors.Join(ErrRule, err)
	}
	for _, rule := range ordered {
		r.rules[rule.ID] = rule
	}
	strategy := "as_is"
	if cfg.DNS != nil && cfg.DNS.DomainStrategy != "" {
		strategy = cfg.DNS.DomainStrategy
	}
	r.description = Description{Revision: cfg.Revision, Engine: "xray-router-immutable", Rules: ordered, DNS: cfg.DNS, DNSMode: resolver.mode, Assets: assets.hashes, DomainStrategy: strategy}
	semantic := r.description
	semantic.Revision = 0
	signature, _ := json.Marshal(semantic)
	sum := sha256.Sum256(signature)
	r.description.Digest = hex.EncodeToString(sum[:])
	return r, nil
}
func (r *Router) Describe() Description {
	if r == nil {
		return Description{Engine: "unavailable"}
	}
	raw, _ := json.Marshal(r.description)
	var out Description
	_ = json.Unmarshal(raw, &out)
	return out
}
func (r *Router) begin(ctx context.Context) (context.Context, func(), error) {
	if r == nil || ctx == nil {
		return nil, nil, ErrRequest
	}
	if r.closed.Load() || r.ctx.Err() != nil {
		return nil, nil, ErrClosed
	}
	bounded, cancelBudget := context.WithTimeout(ctx, r.dns.resolver.timeout)
	select {
	case <-bounded.Done():
		cancelBudget()
		return nil, nil, bounded.Err()
	case <-r.ctx.Done():
		cancelBudget()
		return nil, nil, ErrClosed
	case <-r.gate:
	}
	if r.closed.Load() || r.ctx.Err() != nil {
		r.gate <- struct{}{}
		cancelBudget()
		return nil, nil, ErrClosed
	}
	owned, cancel := context.WithCancel(bounded)
	stop := context.AfterFunc(r.ctx, cancel)
	return owned, func() { stop(); cancel(); cancelBudget(); r.gate <- struct{}{} }, nil
}
func (r *Router) Match(ctx context.Context, request Request) (Decision, error) {
	if request.Network != "tcp" && request.Network != "udp" || request.Port == 0 {
		return Decision{}, ErrRequest
	}
	host, err := normalizedHost(request.Host)
	if err != nil {
		return Decision{}, err
	}
	request.Host = host
	ctx, finish, err := r.begin(ctx)
	if err != nil {
		return Decision{}, err
	}
	defer finish()
	r.dns.ctx, r.dns.err, r.dns.resolved = ctx, nil, nil
	defer func() { r.dns.ctx = nil; r.dns.resolved = nil }()
	match, err := r.native.PickRoute(matchContext{request: request})
	if ctx.Err() != nil {
		return Decision{}, ctx.Err()
	}
	if r.dns.err != nil {
		return Decision{}, ErrDNS
	}
	decision := Decision{Revision: r.description.Revision, ResolvedIPs: append([]netip.Addr(nil), r.dns.resolved...)}
	if errors.Is(err, common.ErrNoClue) {
		return decision, nil
	}
	if err != nil {
		return Decision{}, errors.Join(ErrRule, err)
	}
	rule, ok := r.rules[match.GetRuleTag()]
	if !ok || match.GetOutboundTag() != "policy/"+rule.ID {
		return Decision{}, ErrRule
	}
	decision.Matched, decision.RuleID, decision.Action, decision.RouteIntentID = true, rule.ID, rule.Action, rule.RouteIntentID
	return decision, nil
}
func (r *Router) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	ctx, finish, err := r.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()
	return r.dns.resolver.lookup(ctx, host)
}
func (r *Router) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return ErrRequest
	}
	r.closed.Store(true)
	r.cancel()
	select {
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	case <-r.gate:
	}
	defer func() { r.gate <- struct{}{} }()
	return r.native.Close()
}

type matchContext struct{ request Request }

func (c matchContext) GetInboundTag() string  { return c.request.InboundID }
func (matchContext) GetSourceIPs() []xnet.IP  { return nil }
func (matchContext) GetSourcePort() xnet.Port { return 0 }
func (c matchContext) GetTargetIPs() []xnet.IP {
	ip, err := netip.ParseAddr(c.request.Host)
	if err != nil {
		return nil
	}
	return []xnet.IP{net.IP(ip.AsSlice())}
}
func (c matchContext) GetTargetPort() xnet.Port { return xnet.Port(c.request.Port) }
func (matchContext) GetLocalIPs() []xnet.IP     { return nil }
func (matchContext) GetLocalPort() xnet.Port    { return 0 }
func (c matchContext) GetTargetDomain() string {
	if _, err := netip.ParseAddr(c.request.Host); err == nil {
		return ""
	}
	return c.request.Host
}
func (c matchContext) GetNetwork() xnet.Network {
	if c.request.Network == "tcp" {
		return xnet.Network_TCP
	}
	return xnet.Network_UDP
}
func (matchContext) GetProtocol() string              { return "" }
func (c matchContext) GetUser() string                { return c.request.UserID }
func (matchContext) GetVlessRoute() xnet.Port         { return 0 }
func (matchContext) GetAttributes() map[string]string { return nil }
func (matchContext) GetSkipDNSResolve() bool          { return false }
