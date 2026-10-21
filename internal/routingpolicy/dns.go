package routingpolicy

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	xnet "github.com/xtls/xray-core/common/net"
	xdns "github.com/xtls/xray-core/features/dns"
)

type Resolver interface {
	LookupIP(context.Context, string, string) ([]net.IP, error)
}
type resolverPolicy struct {
	resolvers []Resolver
	hosts     map[string][]netip.Addr
	timeout   time.Duration
	mode      string
}

func newResolver(policy *configstore.DNSPolicy, injected Resolver) (*resolverPolicy, error) {
	r := &resolverPolicy{hosts: map[string][]netip.Addr{}, timeout: 3 * time.Second, mode: "system"}
	servers := []string(nil)
	if policy != nil {
		servers = policy.NameServers
		if policy.TimeoutMS != 0 {
			r.timeout = time.Duration(policy.TimeoutMS) * time.Millisecond
		}
		for host, ips := range policy.Hosts {
			for _, raw := range ips {
				ip, _ := netip.ParseAddr(raw)
				r.hosts[host] = append(r.hosts[host], ip)
			}
		}
	}
	if injected != nil {
		if len(servers) > 0 && !(len(servers) == 1 && servers[0] == "system") {
			return nil, ErrDNS
		}
		r.resolvers = []Resolver{injected}
		r.mode = "injected"
		return r, nil
	}
	if len(servers) == 0 || servers[0] == "system" {
		r.resolvers = []Resolver{net.DefaultResolver}
		return r, nil
	}
	r.mode = "explicit_tcp_udp"
	for _, server := range servers {
		uri, err := url.Parse(server)
		if err != nil {
			return nil, ErrDNS
		}
		network, address := uri.Scheme, uri.Host
		r.resolvers = append(r.resolvers, &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}})
	}
	return r, nil
}
func normalizedHost(host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" || ip.Is4In6() {
			return "", ErrRequest
		}
		return ip.String(), nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !configstore.DNSHostName(host) {
		return "", ErrRequest
	}
	return host, nil
}
func (r *resolverPolicy) lookup(parent context.Context, host string) ([]netip.Addr, error) {
	if parent == nil || parent.Err() != nil {
		return nil, ErrDNS
	}
	host, err := normalizedHost(host)
	if err != nil {
		return nil, err
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if ips, ok := r.hosts[host]; ok {
		return append([]netip.Addr(nil), ips...), nil
	}
	ctx, cancel := context.WithTimeout(parent, r.timeout)
	defer cancel()
	for _, resolver := range r.resolvers {
		ips, err := resolver.LookupIP(ctx, "ip", host)
		if ctx.Err() != nil {
			return nil, ErrDNS
		}
		if err != nil || len(ips) == 0 {
			continue
		}
		if len(ips) > 32 {
			return nil, ErrDNS
		}
		out := make([]netip.Addr, 0, len(ips))
		seen := map[netip.Addr]bool{}
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				return nil, ErrDNS
			}
			addr = addr.Unmap()
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
		return out, nil
	}
	return nil, ErrDNS
}

// Native Xray's DNS Client API has no request context argument. Match serializes
// only this snapshot's evaluator and installs the current bounded context here;
// contexts cannot cross concurrent requests or survive Router.Close.
type dnsBridge struct {
	ctx      context.Context
	resolver *resolverPolicy
	err      error
	resolved []netip.Addr
}

func (*dnsBridge) Type() interface{} { return xdns.ClientType() }
func (*dnsBridge) Start() error      { return nil }
func (*dnsBridge) Close() error      { return nil }
func (d *dnsBridge) LookupIP(host string, option xdns.IPOption) ([]xnet.IP, uint32, error) {
	if option.FakeEnable {
		d.err = ErrDNS
		return nil, 0, d.err
	}
	ips, err := d.resolver.lookup(d.ctx, host)
	if err != nil {
		d.err = err
		return nil, 0, err
	}
	d.resolved = append([]netip.Addr(nil), ips...)
	out := []xnet.IP{}
	for _, ip := range ips {
		if ip.Is4() && option.IPv4Enable || ip.Is6() && option.IPv6Enable {
			out = append(out, net.IP(ip.AsSlice()))
		}
	}
	if len(out) == 0 {
		d.err = ErrDNS
		return nil, 0, d.err
	}
	return out, 0, nil
}
