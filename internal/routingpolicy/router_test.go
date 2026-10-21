package routingpolicy

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/xtls/xray-core/common/geodata"
	"google.golang.org/protobuf/proto"
)

type resolverFunc func(context.Context, string, string) ([]net.IP, error)

func (f resolverFunc) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	return f(ctx, network, host)
}

type fixtureAssets map[string][]byte

func (a fixtureAssets) ReadAsset(ctx context.Context, name string, max int) ([]byte, error) {
	raw := a[name]
	if ctx.Err() != nil || len(raw) == 0 || len(raw) > max {
		return nil, ErrAsset
	}
	return bytes.Clone(raw), nil
}
func rule(id, kind string, targets ...string) configstore.RoutingRule {
	return configstore.RoutingRule{Version: 1, ID: id, Name: id, Enabled: true, Type: kind, Targets: targets, Action: "block"}
}
func buildTest(t *testing.T, rules []configstore.RoutingRule, dns *configstore.DNSPolicy, options Options) *Router {
	t.Helper()
	cfg := configstore.DefaultConfig()
	cfg.Revision = 3
	cfg.Rules = map[string]configstore.RoutingRule{}
	for _, r := range rules {
		cfg.Rules[r.ID] = r
	}
	cfg.DNS = dns
	r, err := Build(context.Background(), cfg, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := r.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return r
}
func matchTest(t *testing.T, r *Router, host string) Decision {
	t.Helper()
	got, err := r.Match(context.Background(), Request{Network: "tcp", Host: host, Port: 443})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestNativeRoutingOrderAndDomainGrammar(t *testing.T) {
	a := rule("a", "domain", "domain:example.com")
	b := rule("b", "domain", "full:api.example.com")
	r := buildTest(t, []configstore.RoutingRule{b, a}, nil, Options{})
	if got := matchTest(t, r, "API.EXAMPLE.COM"); got.RuleID != "a" {
		t.Fatal("equal priority did not use stable ID", got)
	}
	b.Priority = 0
	a.Priority = 1
	r = buildTest(t, []configstore.RoutingRule{a, b}, nil, Options{})
	if matchTest(t, r, "api.example.com").RuleID != "b" {
		t.Fatal("priority was ignored")
	}
	for _, test := range []struct{ target, yes, no string }{{"example.com", "a.example.com", "notexample.com"}, {"*.example.com", "a.b.example.com", "example.com"}, {"full:example.com", "example.com", "a.example.com"}, {"keyword:needle", "needle.other", "other.example"}, {"regexp:^a[0-9]+\\.example$", "a123.example", "abc.example"}} {
		t.Run(test.target, func(t *testing.T) {
			r := buildTest(t, []configstore.RoutingRule{rule("test", "domain", test.target)}, nil, Options{})
			if !matchTest(t, r, test.yes).Matched || matchTest(t, r, test.no).Matched {
				t.Fatal("native domain semantics differ")
			}
		})
	}
}
func TestNativeIPRangesAndIndependentSelectors(t *testing.T) {
	r := buildTest(t, []configstore.RoutingRule{rule("v4", "ip", "10.4.0.8-10.4.0.20"), rule("v6", "ip", "2001:db8::/64")}, nil, Options{})
	for _, host := range []string{"10.4.0.8", "10.4.0.20", "2001:db8::4"} {
		if !matchTest(t, r, host).Matched {
			t.Fatal(host)
		}
	}
	for _, host := range []string{"10.4.0.7", "10.4.0.21", "2001:db9::4"} {
		if matchTest(t, r, host).Matched {
			t.Fatal(host)
		}
	}
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{{ID: "entry", Purpose: "user"}}
	cfg.Users = map[string]configstore.User{"alice": {ID: "alice"}}
	selected := rule("specific", "domain", "full:example.com")
	selected.Ingress = []string{"entry"}
	selected.Users = []string{"alice"}
	selected.Networks = []string{"udp"}
	cfg.Rules = map[string]configstore.RoutingRule{selected.ID: selected}
	policy, err := Build(context.Background(), cfg, Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer policy.Close(context.Background())
	for _, request := range []Request{{"entry", "alice", "udp", "example.com", 53}, {"other", "alice", "udp", "example.com", 53}, {"entry", "bob", "udp", "example.com", 53}, {"entry", "alice", "tcp", "example.com", 53}} {
		got, err := policy.Match(context.Background(), request)
		want := request.InboundID == "entry" && request.UserID == "alice" && request.Network == "udp"
		if err != nil || got.Matched != want {
			t.Fatal(request, got, err)
		}
	}
}
func TestControlledPublicGeoDataAndInverseIP(t *testing.T) {
	sites, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "CN", Domain: []*geodata.Domain{{Type: geodata.Domain_Domain, Value: "example.cn"}}}, {Code: "!CN", Domain: []*geodata.Domain{{Type: geodata.Domain_Full, Value: "explicit-not-cn.example"}}}}})
	ips, _ := proto.Marshal(&geodata.GeoIPList{Entry: []*geodata.GeoIP{{Code: "CN", Cidr: []*geodata.CIDR{{Ip: []byte{10, 8, 0, 0}, Prefix: 16}}}}})
	assets := fixtureAssets{"geosite.dat": sites, "geoip.dat": ips, "custom.dat": sites}
	for _, target := range []string{"geosite:cn", "ext:custom.dat:cn"} {
		r := buildTest(t, []configstore.RoutingRule{rule("geo", "domain", target)}, nil, Options{Assets: assets})
		if !matchTest(t, r, "a.example.cn").Matched || matchTest(t, r, "example.com").Matched {
			t.Fatal(target)
		}
	}
	r := buildTest(t, []configstore.RoutingRule{rule("inverse", "ip", "geoip:!cn")}, nil, Options{Assets: assets})
	if matchTest(t, r, "10.8.1.1").Matched || !matchTest(t, r, "10.9.1.1").Matched {
		t.Fatal("native inverse geoip changed")
	}
	r = buildTest(t, []configstore.RoutingRule{rule("named", "domain", "geosite:!cn")}, nil, Options{Assets: assets})
	if !matchTest(t, r, "explicit-not-cn.example").Matched || matchTest(t, r, "arbitrary.example").Matched {
		t.Fatal("geosite !tag silently became domain complement")
	}
	if len(r.Describe().Assets["geosite.dat"]) != 64 {
		t.Fatal("asset provenance missing")
	}
}
func TestAssetsRejectTraversalMissingDuplicateAndMalformedData(t *testing.T) {
	for _, target := range []string{"ext:../secret.dat:cn", "ext:C:\\secret.dat:cn", "ext:/secret.dat:cn", "geosite:missing", "unknown:example"} {
		cfg := configstore.DefaultConfig()
		cfg.Rules = map[string]configstore.RoutingRule{"bad": rule("bad", "domain", target)}
		if r, err := Build(context.Background(), cfg, Options{Assets: fixtureAssets{}}); err == nil {
			r.Close(context.Background())
			t.Fatal("bad asset syntax or missing tag accepted", target)
		}
	}
	duplicate, _ := proto.Marshal(&geodata.GeoSiteList{Entry: []*geodata.GeoSite{{Code: "CN"}, {Code: "CN"}}})
	if _, err := selectedGeoEntry(duplicate, "CN"); err == nil {
		t.Fatal("ambiguous selected tag accepted")
	}
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "geosite.dat"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := OpenAssetDirectory(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if _, err := dir.ReadAsset(context.Background(), "../other.dat", 32); err == nil {
		t.Fatal("rooted asset traversal accepted")
	}
	if _, err := dir.ReadAsset(context.Background(), "geosite.dat", 3); err == nil {
		t.Fatal("asset read exceeded requested byte cap")
	}
}
func TestNativeDNSStrategyStaticHostsAndFailureAreExplicit(t *testing.T) {
	var calls atomic.Int64
	resolver := resolverFunc(func(context.Context, string, string) ([]net.IP, error) {
		calls.Add(1)
		return []net.IP{net.IPv4(10, 8, 1, 1)}, nil
	})
	for _, strategy := range []string{"as_is", "ip_if_non_match", "ip_on_demand"} {
		r := buildTest(t, []configstore.RoutingRule{rule("ip", "ip", "10.8.0.0/16")}, &configstore.DNSPolicy{Version: 1, DomainStrategy: strategy}, Options{Resolver: resolver})
		before := calls.Load()
		got := matchTest(t, r, "example.com")
		if got.Matched != (strategy != "as_is") || (calls.Load() > before) != (strategy != "as_is") {
			t.Fatal(strategy, got)
		}
	}
	r := buildTest(t, []configstore.RoutingRule{rule("ip", "ip", "10.8.0.0/16")}, &configstore.DNSPolicy{Version: 1, DomainStrategy: "ip_on_demand", Hosts: map[string][]string{"example.com": {"10.8.1.1"}}}, Options{Resolver: resolver})
	before := calls.Load()
	if !matchTest(t, r, "example.com").Matched || calls.Load() != before {
		t.Fatal("static DNS host did not override lookup")
	}
	r = buildTest(t, []configstore.RoutingRule{rule("ip", "ip", "10.8.0.0/16")}, &configstore.DNSPolicy{Version: 1, DomainStrategy: "ip_on_demand"}, Options{Resolver: resolverFunc(func(context.Context, string, string) ([]net.IP, error) {
		return nil, errors.New("injected lookup failure")
	})})
	if _, err := r.Match(context.Background(), Request{Network: "tcp", Host: "example.com", Port: 443}); !errors.Is(err, ErrDNS) {
		t.Fatal("DNS failure became an ordinary unmatched rule", err)
	}
}
func TestRoutingSnapshotCopiesInputAndCloseCancelsActiveDNS(t *testing.T) {
	started := make(chan struct{})
	resolver := resolverFunc(func(ctx context.Context, _, _ string) ([]net.IP, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	})
	cfg := configstore.DefaultConfig()
	cfg.Rules = map[string]configstore.RoutingRule{"ip": rule("ip", "ip", "10.0.0.0/8")}
	cfg.DNS = &configstore.DNSPolicy{Version: 1, DomainStrategy: "ip_on_demand"}
	r, err := Build(context.Background(), cfg, Options{Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Rules["ip"].Targets[0] = "192.0.2.0/24"
	description := r.Describe()
	description.Rules[0].Targets[0] = "127.0.0.0/8"
	if r.Describe().Rules[0].Targets[0] != "10.0.0.0/8" {
		t.Fatal("snapshot retained caller mutation")
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.Match(context.Background(), Request{Network: "tcp", Host: "example.com", Port: 443})
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("DNS did not begin")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := r.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("closed matcher returned permission")
	}
	if _, err := r.Match(context.Background(), Request{Network: "tcp", Host: "example.com", Port: 443}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
