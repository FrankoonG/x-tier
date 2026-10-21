package geodata

import (
	"net"
	"testing"
)

func registryCounts() (int, int) {
	DomainReg.mu.Lock()
	domains := len(DomainReg.matchers)
	DomainReg.mu.Unlock()
	IPReg.mu.Lock()
	ips := len(IPReg.matchers)
	IPReg.mu.Unlock()
	return domains, ips
}
func TestImmutableMatchersDoNotSubscribeToGlobalReload(t *testing.T) {
	domainsBefore, ipsBefore := registryCounts()
	for range 10 {
		domainRules, err := ParseDomainRules([]string{"domain:example.com"}, Domain_Domain)
		if err != nil {
			t.Fatal(err)
		}
		domains, err := BuildImmutableDomainMatcher(domainRules)
		if err != nil || !domains.MatchAny("a.example.com") || domains.MatchAny("other.example") {
			t.Fatal(err)
		}
		ipRules, err := ParseIPRules([]string{"10.0.0.0/8"})
		if err != nil {
			t.Fatal(err)
		}
		ips, err := BuildImmutableIPMatcher(ipRules)
		if err != nil || !ips.Match(net.ParseIP("10.0.0.1")) || ips.Match(net.ParseIP("192.0.2.1")) {
			t.Fatal(err)
		}
	}
	domainsAfter, ipsAfter := registryCounts()
	if domainsAfter != domainsBefore || ipsAfter != ipsBefore {
		t.Fatal("immutable snapshot retained process-wide subscriptions")
	}
}
func TestImmutableMatcherFailureDoesNotRetainSubscription(t *testing.T) {
	domainsBefore, ipsBefore := registryCounts()
	for range 10 {
		if _, err := BuildImmutableDomainMatcher([]*DomainRule{{Value: &DomainRule_Custom{Custom: &Domain{Type: Domain_Regex, Value: "("}}}}); err == nil {
			t.Fatal("invalid pattern accepted")
		}
	}
	domainsAfter, ipsAfter := registryCounts()
	if domainsAfter != domainsBefore || ipsAfter != ipsBefore {
		t.Fatal("failed immutable build registered global state")
	}
}
