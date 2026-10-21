package controlserver

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func TestDomainDNSReplaceResolveAndCAS(t *testing.T) {
	server, path := startTrafficTestServer(t, configstore.DefaultConfig())

	status, body := requestDomain(t, server, http.MethodGet, controlapi.DomainDNSPath, nil)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"dns":null`)) || !bytes.Contains(body, []byte(`"effective":{"domain_strategy":"as_is","mode":"system","nameservers":[],"timeout_ms":3000,"hosts":0}`)) {
		t.Fatalf("dns read=%d %s", status, body)
	}
	assertNoCLIEnvelope(t, body)

	policy := &controlapi.DNSPolicyInput{DomainStrategy: "ip_if_non_match", NameServers: []string{"udp://127.0.0.1:53"}, Hosts: map[string][]string{"panel.test": {"192.0.2.10", "2001:db8::10"}}, TimeoutMS: 1500}
	put := controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(0, "93000000000000000000000000000001"), DNS: policy}
	put.DryRun = true
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, put); status != http.StatusOK || !bytes.Contains(body, []byte(`"mode":"explicit_tcp_udp"`)) {
		t.Fatalf("dry run=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.DNS != nil || read.Revision != 0 {
		t.Fatal("dry run persisted DNS policy")
	}
	put.DryRun = false
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, put); status != http.StatusOK {
		t.Fatalf("set=%d %s", status, body)
	}
	read := loadTestConfig(t, path)
	if read.DNS == nil || read.DNS.Version != configstore.DNSPolicyVersion || read.DNS.TimeoutMS != 1500 || len(read.DNS.Hosts["panel.test"]) != 2 {
		t.Fatalf("policy not persisted: %+v", read.DNS)
	}

	// A stale editor cannot overwrite a newer policy.
	stale := put
	stale.RequestID = "93000000000000000000000000000002"
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, stale)
	expectDomainError(t, "stale", status, body, http.StatusConflict, "config.revision_conflict")

	// Validation codes are public; neither a policy nor reset is refused.
	bad := controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(1, "93000000000000000000000000000003"), DNS: &controlapi.DNSPolicyInput{NameServers: []string{"https://resolver.example/dns-query"}}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, bad)
	expectDomainError(t, "bad server", status, body, http.StatusUnprocessableEntity, "config.dns_server_invalid")
	bad = controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(1, "93000000000000000000000000000004"), DNS: &controlapi.DNSPolicyInput{DomainStrategy: "guess"}}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, bad)
	expectDomainError(t, "bad strategy", status, body, http.StatusUnprocessableEntity, "config.dns_strategy_invalid")
	empty := controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(1, "93000000000000000000000000000005")}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, empty)
	expectDomainError(t, "no policy", status, body, http.StatusBadRequest, "dns.policy_required")
	both := controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(1, "93000000000000000000000000000006"), DNS: policy, Reset: true}
	status, body = requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, both)
	expectDomainError(t, "policy and reset", status, body, http.StatusBadRequest, "dns.policy_required")

	// Resolution uses the configured policy: static hosts answer without any
	// network lookup, and IP literals answer themselves.
	resolve := controlapi.DNSResolveRequest{APIVersion: controlapi.DomainAPIVersion, Host: "panel.test"}
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainDNSResolvePath, resolve)
	if status != http.StatusOK || !bytes.Contains(body, []byte(`"addresses":["192.0.2.10","2001:db8::10"]`)) {
		t.Fatalf("resolve hosts=%d %s", status, body)
	}
	resolve.Host = "198.51.100.7"
	if status, body := requestDomain(t, server, http.MethodPost, controlapi.DomainDNSResolvePath, resolve); status != http.StatusOK || !bytes.Contains(body, []byte(`"addresses":["198.51.100.7"]`)) {
		t.Fatalf("resolve literal=%d %s", status, body)
	}
	resolve.Host = "not a host"
	status, body = requestDomain(t, server, http.MethodPost, controlapi.DomainDNSResolvePath, resolve)
	expectDomainError(t, "bad host", status, body, http.StatusBadRequest, "dns.host_invalid")
	if read := loadTestConfig(t, path); read.Revision != 1 {
		t.Fatal("resolve changed configuration")
	}

	// Reset is explicit and returns the evaluator to its defaults.
	reset := controlapi.DNSPutRequest{DomainMutationRequest: domainMutationRequest(1, "93000000000000000000000000000007"), Reset: true}
	if status, body := requestDomain(t, server, http.MethodPut, controlapi.DomainDNSPath, reset); status != http.StatusOK || !bytes.Contains(body, []byte(`"dns":null`)) {
		t.Fatalf("reset=%d %s", status, body)
	}
	if read := loadTestConfig(t, path); read.DNS != nil {
		t.Fatal("reset not persisted")
	}
	assertDomainNeverEnteredCLI(t, server)
}
