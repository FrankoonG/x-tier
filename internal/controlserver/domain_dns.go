package controlserver

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

func init() {
	registerDomainRead(controlapi.DomainDNSPath, readDomainDNS)
	registerDomainMutation(http.MethodPut, controlapi.DomainDNSPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DNSPutRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest }, func(r controlapi.DNSPutRequest) domainMutation { return s.dnsPutMutation(r) })
	})
	registerDomainAction(http.MethodPost, controlapi.DomainDNSResolvePath, (*Server).handleDNSResolve)
}

// Defaults applied by the rule evaluator when the policy leaves them unset.
const (
	defaultDNSDomainStrategy = "as_is"
	defaultDNSTimeoutMS      = 3000
)

// domainDNSEffective is the policy the rule evaluator actually applies, with
// defaults filled in, so the editor never has to restate them.
type domainDNSEffective struct {
	DomainStrategy string   `json:"domain_strategy"`
	Mode           string   `json:"mode"`
	NameServers    []string `json:"nameservers"`
	TimeoutMS      int      `json:"timeout_ms"`
	Hosts          int      `json:"hosts"`
}

func effectiveDNS(policy *configstore.DNSPolicy) domainDNSEffective {
	effective := domainDNSEffective{DomainStrategy: defaultDNSDomainStrategy, Mode: "system", NameServers: []string{}, TimeoutMS: defaultDNSTimeoutMS}
	if policy == nil {
		return effective
	}
	if policy.DomainStrategy != "" {
		effective.DomainStrategy = policy.DomainStrategy
	}
	if policy.TimeoutMS != 0 {
		effective.TimeoutMS = policy.TimeoutMS
	}
	if len(policy.NameServers) != 0 && policy.NameServers[0] != "system" {
		effective.Mode = "explicit_tcp_udp"
		effective.NameServers = slices.Clone(policy.NameServers)
	}
	effective.Hosts = len(policy.Hosts)
	return effective
}

func readDomainDNS(_ *Server, cfg configstore.Config) (map[string]any, error) {
	return map[string]any{
		"ok":        true,
		"revision":  cfg.Revision,
		"dns":       cfg.DNS,
		"effective": effectiveDNS(cfg.DNS),
		"limits": map[string]int{
			"max_nameservers":    8,
			"max_hosts":          1024,
			"max_host_addresses": 32,
			"min_timeout_ms":     10,
			"max_timeout_ms":     10000,
		},
	}, nil
}

func (s *Server) dnsPutMutation(request controlapi.DNSPutRequest) domainMutation {
	var policy *configstore.DNSPolicy
	if request.DNS != nil {
		policy = &configstore.DNSPolicy{
			Version:        configstore.DNSPolicyVersion,
			DomainStrategy: request.DNS.DomainStrategy,
			NameServers:    slices.Clone(request.DNS.NameServers),
			Hosts:          request.DNS.Hosts,
			TimeoutMS:      request.DNS.TimeoutMS,
		}
	}
	return s.trafficConfigMutation(func(cfg configstore.Config) (configstore.Config, error) {
		// Replacing with nothing must be explicit: a request that forgot its
		// policy can never silently reset the resolver to defaults.
		if (request.DNS == nil) != request.Reset {
			return configstore.Config{}, domainFailure{code: "dns.policy_required", err: errors.New("give either a dns policy or reset=true")}
		}
		return configstore.SetDNSPolicy(cfg, policy)
	}, func(next configstore.Config) map[string]any {
		return map[string]any{"action": "dns-set", "dns": next.DNS, "effective": effectiveDNS(next.DNS)}
	})
}

func (s *Server) handleDNSResolve(w http.ResponseWriter, r *http.Request) {
	var request controlapi.DNSResolveRequest
	if _, err := decodeDomainBody(r.Body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(request.APIVersion); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if request.Host == "" {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "dns.host_invalid", err: errors.New("a host is required")}, http.StatusBadRequest))
		return
	}
	cfg, err := s.loadDomainConfig()
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainPolicyEvalTimeout)
	defer cancel()
	router, err := s.buildDomainRoutingPolicy(ctx, cfg)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	defer router.Close(context.Background())
	addresses, err := router.Resolve(ctx, request.Host)
	if err != nil {
		writeDomainResult(w, policyEvalError(err, "dns.host_invalid"))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "revision": cfg.Revision, "host": request.Host, "addresses": addresses, "effective": effectiveDNS(cfg.DNS)}))
}
