package controlserver

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivity"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

func init() {
	registerDomainRead(controlapi.DomainConnectivityPath, readDomainConnectivity)
	registerDomainMutation(http.MethodPut, controlapi.DomainConnectivityPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.ConnectivityProfilePutRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.ConnectivityProfilePutRequest) domainMutation { return s.connectivityProfilePutMutation(r) })
	})
	registerDomainMutation(http.MethodDelete, controlapi.DomainConnectivityPath, func(s *Server, body io.ReadCloser) (controlapi.DomainMutationRequest, []byte, domainMutation, error) {
		return decodeMutation(body, func(r *controlapi.DomainIDMutationRequest) controlapi.DomainMutationRequest {
			return r.DomainMutationRequest
		}, func(r controlapi.DomainIDMutationRequest) domainMutation { return s.connectivityProfileRemoveMutation(r.ID) })
	})
	registerDomainAction(http.MethodGet, controlapi.DomainConnectivityInterfacesPath, (*Server).handleConnectivityInterfaces)
	registerDomainAction(http.MethodPost, controlapi.DomainConnectivityProbePath, (*Server).handleConnectivityProbe)
	registerDomainAction(http.MethodPost, controlapi.DomainConnectivityMappingStatusPath, (*Server).handleConnectivityMappingStatus)
	registerDomainAction(http.MethodPost, controlapi.DomainConnectivityMappingsPath, (*Server).handleConnectivityMappingAdd)
	registerDomainAction(http.MethodPatch, controlapi.DomainConnectivityMappingsPath, func(s *Server, w http.ResponseWriter, r *http.Request) {
		s.handleConnectivityMappingChange(w, r, false)
	})
	registerDomainAction(http.MethodDelete, controlapi.DomainConnectivityMappingsPath, func(s *Server, w http.ResponseWriter, r *http.Request) {
		s.handleConnectivityMappingChange(w, r, true)
	})
}

func readDomainConnectivity(_ *Server, cfg configstore.Config) (map[string]any, error) {
	profiles := cfg.Connectivity
	if profiles == nil {
		profiles = map[string]connectivity.Profile{}
	}
	return map[string]any{"ok": true, "revision": cfg.Revision, "profiles": profiles, "max_profiles": connectivity.MaxLeases}, nil
}

// connectivityFailure maps the connectivity package's sentinel errors to
// public codes, HTTP statuses and, for runtime mutations, the mutation
// outcome. Only a gateway or journal result that may already have applied is
// indeterminate; it must be read back with mapping status before retrying.
func connectivityFailure(err error) (domainFailure, int, controlapi.MutationOutcome) {
	notApplied := controlapi.MutationOutcomeNotApplied
	switch {
	case errors.Is(err, connectivity.ErrUncertain), errors.Is(err, configstore.ErrCommitOutcomeUnknown), errors.Is(err, statestore.ErrCommitOutcomeUnknown):
		return domainFailure{code: "connectivity.outcome_uncertain", err: err}, http.StatusInternalServerError, controlapi.MutationOutcomeIndeterminate
	case errors.Is(err, connectivity.ErrStore):
		return domainFailure{code: "connectivity.store_unavailable", err: err}, http.StatusServiceUnavailable, controlapi.MutationOutcomeIndeterminate
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return domainFailure{code: "connectivity.timeout", err: err}, http.StatusGatewayTimeout, controlapi.MutationOutcomeIndeterminate
	case errors.Is(err, connectivity.ErrStale):
		return domainFailure{code: "connectivity.stale", err: err}, http.StatusConflict, notApplied
	case errors.Is(err, connectivity.ErrConflict):
		return domainFailure{code: "connectivity.conflict", err: err}, http.StatusConflict, notApplied
	case errors.Is(err, connectivity.ErrExpired):
		return domainFailure{code: "connectivity.expired", err: err}, http.StatusConflict, notApplied
	case errors.Is(err, connectivity.ErrInvalid):
		return domainFailure{code: "connectivity.invalid", err: err}, http.StatusBadRequest, notApplied
	case errors.Is(err, connectivity.ErrUnsupported):
		return domainFailure{code: "connectivity.unsupported", err: err}, http.StatusUnprocessableEntity, notApplied
	case errors.Is(err, connectivity.ErrMismatch):
		return domainFailure{code: "connectivity.mismatch", err: err}, http.StatusUnprocessableEntity, notApplied
	case errors.Is(err, connectivity.ErrMalformed), errors.Is(err, connectivity.ErrBudget):
		return domainFailure{code: "connectivity.gateway_response_invalid", err: err}, http.StatusBadGateway, notApplied
	case errors.Is(err, connectivity.ErrClosed):
		return domainFailure{code: "connectivity.runtime_unavailable", err: err}, http.StatusServiceUnavailable, notApplied
	}
	var refused *connectivity.ProtocolError
	if errors.As(err, &refused) {
		return domainFailure{code: "connectivity.gateway_refused", err: err}, http.StatusBadGateway, notApplied
	}
	return domainFailure{code: "connectivity.failed", err: err}, http.StatusInternalServerError, controlapi.MutationOutcomeIndeterminate
}

// connectivityConfigError keeps configuration-mutation failures in the config
// namespace so the common mutation path maps them to 4xx statuses.
func connectivityConfigError(code string, err error) error {
	return domainFailure{code: code, err: err}
}

// resolveConnectivityProfile mirrors `local connectivity profile set`: the
// source is selected from the daemon host's live inventory, which supplies the
// interface generation; the client cannot assert one.
func resolveConnectivityProfile(ctx context.Context, input controlapi.ConnectivityProfileInput) (connectivity.Profile, error) {
	transport := input.Transport
	if transport == "" {
		transport = string(connectivity.UDP)
	}
	lifetime := input.LifetimeSeconds
	if lifetime == 0 {
		lifetime = 60
	}
	if input.InterfaceIndex <= 0 || input.InternalPort > 65535 || input.ExternalPort > 65535 || lifetime > connectivity.MaxLeaseSeconds {
		return connectivity.Profile{}, connectivityConfigError("config.connectivity_profile_invalid", errors.New("interface index, ports or lease lifetime are out of range"))
	}
	address, err := netip.ParseAddr(input.Source)
	if err != nil {
		return connectivity.Profile{}, connectivityConfigError("config.connectivity_profile_invalid", errors.New("source must be an IP address"))
	}
	gateway, err := netip.ParseAddrPort(input.Gateway)
	if err != nil {
		return connectivity.Profile{}, connectivityConfigError("config.connectivity_profile_invalid", errors.New("gateway must be IP:port"))
	}
	inventory, err := connectivity.Inventory(ctx)
	if err != nil {
		return connectivity.Profile{}, domainFailure{code: "service.connectivity_inventory_unavailable", err: err}
	}
	selection, err := connectivity.SelectSource(inventory, input.InterfaceIndex, address, false)
	if err != nil {
		return connectivity.Profile{}, connectivityConfigError("config.connectivity_source_invalid", err)
	}
	profile := connectivity.Profile{Enabled: input.Enabled, TrustedNetwork: input.TrustedNetwork, Protocol: connectivity.MappingProtocol(input.Protocol), Transport: connectivity.Transport(transport), Gateway: gateway, DeviceURL: input.DeviceURL, Source: selection, Internal: netip.AddrPortFrom(address, uint16(input.InternalPort)), ExternalPort: uint16(input.ExternalPort), LifetimeSeconds: lifetime, InboundID: input.InboundID}
	if err := connectivity.ValidateProfile(profile); err != nil {
		return connectivity.Profile{}, connectivityConfigError("config.connectivity_profile_invalid", err)
	}
	return profile, nil
}

// connectivityProfileIdle refuses to change or remove a profile that still
// owns a mapping lease, exactly as the CLI does when it runs in the daemon.
func (s *Server) connectivityProfileIdle(ctx context.Context, profile connectivity.Profile) error {
	runtime, ok := s.status.(cli.ConnectivityRuntime)
	if !ok {
		return nil
	}
	leases, err := runtime.ConnectivityStatus(ctx)
	if err != nil {
		failure, _, _ := connectivityFailure(err)
		return domainFailure{code: "service.connectivity_status_unavailable", err: failure}
	}
	for _, lease := range leases {
		if lease.Profile == profile {
			return connectivityConfigError("config.connectivity_profile_in_use", errors.New("remove the profile's owned mapping leases before changing this profile"))
		}
	}
	return nil
}

func (s *Server) connectivityProfilePutMutation(request controlapi.ConnectivityProfilePutRequest) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		id := request.Profile.ID
		prior, exists := cfg.Connectivity[id]
		if request.Create && exists {
			return nil, connectivityConfigError("config.connectivity_profile_duplicate", errors.New("the connectivity profile ID already exists"))
		}
		if !request.Create && !exists {
			return nil, connectivityConfigError("config.connectivity_profile_unknown", errors.New("the connectivity profile does not exist"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), domainRuntimeReadTimeout)
		defer cancel()
		profile, err := resolveConnectivityProfile(ctx, request.Profile)
		if err != nil {
			return nil, err
		}
		if exists && prior != profile {
			if err := s.connectivityProfileIdle(ctx, prior); err != nil {
				return nil, err
			}
		}
		cfg.Connectivity = maps.Clone(cfg.Connectivity)
		if cfg.Connectivity == nil {
			cfg.Connectivity = map[string]connectivity.Profile{}
		}
		cfg.Connectivity[id] = profile
		return map[string]any{"profile_id": id, "created": request.Create, "profile": profile}, nil
	}
}

func (s *Server) connectivityProfileRemoveMutation(id string) domainMutation {
	return func(cfg *configstore.Config, _ bool, _ *domainMutationEffects) (any, error) {
		prior, ok := cfg.Connectivity[id]
		if !ok {
			return nil, connectivityConfigError("config.connectivity_profile_unknown", errors.New("the connectivity profile does not exist"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), domainRuntimeReadTimeout)
		defer cancel()
		if err := s.connectivityProfileIdle(ctx, prior); err != nil {
			return nil, err
		}
		cfg.Connectivity = maps.Clone(cfg.Connectivity)
		delete(cfg.Connectivity, id)
		return map[string]any{"removed": id}, nil
	}
}

// handleConnectivityInterfaces reports the daemon host's interface inventory.
// Like the CLI it needs no daemon runtime: it is a host-local observation.
func (s *Server) handleConnectivityInterfaces(w http.ResponseWriter, r *http.Request) {
	if err := requireEmptyDomainBody(r.Body); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	inventory, err := connectivity.Inventory(ctx)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "connectivity.inventory_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "scope": "host-local", "inventory": inventory}))
}

// handleConnectivityProbe runs one diagnostic STUN probe from an explicit
// local source, as `local connectivity probe` does. The socket closes after
// the response; the observation is never installed as a data candidate.
func (s *Server) handleConnectivityProbe(w http.ResponseWriter, r *http.Request) {
	var request controlapi.ConnectivityProbeRequest
	_, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainVersion(request.APIVersion)
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	invalid := domainFailure{code: "connectivity.arguments", err: errors.New("helper must be IP:port, source an IP address and source_port at most 65535")}
	helper, helperErr := netip.ParseAddrPort(request.Helper)
	address, sourceErr := netip.ParseAddr(request.Source)
	if helperErr != nil || sourceErr != nil || request.SourcePort > 65535 {
		writeDomainResult(w, domainErrorResult(invalid, http.StatusBadRequest))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	inventory, err := connectivity.Inventory(ctx)
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "connectivity.inventory_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	selection, err := connectivity.SelectSource(inventory, request.InterfaceIndex, address, false)
	if err != nil {
		failure, status, _ := connectivityFailure(err)
		writeDomainResult(w, domainErrorResult(failure, status))
		return
	}
	network := "udp4"
	if address.Is6() {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, uint16(request.SourcePort))))
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "connectivity.source_bind", err: errors.New("selected local UDP source could not be bound")}, http.StatusConflict))
		return
	}
	defer conn.Close()
	observation, err := connectivity.Probe(ctx, conn, helper, selection)
	if err != nil {
		failure, status, _ := connectivityFailure(err)
		writeDomainResult(w, domainErrorResult(failure, status))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "observation": observation, "socket_retained": false, "candidate_usable": false}))
}

func (s *Server) handleConnectivityMappingStatus(w http.ResponseWriter, r *http.Request) {
	var request controlapi.DomainRequest
	_, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainVersion(request.APIVersion)
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	runtime, ok := s.status.(cli.ConnectivityRuntime)
	if !ok {
		writeDomainRuntimeRequired(w, "connectivity.runtime_required", "mapping leases require the owning daemon")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	leases, err := runtime.ConnectivityStatus(ctx)
	if err != nil {
		failure, status, _ := connectivityFailure(err)
		writeDomainResult(w, domainErrorResult(failure, status))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "leases": leases, "observed_at": s.now().UTC()}))
}

// connectivityMappingRuntime returns the daemon's mapping owner or the failure
// to report. Mapping leases never exist without the owning daemon.
func (s *Server) connectivityMappingRuntime(dryRun bool) (cli.ConnectivityRuntime, *domainResult) {
	runtime, ok := s.status.(cli.ConnectivityRuntime)
	if !ok {
		result := domainMutationErrorResult(domainFailure{code: "connectivity.runtime_required", err: errors.New("mapping leases require the owning daemon")}, http.StatusServiceUnavailable, dryRun, nil)
		return nil, &result
	}
	return runtime, nil
}

func connectivityMappingError(err error, dryRun bool) domainResult {
	failure, status, outcome := connectivityFailure(err)
	if dryRun {
		return domainErrorResult(failure, status)
	}
	return domainMutationErrorResultWithOutcome(failure, status, false, outcome, nil)
}

// checkMappingRevision is the dry-run form of the daemon's own check that the
// request names the current configuration revision.
func (s *Server) checkMappingRevision(revision int64) (configstore.Config, *domainResult) {
	cfg, err := s.loadDomainConfig()
	if err != nil {
		result := domainErrorResult(err, 0)
		return cfg, &result
	}
	if cfg.Revision != revision {
		result := domainErrorResult(domainFailure{code: "config.revision_conflict", err: errors.New("configuration revision changed")}, http.StatusConflict)
		return cfg, &result
	}
	return cfg, nil
}

// handleConnectivityMappingAdd mirrors `local connectivity mapping add`. The
// lease is owned by the daemon; its result never sets peer_verified, because
// a gateway mapping is not proof that any peer can reach this node.
func (s *Server) handleConnectivityMappingAdd(w http.ResponseWriter, r *http.Request) {
	var request controlapi.ConnectivityMappingAddRequest
	raw, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainMutationRequest(request.DomainMutationRequest)
	}
	if err == nil && (request.ID == "" || request.ProfileID == "") {
		err = domainFailure{code: "connectivity.arguments", err: errors.New("a mapping ID and profile ID are required")}
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, request.DryRun, nil))
		return
	}
	s.executeCachedDomainMutation(w, r, request.DomainMutationRequest, raw, func() domainResult {
		runtime, failed := s.connectivityMappingRuntime(request.DryRun)
		if failed != nil {
			return *failed
		}
		if request.DryRun {
			cfg, failed := s.checkMappingRevision(request.Revision)
			if failed != nil {
				return *failed
			}
			profile, ok := cfg.Connectivity[request.ProfileID]
			if !ok {
				return domainErrorResult(domainFailure{code: "config.connectivity_profile_unknown", err: errors.New("the connectivity profile does not exist")}, http.StatusNotFound)
			}
			s.domainExecutions.Add(1)
			return s.runtimeActionResult(true, map[string]any{"id": request.ID, "profile_id": request.ProfileID, "profile": profile, "gateway_contacted": false})
		}
		ctx, cancel := s.mutationContext()
		defer cancel()
		s.domainExecutions.Add(1)
		lease, err := runtime.AddMapping(ctx, request.Revision, request.ID, request.ProfileID)
		if err != nil {
			return connectivityMappingError(err, false)
		}
		return s.runtimeActionResult(false, map[string]any{"lease": lease})
	})
}

// handleConnectivityMappingChange renews or removes one owned lease. Only the
// current owner generation and fence can do so; NAT-PMP mappings of an unknown
// or restarted owner are never deleted on its behalf.
func (s *Server) handleConnectivityMappingChange(w http.ResponseWriter, r *http.Request, remove bool) {
	var request controlapi.ConnectivityMappingHandleRequest
	raw, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainMutationRequest(request.DomainMutationRequest)
	}
	if err == nil && (request.ID == "" || request.OwnerGeneration == "" || request.Fence == 0) {
		err = domainFailure{code: "connectivity.arguments", err: errors.New("a mapping ID, owner_generation and nonzero fence are required")}
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, request.DryRun, nil))
		return
	}
	handle := connectivity.Handle{ID: request.ID, OwnerGeneration: request.OwnerGeneration, Fence: request.Fence}
	s.executeCachedDomainMutation(w, r, request.DomainMutationRequest, raw, func() domainResult {
		runtime, failed := s.connectivityMappingRuntime(request.DryRun)
		if failed != nil {
			return *failed
		}
		if request.DryRun {
			if _, failed := s.checkMappingRevision(request.Revision); failed != nil {
				return *failed
			}
			ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
			defer cancel()
			leases, err := runtime.ConnectivityStatus(ctx)
			if err != nil {
				return connectivityMappingError(err, true)
			}
			for _, lease := range leases {
				if lease.Handle == handle {
					s.domainExecutions.Add(1)
					return s.runtimeActionResult(true, map[string]any{"lease": lease, "remove": remove, "gateway_contacted": false})
				}
			}
			return domainErrorResult(domainFailure{code: "connectivity.stale", err: errors.New("no current lease has this owner generation and fence")}, http.StatusConflict)
		}
		ctx, cancel := s.mutationContext()
		defer cancel()
		s.domainExecutions.Add(1)
		var lease connectivity.Lease
		if remove {
			lease, err = runtime.RemoveMapping(ctx, request.Revision, handle)
		} else {
			lease, err = runtime.RenewMapping(ctx, request.Revision, handle)
		}
		if err != nil {
			return connectivityMappingError(err, false)
		}
		return s.runtimeActionResult(false, map[string]any{"lease": lease})
	})
}
