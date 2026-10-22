package controlserver

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
)

// batchableDomainMutations are the item operations a batch may carry: state
// changes, removals and counter resets of one listed item each. Creating and
// editing items, identity, settings and runtime actions stay
// single requests, each with its own review.
var batchableDomainMutations = map[string]bool{
	domainRouteKey(http.MethodPatch, controlapi.DomainUserStatePath):        true,
	domainRouteKey(http.MethodDelete, controlapi.DomainUsersPath):           true,
	domainRouteKey(http.MethodPost, controlapi.DomainUserResetPath):         true,
	domainRouteKey(http.MethodPatch, controlapi.DomainInboundStatePath):     true,
	domainRouteKey(http.MethodDelete, controlapi.DomainInboundsPath):        true,
	domainRouteKey(http.MethodPatch, controlapi.DomainRuleStatePath):        true,
	domainRouteKey(http.MethodDelete, controlapi.DomainRulesPath):           true,
	domainRouteKey(http.MethodPatch, controlapi.DomainRouteIntentStatePath): true,
	domainRouteKey(http.MethodDelete, controlapi.DomainRouteIntentsPath):    true,
	domainRouteKey(http.MethodPatch, controlapi.DomainVPNStatePath):         true,
	domainRouteKey(http.MethodDelete, controlapi.DomainVPNPath):             true,
	domainRouteKey(http.MethodDelete, controlapi.DomainConnectivityPath):    true,
}

func init() {
	if err := checkBatchableExposure(); err != nil {
		panic(err.Error())
	}
}

// checkBatchableExposure keeps the batch inside the exposure rules (11
// §13.2, §14.2): no batchable operation carries a secret or needs a recent
// password, and the batch is remote only while every operation it may carry
// is.
func checkBatchableExposure() error {
	batch, ok := controlapi.LookupDomainRoute(controlapi.DomainBatchPath, http.MethodPost)
	if !ok {
		return errors.New("controlserver: the batch route is not declared")
	}
	for key := range batchableDomainMutations {
		method, path, _ := strings.Cut(key, " ")
		route, ok := controlapi.LookupDomainRoute(path, method)
		switch {
		case !ok:
			return fmt.Errorf("controlserver: batchable %s is not a domain route", key)
		case route.Secret != controlapi.SecretNone || route.NeedsReauth(false):
			return fmt.Errorf("controlserver: batchable %s carries a secret or needs a password", key)
		case batch.RemoteCallable() && !route.RemoteCallable():
			return fmt.Errorf("controlserver: the batch is remote but %s is not", key)
		}
	}
	return nil
}

// batchMutation composes the batch's operations into one change. Each
// operation is decoded by its own route and applied in order to the same
// draft, so a later operation sees the earlier ones and any failure leaves
// the configuration untouched.
func (s *Server) batchMutation(request controlapi.DomainBatchRequest) (domainMutation, error) {
	switch {
	case len(request.Operations) == 0:
		return nil, domainFailure{code: "domain.request_batch_empty", err: errors.New("a batch needs at least one operation")}
	case len(request.Operations) > controlapi.MaxDomainBatchOperations:
		return nil, domainFailure{code: "domain.request_batch_too_large", err: fmt.Errorf("a batch carries at most %d operations", controlapi.MaxDomainBatchOperations)}
	}
	steps := make([]domainMutation, 0, len(request.Operations))
	for index, operation := range request.Operations {
		method := strings.ToUpper(operation.Method)
		if !batchableDomainMutations[domainRouteKey(method, operation.Path)] {
			return nil, domainFailure{code: "domain.request_batch_unsupported", err: fmt.Errorf("operation %d: %s %s cannot be batched", index+1, method, operation.Path)}
		}
		_, _, step, err := s.decodeDomainMutation(method, operation.Path, io.NopCloser(bytes.NewReader(operation.Body)))
		if err != nil {
			return nil, batchOperationError(index, err)
		}
		steps = append(steps, step)
	}
	return func(cfg *configstore.Config, dryRun bool, effects *domainMutationEffects) (any, error) {
		results := make([]any, 0, len(steps))
		for index, step := range steps {
			payload, err := step(cfg, dryRun, effects)
			if err != nil {
				return nil, batchOperationError(index, err)
			}
			results = append(results, payload)
		}
		return map[string]any{"action": "batch", "results": results}, nil
	}, nil
}

// batchFailure is the error of one batch operation; the error response
// carries its position so the panel can name the item.
type batchFailure struct {
	operation int
	err       error
}

func (e batchFailure) Error() string { return fmt.Sprintf("operation %d: %v", e.operation, e.err) }
func (e batchFailure) Unwrap() error { return e.err }

func batchOperationError(index int, err error) error {
	return batchFailure{operation: index + 1, err: err}
}

// batchOperationIndex is the failed operation's 1-based position, or 0.
func batchOperationIndex(err error) int {
	var failure batchFailure
	if errors.As(err, &failure) {
		return failure.operation
	}
	return 0
}
