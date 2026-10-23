package controlserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// The realm routes (14 §11.1) delegate to configops, the layer the CLI uses
// too, and to the daemon's realm runtime behind it. Realm operations change
// realm state, not the configuration, so their results report the unchanged
// configuration revision like other runtime actions.
func init() {
	registerDomainRead(controlapi.DomainRealmsPath, readDomainRealms)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmShowPath, (*Server).handleRealmShow)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmMembersPath, (*Server).handleRealmMembers)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmEventsPath, (*Server).handleRealmEvents)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmCredentialsPath, (*Server).handleRealmCredentials)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmTreePath, (*Server).handleRealmTree)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmCreatePath, (*Server).handleRealmCreate)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmRenamePath, (*Server).handleRealmRename)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmTokenPath, (*Server).handleRealmToken)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmJoinPath, (*Server).handleRealmJoin)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmLeavePath, (*Server).handleRealmLeave)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmKickPath, (*Server).handleRealmKick)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmRotatePath, (*Server).handleRealmRotate)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmAdoptPath, (*Server).handleRealmAdopt)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmReleasePath, (*Server).handleRealmRelease)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmDetachPath, (*Server).handleRealmDetach)
	registerDomainAction(http.MethodPost, controlapi.DomainRealmLastLayerPath, (*Server).handleRealmLastLayer)
}

// realmRuntime is the daemon's realm service, or nil; configops answers
// realm.unavailable without one.
func (s *Server) realmRuntime() configops.RealmRuntime {
	runtime, _ := s.status.(configops.RealmRuntime)
	return runtime
}

// viewPayload turns a configops view into the domain response object.
func viewPayload(view any) (map[string]any, error) {
	raw, err := json.Marshal(view)
	if err != nil {
		return nil, domainFailure{code: "domain.response_invalid", err: err}
	}
	payload := map[string]any{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&payload); err != nil {
		return nil, domainFailure{code: "domain.response_invalid", err: err}
	}
	payload["ok"] = true
	return payload, nil
}

func readDomainRealms(s *Server, _ configstore.Config) (map[string]any, error) {
	list, err := configops.ListRealms(s.realmRuntime())
	if err != nil {
		return nil, err
	}
	return viewPayload(list)
}

// realmRead decodes a realm read, runs it and writes the view.
func realmRead[T any](s *Server, w http.ResponseWriter, body io.ReadCloser, version func(*T) int, read func(T) (any, error)) {
	var request T
	if _, err := decodeDomainBody(body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(version(&request)); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	view, err := read(request)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	payload, err := viewPayload(view)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusInternalServerError))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, payload))
}

func realmVersion(r *controlapi.RealmRequest) int { return r.APIVersion }

func (s *Server) handleRealmShow(w http.ResponseWriter, r *http.Request) {
	realmRead(s, w, r.Body, realmVersion, func(request controlapi.RealmRequest) (any, error) {
		id, err := configops.ParseRealmID(request.Realm)
		if err != nil {
			return nil, err
		}
		return configops.ShowRealm(s.realmRuntime(), id)
	})
}

func (s *Server) handleRealmMembers(w http.ResponseWriter, r *http.Request) {
	realmRead(s, w, r.Body, realmVersion, func(request controlapi.RealmRequest) (any, error) {
		id, err := configops.ParseRealmID(request.Realm)
		if err != nil {
			return nil, err
		}
		cfg, err := s.loadDomainConfig()
		if err != nil {
			return nil, err
		}
		return configops.RealmMembers(s.realmRuntime(), cfg, id)
	})
}

func (s *Server) handleRealmEvents(w http.ResponseWriter, r *http.Request) {
	realmRead(s, w, r.Body, realmVersion, func(request controlapi.RealmRequest) (any, error) {
		id, err := configops.ParseRealmID(request.Realm)
		if err != nil {
			return nil, err
		}
		return configops.RealmEvents(s.realmRuntime(), id)
	})
}

func (s *Server) handleRealmCredentials(w http.ResponseWriter, r *http.Request) {
	realmRead(s, w, r.Body, func(r *controlapi.RealmCredentialsRequest) int { return r.APIVersion }, func(request controlapi.RealmCredentialsRequest) (any, error) {
		id, err := configops.ParseRealmID(request.Realm)
		if err != nil {
			return nil, err
		}
		return configops.RealmCredentials(s.realmRuntime(), id, request.InboundID)
	})
}

func (s *Server) handleRealmTree(w http.ResponseWriter, r *http.Request) {
	realmRead(s, w, r.Body, func(r *controlapi.RealmTreeRequest) int { return r.APIVersion }, func(request controlapi.RealmTreeRequest) (any, error) {
		tree := realm.TreeID("")
		if request.Tree != "" {
			id, err := configops.ParseRealmID(request.Tree)
			if err != nil {
				return nil, err
			}
			tree = realm.TreeOf(id)
		}
		return configops.RealmTrees(s.realmRuntime(), tree)
	})
}

// realmMutation decodes a realm operation and runs it under the normal
// idempotency rules (the cache is skipped for a route carrying a secret).
func realmMutation[T any](s *Server, w http.ResponseWriter, r *http.Request, meta func(*T) controlapi.DomainMutationRequest, apply func(T, bool) (configops.RealmChange, error)) {
	var request T
	raw, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainMutationRequest(meta(&request))
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, meta(&request).DryRun, nil))
		return
	}
	s.runRealmMutation(w, r, meta(&request), raw, func(dryRun bool) (configops.RealmChange, error) { return apply(request, dryRun) })
}

func (s *Server) runRealmMutation(w http.ResponseWriter, r *http.Request, meta controlapi.DomainMutationRequest, raw []byte, apply func(bool) (configops.RealmChange, error)) {
	s.executeCachedDomainMutation(w, r, meta, raw, func() domainResult {
		s.domainExecutions.Add(1)
		change, err := apply(meta.DryRun)
		if err != nil {
			if errors.Is(err, configops.ErrRealmOutcomeUnknown) && !meta.DryRun {
				return domainMutationErrorResultWithOutcome(err, http.StatusInternalServerError, false, controlapi.MutationOutcomeIndeterminate, nil)
			}
			return domainMutationErrorResult(err, 0, meta.DryRun, nil)
		}
		payload, err := viewPayload(change)
		if err != nil {
			return domainMutationErrorResultWithOutcome(err, http.StatusInternalServerError, !meta.DryRun, controlapi.MutationOutcomeApplied, nil)
		}
		delete(payload, "ok")
		return s.runtimeActionResult(meta.DryRun, payload)
	})
}

func (s *Server) handleRealmCreate(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmCreateRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmCreateRequest, dryRun bool) (configops.RealmChange, error) {
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.CreateRealm(ctx, s.realmRuntime(), request.Name, dryRun)
		})
}

func (s *Server) handleRealmRename(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmRenameRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmRenameRequest, dryRun bool) (configops.RealmChange, error) {
			id, err := configops.ParseRealmID(request.Realm)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.RenameRealm(ctx, s.realmRuntime(), id, request.Name, dryRun)
		})
}

func (s *Server) handleRealmLeave(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmLeaveRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest },
		func(request controlapi.RealmLeaveRequest, dryRun bool) (configops.RealmChange, error) {
			id, err := configops.ParseRealmID(request.Realm)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.LeaveRealm(ctx, s.realmRuntime(), id, request.Force, dryRun)
		})
}

func (s *Server) handleRealmKick(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmKickRequest) controlapi.DomainMutationRequest { return r.DomainMutationRequest },
		func(request controlapi.RealmKickRequest, dryRun bool) (configops.RealmChange, error) {
			id, err := configops.ParseRealmID(request.Realm)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.KickMembers(ctx, s.realmRuntime(), id, request.Nodes, dryRun)
		})
}

func (s *Server) handleRealmRotate(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmRotateRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmRotateRequest, dryRun bool) (configops.RealmChange, error) {
			id, err := configops.ParseRealmID(request.Realm)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.RotateRealm(ctx, s.realmRuntime(), id, dryRun)
		})
}

func (s *Server) handleRealmRelease(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmReleaseRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmReleaseRequest, dryRun bool) (configops.RealmChange, error) {
			parent, err := configops.ParseRealmID(request.Parent)
			if err != nil {
				return configops.RealmChange{}, err
			}
			child, err := configops.ParseRealmID(request.Child)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.ReleaseRealm(ctx, s.realmRuntime(), parent, child, dryRun)
		})
}

func (s *Server) handleRealmDetach(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmDetachRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmDetachRequest, dryRun bool) (configops.RealmChange, error) {
			id, err := configops.ParseRealmID(request.Realm)
			if err != nil {
				return configops.RealmChange{}, err
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.DetachRealm(ctx, s.realmRuntime(), id, dryRun)
		})
}

func (s *Server) handleRealmLastLayer(w http.ResponseWriter, r *http.Request) {
	realmMutation(s, w, r, func(r *controlapi.RealmLastLayerRequest) controlapi.DomainMutationRequest {
		return r.DomainMutationRequest
	},
		func(request controlapi.RealmLastLayerRequest, dryRun bool) (configops.RealmChange, error) {
			parent, err := configops.ParseRealmID(request.Parent)
			if err != nil {
				return configops.RealmChange{}, err
			}
			if request.LastLayer == nil {
				return configops.RealmChange{}, domainFailure{code: configops.CodeRealmRequestInvalid, err: errors.New("last_layer is required")}
			}
			ctx, cancel := s.mutationContext()
			defer cancel()
			return configops.SetLastLayer(ctx, s.realmRuntime(), parent, request.Children, *request.LastLayer, dryRun)
		})
}

// decodeSecretBody decodes a request carrying a secret strictly, without the
// canonical copy decodeDomainBody keeps, and wipes the raw body.
func decodeSecretBody(body io.ReadCloser, target any) error {
	raw, err := readBoundedRequestBody(body, maxRequestBodyBytes)
	defer clear(raw)
	if err != nil {
		return domainFailure{code: "domain.request_too_large", err: err}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		// The decoder's message may quote the input; say nothing about it.
		return domainFailure{code: "domain.request_invalid", err: errors.New("the request does not decode")}
	}
	if err := requireJSONEOF(decoder); err != nil {
		return domainFailure{code: "domain.request_invalid", err: errors.New("the request has trailing data")}
	}
	return nil
}

// handleRealmJoin joins by token (Secret: request). The token is wiped when
// the request is done and is never cached, logged or echoed.
func (s *Server) handleRealmJoin(w http.ResponseWriter, r *http.Request) {
	var request controlapi.RealmJoinRequest
	err := decodeSecretBody(r.Body, &request)
	defer request.Token.Clear()
	if err == nil {
		err = validateDomainMutationRequest(request.DomainMutationRequest)
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, request.DryRun, nil))
		return
	}
	s.runRealmMutation(w, r, request.DomainMutationRequest, nil, func(dryRun bool) (configops.RealmChange, error) {
		token, err := configops.ParseToken(request.Token)
		if err != nil {
			return configops.RealmChange{}, err
		}
		ctx, cancel := s.mutationContext()
		defer cancel()
		return configops.JoinRealm(ctx, s.realmRuntime(), token, dryRun)
	})
}

// handleRealmAdopt adopts by token (Secret: request), like the join: the
// token is wiped when the request is done and is never cached, logged or
// echoed.
func (s *Server) handleRealmAdopt(w http.ResponseWriter, r *http.Request) {
	var request controlapi.RealmAdoptRequest
	err := decodeSecretBody(r.Body, &request)
	defer request.Token.Clear()
	if err == nil {
		err = validateDomainMutationRequest(request.DomainMutationRequest)
	}
	if err != nil {
		writeDomainResult(w, domainMutationErrorResult(err, http.StatusBadRequest, request.DryRun, nil))
		return
	}
	s.runRealmMutation(w, r, request.DomainMutationRequest, nil, func(dryRun bool) (configops.RealmChange, error) {
		parent, err := configops.ParseRealmID(request.Parent)
		if err != nil {
			return configops.RealmChange{}, err
		}
		token, err := configops.ParseToken(request.Token)
		if err != nil {
			return configops.RealmChange{}, err
		}
		ctx, cancel := s.mutationContext()
		defer cancel()
		return configops.AdoptRealm(ctx, s.realmRuntime(), parent, token, dryRun)
	})
}

// handleRealmToken exports the join token (Secret: response): the realm key
// leaves the node here and nowhere else (11 §13.2). The response is built,
// written and wiped; nothing keeps a copy.
func (s *Server) handleRealmToken(w http.ResponseWriter, r *http.Request) {
	var request controlapi.RealmTokenRequest
	if _, err := decodeDomainBody(r.Body, &request); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	if err := validateDomainVersion(request.APIVersion); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	id, err := configops.ParseRealmID(request.Realm)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	ctx, cancel := s.mutationContext()
	defer cancel()
	text, change, err := configops.ExportToken(ctx, s.realmRuntime(), id)
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, 0))
		return
	}
	token := controlapi.SecretText(text.Bytes())
	defer token.Clear()
	body, err := json.Marshal(controlapi.RealmTokenResponse{APIVersion: controlapi.DomainAPIVersion, OK: true,
		Realm: string(change.RealmID), Name: change.Name, Epoch: uint64(change.ToEpoch), Token: token})
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "domain.response_invalid", err: errors.New("the token response does not encode")}, http.StatusInternalServerError))
		return
	}
	body = append(body, '\n')
	defer clear(body)
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainResult{status: http.StatusOK, body: body})
}
