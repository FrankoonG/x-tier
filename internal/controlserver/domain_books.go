package controlserver

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/cli"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// Book endpoints read and change the protected books inventory. Its CAS uses
// the books revision (revision_scope "books"), never the configuration
// revision, and a committed books change is never reconciled into Xray.
//
// Everything that consumes or produces private exchange files (invitation
// issue, enrollment prepare/accept, bootstrap exchange, governance and
// directory import/publication, history, auth publish/rotate) stays CLI-only.
// Show views returned here also drop the raw invite/join wires that those
// file exchanges carry.

func init() {
	registerDomainAction(http.MethodGet, controlapi.DomainBooksPath, (*Server).handleBookList)
	registerDomainAction(http.MethodPost, controlapi.DomainBookShowPath, bookRead(bookShow, "book_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookGovernancePath, bookRead(bookGovernance, "book_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookDirectoryPath, bookRead(bookDirectory, "book_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookDirectoryShowPath, bookRead(bookDirectoryShow, "book_id", "node_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookNodeAuthPath, bookRead(bookNodeAuth, "book_id", "node_id", "inbound_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookInvitesPath, bookRead(bookInvites, "book_id"))
	registerDomainAction(http.MethodPost, controlapi.DomainBookInviteShowPath, bookRead(bookInviteShow, "book_id", "invite_id"))
	registerDomainAction(http.MethodGet, controlapi.DomainBookEnrollmentsPath, (*Server).handleBookEnrollments)
	registerDomainAction(http.MethodPost, controlapi.DomainBookEnrollmentShowPath, (*Server).handleBookEnrollmentShow)
	registerDomainAction(http.MethodPost, controlapi.DomainBookEnrollmentCancelPath, (*Server).handleBookEnrollmentCancel)
	registerDomainAction(http.MethodPost, controlapi.DomainBookInviteRevokePath, (*Server).handleBookInviteRevoke)
	registerDomainAction(http.MethodPost, controlapi.DomainBookSyncStatusPath, (*Server).handleBookSyncStatus)
	registerDomainAction(http.MethodPost, controlapi.DomainBookSyncPullPath, (*Server).handleBookSyncPull)
	registerDomainAction(http.MethodPost, controlapi.DomainBookPresencePublishPath, (*Server).handleBookPresencePublish)
	registerDomainAction(http.MethodPost, controlapi.DomainBookBootstrapStatusPath, (*Server).handleBookBootstrapStatus)
}

// bookFailure classifies a book error with the CLI's public code, then gives
// it an HTTP status and, for mutations, the commit outcome.
func bookFailure(err error) (domainFailure, int, controlapi.MutationOutcome) {
	var failure domainFailure
	if errors.As(err, &failure) {
		return failure, bookStatus(failure.code), controlapi.MutationOutcomeNotApplied
	}
	code := cli.BookErrorCode(err)
	// These sentinels fall through to the CLI's generic "unavailable" code,
	// which would tell the operator to preserve state for recovery. They are
	// ordinary, precise refusals.
	switch {
	case errors.Is(err, bookstore.ErrUnknownInvite):
		code = "book.invite_unknown"
	case errors.Is(err, bookstore.ErrInviteConsumed):
		code = "book.invite_consumed"
	case errors.Is(err, bookstore.ErrJoinCompleted):
		code = "book.enrollment_completed"
	}
	outcome := controlapi.MutationOutcomeNotApplied
	if code == "book.commit_unknown" {
		outcome = controlapi.MutationOutcomeIndeterminate
	}
	return domainFailure{code: code, err: err}, bookStatus(code), outcome
}

func bookStatus(code string) int {
	switch {
	case code == "book.commit_unknown":
		return http.StatusInternalServerError
	case code == "book.store_required", code == "book.runtime_required", code == "book.unavailable", strings.HasPrefix(code, "service."):
		return http.StatusServiceUnavailable
	case code == "book.revision_conflict", code == "book.quarantined", code == "book.recovery_required", code == "book.identity_required",
		code == "book.invite_consumed", code == "book.enrollment_completed", code == "book.governance_exists", code == "domain.request_id_conflict":
		return http.StatusConflict
	case code == "book.unknown", strings.HasSuffix(code, "_unknown"):
		return http.StatusNotFound
	case code == "book.invalid", strings.HasSuffix(code, "_arguments"), strings.HasSuffix(code, "_unsupported"), code == "book.duration_invalid",
		strings.HasPrefix(code, "domain."), code == "config.revision_required":
		return http.StatusBadRequest
	default:
		return http.StatusUnprocessableEntity
	}
}

func writeBookError(w http.ResponseWriter, err error) {
	failure, status, _ := bookFailure(err)
	writeDomainResult(w, domainErrorResult(failure, status))
}

// domainBookManager opens the protected books inventory with the backed node
// identity, exactly as `local book ...` does before every operation.
func (s *Server) domainBookManager() (*bookstore.Manager, error) {
	if s.stateStore == nil {
		return nil, domainFailure{code: "book.store_required", err: errors.New("book operations require the protected state store")}
	}
	cfg, err := s.loadDomainConfig()
	if err != nil {
		return nil, err
	}
	observed, root, err := s.inspectDomainIdentity(cfg)
	if err != nil {
		return nil, err
	}
	if observed.State != identityStateBacked || root == nil {
		return nil, domainFailure{code: "book.identity_required", err: errors.New("initialize and verify the local node identity first")}
	}
	return bookstore.NewManager(s.stateStore, root)
}

// writeBookManagerError reports a failure to open the books inventory. Store,
// identity and book errors use book codes; configuration load failures keep
// their own configuration codes.
func (s *Server) writeBookManagerError(w http.ResponseWriter, err error) {
	var failure domainFailure
	if errors.As(err, &failure) || isBookError(err) {
		writeBookError(w, err)
		return
	}
	writeDomainResult(w, domainErrorResult(err, 0))
}

func isBookError(err error) bool {
	for _, sentinel := range []error{bookstore.ErrInvalid, bookstore.ErrUnavailable, bookstore.ErrIntegrity, bookstore.ErrRecoveryRequired, bookstore.ErrRevisionConflict, bookstore.ErrUnknownBook, bookstore.ErrLimit} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func (s *Server) handleBookList(w http.ResponseWriter, r *http.Request) {
	if err := requireEmptyDomainBody(r.Body); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	manager, err := s.domainBookManager()
	if err != nil {
		s.writeBookManagerError(w, err)
		return
	}
	view, err := manager.List(r.Context(), s.now().UTC())
	if err != nil {
		writeBookError(w, err)
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.Revision, "books": view.Books}))
}

type bookReadFunc func(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error)

// bookRead decodes a book-scoped POST read. Only the named fields may be set;
// book_id is always required.
func bookRead(read bookReadFunc, allowed ...string) domainActionHandler {
	permitted := map[string]bool{}
	for _, field := range allowed {
		permitted[field] = true
	}
	return func(s *Server, w http.ResponseWriter, r *http.Request) {
		var request controlapi.BookReadRequest
		_, err := decodeDomainBody(r.Body, &request)
		if err == nil {
			err = validateDomainVersion(request.APIVersion)
		}
		if err == nil {
			for field, value := range map[string]string{"node_id": request.NodeID, "inbound_id": request.InboundID, "invite_id": request.InviteID} {
				if value != "" && !permitted[field] {
					err = domainFailure{code: "book.arguments", err: errors.New(field + " is not accepted by this read")}
				}
			}
			if request.BookID == "" {
				err = domainFailure{code: "book.arguments", err: errors.New("book_id is required")}
			}
		}
		if err != nil {
			writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
			return
		}
		manager, err := s.domainBookManager()
		if err != nil {
			s.writeBookManagerError(w, err)
			return
		}
		payload, err := read(r.Context(), manager, request, s.now().UTC())
		if err != nil {
			writeBookError(w, err)
			return
		}
		s.domainExecutions.Add(1)
		writeDomainResult(w, domainJSONResult(http.StatusOK, payload))
	}
}

func bookShow(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	view, err := manager.Show(ctx, request.BookID, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.InventoryRevision, "book": view}, nil
}

func bookGovernance(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, _ time.Time) (map[string]any, error) {
	view, err := manager.Governance(ctx, request.BookID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "governance": view}, nil
}

func bookDirectory(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	view, err := manager.Directory(ctx, request.BookID, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "directory": view}, nil
}

func bookDirectoryShow(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	node, err := identity.ParseNodeID(request.NodeID)
	if err != nil {
		return nil, domainFailure{code: "book.directory_arguments", err: errors.New("node_id must be a node identity")}
	}
	view, err := manager.Directory(ctx, request.BookID, now)
	if err != nil {
		return nil, err
	}
	records := make([]bookstore.DirectoryRecordView, 0, 2)
	for _, record := range view.Records {
		if record.NodeID == node {
			records = append(records, record)
		}
	}
	if len(records) == 0 {
		return nil, domainFailure{code: "book.directory_node_unknown", err: errors.New("node has no accepted directory records in this book")}
	}
	view.Records = records
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "directory": view}, nil
}

// bookNodeAuth mirrors `local book auth show`: accepted signed inbound
// advertisements, optionally filtered by node and inbound resource ID.
func bookNodeAuth(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	if request.NodeID != "" {
		if _, err := identity.ParseNodeID(request.NodeID); err != nil {
			return nil, domainFailure{code: "book.auth_arguments", err: errors.New("node_id must be a node identity")}
		}
	}
	if request.InboundID != "" && !configstore.ValidInboundID(request.InboundID) {
		return nil, domainFailure{code: "book.auth_arguments", err: errors.New("inbound_id is not a valid inbound resource ID")}
	}
	view, err := manager.Directory(ctx, request.BookID, now)
	if err != nil {
		return nil, err
	}
	records := []bookstore.DirectoryRecordView{}
	for _, record := range view.Records {
		if record.Head.Kind != addressbook.InboundAdvertisement || request.NodeID != "" && record.NodeID.String() != request.NodeID {
			continue
		}
		if request.InboundID != "" && (record.Advertisement == nil || record.Advertisement.ResourceID != request.InboundID) {
			continue
		}
		records = append(records, record)
	}
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "inbounds": records}, nil
}

func bookInvites(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	view, err := manager.ListInvites(ctx, request.BookID, now)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.Revision, "invitations": view}, nil
}

func bookInviteShow(ctx context.Context, manager *bookstore.Manager, request controlapi.BookReadRequest, now time.Time) (map[string]any, error) {
	if request.InviteID == "" {
		return nil, domainFailure{code: "book.invite_arguments", err: errors.New("invite_id is required")}
	}
	view, err := manager.ShowInvite(ctx, request.BookID, request.InviteID, now)
	if err != nil {
		return nil, err
	}
	stripInviteWires(&view)
	return map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "revision": view.InventoryRevision, "invitation": view}, nil
}

// The raw invitation and join wires are the material of the CLI's private
// file exchange. The panel never carries them; digests identify them.
func stripInviteWires(view *bookstore.InviteView) {
	if view != nil {
		view.InviteWireBase64URL = ""
		view.JoinWireBase64URL = ""
	}
}

func stripJoinWire(view *bookstore.JoinRequestView) {
	if view != nil {
		view.WireBase64URL = ""
	}
}

func (s *Server) handleBookEnrollments(w http.ResponseWriter, r *http.Request) {
	if err := requireEmptyDomainBody(r.Body); err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	manager, err := s.domainBookManager()
	if err != nil {
		s.writeBookManagerError(w, err)
		return
	}
	view, err := manager.JoinRequests(r.Context(), s.now().UTC())
	if err != nil {
		writeBookError(w, err)
		return
	}
	for index := range view.Requests {
		stripJoinWire(&view.Requests[index])
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "revision_scope": view.RevisionScope, "revision": view.Revision, "requests": view.Requests}))
}

func (s *Server) handleBookEnrollmentShow(w http.ResponseWriter, r *http.Request) {
	var request controlapi.BookEnrollmentReadRequest
	_, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainVersion(request.APIVersion)
	}
	if err == nil && request.JoinRequestID == "" {
		err = domainFailure{code: "book.enrollment_arguments", err: errors.New("join_request_id is required")}
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	manager, err := s.domainBookManager()
	if err != nil {
		s.writeBookManagerError(w, err)
		return
	}
	view, err := manager.JoinRequest(r.Context(), request.JoinRequestID, s.now().UTC())
	if err != nil {
		writeBookError(w, err)
		return
	}
	stripJoinWire(&view)
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "request": view}))
}

func (s *Server) bookRuntimeRead(w http.ResponseWriter, r *http.Request, key string, read func(context.Context) (any, bool, error)) {
	var request controlapi.DomainRequest
	_, err := decodeDomainBody(r.Body, &request)
	if err == nil {
		err = validateDomainVersion(request.APIVersion)
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(err, http.StatusBadRequest))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), domainRuntimeReadTimeout)
	defer cancel()
	view, available, err := read(ctx)
	if !available {
		writeDomainRuntimeRequired(w, "book.runtime_required", "this book operation requires the owning daemon")
		return
	}
	if err != nil {
		writeDomainResult(w, domainErrorResult(domainFailure{code: "book.runtime_unavailable", err: err}, http.StatusServiceUnavailable))
		return
	}
	s.domainExecutions.Add(1)
	writeDomainResult(w, domainJSONResult(http.StatusOK, map[string]any{"ok": true, key: view, "observed_at": s.now().UTC()}))
}

func (s *Server) handleBookSyncStatus(w http.ResponseWriter, r *http.Request) {
	s.bookRuntimeRead(w, r, "sync", func(ctx context.Context) (any, bool, error) {
		runtime, ok := s.status.(cli.BookSyncRuntime)
		if !ok {
			return nil, false, nil
		}
		view, err := runtime.BookSyncStatus(ctx)
		return view, true, err
	})
}

func (s *Server) handleBookBootstrapStatus(w http.ResponseWriter, r *http.Request) {
	s.bookRuntimeRead(w, r, "bootstrap", func(ctx context.Context) (any, bool, error) {
		runtime, ok := s.status.(cli.BootstrapRuntime)
		if !ok || runtime == nil {
			return nil, false, nil
		}
		view, err := runtime.BookBootstrapStatus(ctx)
		return view, true, err
	})
}

// bookOperation is one books-inventory change. Changed reports whether a
// commit became visible even if err is non-nil.
type bookOperation func(ctx context.Context, now time.Time) (result any, changed bool, before, after int64, err error)

// executeBookMutation runs a books-CAS mutation through the request_id
// idempotency cache. Committed (non-dry-run) operations hold the same
// mutation gates as the CLI's daemon path; barrier additionally stops live
// book protocol work around the change, as executeConfigCLICommand does for
// book commands that do not own their own barrier.
func (s *Server) executeBookMutation(w http.ResponseWriter, r *http.Request, meta controlapi.DomainMutationRequest, raw []byte, barrier bool, operation bookOperation) {
	s.executeCachedDomainMutation(w, r, meta, raw, func() (out domainResult) {
		s.domainExecutions.Add(1)
		ctx, cancel := s.mutationContext()
		defer cancel()
		if !meta.DryRun {
			release, err := s.acquireConfigMutation(ctx)
			if err != nil {
				return mutationAdmissionDomainResult(err)
			}
			defer release()
			if lifecycle, ok := s.status.(BookSecurityLifecycle); ok && barrier {
				if err := lifecycle.PauseBookSecurity(ctx); err != nil {
					return domainMutationErrorResultWithOutcome(domainFailure{code: "service.book_security_pause_failed", err: errors.New("live book sessions could not be stopped before mutation")}, http.StatusServiceUnavailable, false, controlapi.MutationOutcomeNotApplied, nil)
				}
				defer func() {
					recovery, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					if err := lifecycle.ResumeBookSecurity(recovery); err != nil {
						applied := out.applied != nil && *out.applied
						outcome := out.outcome
						if outcome == "" {
							outcome = controlapi.MutationOutcomeNotApplied
						}
						out = domainMutationErrorResultWithOutcome(domainFailure{code: "service.book_security_resume_failed", err: errors.New("book state was handled but protocol admission remains stopped")}, http.StatusServiceUnavailable, applied, outcome, nil)
					}
				}()
			}
		}
		result, changed, before, after, err := operation(ctx, s.now().UTC())
		if err != nil {
			failure, status, outcome := bookFailure(err)
			if meta.DryRun {
				return domainErrorResult(failure, status)
			}
			if changed {
				return domainMutationErrorResultWithOutcome(failure, status, true, controlapi.MutationOutcomeApplied, nil)
			}
			return domainMutationErrorResultWithOutcome(failure, status, false, outcome, nil)
		}
		return domainMutationJSONResult(meta.DryRun, map[string]any{
			"ok":              true,
			"dry_run":         meta.DryRun,
			"changed":         changed,
			"revision_scope":  bookstore.RevisionScope,
			"before_revision": before,
			"after_revision":  after,
			"result":          result,
		})
	})
}

func decodeBookMutation(r *http.Request, target any, meta func() controlapi.DomainMutationRequest, validate func() error) ([]byte, error) {
	raw, err := decodeDomainBody(r.Body, target)
	if err == nil {
		err = validateDomainMutationRequest(meta())
	}
	if err == nil && validate != nil {
		err = validate()
	}
	return raw, err
}

func writeBookMutationDecodeError(w http.ResponseWriter, err error, dryRun bool) {
	var failure domainFailure
	status := http.StatusBadRequest
	if errors.As(err, &failure) {
		status = bookStatus(failure.code)
	}
	writeDomainResult(w, domainMutationErrorResult(err, status, dryRun, nil))
}

// bookManagerOperation opens the manager inside the operation so a missing
// store or identity is reported with the request's mutation outcome.
func (s *Server) bookManagerOperation(run func(ctx context.Context, manager *bookstore.Manager, now time.Time) (any, bool, int64, int64, error)) bookOperation {
	return func(ctx context.Context, now time.Time) (any, bool, int64, int64, error) {
		manager, err := s.domainBookManager()
		if err != nil {
			return nil, false, 0, 0, err
		}
		return run(ctx, manager, now)
	}
}

func (s *Server) handleBookEnrollmentCancel(w http.ResponseWriter, r *http.Request) {
	var request controlapi.BookEnrollmentCancelRequest
	raw, err := decodeBookMutation(r, &request, func() controlapi.DomainMutationRequest { return request.DomainMutationRequest }, func() error {
		if request.JoinRequestID == "" {
			return domainFailure{code: "book.enrollment_arguments", err: errors.New("join_request_id is required")}
		}
		return nil
	})
	if err != nil {
		writeBookMutationDecodeError(w, err, request.DryRun)
		return
	}
	s.executeBookMutation(w, r, request.DomainMutationRequest, raw, true, s.bookManagerOperation(func(ctx context.Context, manager *bookstore.Manager, now time.Time) (any, bool, int64, int64, error) {
		result, err := manager.CancelJoin(ctx, request.Revision, request.JoinRequestID, now, request.DryRun)
		if err != nil {
			return nil, false, 0, 0, err
		}
		stripJoinWire(result.Request)
		return result, result.Changed, result.BeforeRevision, result.AfterRevision, nil
	}))
}

func (s *Server) handleBookInviteRevoke(w http.ResponseWriter, r *http.Request) {
	var request controlapi.BookInviteRevokeRequest
	raw, err := decodeBookMutation(r, &request, func() controlapi.DomainMutationRequest { return request.DomainMutationRequest }, func() error {
		if request.BookID == "" || request.InviteID == "" {
			return domainFailure{code: "book.invite_arguments", err: errors.New("book_id and invite_id are required")}
		}
		return nil
	})
	if err != nil {
		writeBookMutationDecodeError(w, err, request.DryRun)
		return
	}
	s.executeBookMutation(w, r, request.DomainMutationRequest, raw, true, s.bookManagerOperation(func(ctx context.Context, manager *bookstore.Manager, now time.Time) (any, bool, int64, int64, error) {
		result, err := manager.RevokeInvite(ctx, request.Revision, request.BookID, request.InviteID, now, request.DryRun)
		if err != nil {
			return nil, false, 0, 0, err
		}
		stripInviteWires(result.View)
		return result, result.Changed, result.BeforeRevision, result.AfterRevision, nil
	}))
}

// handleBookSyncPull mirrors `local book sync pull`. The daemon fetches the
// signed state over the authenticated node service and then applies it in one
// books CAS under its own book-security barrier, so no outer barrier is taken
// here (a second pause would wait on the daemon's non-reentrant gate).
func (s *Server) handleBookSyncPull(w http.ResponseWriter, r *http.Request) {
	var request controlapi.BookSyncPullRequest
	raw, err := decodeBookMutation(r, &request, func() controlapi.DomainMutationRequest { return request.DomainMutationRequest }, func() error {
		if request.DryRun {
			return domainFailure{code: "book.sync_dry_run_unsupported", err: errors.New("a pull is an authenticated fetch and cannot be previewed")}
		}
		if request.BookID == "" || request.PeerNodeID == "" || request.Target == "" || request.InboundID == "" {
			return domainFailure{code: "book.sync_arguments", err: errors.New("book_id, peer_node_id, target and inbound_id are required")}
		}
		return nil
	})
	if err != nil {
		writeBookMutationDecodeError(w, err, request.DryRun)
		return
	}
	s.executeBookMutation(w, r, request.DomainMutationRequest, raw, false, func(ctx context.Context, _ time.Time) (any, bool, int64, int64, error) {
		runtime, ok := s.status.(cli.BookSyncRuntime)
		if !ok {
			return nil, false, 0, 0, domainFailure{code: "book.runtime_required", err: errors.New("book synchronization requires the owning daemon")}
		}
		result, err := runtime.PullBook(ctx, request.Revision, request.BookID, request.PeerNodeID, request.Target, request.InboundID)
		if err != nil {
			return nil, result.Changed, result.BeforeRevision, result.AfterRevision, err
		}
		return map[string]any{"scope": "authenticated-book-sync", "sync": result}, result.Changed, result.BeforeRevision, result.AfterRevision, nil
	})
}

// handleBookPresencePublish mirrors `local book presence publish`. Every
// published fact comes from the daemon's observed runtime; the daemon owns the
// barrier for this operation.
func (s *Server) handleBookPresencePublish(w http.ResponseWriter, r *http.Request) {
	var request controlapi.BookPresencePublishRequest
	raw, err := decodeBookMutation(r, &request, func() controlapi.DomainMutationRequest { return request.DomainMutationRequest }, func() error {
		if request.BookID == "" || request.LifetimeSeconds < 1 || request.LifetimeSeconds > bookstore.MaxPresenceLifetimeSeconds {
			return domainFailure{code: "book.presence_arguments", err: errors.New("book_id and a lifetime of 1 to 300 seconds are required")}
		}
		return nil
	})
	if err != nil {
		writeBookMutationDecodeError(w, err, request.DryRun)
		return
	}
	s.executeBookMutation(w, r, request.DomainMutationRequest, raw, false, func(ctx context.Context, _ time.Time) (any, bool, int64, int64, error) {
		runtime, ok := s.status.(cli.BookPresenceRuntime)
		if !ok {
			return nil, false, 0, 0, domainFailure{code: "book.runtime_required", err: errors.New("presence publication requires the owning daemon's observed runtime")}
		}
		result, err := runtime.PublishBookPresence(ctx, request.Revision, request.BookID, request.LifetimeSeconds, request.DryRun)
		changed := result.Changed && !request.DryRun
		if err != nil {
			return nil, changed, result.BeforeRevision, result.AfterRevision, err
		}
		return result, result.Changed, result.BeforeRevision, result.AfterRevision, nil
	})
}
