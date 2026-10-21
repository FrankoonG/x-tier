package bookstore

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	enrollproto "github.com/FrankoonG/x-tier/internal/enrollment"
)

// Both pending keys and canceled request tombstones have a fixed local bound.
// Exhaustion is explicit; forgetting a canceled request would allow recovery
// or a future invitation to resurrect its destroyed key.
const MaxJoinRequests = 128

type joinEntry struct {
	BookID      string                  `json:"book_id"`
	IssuedAt    uint64                  `json:"issued_at"`
	Wire        []byte                  `json:"wire"`
	Material    []byte                  `json:"material,omitempty"`
	Canceled    bool                    `json:"canceled"`
	Operational *operationalPreparation `json:"operational,omitempty"`
	Completed   *joinCompletion         `json:"completed,omitempty"`
}

func (joinEntry) String() string   { return "[REDACTED protected enrollment request]" }
func (joinEntry) GoString() string { return "[REDACTED protected enrollment request]" }

type JoinRequestView struct {
	Version       uint32             `json:"version"`
	RequestID     string             `json:"request_id"`
	BookID        string             `json:"book_id"`
	Group         string             `json:"group"`
	NodeID        string             `json:"node_id"`
	IssuedAt      uint64             `json:"issued_at"`
	ExpiresAt     uint64             `json:"expires_at"`
	State         string             `json:"state"`
	Digest        addressbook.Digest `json:"digest"`
	WireBase64URL string             `json:"wire_base64url,omitempty"`
}

type JoinRequestsView struct {
	Revision      int64             `json:"revision"`
	RevisionScope string            `json:"revision_scope"`
	Requests      []JoinRequestView `json:"requests"`
}

type JoinRequestResult struct {
	Action         string           `json:"action"`
	BeforeRevision int64            `json:"before_revision"`
	AfterRevision  int64            `json:"after_revision"`
	RevisionScope  string           `json:"revision_scope"`
	DryRun         bool             `json:"dry_run"`
	Changed        bool             `json:"changed"`
	BookID         string           `json:"book_id"`
	Group          string           `json:"group,omitempty"`
	Request        *JoinRequestView `json:"request,omitempty"`
}

func enrollmentLimits() enrollproto.Limits {
	return enrollproto.Limits{MaxJoinBytes: 8 << 10, MaxInviteBytes: 64 << 10, MaxBootstrapBytes: 16 << 10, MaxProofBytes: 16 << 10, MaxHelpers: 16, MaxPendingPerBook: MaxJoinRequests, MaxPendingPerSponsor: MaxJoinRequests, MaxRecordsPerBook: MaxJoinRequests, MaxRecordsPerSponsor: MaxJoinRequests, MaxJoinLifetime: 24 * time.Hour, MaxInviteLifetime: time.Hour, FutureSkew: time.Minute}
}

func validRequestID(id string) bool {
	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		return false
	}
	var nonzero byte
	for _, b := range raw {
		nonzero |= b
	}
	return nonzero != 0
}

func (manager *Manager) historicalJoin(entry joinEntry) (enrollproto.VerifiedJoin, error) {
	if !validDigest(entry.BookID) || entry.IssuedAt == 0 || entry.IssuedAt >= 253402300799 {
		return enrollproto.VerifiedJoin{}, ErrIntegrity
	}
	join, err := enrollproto.VerifyJoin(entry.Wire, addressbook.BookID(entry.BookID), manager.root.NodeID(), time.Unix(int64(entry.IssuedAt), 0), enrollmentLimits())
	if err != nil || join.Body().IssuedAt != entry.IssuedAt || join.Body().Identity != manager.root.Public() {
		return enrollproto.VerifiedJoin{}, ErrIntegrity
	}
	return join, nil
}

func (manager *Manager) validateJoinEntry(id string, entry joinEntry) error {
	if !validRequestID(id) || len(entry.Material) > 2048 {
		return ErrIntegrity
	}
	join, err := manager.historicalJoin(entry)
	if err != nil || join.Body().RequestID != id {
		return ErrIntegrity
	}
	if err := manager.validateOperationalPreparation(entry, join); err != nil {
		return err
	}
	if entry.Completed != nil {
		if entry.Canceled || len(entry.Material) != 0 || entry.Operational == nil || len(entry.Operational.Material) != 0 {
			return ErrIntegrity
		}
		return manager.validateJoinCompletion(entry, join)
	}
	if entry.Canceled {
		if len(entry.Material) != 0 {
			return ErrIntegrity
		}
		return nil
	}
	private, err := enrollproto.ImportFromSecretStore(entry.Material, join)
	if err != nil {
		return ErrIntegrity
	}
	private.Destroy()
	return nil
}

func (manager *Manager) joinView(entry joinEntry, now time.Time) (JoinRequestView, error) {
	join, err := manager.historicalJoin(entry)
	if err != nil {
		return JoinRequestView{}, err
	}
	body := join.Body()
	state := "pending-invitation"
	if entry.Completed != nil {
		state = "completed"
	} else if entry.Canceled {
		state = "canceled"
	} else if uint64(now.Unix()) >= body.ExpiresAt {
		state = "expired"
	}
	view := JoinRequestView{Version: body.Version, RequestID: body.RequestID, BookID: entry.BookID, Group: body.Group, NodeID: body.Identity.NodeID.String(), IssuedAt: body.IssuedAt, ExpiresAt: body.ExpiresAt, State: state, Digest: join.Digest()}
	if state == "pending-invitation" {
		view.WireBase64URL = base64.RawURLEncoding.EncodeToString(join.Bytes())
	}
	return view, nil
}

func (manager *Manager) JoinRequests(ctx context.Context, now time.Time) (JoinRequestsView, error) {
	if !validTime(now) {
		return JoinRequestsView{}, ErrInvalid
	}
	var result JoinRequestsView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		result = JoinRequestsView{Revision: current.Revision, RevisionScope: RevisionScope, Requests: []JoinRequestView{}}
		ids := make([]string, 0, len(current.JoinRequests))
		for id := range current.JoinRequests {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			view, err := manager.joinView(current.JoinRequests[id], now)
			if err != nil {
				return err
			}
			view.WireBase64URL = ""
			result.Requests = append(result.Requests, view)
		}
		return nil
	})
	return result, err
}

func (manager *Manager) JoinRequest(ctx context.Context, id string, now time.Time) (JoinRequestView, error) {
	if !validRequestID(id) || !validTime(now) {
		return JoinRequestView{}, ErrInvalid
	}
	var result JoinRequestView
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(true)
		if err != nil {
			return err
		}
		entry, ok := current.JoinRequests[id]
		if !ok {
			return ErrInvalid
		}
		result, err = manager.joinView(entry, now)
		return err
	})
	return result, err
}

func (manager *Manager) PrepareJoin(ctx context.Context, expected int64, book, group string, lifetime int64, now time.Time, dryRun bool) (JoinRequestResult, error) {
	if !validTime(now) || !validDigest(book) || lifetime < 1 || lifetime > 86400 {
		return JoinRequestResult{}, ErrInvalid
	}
	var result JoinRequestResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		if len(current.JoinRequests) >= MaxJoinRequests {
			return ErrLimit
		}
		join, key, err := enrollproto.NewJoin(manager.root, addressbook.BookID(book), group, now, now.Add(time.Duration(lifetime)*time.Second), enrollmentLimits())
		if err != nil {
			return err
		}
		defer key.Destroy()
		result = JoinRequestResult{Action: "prepare-join", BeforeRevision: current.Revision, AfterRevision: current.Revision + 1, RevisionScope: RevisionScope, DryRun: dryRun, Changed: true, BookID: book, Group: group}
		if dryRun {
			return nil
		}
		secret, err := key.ExportForSecretStore()
		if err != nil {
			return err
		}
		defer clear(secret)
		body := join.Body()
		if _, exists := current.JoinRequests[body.RequestID]; exists {
			return ErrIntegrity
		}
		entry := joinEntry{BookID: book, IssuedAt: body.IssuedAt, Wire: join.Bytes(), Material: secret}
		next := advancedInventory(current)
		next.JoinRequests[body.RequestID] = entry
		if err = ctx.Err(); err != nil {
			return err
		}
		if err = manager.commitLocked(current, next); err != nil {
			return err
		}
		view, err := manager.joinView(entry, now)
		if err != nil {
			return commitUnknown(err)
		}
		result.Request = &view
		return nil
	})
	if err != nil {
		return JoinRequestResult{}, err
	}
	return result, nil
}

func (manager *Manager) CancelJoin(ctx context.Context, expected int64, id string, now time.Time, dryRun bool) (JoinRequestResult, error) {
	if !validTime(now) || !validRequestID(id) {
		return JoinRequestResult{}, ErrInvalid
	}
	var result JoinRequestResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		entry, exists := current.JoinRequests[id]
		if !exists {
			return ErrInvalid
		}
		if entry.Completed != nil {
			return ErrJoinCompleted
		}
		result = JoinRequestResult{Action: "cancel-join", BeforeRevision: current.Revision, AfterRevision: current.Revision, RevisionScope: RevisionScope, DryRun: dryRun, Changed: !entry.Canceled, BookID: entry.BookID}
		if !entry.Canceled {
			result.AfterRevision++
			entry.Material = nil
			if entry.Operational != nil {
				copy := *entry.Operational
				copy.Material = nil
				entry.Operational = &copy
			}
			entry.Canceled = true
			if !dryRun {
				next := advancedInventory(current)
				next.JoinRequests[id] = entry
				if err = ctx.Err(); err != nil {
					return err
				}
				if err = manager.commitLocked(current, next); err != nil {
					return err
				}
			}
		}
		view, err := manager.joinView(entry, now)
		if err != nil {
			return err
		}
		result.Request = &view
		return nil
	})
	if err != nil {
		return JoinRequestResult{}, err
	}
	return result, nil
}
