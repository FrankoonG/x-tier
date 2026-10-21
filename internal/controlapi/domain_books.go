package controlapi

import "net/http"

// Book endpoints. Every book mutation's DomainMutationRequest.Revision is the
// BOOKS inventory revision (revision_scope "books", as reported by
// GET /v1/domain/books), not the configuration revision.
const (
	DomainBooksPath                = "/v1/domain/books"
	DomainBookShowPath             = "/v1/domain/books/show"
	DomainBookGovernancePath       = "/v1/domain/books/governance"
	DomainBookDirectoryPath        = "/v1/domain/books/directory"
	DomainBookDirectoryShowPath    = "/v1/domain/books/directory/show"
	DomainBookNodeAuthPath         = "/v1/domain/books/node-auth"
	DomainBookEnrollmentsPath      = "/v1/domain/books/enrollments"
	DomainBookEnrollmentShowPath   = "/v1/domain/books/enrollments/show"
	DomainBookEnrollmentCancelPath = "/v1/domain/books/enrollments/cancel"
	DomainBookInvitesPath          = "/v1/domain/books/invites"
	DomainBookInviteShowPath       = "/v1/domain/books/invites/show"
	DomainBookInviteRevokePath     = "/v1/domain/books/invites/revoke"
	DomainBookSyncStatusPath       = "/v1/domain/books/sync/status"
	DomainBookSyncPullPath         = "/v1/domain/books/sync/pull"
	DomainBookPresencePublishPath  = "/v1/domain/books/presence/publish"
	DomainBookBootstrapStatusPath  = "/v1/domain/books/bootstrap/status"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainBooksPath, Method: http.MethodGet},
		DomainRoute{Path: DomainBookShowPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookGovernancePath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookDirectoryPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookDirectoryShowPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookNodeAuthPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookEnrollmentsPath, Method: http.MethodGet},
		DomainRoute{Path: DomainBookEnrollmentShowPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookEnrollmentCancelPath, Method: http.MethodPost, Mutating: true},
		DomainRoute{Path: DomainBookInvitesPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookInviteShowPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookInviteRevokePath, Method: http.MethodPost, Mutating: true},
		DomainRoute{Path: DomainBookSyncStatusPath, Method: http.MethodPost},
		DomainRoute{Path: DomainBookSyncPullPath, Method: http.MethodPost, Mutating: true},
		DomainRoute{Path: DomainBookPresencePublishPath, Method: http.MethodPost, Mutating: true},
		DomainRoute{Path: DomainBookBootstrapStatusPath, Method: http.MethodPost},
	)
}

// BookReadRequest addresses book-scoped reads. NodeID filters directory show
// (required there) and node-auth (optional); InboundID filters node-auth;
// InviteID addresses invites/show. A field the read does not use is refused.
type BookReadRequest struct {
	APIVersion int    `json:"api_version"`
	BookID     string `json:"book_id"`
	NodeID     string `json:"node_id,omitempty"`
	InboundID  string `json:"inbound_id,omitempty"`
	InviteID   string `json:"invite_id,omitempty"`
}

// BookEnrollmentReadRequest addresses one local join request. The field is
// join_request_id because request_id is the idempotency key of mutations.
type BookEnrollmentReadRequest struct {
	APIVersion    int    `json:"api_version"`
	JoinRequestID string `json:"join_request_id"`
}

// BookEnrollmentCancelRequest mirrors `local book enrollment cancel`.
type BookEnrollmentCancelRequest struct {
	DomainMutationRequest
	JoinRequestID string `json:"join_request_id"`
}

// BookInviteRevokeRequest mirrors `local book invite revoke`.
type BookInviteRevokeRequest struct {
	DomainMutationRequest
	BookID   string `json:"book_id"`
	InviteID string `json:"invite_id"`
}

// BookSyncPullRequest mirrors `local book sync pull`. Dry run is unsupported:
// the pull is an authenticated network fetch followed by one books CAS.
type BookSyncPullRequest struct {
	DomainMutationRequest
	BookID     string `json:"book_id"`
	PeerNodeID string `json:"peer_node_id"`
	Target     string `json:"target"`
	InboundID  string `json:"inbound_id"`
}

// BookPresencePublishRequest mirrors `local book presence publish`. The daemon
// supplies every observed fact; the request chooses only the lifetime.
type BookPresencePublishRequest struct {
	DomainMutationRequest
	BookID          string `json:"book_id"`
	LifetimeSeconds int64  `json:"lifetime_seconds"`
}
