package controlapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Realm routes (14 §11.1). Per-realm reads are non-mutating POSTs with the
// realm in the body, as the route table has no path parameters. None of them
// is callable through remote full control: remote control never changes a
// node's realm memberships or its tree, or carries a key away (11 §14.2).
// Only the token, join and adopt routes carry a secret, the token itself
// (11 §13.2).
const (
	DomainRealmsPath           = "/v1/domain/realms"
	DomainRealmShowPath        = "/v1/domain/realms/show"
	DomainRealmMembersPath     = "/v1/domain/realms/members"
	DomainRealmEventsPath      = "/v1/domain/realms/events"
	DomainRealmCredentialsPath = "/v1/domain/realms/credentials"
	DomainRealmTreePath        = "/v1/domain/realms/tree"
	DomainRealmCreatePath      = "/v1/domain/realms/create"
	DomainRealmRenamePath      = "/v1/domain/realms/rename"
	DomainRealmTokenPath       = "/v1/domain/realms/token"
	DomainRealmJoinPath        = "/v1/domain/realms/join"
	DomainRealmLeavePath       = "/v1/domain/realms/leave"
	DomainRealmKickPath        = "/v1/domain/realms/kick"
	DomainRealmRotatePath      = "/v1/domain/realms/rotate"
	DomainRealmAdoptPath       = "/v1/domain/realms/adopt"
	DomainRealmReleasePath     = "/v1/domain/realms/release"
	DomainRealmDetachPath      = "/v1/domain/realms/detach"
	DomainRealmLastLayerPath   = "/v1/domain/realms/last-layer"
)

func init() {
	registerDomainRoutes(
		DomainRoute{Path: DomainRealmsPath, Method: http.MethodGet, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmShowPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmMembersPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmEventsPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmCredentialsPath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmTreePath, Method: http.MethodPost, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmCreatePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmRenamePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		// The token is the realm key: it leaves only here, after a recent
		// password, and never through remote control or a cache.
		DomainRoute{Path: DomainRealmTokenPath, Method: http.MethodPost, Secret: SecretResponse, Reauth: ReauthRecentPassword, Remote: RemoteDenied},
		// Joining by someone else's token hands this node to that realm for
		// good; a stolen session must not be enough (11 §13.2).
		DomainRoute{Path: DomainRealmJoinPath, Method: http.MethodPost, Mutating: true, Secret: SecretRequest, Reauth: ReauthRecentPassword, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmLeavePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmKickPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmRotatePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		// Adopting by someone else's token gives their realm direct
		// forwarding to this node's tree for good, which outlives the
		// session; a stolen session must not be enough (11 §13.2).
		DomainRoute{Path: DomainRealmAdoptPath, Method: http.MethodPost, Mutating: true, Secret: SecretRequest, Reauth: ReauthRecentPassword, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmReleasePath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmDetachPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
		DomainRoute{Path: DomainRealmLastLayerPath, Method: http.MethodPost, Mutating: true, Secret: SecretNone, Reauth: ReauthNone, Remote: RemoteDenied},
	)
}

// RealmRequest names one realm for a read.
type RealmRequest struct {
	APIVersion int    `json:"api_version"`
	Realm      string `json:"realm"`
}

// RealmCredentialsRequest reads the node accounts of a realm, optionally on
// one inbound.
type RealmCredentialsRequest struct {
	APIVersion int    `json:"api_version"`
	Realm      string `json:"realm"`
	InboundID  string `json:"inbound_id,omitempty"`
}

// RealmTreeRequest reads one tree, or every tree when Tree is empty.
type RealmTreeRequest struct {
	APIVersion int    `json:"api_version"`
	Tree       string `json:"tree,omitempty"`
}

// RealmCreateRequest creates a realm with this node as its only member.
type RealmCreateRequest struct {
	DomainMutationRequest
	Name string `json:"name"`
}

// RealmRenameRequest sets a realm's display name.
type RealmRenameRequest struct {
	DomainMutationRequest
	Realm string `json:"realm"`
	Name  string `json:"name"`
}

// RealmTokenRequest exports a realm's join token. It has no dry run: the
// answer is the token.
type RealmTokenRequest struct {
	APIVersion int    `json:"api_version"`
	Realm      string `json:"realm"`
}

// RealmTokenResponse is the token route's answer.
type RealmTokenResponse struct {
	APIVersion int        `json:"api_version"`
	OK         bool       `json:"ok"`
	Realm      string     `json:"realm_id"`
	Name       string     `json:"name"`
	Epoch      uint64     `json:"epoch"`
	Token      SecretText `json:"token"`
}

// RealmJoinRequest joins the realm of a token; with dry_run it previews.
type RealmJoinRequest struct {
	DomainMutationRequest
	Token SecretText `json:"token"`
}

// RealmLeaveRequest leaves a realm, or removes the record of one this node
// was removed from. Force deletes locally when no member is reachable.
type RealmLeaveRequest struct {
	DomainMutationRequest
	Realm string `json:"realm"`
	Force bool   `json:"force,omitempty"`
}

// RealmKickRequest removes one or more nodes with a single rotation.
type RealmKickRequest struct {
	DomainMutationRequest
	Realm string   `json:"realm"`
	Nodes []string `json:"nodes"`
}

// RealmRotateRequest resets a realm's key.
type RealmRotateRequest struct {
	DomainMutationRequest
	Realm string `json:"realm"`
}

// RealmAdoptRequest adopts the token's realm, a top-level realm, under
// Parent, a realm this node is a member of; with dry_run it previews.
type RealmAdoptRequest struct {
	DomainMutationRequest
	Parent string     `json:"parent"`
	Token  SecretText `json:"token"`
}

// RealmReleaseRequest releases Child from Parent, a realm this node is a
// member of.
type RealmReleaseRequest struct {
	DomainMutationRequest
	Parent string `json:"parent"`
	Child  string `json:"child"`
}

// RealmDetachRequest detaches Realm, a realm this node is a member of, from
// its parent.
type RealmDetachRequest struct {
	DomainMutationRequest
	Realm string `json:"realm"`
}

// RealmLastLayerRequest marks (LastLayer true) or unmarks children of
// Parent as last layers. LastLayer is required: a request that forgot it
// must not unmark.
type RealmLastLayerRequest struct {
	DomainMutationRequest
	Parent    string   `json:"parent"`
	Children  []string `json:"children"`
	LastLayer *bool    `json:"last_layer"`
}

// SecretText is a JSON string carrying a secret, a join token. fmt never
// prints it; JSON carries it, since carrying it is its purpose. Clear wipes
// the bytes when the request is done (best effort: copies made by the JSON
// decoder are outside reach).
type SecretText []byte

var errSecretTextJSON = errors.New("controlapi: secret text must be a JSON string")

func (SecretText) String() string                 { return "[REDACTED]" }
func (SecretText) GoString() string               { return "controlapi.SecretText{[REDACTED]}" }
func (t SecretText) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(t.String())) }
func (t SecretText) MarshalJSON() ([]byte, error) { return json.Marshal(string(t)) }

func (t *SecretText) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return errSecretTextJSON
	}
	*t = SecretText(text)
	return nil
}

// Clear overwrites the text in place.
func (t SecretText) Clear() { clear(t) }
