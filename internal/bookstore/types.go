// Package bookstore owns local, root-certified books in the protected state
// store. It does not grant network membership or enable record synchronization.
package bookstore

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

const RevisionScope = "books"
const GenesisVersion = 1
const GenesisSuite = "xtier-book-genesis-ed25519-sha256-v1"
const GovernanceSingleAdmin = "single-admin"
const MaxBooks = 16
const MaxStreamsPerBook = 64
const MaxInventoryBytes = 16 << 20
const MaxSnapshotBytes = 1 << 20

var (
	ErrInvalid          = errors.New("bookstore: invalid local book request")
	ErrUnavailable      = errors.New("bookstore: protected book state is unavailable")
	ErrIntegrity        = errors.New("bookstore: initialized state or durable fence is missing, corrupt or inconsistent")
	ErrRecoveryRequired = errors.New("bookstore: protected recovery is required before a dry run")
	ErrRevisionConflict = errors.New("bookstore: inventory revision conflict")
	ErrUnknownBook      = errors.New("bookstore: local book does not exist")
	ErrLimit            = errors.New("bookstore: local book state exceeds resource limits")
	ErrSecretExport     = errors.New("bookstore: full private state cannot be exported")
)

type Policy struct {
	Governance               string `json:"governance"`
	CheckpointMaxAgeSeconds  int64  `json:"checkpoint_max_age_seconds"`
	MaxRecordLifetimeSeconds int64  `json:"max_record_lifetime_seconds"`
	MaxFutureSkewSeconds     int64  `json:"max_future_skew_seconds"`
	KeyLifetimeSeconds       int64  `json:"key_lifetime_seconds"`
}

type Profile struct {
	DisplayName string `json:"display_name"`
}

type CreateOptions struct {
	Name                     string
	Governance               string
	CheckpointMaxAgeSeconds  int64
	MaxRecordLifetimeSeconds int64
	MaxFutureSkewSeconds     int64
	KeyLifetimeSeconds       int64
	Profile                  Profile
}

type Genesis struct {
	Version   uint32                  `json:"version"`
	Suite     string                  `json:"suite"`
	BookID    string                  `json:"book_id"`
	Name      string                  `json:"name"`
	CreatedAt uint64                  `json:"created_at"`
	Nonce     string                  `json:"nonce"`
	AdminRoot identity.PublicIdentity `json:"admin_root"`
	Policy    Policy                  `json:"policy"`
}
type SignedGenesis struct {
	Genesis       Genesis `json:"genesis"`
	RootSignature string  `json:"root_signature"`
}

type HeadView struct {
	Kind               addressbook.Kind   `json:"kind"`
	StreamID           addressbook.Digest `json:"stream_id"`
	Digest             addressbook.Digest `json:"digest"`
	KeyEpoch           uint64             `json:"key_epoch"`
	Sequence           uint64             `json:"per_epoch_sequence"`
	IssuedAt           uint64             `json:"issued_at"`
	ValidUntil         uint64             `json:"valid_until"`
	Stale              bool               `json:"stale"`
	Quarantined        bool               `json:"quarantined"`
	Fork               bool               `json:"fork"`
	ForkEvidenceSHA256 []string           `json:"fork_evidence_sha256,omitempty"`
}

type BookView struct {
	ID                string          `json:"book_id"`
	Name              string          `json:"name"`
	InventoryRevision int64           `json:"inventory_revision"`
	RevisionScope     string          `json:"revision_scope"`
	Genesis           SignedGenesis   `json:"genesis"`
	KeySet            json.RawMessage `json:"key_set"`
	KeyEpoch          uint64          `json:"key_epoch"`
	KeySetDigest      string          `json:"keyset_digest"`
	KeySetExpiresAt   uint64          `json:"keyset_expires_at"`
	KeySetStale       bool            `json:"keyset_stale"`
	Profile           Profile         `json:"profile"`
	RecordRevision    uint64          `json:"record_revision"`
	Heads             []HeadView      `json:"heads"`
}

type InventoryView struct {
	Revision      int64      `json:"revision"`
	RevisionScope string     `json:"revision_scope"`
	Books         []BookView `json:"books"`
}

type MutationResult struct {
	Action           string    `json:"action"`
	BeforeRevision   int64     `json:"before_revision"`
	AfterRevision    int64     `json:"after_revision"`
	RevisionScope    string    `json:"revision_scope"`
	DryRun           bool      `json:"dry_run"`
	Changed          bool      `json:"changed"`
	WouldCreate      bool      `json:"would_create,omitempty"`
	BookID           string    `json:"book_id,omitempty"`
	ProposedProfile  *Profile  `json:"proposed_profile,omitempty"`
	ProposedKeyEpoch uint64    `json:"proposed_key_epoch,omitempty"`
	Book             *BookView `json:"book,omitempty"`
}

type PublicRecordExport struct {
	Kind          addressbook.Kind   `json:"kind"`
	Digest        addressbook.Digest `json:"digest"`
	WireBase64URL string             `json:"wire_base64url"`
}
type PublicExport struct {
	Version              uint32               `json:"version"`
	BookID               string               `json:"book_id"`
	InventoryRevision    int64                `json:"inventory_revision"`
	RevisionScope        string               `json:"revision_scope"`
	GenesisWireBase64URL string               `json:"genesis_wire_base64url"`
	KeySetWireBase64URL  string               `json:"keyset_wire_base64url"`
	Records              []PublicRecordExport `json:"records"`
}

// API fixes the local resource contract while keeping inventory CAS independent
// of config revision. Manager takes ConfigLock internally; callers must not.
type API interface {
	List(context.Context, time.Time) (InventoryView, error)
	Show(context.Context, string, time.Time) (BookView, error)
	Create(context.Context, int64, CreateOptions, time.Time, bool) (MutationResult, error)
	PublishProfile(context.Context, int64, string, Profile, time.Time, bool) (MutationResult, error)
	RotateKeys(context.Context, int64, string, int64, time.Time, bool) (MutationResult, error)
	ExportPublic(context.Context, string, time.Time) (PublicExport, error)
}

type Manager struct {
	store   *statestore.Store
	root    *identity.Identity
	storeID string
	fault   func(string) error // internal fault-injection seam; nil in production
}

func NewManager(store *statestore.Store, root *identity.Identity) (*Manager, error) {
	if store == nil || root == nil || root.Public().Validate() != nil {
		return nil, ErrInvalid
	}
	storeID, err := store.InstanceID()
	if err != nil {
		return nil, ErrIntegrity
	}
	return &Manager{store: store, root: root, storeID: storeID}, nil
}
func (Manager) String() string               { return "[REDACTED protected book manager]" }
func (Manager) GoString() string             { return "bookstore.Manager{[REDACTED]}" }
func (Manager) MarshalJSON() ([]byte, error) { return nil, ErrSecretExport }
