package statebackup

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/circuit"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/connectivitystate"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwardstate"
	"github.com/FrankoonG/x-tier/internal/geoassets"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/traversalstate"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

// Semantic validation runs on an owner-only disposable copy, never on source.
// Book fenced recovery may update that copy; the backed-up exact objects are
// retained, so original journals/high-water marks are not silently rewritten.
func validateSnapshot(ctx context.Context, snapshot statestore.ProtectedSnapshot) (resultErr error) {
	if ctxOK(ctx) != nil || statestore.ValidateProtectedSnapshot(snapshot) != nil {
		return ErrInvalid
	}
	outer, err := os.MkdirTemp("", "xtier-backup-validate-")
	if err != nil {
		return ErrUnavailable
	}
	defer func() {
		if err := os.Remove(outer); err != nil {
			resultErr = errors.Join(resultErr, ErrUnavailable)
		}
	}()
	staged, err := statestore.CreateSnapshotStore(filepath.Join(outer, "validated", snapshot.ConfigName), snapshot, lockSnapshotFile)
	if err != nil {
		if errors.Is(err, statestore.ErrSnapshotPreserved) {
			return errors.Join(ErrInvalid, statestore.ErrSnapshotPreserved)
		}
		return ErrInvalid
	}
	defer func() {
		if err := staged.Abort(); err != nil {
			resultErr = errors.Join(resultErr, ErrUnavailable, statestore.ErrSnapshotPreserved)
		}
	}()
	if err := staged.ValidateSnapshotConfig(); err != nil {
		return ErrInvalid
	}
	if err := validateStore(ctx, staged.Store()); err != nil {
		return ErrInvalid
	}
	return nil
}

func present(store *statestore.Store, object statestore.Object) (bool, error) {
	raw, err := store.Read(object, statestore.MaxSnapshotObjectBytes)
	clear(raw)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
func validateStore(ctx context.Context, store *statestore.Store) error {
	if ctxOK(ctx) != nil {
		return ErrInvalid
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		return ErrInvalid
	}
	if configstore.ValidateStoredRevisionEvidence(store, cfg) != nil {
		return ErrInvalid
	}
	if has, err := present(store, statestore.LastKnownGood); err != nil {
		return ErrInvalid
	} else if has {
		good, err := configstore.LoadStoreLastKnownGood(store)
		if err != nil || good.Revision > cfg.Revision {
			return ErrInvalid
		}
		if good.Node.NodeID != cfg.Node.NodeID || good.Node.PublicKey != cfg.Node.PublicKey {
			return ErrInvalid
		}
	}
	class, err := identity.ClassifyConfiguredIdentity(cfg.Node.NodeID, cfg.Node.PublicKey)
	if err != nil {
		return ErrInvalid
	}
	hasSeed, err := present(store, statestore.IdentitySeed)
	if err != nil {
		return ErrInvalid
	}
	var root *identity.Identity
	if hasSeed {
		root, err = identity.LoadStore(store)
		if err != nil || root.NodeID().String() != cfg.Node.NodeID || root.Public().PublicKey != cfg.Node.PublicKey {
			return ErrInvalid
		}
	} else if class == identity.ConfiguredIdentityV2 {
		return ErrInvalid
	}
	hasBooks := false
	for _, object := range []statestore.Object{statestore.BookInventory, statestore.BookInventoryFence, statestore.BookEnrollment, statestore.BookPending} {
		has, err := present(store, object)
		if err != nil {
			return ErrInvalid
		}
		hasBooks = hasBooks || has
	}
	if hasBooks {
		if root == nil {
			return ErrInvalid
		}
		manager, err := bookstore.NewManager(store, root)
		if err != nil {
			return ErrInvalid
		}
		if _, err := manager.List(ctx, time.Now().UTC()); err != nil {
			return ErrInvalid
		}
		if _, err := manager.JoinRequests(ctx, time.Now().UTC()); err != nil {
			return ErrInvalid
		}
	}
	if userruntime.ValidateStoredUsage(store) != nil {
		return ErrInvalid
	}
	if _, err := (traversalstate.Store{State: store}).Load(ctx); err != nil {
		return ErrInvalid
	}
	if forwardstate.ValidateStore(ctx, store) != nil {
		return ErrInvalid
	}
	if circuit.ValidateReplay(store) != nil {
		return ErrInvalid
	}
	if connectivitystate.ValidateStore(ctx, store) != nil {
		return ErrInvalid
	}
	if _, err := store.ReadWebAccount(); err != nil {
		return ErrInvalid
	}
	if _, err := store.ReadTLSInventory(); err != nil {
		return ErrInvalid
	}
	if configstore.ValidateCertificateReferences(cfg, store) != nil {
		return ErrInvalid
	}
	for _, object := range []statestore.Object{statestore.ControlToken, statestore.WebToken} {
		has, err := present(store, object)
		if err != nil {
			return ErrInvalid
		}
		if has {
			if _, err := controlapi.ReadStoreToken(store, object); err != nil {
				return ErrInvalid
			}
		}
	}
	geo, err := geoassets.New(store)
	if err != nil {
		return ErrInvalid
	}
	if _, err := geo.List(ctx); err != nil {
		return ErrInvalid
	}
	provider, err := geo.Provider(cfg.GeoData)
	if err != nil {
		return ErrInvalid
	}
	for name := range cfg.GeoData {
		raw, err := provider.ReadAsset(ctx, name, geoassets.MaxBlobBytes)
		clear(raw)
		if err != nil {
			return ErrInvalid
		}
	}
	return ctxOK(ctx)
}
