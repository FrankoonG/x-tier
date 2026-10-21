package daemon

import (
	"context"
	"errors"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"time"
)

func (d *Daemon) BookSyncStatus(ctx context.Context) (any, error) {
	if d == nil || d.nodeService == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.New("daemon: node service unavailable")
	}
	return d.nodeService.Status(), nil
}
func (d *Daemon) PullBook(ctx context.Context, revision int64, bookID, peerID, target, inbound string) (result bookstore.SyncResult, resultErr error) {
	if d == nil || d.nodeService == nil || ctx == nil || d.ctx == nil {
		return result, errors.New("daemon: node service unavailable")
	}
	peer, err := identity.ParseNodeID(peerID)
	if err != nil {
		return result, err
	}
	if err = d.beginOperation(); err != nil {
		return result, err
	}
	defer d.endOperation()
	ctx, cancel := linkedRuntimeContext(ctx, d.ctx)
	defer cancel()
	bundle, err := d.nodeService.FetchState(ctx, bookID, peer, target, inbound)
	if err != nil {
		return result, err
	}
	// Fetch is fully joined before the local mutation barrier, so cancellation
	// never waits on the operation's own network admission slot.
	if err = d.PauseBookSecurity(ctx); err != nil {
		return result, err
	}
	defer func() {
		recovery, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		resultErr = errors.Join(resultErr, d.ResumeBookSecurity(recovery))
	}()
	root, err := identity.LoadStore(d.stateStore)
	if err != nil {
		return result, err
	}
	manager, err := bookstore.NewManager(d.stateStore, root)
	if err != nil {
		return result, err
	}
	return manager.ApplySyncedState(ctx, revision, bookID, bundle.Control, bundle.Directory, time.Now().UTC())
}
func (d *Daemon) NodeServiceAddr() string {
	if d == nil || d.nodeService == nil {
		return ""
	}
	return d.nodeService.Status().Addr
}
