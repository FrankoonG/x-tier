package daemon

import (
	"context"
	"errors"

	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
)

func (d *Daemon) RunBootstrap(ctx context.Context, requestID string, proof, invite []byte, target, inbound string) (bootstrapauth.Outcome, error) {
	if d == nil || d.books == nil || ctx == nil {
		return bootstrapauth.Outcome{}, errors.New("daemon: bootstrap runtime unavailable")
	}
	if err := d.beginOperation(); err != nil {
		return bootstrapauth.Outcome{}, err
	}
	defer d.endOperation()
	return d.books.RunClient(ctx, requestID, proof, invite, target, inbound)
}
func (d *Daemon) BookBootstrapStatus(ctx context.Context) (any, error) {
	if d == nil || d.books == nil || ctx == nil {
		return nil, errors.New("daemon: bootstrap runtime unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.books.Status(), nil
}
func (d *Daemon) PauseBookSecurity(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("daemon: book security context required")
	}
	d.bookSecurityOnce.Do(func() { d.bookSecurityGate = make(chan struct{}, 1); d.bookSecurityGate <- struct{}{} })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-d.bookSecurityGate:
	}
	var err error
	if d.books != nil {
		err = d.books.Pause(ctx)
	}
	if err == nil && d.nodeService != nil {
		err = d.nodeService.Pause(ctx)
	}
	if err == nil {
		err = d.stopTraversal(ctx)
	}
	if err == nil {
		err = d.stopForward(ctx)
	}
	if err == nil {
		if secure, ok := d.plane.(interface{ PauseBookSecurity(context.Context) error }); ok {
			err = secure.PauseBookSecurity(ctx)
		}
	}
	if err != nil {
		d.bookSecurityGate <- struct{}{}
	} else {
		d.bookSecurityHeld.Store(true)
	}
	return err
}
func (d *Daemon) ResumeBookSecurity(ctx context.Context) error {
	if d == nil {
		return nil
	}
	if !d.bookSecurityHeld.CompareAndSwap(true, false) {
		return errors.New("daemon: book security resume requires an owned pause")
	}
	// Every successful Pause owns this gate until Resume has joined both
	// owners. Concurrent pull/publish/config commands cannot resume each other.
	defer func() { d.bookSecurityGate <- struct{}{} }()
	var err error
	if d.books != nil {
		err = d.books.Resume(ctx)
	}
	if d.nodeService != nil {
		err = errors.Join(err, d.nodeService.Resume(ctx))
	}
	if secure, ok := d.plane.(interface{ ResumeBookSecurity(context.Context) error }); ok {
		err = errors.Join(err, secure.ResumeBookSecurity(ctx))
	}
	if d.stateStore != nil && d.ctx != nil {
		if cfg, loadErr := d.loadConfig(); loadErr != nil {
			err = errors.Join(err, loadErr)
		} else {
			err = errors.Join(err, d.startForward(ctx, cfg))
		}
	}
	return err
}

func (d *Daemon) BootstrapAddr() string {
	if d == nil || d.books == nil {
		return ""
	}
	return d.books.Status().Addr
}
