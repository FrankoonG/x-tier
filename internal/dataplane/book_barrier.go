package dataplane

import (
	"context"
	"errors"
	"net"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// lockApplyGate serialises configuration Apply with an address-book
// mutation. The gate is a channel so a waiter can give up with its context.
func (p *Plane) lockApplyGate(ctx context.Context) error {
	if ctx == nil {
		return errors.New("dataplane: nil apply gate context")
	}
	p.applyGateOnce.Do(func() { p.applyGate = make(chan struct{}, 1); p.applyGate <- struct{}{} })
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-p.applyGate:
		return nil
	}
}
func (p *Plane) unlockApplyGate() { p.applyGate <- struct{}{} }

// PauseBookSecurity holds the same gate used by configuration Apply while an
// address-book mutation runs. No publication mutex is held while waiting.
func (p *Plane) PauseBookSecurity(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if err := p.lockApplyGate(ctx); err != nil {
		return err
	}
	p.bookHeld.Store(true)
	return nil
}

// ResumeBookSecurity releases the gate after recompiling the applied
// configuration, so book-derived inbound credentials take effect at once.
func (p *Plane) ResumeBookSecurity(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if !p.bookHeld.CompareAndSwap(true, false) {
		return errors.New("dataplane: book security resume has no mutation lease")
	}
	defer p.unlockApplyGate()
	if ctx == nil || p.ctx == nil {
		return net.ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.beginOperation() {
		return net.ErrClosed
	}
	defer p.operationWG.Done()
	store, _ := p.certificates.(*statestore.Store)
	if store == nil {
		return nil
	}
	cfg, err := configstore.LoadStoreExisting(store)
	if err != nil {
		return err
	}
	return p.applyGated(ctx, cfg, true)
}
