package dataplane

import (
	"context"
	"errors"
)

// lockApplyGate serialises configuration Apply. The gate is a channel so a
// waiter can give up with its context.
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
