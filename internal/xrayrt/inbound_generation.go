package xrayrt

import "context"

// InboundGeneration identifies the registered, started handler until Close
// releases it. Context cancellation alone does not transfer socket ownership;
// this permits cleanup of that owner's gateway leases during orderly shutdown.
// This is not request admission; ValidInboundContext remains the stricter gate.
func (r *Runtime) InboundGeneration(ctx context.Context, tag string) (string, error) {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return "", ErrClosed
	}
	r.inboundMu.Lock()
	defer r.inboundMu.Unlock()
	handler, err := r.inbound.GetHandler(ctx, tag)
	if err != nil {
		return "", ErrClosed
	}
	owned, ok := handler.(*lifetimeInboundHandler)
	if !ok || owned.lifetime == nil || owned.lifetime.owner != r || !owned.lifetime.active.Load() || owned.lifetime.generation == "" {
		return "", ErrClosed
	}
	return owned.lifetime.generation, nil
}
