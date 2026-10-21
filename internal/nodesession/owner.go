package nodesession

import (
	"context"
	"net"
	"sync"
)

// Owner is a service-lifetime admission limiter. Reuse one for the service;
// constructing an owner per incoming socket defeats the integration contract.
type Owner struct {
	mu       sync.Mutex
	service  Service
	capacity int
	closing  bool
	active   map[*reservation]struct{}
	done     chan struct{}
}

func NewOwner(service Service, capacity int) (*Owner, error) {
	if !knownService(service) || capacity < 1 || capacity > MaxOwnerSessions {
		return nil, ErrConfig
	}
	return &Owner{service: service, capacity: capacity, active: make(map[*reservation]struct{}), done: make(chan struct{})}, nil
}
func (o *Owner) InUse() int { o.mu.Lock(); defer o.mu.Unlock(); return len(o.active) }
func (o *Owner) Close(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	o.mu.Lock()
	if !o.closing {
		o.closing = true
		if len(o.active) == 0 {
			close(o.done)
		}
	}
	active := make([]*reservation, 0, len(o.active))
	for item := range o.active {
		active = append(active, item)
	}
	o.mu.Unlock()
	for _, item := range active {
		item.abort()
	}
	select {
	case <-o.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type reservation struct {
	owner                  *Owner
	raw                    net.Conn
	ctx                    context.Context
	cancel                 context.CancelFunc
	closeOnce, releaseOnce sync.Once
}

func (o *Owner) reserve(ctx context.Context, raw net.Conn) (*reservation, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closing {
		return nil, ErrClosed
	}
	if len(o.active) >= o.capacity {
		return nil, ErrCapacity
	}
	owned, cancel := context.WithCancel(ctx)
	value := &reservation{owner: o, raw: raw, ctx: owned, cancel: cancel}
	o.active[value] = struct{}{}
	return value, nil
}
func (r *reservation) abort() { r.closeOnce.Do(func() { r.cancel(); _ = r.raw.Close() }) }
func (r *reservation) release() {
	r.releaseOnce.Do(func() {
		r.abort()
		r.owner.mu.Lock()
		delete(r.owner.active, r)
		if r.owner.closing && len(r.owner.active) == 0 {
			close(r.owner.done)
		}
		r.owner.mu.Unlock()
	})
}
