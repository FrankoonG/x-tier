package userruntime

import "context"

// AdoptUsage seeds new IDs on an exclusively owned offline staging store. It
// never replaces counters, including counters for deleted users, and requires
// no active policies or sessions. The migration owner must finish this before
// publishing the target config; a failed target is never made runnable.
func (m *Manager) AdoptUsage(ctx context.Context, seeds map[string]uint64) error {
	if m == nil || ctx == nil || ctx.Err() != nil {
		return ErrClosed
	}
	m.apply.Lock()
	defer m.apply.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.ctx.Err() != nil {
		return ErrClosed
	}
	if m.failure != nil {
		return m.failure
	}
	if m.store == nil || len(m.sessions) != 0 || len(m.users) != 0 {
		return ErrDenied
	}
	if len(seeds) == 0 {
		return nil
	}
	if len(m.ledger.Users)+len(seeds) > maxUsers {
		return ErrCapacity
	}
	next := cloneLedger(m.ledger)
	for id, count := range seeds {
		if !validID(id) || count > maxCounter {
			return ErrLedger
		}
		if _, exists := next.Users[id]; exists {
			return ErrDenied
		}
		next.Users[id] = Usage{ImportedBytes: count}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return m.commitLedger(next)
}
