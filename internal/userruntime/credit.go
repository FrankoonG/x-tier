package userruntime

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

// Metering credit. Every byte a managed user moves is charged to the usage
// ledger before it moves, and the ledger is durable: a commit replaces three
// state objects. Reserving and settling every 32 KiB chunk took two commits
// per chunk, which held one flow to the speed of the disk (about 15 Mbit/s
// on the test VM, 15 strategy/bond). A lease now reserves a block of bytes
// per direction at once and uses it up chunk by chunk without a commit; the
// next commit settles what it used and reserves the next block. A block is
// twice what the previous one carried (at least the chunk at hand, at most
// maxCreditBlock), so a slow flow holds little and a bulk flow commits about
// once per 4 MiB. creditSettleEvery after it was reserved a block is settled
// whether or not it was used up, so the settled totals and the session
// counters stay current and an idle session holds no reservation.
//
// The guarantees stay: a byte moves only once it is reserved (a quota is
// never exceeded), and a crash charges what was reserved and not settled as
// uncertain (loadLedger), at most one block per direction of every live
// lease.
const (
	maxCreditBlock    = 4 << 20
	creditSettleEvery = 500 * time.Millisecond
)

// credit is one direction's reservation of a lease.
type credit struct {
	id   string // reservation in the ledger; empty when none is held
	size int    // bytes it reserved
	used int    // bytes of it used so far
	// carried is what the last settled block carried; the next block is
	// twice that.
	carried int
	timer   *time.Timer
}

func (l *Lease) creditOf(upload bool) *credit {
	if upload {
		return &l.up
	}
	return &l.down
}

// meter charges up to want bytes in one direction before they move, as
// reserve did; atomic charges all or nothing (a datagram). It returns how
// many bytes may move.
func (l *Lease) meter(upload bool, want int, atomic bool) (int, error) {
	if want < 1 || want > maxPacket || !atomic && want > maxIOChunk {
		return 0, ErrCapacity
	}
	l.meterMu.Lock()
	defer l.meterMu.Unlock()
	if l.ctx.Err() != nil {
		// A retired policy, a failed ledger, a closed manager and an expired
		// user all cancel the lease: held credit moves nothing more.
		return 0, ErrDenied
	}
	c := l.creditOf(upload)
	if c.id != "" && c.size-c.used >= want {
		c.used += want
		return want, nil
	}
	// A short grant means the quota is used up (Read reports ErrQuota for
	// it), so a block that cannot hold the whole chunk is settled and the
	// next one reserved instead.
	return l.rollLocked(c, upload, want, atomic)
}

// refund returns bytes meter charged that did not move (a short write).
func (l *Lease) refund(upload bool, n int) {
	if n <= 0 {
		return
	}
	l.meterMu.Lock()
	defer l.meterMu.Unlock()
	c := l.creditOf(upload)
	c.used = max(c.used-n, 0)
}

// remainingFor is what user u may still be charged under limit (0: none).
func remainingFor(u Usage, limit uint64) uint64 {
	remaining := maxCounter - u.ChargedBytes()
	if limit != 0 {
		if u.ChargedBytes() >= limit {
			return 0
		}
		remaining = min(remaining, limit-u.ChargedBytes())
	}
	return remaining
}

// rollLocked settles c and reserves the next block for want bytes in one
// commit. The caller holds meterMu.
func (l *Lease) rollLocked(c *credit, upload bool, want int, atomic bool) (int, error) {
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if !l.authorizedLocked() {
		return 0, ErrDenied
	}
	next := cloneLedger(m.ledger)
	u := next.Users[l.view.UserID]
	settled := c.id != ""
	if settled {
		if err := settleCredit(&next, &u, c, l.view.UserID); err != nil {
			return 0, m.failLocked(err)
		}
	}
	limit := l.policy.user.TrafficLimitBytes
	other := l.creditOf(!upload)
	returned := remainingFor(u, limit) < uint64(want) && other.id != ""
	if returned {
		// The quota is nearly used up: what this lease holds for the other
		// direction and did not use goes back first.
		if err := settleCredit(&next, &u, other, l.view.UserID); err != nil {
			return 0, m.failLocked(err)
		}
	}
	remaining := remainingFor(u, limit)
	carried := c.carried
	if settled {
		carried = c.used
	}
	block := min(2*carried, maxCreditBlock)
	if limit != 0 {
		// Under a traffic limit a credit holds at most an eighth of what is
		// left, so the leases of one user do not take the quota from each
		// other.
		block = min(block, int(min(remaining/8, uint64(maxCreditBlock))))
	}
	block = max(block, want)
	n := min(uint64(block), remaining)
	reserveErr := error(nil)
	switch {
	case n == 0 || atomic && n < uint64(want):
		reserveErr = ErrQuota
	case len(next.Reservations) >= maxReservations:
		reserveErr = ErrCapacity
	}
	id := ""
	if reserveErr == nil {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, ErrLedger
		}
		id = hex.EncodeToString(raw[:])
		u.ReservedBytes += n
		next.Reservations[id] = reservation{l.view.UserID, upload, n}
	}
	next.Users[l.view.UserID] = u
	if settled || returned || reserveErr == nil {
		if err := m.commitLedger(next); err != nil {
			return 0, err
		}
	}
	if returned {
		l.countSettled(!upload, other.used)
		other.reset(other.used)
	}
	l.countSettled(upload, c.used)
	c.reset(carried)
	if reserveErr != nil {
		return 0, reserveErr
	}
	c.id, c.size, c.used = id, int(n), min(want, int(n))
	c.timer = time.AfterFunc(creditSettleEvery, func() { l.settleHeld(upload, id) })
	return c.used, nil
}

// reset empties c after its reservation was settled; carried is what it
// carried.
func (c *credit) reset(carried int) {
	if c.timer != nil {
		c.timer.Stop()
	}
	*c = credit{carried: carried}
}

// settleHeld settles the reservation id of one direction once
// creditSettleEvery passed, used up or not (a session that went quiet).
func (l *Lease) settleHeld(upload bool, id string) {
	l.meterMu.Lock()
	defer l.meterMu.Unlock()
	c := l.creditOf(upload)
	if c.id != id {
		return
	}
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failure != nil {
		return
	}
	next := cloneLedger(m.ledger)
	u := next.Users[l.view.UserID]
	if err := settleCredit(&next, &u, c, l.view.UserID); err != nil {
		_ = m.failLocked(err)
		return
	}
	next.Users[l.view.UserID] = u
	if err := m.commitLedger(next); err != nil {
		return
	}
	l.countSettled(upload, c.used)
	c.reset(c.used)
}

// settleCredit moves c's reservation into the settled totals of u in next:
// what it used is charged, the rest is released.
func settleCredit(next *ledger, u *Usage, c *credit, userID string) error {
	r, ok := next.Reservations[c.id]
	if !ok || r.UserID != userID || c.used < 0 || uint64(c.used) > r.Bytes {
		return ErrLedger
	}
	u.ReservedBytes -= r.Bytes
	if r.Upload {
		u.UploadBytes += uint64(c.used)
	} else {
		u.DownloadBytes += uint64(c.used)
	}
	delete(next.Reservations, c.id)
	return nil
}

// countSettled adds settled bytes to the session's live counters, which
// count only durably settled application bytes. The caller holds m.mu.
func (l *Lease) countSettled(upload bool, n int) {
	if n <= 0 {
		return
	}
	if upload {
		l.view.MeteredUploadBytes += uint64(n)
	} else {
		l.view.MeteredDownloadBytes += uint64(n)
	}
}

// releaseCredits settles both directions' credit when the lease ends, in one
// commit. Unused bytes return to the user's quota.
func (l *Lease) releaseCredits() {
	l.meterMu.Lock()
	defer l.meterMu.Unlock()
	if l.up.id == "" && l.down.id == "" {
		return
	}
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failure != nil {
		return
	}
	next := cloneLedger(m.ledger)
	u := next.Users[l.view.UserID]
	for _, c := range []*credit{&l.up, &l.down} {
		if c.id == "" {
			continue
		}
		if err := settleCredit(&next, &u, c, l.view.UserID); err != nil {
			_ = m.failLocked(err)
			return
		}
	}
	next.Users[l.view.UserID] = u
	if err := m.commitLedger(next); err != nil {
		return
	}
	l.countSettled(true, l.up.used)
	l.countSettled(false, l.down.used)
	l.up.reset(0)
	l.down.reset(0)
}
