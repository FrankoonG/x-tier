// Package userruntime owns application-byte quotas and user session lifetimes.
// Ledger reservations are persisted before sending/delivering bytes; unresolved
// reservations after a crash stay charged and are reported as uncertain usage.
package userruntime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/stablelock"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"golang.org/x/time/rate"
)

const maxIOChunk = 32 << 10
const maxPacket = 65535
const maxSessions = 4096

var (
	ErrLedger     = errors.New("user runtime: protected usage ledger unavailable or inconsistent")
	ErrDenied     = errors.New("user runtime: user admission is not authorized")
	ErrQuota      = errors.New("user runtime: traffic limit reached")
	ErrCapacity   = errors.New("user runtime: session or ledger capacity reached")
	ErrClosed     = errors.New("user runtime: closed")
	ErrIncomplete = errors.New("user runtime: session shutdown incomplete")
)

type policy struct {
	user             configstore.User
	digest           [32]byte
	blocked          bool
	active           int
	upload, download *rate.Limiter
}
type Manager struct {
	ctx      context.Context
	cancel   context.CancelFunc
	store    *statestore.Store
	owner    io.Closer
	mu       sync.Mutex
	apply    sync.Mutex
	ledger   ledger
	users    map[string]*policy
	sessions map[string]*Lease
	changed  chan struct{}
	closed   bool
	failure  error
}
type SessionInfo struct {
	InboundID string `json:"inbound_id"`
	Network   string `json:"network"`
	Source    string `json:"source,omitempty"`
	Target    string `json:"target"`
}
type SessionView struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	SessionInfo
	StartedAt            time.Time `json:"started_at"`
	MeteredUploadBytes   uint64    `json:"metered_upload_bytes"`
	MeteredDownloadBytes uint64    `json:"metered_download_bytes"`
	MeteringHealthy      bool      `json:"metering_healthy"`
}
type UsageView struct {
	UserID   string `json:"user_id"`
	Revision uint64 `json:"usage_revision"`
	Usage
	ChargedBytes   uint64 `json:"charged_bytes"`
	ActiveSessions int    `json:"active_sessions"`
	Healthy        bool   `json:"healthy"`
}
type Lease struct {
	manager  *Manager
	policy   *policy
	view     SessionView
	ctx      context.Context
	cancel   context.CancelFunc
	stop     func() bool
	once     sync.Once
	ioMu     sync.Mutex
	ioClosed bool
	ioActive sync.WaitGroup
	// meterMu guards up and down, the lease's metering credit (credit.go).
	meterMu  sync.Mutex
	up, down credit
}

func New(ctx context.Context, store *statestore.Store) (*Manager, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrClosed
	}
	owned, cancel := context.WithCancel(ctx)
	m := &Manager{ctx: owned, cancel: cancel, store: store, users: map[string]*policy{}, sessions: map[string]*Lease{}, changed: make(chan struct{})}
	if store != nil {
		id, err := store.InstanceID()
		if err != nil {
			cancel()
			return nil, ErrLedger
		}
		lease, err := stablelock.Acquire("user-usage", id)
		if err != nil {
			cancel()
			return nil, ErrLedger
		}
		m.owner = lease
	}
	if err := m.loadLedger(); err != nil {
		cancel()
		if m.owner != nil {
			_ = m.owner.Close()
		}
		return nil, err
	}
	return m, nil
}
func limiter(bytesPerSecond uint64) *rate.Limiter {
	if bytesPerSecond == 0 {
		return rate.NewLimiter(rate.Inf, maxPacket)
	}
	return rate.NewLimiter(rate.Limit(bytesPerSecond), maxPacket)
}
func newPolicy(u configstore.User) (*policy, error) {
	raw, err := json.Marshal(u)
	if err != nil {
		return nil, ErrDenied
	}
	defer clear(raw)
	var detached configstore.User
	if json.Unmarshal(raw, &detached) != nil {
		return nil, ErrDenied
	}
	return &policy{user: detached, digest: sha256.Sum256(raw), upload: limiter(u.UploadBytesPerSecond), download: limiter(u.DownloadBytesPerSecond)}, nil
}
func (m *Manager) notifyLocked() { close(m.changed); m.changed = make(chan struct{}) }
func (m *Manager) failLocked(err error) error {
	m.failure = err
	for _, lease := range m.sessions {
		lease.cancel()
	}
	m.notifyLocked()
	return err
}
func (m *Manager) Apply(ctx context.Context, users map[string]configstore.User) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrClosed
	}
	m.apply.Lock()
	defer m.apply.Unlock()
	if len(users) > maxUsers {
		return ErrCapacity
	}
	policies := make(map[string]*policy, len(users))
	for id, u := range users {
		if !validID(id) || id != u.ID {
			return ErrDenied
		}
		p, err := newPolicy(u)
		if err != nil {
			return err
		}
		policies[id] = p
	}
	m.mu.Lock()
	if m.closed || m.failure != nil {
		m.mu.Unlock()
		return ErrClosed
	}
	retired := map[*policy]bool{}
	for id, old := range m.users {
		if next := policies[id]; next != nil && next.digest == old.digest && !old.blocked {
			policies[id] = old
			continue
		}
		old.blocked = true
		retired[old] = true
	}
	for _, lease := range m.sessions {
		if retired[lease.policy] {
			lease.cancel()
		}
	}
	for {
		pending := false
		for old := range retired {
			pending = pending || old.active != 0
		}
		if !pending {
			break
		}
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return errors.Join(ErrIncomplete, ctx.Err())
		case <-changed:
		}
		m.mu.Lock()
		if m.closed || m.failure != nil {
			m.mu.Unlock()
			return ErrClosed
		}
	}
	defer m.mu.Unlock()
	next := cloneLedger(m.ledger)
	changed := false
	for id, p := range policies {
		u, exists := next.Users[id]
		if !exists {
			if len(next.Users) >= maxUsers {
				return ErrCapacity
			}
			next.Users[id] = Usage{}
			changed = true
		}
		if p.user.TrafficResetGeneration > u.ResetGeneration {
			if u.ReservedBytes != 0 {
				return m.failLocked(ErrLedger)
			}
			next.Users[id] = Usage{ResetGeneration: p.user.TrafficResetGeneration}
			changed = true
		}
	}
	if changed {
		if err := m.commitLedger(next); err != nil {
			return err
		}
	}
	m.users = policies
	m.notifyLocked()
	return nil
}
func (m *Manager) Acquire(parent context.Context, userID string, info SessionInfo) (*Lease, error) {
	if parent == nil || parent.Err() != nil || !validID(info.InboundID) || (info.Network != "tcp" && info.Network != "udp") || len(info.Source) > 512 || len(info.Target) > 512 {
		return nil, ErrDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.users[userID]
	if m.closed || m.ctx.Err() != nil || m.failure != nil || p == nil || p.blocked || !p.user.Enabled || !slices.Contains(p.user.InboundIDs, info.InboundID) || p.user.ExpiresAt != 0 && uint64(time.Now().Unix()) >= p.user.ExpiresAt {
		return nil, ErrDenied
	}
	if len(m.sessions) >= maxSessions || p.user.MaxSessions > 0 && p.active >= int(p.user.MaxSessions) {
		return nil, ErrCapacity
	}
	if p.user.TrafficLimitBytes > 0 && m.ledger.Users[userID].ChargedBytes() >= p.user.TrafficLimitBytes {
		return nil, ErrQuota
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrDenied
	}
	id := hex.EncodeToString(raw[:])
	ctx, cancel := context.WithCancel(parent)
	if p.user.ExpiresAt != 0 {
		cancel()
		ctx, cancel = context.WithDeadline(parent, time.Unix(int64(p.user.ExpiresAt), 0))
	}
	lease := &Lease{manager: m, policy: p, view: SessionView{ID: id, UserID: userID, SessionInfo: info, StartedAt: time.Now().UTC()}, ctx: ctx, cancel: cancel}
	lease.stop = context.AfterFunc(m.ctx, cancel)
	m.sessions[id] = lease
	p.active++
	m.notifyLocked()
	return lease, nil
}
func (l *Lease) Context() context.Context { return l.ctx }
func (l *Lease) UserID() string           { return l.view.UserID }
func (l *Lease) Close() error {
	l.ioMu.Lock()
	l.ioClosed = true
	l.cancel()
	l.ioMu.Unlock()
	// The wrapper has already interrupted the transport. Keep the session and
	// ledger ownership until every previously admitted settlement has finished.
	l.ioActive.Wait()
	l.once.Do(func() {
		// What the lease reserved and did not use returns to the quota
		// before the session is gone (a traffic reset waits for that).
		l.releaseCredits()
		l.stop()
		l.cancel()
		m := l.manager
		m.mu.Lock()
		delete(m.sessions, l.view.ID)
		l.policy.active--
		m.notifyLocked()
		m.mu.Unlock()
	})
	return nil
}
func (l *Lease) beginIO() error {
	l.ioMu.Lock()
	defer l.ioMu.Unlock()
	if l.ioClosed || l.ctx.Err() != nil {
		return ErrDenied
	}
	l.ioActive.Add(1)
	return nil
}
func (l *Lease) endIO() { l.ioActive.Done() }
func (l *Lease) authorizedLocked() bool {
	m := l.manager
	return !m.closed && m.failure == nil && l.ctx.Err() == nil && !l.policy.blocked && m.users[l.view.UserID] == l.policy
}
func (l *Lease) reserve(upload bool, want int, atomicPacket bool) (string, int, error) {
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	if !l.authorizedLocked() {
		return "", 0, ErrDenied
	}
	if want < 1 || want > maxPacket || !atomicPacket && want > maxIOChunk {
		return "", 0, ErrCapacity
	}
	u := m.ledger.Users[l.view.UserID]
	remaining := maxCounter - u.ChargedBytes()
	if limit := l.policy.user.TrafficLimitBytes; limit != 0 {
		if u.ChargedBytes() >= limit {
			return "", 0, ErrQuota
		}
		remaining = min(remaining, limit-u.ChargedBytes())
	}
	n := min(uint64(want), remaining)
	if n == 0 || atomicPacket && n < uint64(want) {
		return "", 0, ErrQuota
	}
	if len(m.ledger.Reservations) >= maxReservations {
		return "", 0, ErrCapacity
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", 0, ErrLedger
	}
	id := hex.EncodeToString(raw[:])
	next := cloneLedger(m.ledger)
	u.ReservedBytes += n
	next.Users[l.view.UserID] = u
	next.Reservations[id] = reservation{l.view.UserID, upload, n}
	if err := m.commitLedger(next); err != nil {
		return "", 0, err
	}
	return id, int(n), nil
}
func (l *Lease) settle(id string, n int) error {
	m := l.manager
	m.mu.Lock()
	defer m.mu.Unlock()
	r, exists := m.ledger.Reservations[id]
	if !exists || r.UserID != l.view.UserID || n < 0 || uint64(n) > r.Bytes {
		return m.failLocked(ErrLedger)
	}
	next := cloneLedger(m.ledger)
	u := next.Users[r.UserID]
	u.ReservedBytes -= r.Bytes
	if r.Upload {
		u.UploadBytes += uint64(n)
	} else {
		u.DownloadBytes += uint64(n)
	}
	next.Users[r.UserID] = u
	delete(next.Reservations, id)
	if err := m.commitLedger(next); err != nil {
		return err
	}
	// These live per-flow counters include only durably settled application
	// bytes. Imported totals and crash uncertainty cannot be assigned to a flow.
	if r.Upload {
		l.view.MeteredUploadBytes += uint64(n)
	} else {
		l.view.MeteredDownloadBytes += uint64(n)
	}
	return nil
}
func (m *Manager) Snapshot(userID string) []UsageView {
	m.mu.Lock()
	defer m.mu.Unlock()
	views := []UsageView{}
	for id, u := range m.ledger.Users {
		if userID != "" && id != userID {
			continue
		}
		active := 0
		if p := m.users[id]; p != nil {
			active = p.active
		}
		views = append(views, UsageView{id, m.ledger.Revision, u, u.ChargedBytes(), active, m.failure == nil})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].UserID < views[j].UserID })
	return views
}
func (m *Manager) Sessions(userID string) []SessionView {
	m.mu.Lock()
	defer m.mu.Unlock()
	items := []SessionView{}
	for _, l := range m.sessions {
		if userID == "" || l.view.UserID == userID {
			view := l.view
			view.MeteringHealthy = m.failure == nil
			items = append(items, view)
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}
func (m *Manager) Kick(ctx context.Context, userID, sessionID string) error {
	if ctx == nil {
		return ErrDenied
	}
	m.mu.Lock()
	selected := map[string]bool{}
	for id, l := range m.sessions {
		if (userID == "" || l.view.UserID == userID) && (sessionID == "" || id == sessionID) {
			selected[id] = true
			l.cancel()
		}
	}
	for {
		pending := false
		for id := range selected {
			_, ok := m.sessions[id]
			pending = pending || ok
		}
		if !pending {
			m.mu.Unlock()
			return nil
		}
		changed := m.changed
		m.mu.Unlock()
		select {
		case <-ctx.Done():
			return errors.Join(ErrIncomplete, ctx.Err())
		case <-changed:
		}
		m.mu.Lock()
	}
}
func (m *Manager) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.closed = true
	m.cancel()
	m.notifyLocked()
	m.mu.Unlock()
	if err := m.Kick(ctx, "", ""); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.owner != nil {
		err := m.owner.Close()
		m.owner = nil
		return err
	}
	return nil
}
