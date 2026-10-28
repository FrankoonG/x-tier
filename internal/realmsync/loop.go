package realmsync

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Run is the background loop: publish and refresh this node's records, pull
// from one member per tree every PullInterval, catch up when behind, look for
// concurrent rotations after a rotation, retry pending leave requests, and
// let the realm state drop expired keys. It returns when ctx ends or the
// service is closed.
func (s *Service) Run(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	nextPull := map[realm.TreeID]time.Time{}
	expedited := map[realm.TreeID]expedition{}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		s.tick(ctx, nextPull)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case tree := <-s.expedite:
			now, keys := s.now(), s.store.KeyGeneration()
			last, ok := expedited[tree]
			if !expediteDue(last, ok, now, keys) {
				continue
			}
			expedited[tree] = expedition{at: now, keys: keys}
			delete(nextPull, tree)
		}
	}
}

// expedition is when an exchange of a tree was last brought forward, and the
// key generation then.
type expedition struct {
	at   time.Time
	keys uint64
}

// expediteDue reports whether Expedite may bring an exchange forward again:
// once per ExpediteInterval, or at once when the keys moved since the last
// one. An exchange that brought this node a rotation came before the other
// members' cards at the new epoch, and until a second one fetches them every
// member looks behind and no path can be planned (a node behind a NAT
// receives no push; 15 load/rotate-under-load).
func expediteDue(last expedition, held bool, now time.Time, keys uint64) bool {
	return !held || now.Sub(last.at) >= ExpediteInterval || last.keys != keys
}

// Expedite brings tree's next exchange forward (at most once per
// ExpediteInterval): a caller that sees its paths to members fail tells the
// loop the realm may have rotated past this node. A member behind a NAT
// learns of a rotation only by pulling (11 §10.6), and until it does every
// connection it makes with the old epoch's accounts reaches catchup only, so
// waiting for the next periodic pull would leave it without any path for up
// to PullInterval (15 fault/relay-kicked). It never blocks.
func (s *Service) Expedite(tree realm.TreeID) {
	select {
	case s.expedite <- tree:
	default:
	}
}

// tick runs one maintenance round. Trees are handled one after another;
// every call to a peer is bounded by CallTimeout.
func (s *Service) tick(ctx context.Context, nextPull map[realm.TreeID]time.Time) {
	generation := s.store.KeyGeneration()
	_ = s.store.Tick()
	if s.store.KeyGeneration() != generation {
		s.keysChanged()
	}
	s.mu.Lock()
	changed := s.publishAllLocked()
	s.mu.Unlock()
	for _, tree := range changed {
		s.schedulePush(tree)
	}
	now := s.now()
	for _, tree := range s.Trees() {
		if ctx.Err() != nil {
			return
		}
		if at, ok := nextPull[tree]; ok && now.Before(at) {
			continue
		}
		jitter := time.Duration(rand.Int64N(int64(PullInterval / 6)))
		nextPull[tree] = now.Add(PullInterval - PullInterval/12 + jitter)
		s.maintainTree(ctx, tree)
	}
	// Records also expire without any exchange.
	s.refreshRoutes()
}

// maintainTree runs the periodic exchange of one tree.
func (s *Service) maintainTree(ctx context.Context, tree realm.TreeID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Role != realmstate.RoleMember {
		return
	}
	if info.Status == realmstate.StatusCurrent && info.Leaving {
		// The request is signed again only when the epoch moved on (or
		// after a restart), so retries do not fill the event log.
		request, ok := s.pendingLeave(home, info.Epoch)
		if !ok {
			if result, err := s.store.Leave(home, false); err == nil && result.Request != nil {
				request, ok = *result.Request, true
				s.setPendingLeave(home, request)
			}
		}
		if ok {
			_ = s.deliverLeave(ctx, home, request)
		}
	}
	switch info.Status {
	case realmstate.StatusCurrent:
		if s.syncTree(ctx, tree) {
			s.catchupHome(ctx, tree)
		} else {
			s.probeForks(ctx, tree)
		}
	case realmstate.StatusBehind:
		s.catchupHome(ctx, tree)
	}
	s.catchupHeld(ctx, tree)
	s.reconcileTree(ctx, tree)
	// The tree links run after the tree is reconciled, so a grant or a
	// child key taken this round is used at once (12 §5.3).
	s.syncLinks(ctx, tree)
}

// catchupHome catches up this node's realm in tree from its members
// (catchupTree) and, while it is still behind, through the grant its
// parent issued (catchupThroughParent): when the realm rotated twice
// before any member heard of it, every member is stuck at the old epoch
// and only the parent can tell.
func (s *Service) catchupHome(ctx context.Context, tree realm.TreeID) {
	s.catchupTree(ctx, tree)
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	if info, ok := s.store.Realm(dir.Self()); ok && info.Status == realmstate.StatusBehind {
		s.catchupThroughParent(ctx, tree)
	}
}

// SyncNow runs one exchange of every tree at once, outside the schedule.
func (s *Service) SyncNow(ctx context.Context) {
	for _, tree := range s.Trees() {
		s.maintainTree(ctx, tree)
	}
}

// schedulePush pushes tree's view to a few members after PushDebounce, so a
// burst of local changes goes out together (12 §5.3).
func (s *Service) schedulePush(tree realm.TreeID) {
	s.pushMu.Lock()
	defer s.pushMu.Unlock()
	s.pushPending[tree] = true
	if s.pushTimer != nil {
		return
	}
	s.pushTimer = time.AfterFunc(PushDebounce, func() {
		s.pushMu.Lock()
		pending := s.pushPending
		s.pushPending = map[realm.TreeID]bool{}
		s.pushTimer = nil
		s.pushMu.Unlock()
		for tree := range pending {
			tree := tree
			s.goWork(func(ctx context.Context) { s.pushTree(ctx, tree) })
		}
	})
}
