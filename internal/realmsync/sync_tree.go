package realmsync

import (
	"cmp"
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"sync"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Records flow over the tree layer by layer (12 §4, §5.3). Besides the
// exchange with members of its own realm, a node of realm X
//
//   - pulls view(parent) from one member of X's parent with the forward
//     grant the parent issued to X, and pushes up what the parent can verify
//     by MAC (child to parent). The parent's realm account is not X's to
//     use; the grant account vouches for X, so ancestor records arrive with
//     a source that holds K(X) (12 §3.2 rule 3).
//   - pushes view(X) down to a few members of each child realm with the
//     child's realm key, which it holds because X recognises the child
//     (parent to child). It never pulls there: the child's realm account
//     would serve all of view(child), and honest software keeps view(X)
//     only (12 §5.4). This direction is what reaches a child whose grant
//     went stale when the parent rotated, or that has none yet.
//
// Records of realms past a last layer never come up: the parent verifies
// every pushed record by MAC and holds no key below the mark (12 §4.3). No
// node syncs with siblings or remote ancestors; a tree of depth h spreads a
// record in about h rounds.

// linkState remembers, per child realm, the heads last pushed down to it,
// so a push sends what changed since. It lives in memory: after a restart
// the first push sends everything once.
type linkState struct {
	mu     sync.Mutex
	pushed map[realm.RealmID]map[addressbook.Digest]position
}

func (l *linkState) delta(child realm.RealmID, heads []realmdir.Head) []realmdir.Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	sent := l.pushed[child]
	var out []realmdir.Head
	for _, head := range heads {
		if known, ok := sent[head.Stream]; !ok || known != (position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}) {
			out = append(out, head)
		}
	}
	return out
}

func (l *linkState) record(child realm.RealmID, heads []realmdir.Head) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pushed == nil {
		l.pushed = map[realm.RealmID]map[addressbook.Digest]position{}
	}
	sent := l.pushed[child]
	if sent == nil {
		sent = map[addressbook.Digest]position{}
		l.pushed[child] = sent
	}
	for _, head := range heads {
		sent[head.Stream] = position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}
	}
}

// keep forgets every child realm not in children.
func (l *linkState) keep(children map[realm.RealmID]bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for child := range l.pushed {
		if !children[child] {
			delete(l.pushed, child)
		}
	}
}

// syncLinks runs the tree directions of one tree: it drops what left the
// view, pulls from and pushes to the parent, and pushes down to the
// children. It does nothing unless this node is a current member of its
// realm in tree.
func (s *Service) syncLinks(ctx context.Context, tree realm.TreeID) {
	if _, ok := s.currentHome(tree); !ok {
		return
	}
	s.pruneTree(tree)
	s.syncUp(ctx, tree)
	s.pushDown(ctx, tree)
}

// currentHome returns this node's realm in tree while it is a current
// member that is not leaving.
func (s *Service) currentHome(tree realm.TreeID) (realmstate.RealmInfo, bool) {
	dir, ok := s.directory(tree)
	if !ok {
		return realmstate.RealmInfo{}, false
	}
	info, ok := s.store.Realm(dir.Self())
	if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent || info.Leaving {
		return realmstate.RealmInfo{}, false
	}
	return info, true
}

// pruneTree drops the realms that left the view outside an ingest: the
// keyring lost a descendant (a last-layer mark, a release) and nothing
// arrived since (12 §4.3).
func (s *Service) pruneTree(tree realm.TreeID) {
	s.mu.Lock()
	dir, ok := s.dirs[tree]
	if !ok {
		s.mu.Unlock()
		return
	}
	next, pruned, err := dir.Prune(s.env())
	if err != nil || len(pruned) == 0 {
		s.mu.Unlock()
		return
	}
	s.dirs[tree] = next
	_ = s.saveLocked()
	s.mu.Unlock()
	s.refreshRoutes()
}

// linkPeers lists the members of id with a stream inbound, in random order,
// those whose card is at the realm's epoch first. Members still behind are
// kept, as in memberPeers, with the inbounds they last published: right
// after a rotation every member of the realm looks behind until its
// republished card comes up, and that card comes up only with the grant a
// push down carries. A grant pushed while their listeners still ran the old
// epoch was refused; skipping them after that left both directions shut for
// good (15 last/direct-refused: C never saw D's new cards, nor E below).
func (s *Service) linkPeers(view realmdir.View, id realm.RealmID) []peer {
	self := s.Self()
	current := viewPeers(view, id, self)
	rand.Shuffle(len(current), func(i, j int) { current[i], current[j] = current[j], current[i] })
	rv, ok := view.Realm(id)
	dir, held := s.directory(realm.TreeOf(view.Self))
	if !ok || !held {
		return current
	}
	behind := map[identity.NodeID]bool{}
	for _, m := range rv.Members {
		if m.Behind {
			behind[m.Node] = true
		}
	}
	var late []peer
	for _, p := range rawPeers(dir, s.now(), id, self) {
		if behind[p.node] {
			late = append(late, p)
		}
	}
	rand.Shuffle(len(late), func(i, j int) { late[i], late[j] = late[j], late[i] })
	return append(current, late...)
}

// parentGrant returns the parent of this node's realm in view and the
// forward grant the parent issued for the realm's current epoch.
func (s *Service) parentGrant(view realmdir.View, info realmstate.RealmInfo) (realm.RealmID, realmkey.Grant, bool) {
	self, ok := view.Realm(view.Self)
	if !ok || self.Parent == "" {
		return "", realmkey.Grant{}, false
	}
	grant, ok := s.store.KeyRing().Grant(self.Parent, view.Self)
	if !ok || grant.GranteeEpoch() != info.Epoch {
		// No grant yet, or one for an epoch this realm has left: the parent
		// pushes the new one down (12 §5.3).
		return "", realmkey.Grant{}, false
	}
	return self.Parent, grant, true
}

// syncUp pulls view(parent) from one member of the parent realm with the
// parent's forward grant and pushes up what the parent can verify (12 §5.3,
// child to parent). A refusal by the peer ends the round: every member of
// the parent answers the same grant the same way.
//
// A grant the parent no longer takes as current is not the end of it: the
// parent may hold this realm at a later epoch than this node (a cut or a
// cascade written above it, whose pushes down came on an epoch this node's
// listeners did not run yet), and then every member of the realm may be
// stuck at the old epoch with nobody to catch up from. Such a refusal, or
// a grant held only for an earlier epoch of the realm, falls back to a
// catch-up through the grant (catchupThroughParent).
func (s *Service) syncUp(ctx context.Context, tree realm.TreeID) {
	info, ok := s.currentHome(tree)
	if !ok {
		return
	}
	view, err := s.View(tree)
	if err != nil {
		return
	}
	parent, grant, ok := s.parentGrant(view, info)
	if !ok {
		// No grant for the realm's current epoch yet: the parent pushes
		// it down once it holds that epoch (12 §5.3). One that holds a
		// later epoch pushes on keys this node may not run yet.
		s.catchupThroughParent(ctx, tree)
		return
	}
	for _, p := range s.linkPeers(view, parent) {
		sess, err := s.openWith(ctx, grant, p)
		if err != nil {
			continue
		}
		err = s.exchangeUp(ctx, tree, parent, sess)
		if err == nil && s.collectHandovers(ctx, tree, sess) {
			_ = s.exchangeUp(ctx, tree, parent, sess)
		}
		_ = sess.Close()
		if IsForbidden(err) {
			// The grant is stale on the parent: either realm rotated.
			s.catchupThroughParent(ctx, tree)
			return
		}
		var remote *ErrRemote
		if err == nil || errors.As(err, &remote) || ctx.Err() != nil {
			return
		}
	}
}

// catchupThroughParent fetches the rotation chain of this node's realm in
// tree from one member of the parent realm, over the newest forward grant
// the parent issued to the realm for an epoch this node has reached, and
// takes what leads past the realm's epoch here. It runs for a member that
// is current or behind and not leaving.
//
// Scope (11 §10.6): the grant is stale on a parent that rotated either
// realm, and a stale grant reaches catchup only, which answers the
// grantee's chain from the grant's grantee epoch, decided by the principal
// alone (realm.Principal.CatchupScope); an answer naming any other realm
// is dropped, and so is every record of another realm or of an epoch this
// node has left. The window is the parent's: it compiles the stale grant
// accounts of the epoch pairs still in the catch-up window only, so a grant
// older than that opens nothing and this node stays where it is.
//
// The records are applied as a push is (applyRotations), not merged as a
// catch-up from the realm's own members (realmstate.Store.Catchup, which
// counts roster members only, at least two of them): a member of the
// parent is a key holder of the realm at the epoch this node holds (it
// recognises the realm, 11 §10.3), so it could push these very records,
// or forged ones under that epoch's MAC, on the realm account this node's
// inbound still runs; answering over the grant gives it nothing more. Each
// record still needs its signature, the MAC of the epoch it leaves, a
// writer who held that epoch and a copy that opens for this node, and the
// convergence rule judges it like any pushed record (11 §10.5: the fork
// window starts when this node first takes the next epoch, and probeForks
// asks the realm's members for concurrent records of the epoch it left).
func (s *Service) catchupThroughParent(ctx context.Context, tree realm.TreeID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Role != realmstate.RoleMember || info.Leaving ||
		(info.Status != realmstate.StatusCurrent && info.Status != realmstate.StatusBehind) {
		return
	}
	view, err := dir.View(s.env())
	if err != nil {
		return
	}
	self, ok := view.Realm(home)
	if !ok || self.Parent == "" {
		return
	}
	grant, ok := s.store.KeyRing().Grant(self.Parent, home)
	if !ok || grant.GranteeEpoch() > info.Epoch {
		return
	}
	for _, p := range s.linkPeers(view, self.Parent) {
		sess, err := s.openWith(ctx, grant, p)
		if err != nil {
			continue
		}
		var chain CatchupResponse
		err = sess.call(ctx, PathCatchup, struct{}{}, &chain)
		_ = sess.Close()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if chain.Realm != home {
			continue
		}
		s.takeParentChain(ctx, tree, home, chain)
		return
	}
}

// takeParentChain applies the records of home's chain a parent member
// answered that lead past the epoch this node holds (catchupThroughParent).
// A parent that tells of a later epoch without the records leading there
// leaves this node behind, so its own members are asked (catchupTree).
func (s *Service) takeParentChain(ctx context.Context, tree realm.TreeID, home realm.RealmID, chain CatchupResponse) {
	info, ok := s.store.Realm(home)
	if !ok || !movedPast(chain, info.Epoch) {
		return
	}
	var records []realmstate.RotationRecord
	for _, record := range chain.Records {
		if record.Header.Realm == home && record.Header.FromEpoch >= info.Epoch {
			records = append(records, record)
		}
	}
	slices.SortStableFunc(records, func(a, b realmstate.RotationRecord) int {
		return cmp.Compare(a.Header.FromEpoch, b.Header.FromEpoch)
	})
	if len(records) > 0 {
		s.applyRotations(ctx, tree, records)
	}
	if after, ok := s.store.Realm(home); ok && chain.Epoch > after.Epoch {
		_ = s.store.ObserveEpoch(home, chain.Epoch)
	}
}

// exchangeUp runs summary, fetch and push with a member of the parent realm
// over a grant session: the summary names the parent's view, what is
// fetched is ingested with the grant as source, and the push carries only
// the records the parent can verify (realmdir.PushSet for a grant account).
func (s *Service) exchangeUp(ctx context.Context, tree realm.TreeID, parent realm.RealmID, sess *session) error {
	var summary SummaryResponse
	if err := sess.call(ctx, PathSummary, SummaryRequest{View: parent}, &summary); err != nil {
		return err
	}
	if summary.Realm != parent {
		return errWire
	}
	theirs, err := s.pull(ctx, tree, sess, summary.Heads)
	if err != nil {
		return err
	}
	return s.pushDirectory(ctx, tree, sess, theirs)
}

// pushDown pushes what changed in this node's view to up to PushFanout
// members of each child realm whose key it holds (12 §5.3, parent to child).
func (s *Service) pushDown(ctx context.Context, tree realm.TreeID) {
	if _, ok := s.currentHome(tree); !ok {
		return
	}
	view, err := s.View(tree)
	if err != nil {
		return
	}
	children := map[realm.RealmID]bool{}
	for _, rv := range view.Realms {
		if rv.ID == view.Self || rv.Parent != view.Self || !rv.Held {
			continue
		}
		children[rv.ID] = true
		s.pushDownTo(ctx, tree, rv.ID, s.linkPeers(view, rv.ID))
	}
	s.links.keep(children)
}

// pushDownTo pushes to the given members of child with child's current key
// what DownSet selects and was not pushed to child before. It returns how
// many members took the push.
func (s *Service) pushDownTo(ctx context.Context, tree realm.TreeID, child realm.RealmID, peers []peer) int {
	dir, ok := s.directory(tree)
	if !ok {
		return 0
	}
	held, ok := s.store.KeyRing().Current(child)
	if !ok || held.Realm != child {
		return 0
	}
	root, err := realmkey.DeriveRoot(held.Key, child, held.Epoch)
	if err != nil {
		return 0
	}
	account := realm.Principal{Class: realm.ClassRealm, Tree: realm.TreeOf(child), Realm: child, Epoch: held.Epoch, Tier: realm.TierFullControl}
	env := s.env()
	heads, err := dir.DownSet(env, account)
	if err != nil {
		return 0
	}
	heads = s.links.delta(child, heads)
	if len(heads) == 0 {
		return 0
	}
	streams := make([]addressbook.Digest, 0, len(heads))
	for _, head := range heads {
		streams = append(streams, head.Stream)
	}
	done := 0
	for _, p := range peers {
		if done >= PushFanout {
			break
		}
		sess, err := s.openWith(ctx, root, p)
		if err != nil {
			continue
		}
		if sess.principal == account && pushStreams(ctx, dir, env, sess, streams) == nil {
			done++
		}
		_ = sess.Close()
	}
	if done > 0 {
		s.links.record(child, heads)
	}
	return done
}
