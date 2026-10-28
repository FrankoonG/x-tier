package realmsync

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// The realm tree on the channel (14 WP3.1): the keys of descendant realms
// held as an ancestor, rotations that cascade down the tree and are pushed
// to every holder, hand-overs of keys to holders that lack them, cuts of
// ancestors that stop recognising a realm, and forward grants. Directory
// records still flow by the ordinary exchange; this file only pushes the
// directory to the realms an operation changes.

// SuspectGrace is how long a recipient sealed a key as a member of this
// node's realm may stay off its roster before the realm is reset to leave
// it out (11 §10.3): a member that just joined is seen here a little later
// than by the writer.
const SuspectGrace = 2 * time.Minute

// stateView is the realm state's view of tree: the directory's tree and the
// recipient keys its verified cards publish.
func (s *Service) stateView(tree realm.TreeID) realmstate.View {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stateViewLocked(tree)
}

// stateViewLocked is stateView for a caller that holds mu.
func (s *Service) stateViewLocked(tree realm.TreeID) realmstate.View {
	dir, ok := s.dirs[tree]
	if !ok {
		return realmstate.View{}
	}
	view, err := dir.View(s.env())
	if err != nil {
		return realmstate.View{}
	}
	return stateViewOf(view)
}

func stateViewOf(view realmdir.View) realmstate.View {
	out := realmstate.View{Tree: view.Tree, Recipients: map[identity.NodeID]realmkey.RecipientPublicKey{}}
	for _, rv := range view.Realms {
		for _, m := range rv.Members {
			if m.Profile == nil {
				continue
			}
			if key, ok := decodeRecipient(m.Profile.KeyAgreementPublic); ok {
				out.Recipients[m.Node] = key
			}
		}
	}
	return out
}

// ownRealm returns this node's realm in tree.
func (s *Service) ownRealm(tree realm.TreeID) (realmstate.RealmInfo, bool) {
	for _, info := range s.store.Realms() {
		if info.Tree == tree && info.Role == realmstate.RoleMember && (info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind) {
			return info, true
		}
	}
	return realmstate.RealmInfo{}, false
}

// heldRealm returns a realm of tree whose key this node holds.
func (s *Service) heldRealm(tree realm.TreeID, id realm.RealmID) (realmstate.RealmInfo, bool) {
	info, ok := s.store.Realm(id)
	if !ok || info.Tree != tree || (info.Status != realmstate.StatusCurrent && info.Status != realmstate.StatusBehind) {
		return realmstate.RealmInfo{}, false
	}
	return info, true
}

// openTo dials one of p's inbounds, p being a member of realm h of tree,
// with an account h's nodes accept from this node: h's key when this node
// holds it (its own realm, or a descendant), at epoch when not zero;
// otherwise the forward grant h, an ancestor recognising this node's realm,
// issued to it (12 §5.3).
func (s *Service) openTo(ctx context.Context, tree realm.TreeID, h realm.RealmID, epoch realm.Epoch, p peer) (*session, error) {
	// A key still in the keyring opens the realm's members, whatever the
	// ledger says: a node removed by a record still tells the others
	// during the fork window (11 §10.5).
	if info, ok := s.store.Realm(h); ok && info.Tree == tree {
		if current, held := s.store.KeyRing().Current(h); held {
			if epoch == 0 {
				epoch = current.Epoch
			}
			return s.open(ctx, h, epoch, p)
		}
	}
	own, ok := s.ownRealm(tree)
	if !ok {
		return nil, ErrDial
	}
	grant, ok := s.store.KeyRing().Grant(h, own.ID)
	if !ok {
		return nil, ErrDial
	}
	return s.openCredential(ctx, p, func(locator realmdir.InboundLocator) (realmkey.InboundCredential, error) {
		return realmkey.DeriveInboundCredential(grant, realmkey.InboundTarget{Node: p.node, InboundID: locator.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
	})
}

// reachable reports whether this node can dial members of h in tree.
func (s *Service) reachable(tree realm.TreeID, h realm.RealmID) bool {
	if _, ok := s.heldRealm(tree, h); ok {
		return true
	}
	own, ok := s.ownRealm(tree)
	if !ok {
		return false
	}
	_, ok = s.store.KeyRing().Grant(h, own.ID)
	return ok
}

// pushJob is one push to one peer of realm h.
type pushJob struct {
	realm   realm.RealmID
	epoch   realm.Epoch
	peer    peer
	request PushRequest
}

// rotationJobs plans the delivery of records, all of tree, to every node of
// every realm holding their keys by view, and of the realms they cut (11
// §10.2: the writer pushes at once to every holder it can reach, and a cut
// ancestor learns it must drop the key). A realm's own rotation goes last
// to its members, on the old epoch's account they still accept; the other
// records go first on the same connection.
func (s *Service) rotationJobs(tree realm.TreeID, records []realmstate.RotationRecord, view realmstate.View) []pushJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotationJobsLocked(tree, records, view)
}

// rotationJobsLocked is rotationJobs for a caller that holds mu.
func (s *Service) rotationJobsLocked(tree realm.TreeID, records []realmstate.RotationRecord, view realmstate.View) []pushJob {
	dir, ok := s.dirs[tree]
	if !ok {
		return nil
	}
	type plan struct {
		own    []realmstate.RotationRecord
		others []realmstate.RotationRecord
		epoch  realm.Epoch
	}
	plans := map[realm.RealmID]*plan{}
	add := func(h realm.RealmID, record realmstate.RotationRecord) {
		p := plans[h]
		if p == nil {
			p = &plan{}
			plans[h] = p
		}
		if h == record.Header.Realm {
			p.own = append(p.own, record)
			p.epoch = record.Header.FromEpoch
		} else {
			p.others = append(p.others, record)
		}
	}
	for _, record := range records {
		id := record.Header.Realm
		targets := []realm.RealmID{id}
		if holders, err := realm.KeyHolders(id, view.Tree); err == nil {
			targets = append(targets, holders...)
		}
		targets = append(targets, record.Header.Cut...)
		slices.Sort(targets)
		for _, h := range slices.Compact(targets) {
			add(h, record)
		}
	}
	var jobs []pushJob
	now := s.now()
	for _, h := range slices.Sorted(maps.Keys(plans)) {
		p := plans[h]
		batches := rotationBatches(append(slices.Clone(p.others), p.own...))
		for _, member := range rawPeers(dir, now, h, s.Self()) {
			for _, batch := range batches {
				jobs = append(jobs, pushJob{realm: h, epoch: p.epoch, peer: member, request: PushRequest{Rotations: batch}})
			}
		}
	}
	return jobs
}

// rotationBatches splits records, in order, into pushes of at most
// MaxRotationsPerPush records whose JSON stays within half the body limit
// (escaping may double it).
func rotationBatches(records []realmstate.RotationRecord) [][]realmstate.RotationRecord {
	var out [][]realmstate.RotationRecord
	var current []realmstate.RotationRecord
	size := 0
	for _, record := range records {
		encoded, err := json.Marshal(record)
		if err != nil {
			continue
		}
		if len(current) > 0 && (len(current) >= MaxRotationsPerPush || size+len(encoded) > MaxBodyBytes/2) {
			out = append(out, current)
			current, size = nil, 0
		}
		current = append(current, record)
		size += len(encoded)
	}
	if len(current) > 0 {
		out = append(out, current)
	}
	return out
}

// relayDown passes on, to the members of each child realm of this node's
// realm in tree, the rotations of that child just taken here that were
// written above the child and remove nobody: the cuts and cascades of a
// last-layer mark or a release higher up (11 §10.1). They go on
// the account of the epoch each record leaves, the one the child's
// members still run until they take it.
//
// Why: such a record is written by an ancestor member whose view may not
// hold the child's cards yet (an adoption a moment before), so its pushes
// can miss every member of the child; and when this node then rotates the
// child again (a second mark), its own push comes on the newer epoch's
// account, which members that missed the first record refuse, while the
// grant they hold from this realm has gone stale (15 via/double-handoff).
// syncUp's catch-up through the grant settles that within a pull round;
// relaying the first record at once settles it now.
//
// Why it is safe (11 §10.2, §10.6): this node just took the record as a
// holder of the epoch it leaves, so it holds that epoch's key, which every
// member of the child still on that epoch accepts as its realm account;
// any holder of the key may push there, and the writer does the same. The
// record proves itself to each member by its MAC, signature and copies,
// as any push. Only records that remove nobody and do not cut this node's
// realm are relayed: then this node stays a holder at the new epoch, and
// its use of the old epoch's account is never a removed node's use of a
// key it lost (there is no grace period, 11 §10.6). A kick or a leave is
// not relayed; its writer pushes it to every holder it can reach, and a
// member that missed it catches up as before. A record written by a member
// of the child, or of this node's realm, is not relayed either: that
// writer pushes to the child's members itself.
// Nothing else crosses, and the members still judge the record by the
// convergence rule (11 §10.5).
func (s *Service) relayDown(tree realm.TreeID, records []realmstate.RotationRecord) {
	if len(records) == 0 {
		return
	}
	if _, ok := s.currentHome(tree); !ok {
		return
	}
	view, err := s.View(tree)
	if err != nil {
		return
	}
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	self := s.Self()
	byChild := map[realm.RealmID][]realmstate.RotationRecord{}
	for _, record := range records {
		h := record.Header
		if h.Realm == view.Self || len(h.Removed) > 0 || h.Initiator.NodeID == self {
			continue
		}
		child, ok := view.Realm(h.Realm)
		if !ok || child.Parent != view.Self || !child.Held || slices.Contains(h.Cut, view.Self) {
			continue
		}
		wrote := func(m realmdir.Member) bool { return m.Node == h.Initiator.NodeID }
		if own, _ := view.Realm(view.Self); slices.ContainsFunc(child.Members, wrote) || slices.ContainsFunc(own.Members, wrote) {
			continue
		}
		byChild[h.Realm] = append(byChild[h.Realm], record)
	}
	now := s.now()
	var jobs []pushJob
	for _, child := range slices.Sorted(maps.Keys(byChild)) {
		chain := byChild[child]
		slices.SortStableFunc(chain, func(a, b realmstate.RotationRecord) int {
			return cmp.Compare(a.Header.FromEpoch, b.Header.FromEpoch)
		})
		from := chain[0].Header.FromEpoch
		if _, held := s.store.KeyRing().At(child, from); !held {
			continue
		}
		batches := rotationBatches(chain)
		for _, member := range rawPeers(dir, now, child, self) {
			for _, batch := range batches {
				jobs = append(jobs, pushJob{realm: child, epoch: from, peer: member, request: PushRequest{Rotations: batch}})
			}
		}
	}
	if len(jobs) == 0 {
		return
	}
	s.goWork(func(ctx context.Context) { s.runJobs(ctx, tree, jobs, nil) })
}

// runJobs runs push jobs, one connection per (realm, peer), at most
// rotationFanout at a time. ack is called with the response of every
// request a peer took.
func (s *Service) runJobs(ctx context.Context, tree realm.TreeID, jobs []pushJob, ack func(pushJob, PushResponse)) {
	type key struct {
		realm realm.RealmID
		node  identity.NodeID
	}
	grouped := map[key][]pushJob{}
	var order []key
	for _, job := range jobs {
		k := key{job.realm, job.peer.node}
		if _, seen := grouped[k]; !seen {
			order = append(order, k)
		}
		grouped[k] = append(grouped[k], job)
	}
	limit := make(chan struct{}, rotationFanout)
	var wg sync.WaitGroup
	for _, k := range order {
		batch := grouped[k]
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			sess, err := s.openTo(ctx, tree, batch[0].realm, batch[0].epoch, batch[0].peer)
			if err != nil {
				return
			}
			defer sess.Close()
			for _, job := range batch {
				var response PushResponse
				if sess.call(ctx, PathPush, job.request, &response) != nil {
					return
				}
				if ack != nil {
					ack(job, response)
				}
			}
			if rotatesOwnRealm(batch) {
				// The view follows on the same session, at the old epoch the
				// member still runs: one that could not place the writer yet
				// (an adoption just before the cascade) keeps the record
				// parked and takes it once these records place the writer
				// (15 last/*: e1 stuck at E's old epoch, seeing only D).
				// After the records, not before: a holder that saw the new
				// rosters before the cascade could no longer place the realm.
				_ = s.pushDirectory(ctx, tree, sess, nil)
			}
		}()
	}
	wg.Wait()
}

// rotatesOwnRealm reports whether a job of batch delivers a rotation of the
// realm its peer is a member of.
func rotatesOwnRealm(batch []pushJob) bool {
	for _, job := range batch {
		for _, record := range job.request.Rotations {
			if record.Header.Realm == job.realm {
				return true
			}
		}
	}
	return false
}

// writeBatch writes a rotation with first, if given, then every cascade the
// tree makes due at once (11 §10.4), all against the view of tree before any
// of them, so the holders and cut ancestors they must reach are still in
// view. It then makes the directory follow every record, rebuilds the
// inbounds, and in the background pushes the records to every holder,
// announces this node's republished card and reconciles the tree.
func (s *Service) writeBatch(tree realm.TreeID, first func(view realmstate.View) (realmstate.RotationRecord, error)) (realmstate.RotationRecord, error) {
	written, _, err := s.writeBatchCount(tree, first)
	return written, err
}

// writeBatchCount is writeBatch that also says how many records it wrote.
//
// The directory is held from the view the records are written against until
// it follows them. The records change the realms' keys and rosters at once,
// and any directory operation in between (an exchange served, a pass of the
// tree) would read the tree with them: a link written by a node a record
// removes no longer counts there, so the realm it placed, and everything
// below, left the directory before its values were carried and before the
// records' peers were read (TestKickCascadesDownTheTree: the cascade of a
// kick in P reached no member of C, D or E).
func (s *Service) writeBatchCount(tree realm.TreeID, first func(view realmstate.View) (realmstate.RotationRecord, error)) (realmstate.RotationRecord, int, error) {
	s.mu.Lock()
	view := s.stateViewLocked(tree)
	var records []realmstate.RotationRecord
	var written realmstate.RotationRecord
	if first != nil {
		record, err := first(view)
		if err != nil {
			s.mu.Unlock()
			return realmstate.RotationRecord{}, 0, err
		}
		written = record
		records = append(records, record)
	}
	records = append(records, s.cascade(tree, view)...)
	if len(records) == 0 {
		s.mu.Unlock()
		return written, 0, nil
	}
	jobs, after := s.settleRecordsLocked(tree, records, view)
	s.mu.Unlock()
	after()
	s.sendRecords(tree, jobs)
	return written, len(records), nil
}

// cascade writes every due tree rotation of tree (TreeTasks), looping while
// writing one makes more due, bounded by the tree size.
func (s *Service) cascade(tree realm.TreeID, view realmstate.View) []realmstate.RotationRecord {
	var records []realmstate.RotationRecord
	done := map[realm.RealmID]bool{}
	for range realm.MaxTreeRealms {
		progressed := false
		for _, task := range s.store.TreeTasks(tree, view) {
			if !task.Due || done[task.Realm] {
				continue
			}
			record, err := s.store.TreeRotate(task.Realm, task.Cause, task.Removed, task.Cut, view)
			if err != nil {
				continue
			}
			done[task.Realm] = true
			records = append(records, record)
			progressed = true
		}
		if !progressed {
			break
		}
	}
	return records
}

// finishRecords follows records this node wrote and pushes them (see
// writeBatch). view is the view they were written against.
//
// The peers are read before the directory follows the records, which drops
// the records of the nodes they removed: a removed node is told at once, as
// the others are, rather than at its next pull (14 M2 gate: the kicked node
// shows "kicked by A"). The records go out only once this node's own
// listeners take the new epochs' accounts (bounded by installWait): a member
// that applies one announces its card at once with the new account, and a
// listener still on the old epoch would refuse that.
func (s *Service) finishRecords(tree realm.TreeID, records []realmstate.RotationRecord, view realmstate.View) {
	s.mu.Lock()
	jobs, after := s.settleRecordsLocked(tree, records, view)
	s.mu.Unlock()
	after()
	s.sendRecords(tree, jobs)
}

// settleRecordsLocked reads the peers of records this node wrote and makes
// the directory follow them. It returns the pushes and what to run once mu
// is released. The caller holds mu.
func (s *Service) settleRecordsLocked(tree realm.TreeID, records []realmstate.RotationRecord, view realmstate.View) ([]pushJob, func()) {
	jobs := s.rotationJobsLocked(tree, records, view)
	for _, record := range records {
		s.markRotated(record.Header.Realm)
	}
	_, after := s.followAdoptedLocked(tree, beforesOf(records), false)
	return jobs, after
}

// sendRecords rebuilds the inbounds and, in the background, pushes the
// records of jobs (finishRecords).
func (s *Service) sendRecords(tree realm.TreeID, jobs []pushJob) {
	generation := s.store.KeyGeneration()
	s.keysChanged()
	s.goWork(func(ctx context.Context) {
		s.awaitInstalled(ctx, generation)
		s.runJobs(ctx, tree, jobs, nil)
		// This node's records at the new epochs go out only after the
		// records: a holder that saw a parent realm's new roster before
		// the cascade it brings could no longer place the realm the
		// cascade rotates (a link written by a removed member).
		s.mu.Lock()
		republished := s.publishLocked(tree)
		s.mu.Unlock()
		if republished {
			s.refreshRoutes()
			s.announce(ctx, tree)
		}
		s.reconcileTree(ctx, tree)
	})
}

// followRecords makes tree's directory follow the rotations records describe
// that this node adopted (followAdopted). It reports whether any record of
// this node was republished.
func (s *Service) followRecords(tree realm.TreeID, records []realmstate.RotationRecord, publish bool) bool {
	return s.followAdopted(tree, beforesOf(records), publish)
}

// beforesOf maps every realm records rotate to the epoch its first record
// leaves.
func beforesOf(records []realmstate.RotationRecord) map[realm.RealmID]realm.Epoch {
	befores := map[realm.RealmID]realm.Epoch{}
	for _, record := range records {
		if _, seen := befores[record.Header.Realm]; !seen {
			befores[record.Header.Realm] = record.Header.FromEpoch
		}
	}
	return befores
}

// followAdopted makes tree's directory follow the last rotation each realm
// in befores adopted since the epoch given (12 §3.3, §3.4): the rotations
// that share a removed set and cut (a cascade) go in one
// realmdir.Directory.ApplyRotations step, so every rotated realm's values in
// force are carried before the removed nodes' streams are deleted. It then
// prunes what left the view, rewrites the carried values this node may
// write in the realms it holds as an ancestor, drops the grants of cut
// ancestors and, with publish, republishes this node's own records. It
// reports whether any of those was republished.
func (s *Service) followAdopted(tree realm.TreeID, befores map[realm.RealmID]realm.Epoch, publish bool) bool {
	s.mu.Lock()
	changed, after := s.followAdoptedLocked(tree, befores, publish)
	s.mu.Unlock()
	after()
	return changed
}

// followAdoptedLocked is followAdopted for a caller that holds mu; it returns
// what to run once mu is released (the grants of cut ancestors, the routes).
func (s *Service) followAdoptedLocked(tree realm.TreeID, befores map[realm.RealmID]realm.Epoch, publish bool) (bool, func()) {
	type group struct {
		rotations []realmdir.Rotation
	}
	groups := map[string]*group{}
	var order []string
	var rotated []realm.RealmID
	cuts := map[realm.RealmID][]realm.RealmID{}
	for _, id := range slices.Sorted(maps.Keys(befores)) {
		info, ok := s.store.Realm(id)
		if !ok || info.LastRotation == nil || info.Epoch <= befores[id] || info.LastRotation.ToEpoch != info.Epoch {
			continue
		}
		last := info.LastRotation
		key := fmt.Sprint(last.Removed, "|", last.Cut)
		if groups[key] == nil {
			groups[key] = &group{}
			order = append(order, key)
		}
		groups[key].rotations = append(groups[key].rotations, realmdir.Rotation{Realm: id, From: last.FromEpoch, To: last.ToEpoch,
			Removed: slices.Clone(last.Removed), Cut: slices.Clone(last.Cut)})
		rotated = append(rotated, id)
		cuts[id] = last.Cut
	}
	if dir, held := s.dirs[tree]; held && len(rotated) > 0 {
		// The values in force at the end of the old epochs are read with
		// the old keys and rosters of every realm that rotated: read with
		// the new ones, a link written by a node the parent just removed
		// would no longer count and would not be carried.
		froms := map[realm.RealmID]realm.Epoch{}
		for _, key := range order {
			for _, r := range groups[key].rotations {
				froms[r.Realm] = r.From
			}
		}
		prior := realmdir.Env{Keys: priorKeys{service: s, froms: froms}, Now: s.now()}
		for _, key := range order {
			if next, err := dir.ApplyRotations(prior, groups[key].rotations, s.now()); err == nil {
				dir = next
			}
		}
		if next, _, err := dir.Prune(s.env()); err == nil {
			dir = next
		}
		dir = s.rewriteCarriedLocked(dir, rotated)
		s.dirs[tree] = dir
		_ = s.saveLocked()
	}
	changed := false
	if publish {
		changed = s.publishLocked(tree)
	}
	return changed, func() {
		for _, id := range rotated {
			s.dropCutGrants(tree, id, cuts[id])
		}
		s.refreshRoutes()
	}
}

// priorKeys is the key state of the directory as it was before a batch of
// rotations: the realms in froms at the epochs they left, with the rosters
// they had there; every other realm as now.
type priorKeys struct {
	service *Service
	froms   map[realm.RealmID]realm.Epoch
}

func (k priorKeys) DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool) {
	from, rotated := k.froms[id]
	if !rotated {
		return k.service.env().Keys.DirectoryKey(id)
	}
	held, ok := k.service.store.KeyRing().At(id, from)
	if !ok {
		return nil, false
	}
	root, err := realmkey.DeriveRoot(held.Key, id, from)
	if err != nil {
		return nil, false
	}
	key, err := root.DirectoryKey()
	if err != nil {
		return nil, false
	}
	return key, true
}

func (k priorKeys) BaseRoster(id realm.RealmID) []identity.NodeID {
	if _, rotated := k.froms[id]; rotated {
		return k.service.store.PreviousMembers(id)
	}
	return k.service.roster(id)
}

// rewriteCarriedLocked rewrites, under the new epoch of every realm in
// rotated this node holds as an ancestor, the realm-level values the
// rotation carried over and that this node may write: the realm's display
// name and its parent link (12 §3.4: any holder that may write the record
// and has the new key rewrites the carried value, so a node that never saw
// the carry still reads it). Its own realm's records are rewritten by
// publishLocked. The caller holds mu.
func (s *Service) rewriteCarriedLocked(dir realmdir.Directory, rotated []realm.RealmID) realmdir.Directory {
	env := s.env()
	for _, id := range rotated {
		if id == dir.Self() {
			continue
		}
		payloads, err := dir.Republish(env, id, s.Self())
		if err != nil {
			continue
		}
		for _, payload := range payloads {
			switch payload.(type) {
			case realmdir.RealmInfo, realmdir.ChildLink:
			default:
				continue
			}
			if next, _, err := dir.Publish(context.Background(), env, s.signer, id, payload); err == nil {
				dir = next
			}
		}
	}
	return dir
}

// dropCutGrants drops the grants the realms a rotation of id cut issued to
// id: they no longer recognise it (11 §11.3), even while this node's view
// still shows them above it (a link a cut removed lingers in the
// directories of the realms below until they hear otherwise).
func (s *Service) dropCutGrants(tree realm.TreeID, id realm.RealmID, cut []realm.RealmID) {
	if len(cut) == 0 {
		return
	}
	if dropped, err := s.store.RetainGrants(tree, func(ancestor, grantee realm.RealmID) bool {
		return grantee != id || !slices.Contains(cut, ancestor)
	}); err == nil && dropped {
		s.keysChanged()
	}
}

// scheduleReconcile runs reconcileTree for tree in the background, once at
// a time per tree.
func (s *Service) scheduleReconcile(tree realm.TreeID) {
	s.limitMu.Lock()
	if s.reconciling == nil {
		s.reconciling = map[realm.TreeID]bool{}
	}
	if s.reconciling[tree] {
		if s.reconcileAgain == nil {
			s.reconcileAgain = map[realm.TreeID]bool{}
		}
		s.reconcileAgain[tree] = true
		s.limitMu.Unlock()
		return
	}
	s.reconciling[tree] = true
	s.limitMu.Unlock()
	s.goWork(func(ctx context.Context) {
		for {
			s.reconcileTree(ctx, tree)
			s.limitMu.Lock()
			again := s.reconcileAgain[tree]
			delete(s.reconcileAgain, tree)
			if !again || ctx.Err() != nil {
				delete(s.reconciling, tree)
				s.limitMu.Unlock()
				return
			}
			s.limitMu.Unlock()
		}
	})
}

// reconcileTree brings the keys this node holds in tree in line with the
// tree its directory shows (10 §3, §6; 11 §7, §10.4, §11, §12):
//
//  1. realms held as an ancestor that this node's realm no longer
//     recognises are dropped with their keys;
//  2. due cascades and cuts are written and pushed;
//  3. holders missing a current key are handed it;
//  4. hidden recipients that stayed off this node's roster are reset away;
//  5. this node's forward grants to the realms its realm recognises are
//     issued, and the grants its ancestors issued to its realm are taken.
func (s *Service) reconcileTree(ctx context.Context, tree realm.TreeID) {
	if _, ok := s.ownRealm(tree); !ok {
		return
	}
	if dropped, err := s.store.SyncTree(tree, s.stateView(tree)); err == nil && len(dropped) > 0 {
		s.mu.Lock()
		if dir, ok := s.dirs[tree]; ok {
			if next, _, err := dir.Prune(s.env()); err == nil {
				s.dirs[tree] = next
				_ = s.saveLocked()
			}
		}
		s.mu.Unlock()
		s.keysChanged()
		s.refreshRoutes()
	}
	if _, n, err := s.writeBatchCount(tree, nil); err == nil && n > 0 {
		return // the batch reconciles again once its records are out
	}
	s.handOver(ctx, tree)
	s.resetSuspects(tree)
	s.grants(ctx, tree)
}

// handOver hands the current keys of the realms this node holds to the
// recognising holders that lack them and that it can reach (11 §11.1,
// §11.2, §12), then pushes them the directory they can now verify.
func (s *Service) handOver(ctx context.Context, tree realm.TreeID) {
	view := s.stateView(tree)
	missing := s.store.Missing(tree, view)
	var realms []realm.RealmID
	var recipients []realmstate.HandoverRecipient
	for id, list := range missing {
		for _, r := range list {
			if !s.reachable(tree, r.As) {
				continue
			}
			realms = append(realms, id)
			if !slices.Contains(recipients, r) {
				recipients = append(recipients, r)
			}
		}
	}
	if len(recipients) == 0 {
		return
	}
	record, err := s.store.Handover(realms, recipients, view)
	if err != nil {
		return
	}
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	byRealm := map[realm.RealmID]map[identity.NodeID]bool{}
	for _, r := range recipients {
		if byRealm[r.As] == nil {
			byRealm[r.As] = map[identity.NodeID]bool{}
		}
		byRealm[r.As][r.Node] = true
	}
	var jobs []pushJob
	for h, nodes := range byRealm {
		for _, p := range rawPeers(dir, s.now(), h, s.Self()) {
			if nodes[p.node] {
				jobs = append(jobs, pushJob{realm: h, peer: p, request: PushRequest{Handovers: []realmstate.HandoverRecord{record}}})
			}
		}
	}
	var mu sync.Mutex
	var taken []pushJob
	s.runJobs(ctx, tree, jobs, func(job pushJob, response PushResponse) {
		if len(response.Taken) == 0 {
			return
		}
		_ = s.store.RecordDelivered(record, job.peer.node, response.Taken)
		mu.Lock()
		taken = append(taken, job)
		mu.Unlock()
	})
	// The recipients can now verify the records of the realms they took:
	// push them the directory (12 §4.3 "取消标记时").
	for _, job := range taken {
		sess, err := s.openTo(ctx, tree, job.realm, 0, job.peer)
		if err != nil {
			continue
		}
		_ = s.pushDirectory(ctx, tree, sess, nil)
		_ = sess.Close()
	}
}

// noteSuspects records hidden recipients reported by a rotation or a
// hand-over of realm id.
func (s *Service) noteSuspects(id realm.RealmID, nodes []identity.NodeID) {
	if len(nodes) == 0 {
		return
	}
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.suspects == nil {
		s.suspects = map[realm.RealmID]map[identity.NodeID]time.Time{}
	}
	if s.suspects[id] == nil {
		s.suspects[id] = map[identity.NodeID]time.Time{}
	}
	for _, node := range nodes {
		if _, known := s.suspects[id][node]; !known {
			s.suspects[id][node] = s.now()
		}
	}
}

// resetSuspects resets every realm of tree with a hidden recipient that
// stayed off this node's roster for SuspectGrace (11 §10.3).
func (s *Service) resetSuspects(tree realm.TreeID) {
	own, ok := s.ownRealm(tree)
	if !ok {
		return
	}
	now := s.now()
	due := map[realm.RealmID][]identity.NodeID{}
	s.limitMu.Lock()
	for id, nodes := range s.suspects {
		for node, since := range nodes {
			if s.store.OnRoster(own.ID, node) {
				delete(nodes, node)
				continue
			}
			if !now.Before(since.Add(SuspectGrace)) {
				due[id] = append(due[id], node)
			}
		}
		if len(nodes) == 0 {
			delete(s.suspects, id)
		}
	}
	s.limitMu.Unlock()
	for id, nodes := range due {
		if info, ok := s.heldRealm(tree, id); !ok || info.Status != realmstate.StatusCurrent {
			continue
		}
		slices.Sort(nodes)
		_, err := s.writeBatch(tree, func(view realmstate.View) (realmstate.RotationRecord, error) {
			return s.store.ResetRemoving(id, nodes, view)
		})
		if err == nil {
			s.limitMu.Lock()
			delete(s.suspects, id)
			s.limitMu.Unlock()
		}
	}
}

// grants issues this node's forward grants and takes the ones issued to its
// realm (11 §7), then pushes new grant records down to their grantees.
func (s *Service) grants(ctx context.Context, tree realm.TreeID) {
	s.mu.Lock()
	issued := s.issueGrantsLocked(tree)
	grants, keep := s.collectGrantsLocked(tree)
	s.mu.Unlock()
	changed := false
	if installed, err := s.store.InstallGrants(grants); err == nil && installed {
		changed = true
	}
	if dropped, err := s.store.RetainGrants(tree, keep); err == nil && dropped {
		changed = true
	}
	if changed {
		s.keysChanged()
	}
	for _, id := range issued {
		s.pushToRealm(ctx, tree, id)
	}
	if len(issued) > 0 {
		s.refreshRoutes()
	}
}

// issueGrantsLocked publishes, in the directory of every realm this node's
// realm recognises and whose key it holds, its forward grant for the current
// epochs of both, unless its grant record there is current (11 §7). It
// returns the grantees it published to. The caller holds mu.
func (s *Service) issueGrantsLocked(tree realm.TreeID) []realm.RealmID {
	dir, ok := s.dirs[tree]
	if !ok {
		return nil
	}
	own, ok := s.ownRealm(tree)
	if !ok || own.Status != realmstate.StatusCurrent || own.Leaving {
		return nil
	}
	env := s.env()
	view, err := dir.View(env)
	if err != nil {
		return nil
	}
	ring := s.store.KeyRing()
	ownKey, ok := ring.At(own.ID, own.Epoch)
	if !ok {
		return nil
	}
	ownRoot, err := realmkey.DeriveRoot(ownKey.Key, own.ID, own.Epoch)
	if err != nil {
		return nil
	}
	var issued []realm.RealmID
	for _, rv := range view.Realms {
		if rv.ID == own.ID || !rv.Held || realm.Evaluate(own.ID, rv.ID, view.Tree).Tier != realm.TierFullControl {
			continue
		}
		info, ok := s.heldRealm(tree, rv.ID)
		if !ok || info.Status != realmstate.StatusCurrent || info.Epoch != rv.Epoch {
			continue
		}
		if current, ok := ownRecord(dir, env, rv.ID, addressbook.ForwardGrant, s.Self(), string(own.ID)); ok && !current.Stale &&
			current.Header.RealmEpoch == info.Epoch && grantEpoch(current) == own.Epoch &&
			uint64(env.Now.Unix()) < current.Header.IssuedAt+uint64(realmdir.RealmRefresh/time.Second) {
			continue
		}
		granteeKey, ok := ring.At(rv.ID, info.Epoch)
		if !ok {
			continue
		}
		granteeRoot, err := realmkey.DeriveRoot(granteeKey.Key, rv.ID, info.Epoch)
		if err != nil {
			continue
		}
		grant, err := ownRoot.ForwardGrant(rv.ID, info.Epoch)
		if err != nil {
			continue
		}
		wrapped, err := realmkey.WrapGrant(granteeRoot, grant)
		if err != nil {
			continue
		}
		payload := realmdir.ForwardGrant{Ancestor: own.ID, AncestorEpoch: own.Epoch, GranteeEpoch: info.Epoch,
			Ciphertext: base64.RawURLEncoding.EncodeToString(wrapped.Ciphertext)}
		next, _, err := dir.Publish(context.Background(), env, s.signer, rv.ID, payload)
		if err != nil {
			continue
		}
		dir = next
		issued = append(issued, rv.ID)
	}
	if len(issued) > 0 {
		s.dirs[tree] = dir
		_ = s.saveLocked()
	}
	return issued
}

// grantEpoch reads the ancestor epoch of a stored grant record.
func grantEpoch(view addressbook.RecordView) realm.Epoch {
	var payload realmdir.ForwardGrant
	if json.Unmarshal(view.Payload, &payload) != nil {
		return 0
	}
	return payload.AncestorEpoch
}

// collectGrantsLocked opens the grant records the ancestors recognising
// this node's realm wrote in its directory at its current epoch (11 §7),
// the newest per ancestor, and returns them with the rule deciding which
// held grants stay: the ancestor still recognises the grantee. The caller
// holds mu.
func (s *Service) collectGrantsLocked(tree realm.TreeID) ([]realmkey.Grant, func(ancestor, grantee realm.RealmID) bool) {
	keepNone := func(realm.RealmID, realm.RealmID) bool { return false }
	dir, ok := s.dirs[tree]
	if !ok {
		return nil, keepNone
	}
	own, ok := s.ownRealm(tree)
	if !ok {
		return nil, keepNone
	}
	env := s.env()
	view, err := dir.View(env)
	if err != nil {
		return nil, keepNone
	}
	keep := func(ancestor, grantee realm.RealmID) bool {
		return grantee == own.ID && realm.Evaluate(grantee, ancestor, view.Tree).Tier == realm.TierDirectForward
	}
	if own.Status != realmstate.StatusCurrent {
		return nil, keep
	}
	held, ok := s.store.KeyRing().At(own.ID, own.Epoch)
	if !ok {
		return nil, keep
	}
	root, err := realmkey.DeriveRoot(held.Key, own.ID, own.Epoch)
	if err != nil {
		return nil, keep
	}
	state, ok := dir.State(own.ID)
	if !ok {
		return nil, keep
	}
	best := map[realm.RealmID]realmdir.ForwardGrant{}
	for _, record := range state.Records(env.Now) {
		h := record.Header
		if h.Kind != addressbook.ForwardGrant || record.Stale || h.RealmEpoch != own.Epoch {
			continue
		}
		var payload realmdir.ForwardGrant
		if json.Unmarshal(record.Payload, &payload) != nil || !keep(payload.Ancestor, own.ID) {
			continue
		}
		ancestor, ok := view.Realm(payload.Ancestor)
		if !ok || !slices.ContainsFunc(ancestor.Members, func(m realmdir.Member) bool { return string(m.Node) == h.SignerNodeID }) {
			continue
		}
		if known, ok := best[payload.Ancestor]; ok && known.AncestorEpoch >= payload.AncestorEpoch {
			continue
		}
		best[payload.Ancestor] = payload
	}
	var out []realmkey.Grant
	for _, ancestor := range slices.Sorted(maps.Keys(best)) {
		payload := best[ancestor]
		ciphertext, err := base64.RawURLEncoding.DecodeString(payload.Ciphertext)
		if err != nil {
			continue
		}
		grant, err := realmkey.UnwrapGrant(root, realmkey.WrappedGrant{Ancestor: ancestor, AncestorEpoch: payload.AncestorEpoch,
			Grantee: own.ID, GranteeEpoch: own.Epoch, Ciphertext: ciphertext})
		if err != nil {
			continue
		}
		out = append(out, grant)
	}
	return out, keep
}

// pushToRealm pushes this node's directory to up to PushFanout members of
// realm h in tree it can reach (12 §5.3). Down to a descendant whose key it
// holds it only pushes (pushDownTo): the descendant's realm account would
// serve all of view(h), and honest software keeps its own view only
// (12 §5.4). Up to an ancestor with the grant it asks each member's heads
// first and sends only what the member lacks or holds older; a member that
// refuses the summary (its rate) gets everything.
func (s *Service) pushToRealm(ctx context.Context, tree realm.TreeID, h realm.RealmID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	peers := rawPeers(dir, s.now(), h, s.Self())
	if own, ok := s.ownRealm(tree); ok && own.ID != h {
		if _, held := s.store.KeyRing().Current(h); held {
			s.pushDownTo(ctx, tree, h, peers)
			return
		}
	}
	done := 0
	for _, p := range peers {
		if done >= PushFanout {
			return
		}
		sess, err := s.openTo(ctx, tree, h, 0, p)
		if err != nil {
			continue
		}
		var theirs map[addressbook.Digest]position
		var summary SummaryResponse
		if sess.call(ctx, PathSummary, SummaryRequest{View: h}, &summary) == nil && summary.Realm == h {
			theirs = map[addressbook.Digest]position{}
			for _, head := range summary.Heads {
				theirs[head.Stream] = position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}
			}
		}
		if s.pushDirectory(ctx, tree, sess, theirs) == nil {
			done++
		}
		_ = sess.Close()
	}
}

// catchupHeld catches up a realm this node holds as an ancestor and missed
// rotations of (11 §10.6), from its members through the accounts they keep
// for this node's epoch; and, for one it holds at the current epoch, asks
// one member whether the realm moved on.
func (s *Service) catchupHeld(ctx context.Context, tree realm.TreeID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	for _, info := range s.store.Realms() {
		if info.Tree != tree || info.Role != realmstate.RoleAncestor {
			continue
		}
		peers := rawPeers(dir, s.now(), info.ID, s.Self())
		switch info.Status {
		case realmstate.StatusCurrent:
			for _, p := range peers {
				chain, err := s.fetchChain(ctx, info.ID, info.Epoch, p)
				if err != nil {
					continue
				}
				if chain.Epoch > info.Epoch {
					_ = s.store.ObserveEpoch(info.ID, chain.Epoch)
				}
				break
			}
		case realmstate.StatusBehind:
			sources := map[identity.NodeID][]realmstate.RotationRecord{}
			for _, p := range peers {
				chain, err := s.fetchChain(ctx, info.ID, info.Epoch, p)
				if err != nil || !movedPast(chain, info.Epoch) {
					continue
				}
				sources[p.node] = chain.Records
			}
			if len(sources) == 0 {
				continue
			}
			before := info.Epoch
			applied, err := s.store.Catchup(info.ID, sources, s.stateView(tree))
			if err == nil {
				s.afterApplied(ctx, info.ID, before, applied)
			}
		}
	}
}
