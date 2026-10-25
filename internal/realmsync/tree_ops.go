package realmsync

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Tree operations (14 WP3.1, 11 §11): adopt, release, detach, last-layer
// marks and dissolution. The operations an API or CLI calls are Adopt,
// Release, Detach and SetLastLayer; dissolution happens when the last member
// leaves (Leave).

// AdoptResult is what an adoption did or, for a dry run, would do.
type AdoptResult struct {
	Preview realmstate.AdoptPreview
	// Info is the adopted realm as this node now holds it; nil for a dry
	// run.
	Info *realmstate.RealmInfo
}

// Adopt adopts the token's realm, a top-level realm, as a child of parent,
// this node's realm (10 §3.2, 11 §11.2). Like Join it reaches a seed member
// with the account the token's key derives and syncs the realm's directory;
// it then checks the adoption (top-level, no cycle, no node in two realms of
// the tree, the realm limit), takes the key as an ancestor, links the realm
// under parent and hands the key to the other holders. The token's realm
// does not rotate (11 §11.2 step 4). dryRun stops after the check.
func (s *Service) Adopt(ctx context.Context, parent realm.RealmID, token realmkey.JoinToken, dryRun bool) (AdoptResult, error) {
	if token.Key.IsZero() || !token.RealmID.Valid() || len(token.Seeds) == 0 {
		return AdoptResult{}, realmstate.ErrInvalidArgument
	}
	own, ok := s.store.Realm(parent)
	if !ok {
		return AdoptResult{}, ErrUnknownRealm
	}
	if own.Role != realmstate.RoleMember || own.Status != realmstate.StatusCurrent || own.Leaving {
		return AdoptResult{}, realmstate.ErrNotMember
	}
	tree := own.Tree
	sess, childDir, env, _, err := s.seedSync(ctx, token)
	if err != nil {
		return AdoptResult{}, err
	}
	defer sess.Close()
	childView, err := childDir.View(env)
	if err != nil {
		return AdoptResult{}, err
	}
	if s.sharesTree(childView.Tree, tree) {
		// The adopted realm's tree already holds this node in another of
		// its trees: adopting would merge the two (10 §3.3).
		return AdoptResult{}, &realmstate.TreeConflictError{Nodes: []identity.NodeID{s.Self()}}
	}
	views := realmstate.AdoptView{Child: stateViewOf(childView), Own: s.stateView(tree)}
	preview, err := s.store.PrepareAdopt(parent, token.RealmID, token.RealmName, token.Epoch, views)
	if err != nil || dryRun {
		return AdoptResult{Preview: preview}, err
	}
	info, err := s.store.Adopt(parent, token, views)
	if err != nil {
		return AdoptResult{}, err
	}
	// Link the child first, so it is in view when its records arrive (a
	// realm out of view is pruned at once), then take its records, which
	// are verifiable here now.
	s.mu.Lock()
	dir, held := s.dirs[tree]
	if !held {
		s.mu.Unlock()
		return AdoptResult{}, ErrUnknownRealm
	}
	name := token.RealmName
	if rv, ok := childView.Realm(token.RealmID); ok && rv.DisplayName != "" {
		name = rv.DisplayName
	}
	link := realmdir.ChildLink{ParentRealmID: parent, ChildRealmID: token.RealmID, ChildDisplayName: linkName(name, token.RealmID),
		Version: linkVersion(childDir, env, token.RealmID) + 1}
	next, _, err := dir.Publish(ctx, s.env(), s.signer, token.RealmID, link)
	if err != nil {
		s.mu.Unlock()
		return AdoptResult{}, err
	}
	for _, bundle := range childBundles(childDir, env) {
		if merged, _, err := next.Ingest(ctx, s.env(), realmdir.Local(), bundle); err == nil {
			next = merged
		}
	}
	s.dirs[tree] = next
	_ = s.saveLocked()
	s.observeLocked(next)
	s.mu.Unlock()
	s.keysChanged()
	s.refreshRoutes()
	// The adopted realm learns of its parent on the seed connection; the
	// other holders take the key by hand-over (reconcileTree).
	_ = s.pushDirectory(ctx, tree, sess, nil)
	s.goWork(func(ctx context.Context) {
		s.reconcileTree(ctx, tree)
		s.pushToRealm(ctx, tree, token.RealmID)
		s.pushTree(ctx, tree)
	})
	return AdoptResult{Preview: preview, Info: &info}, nil
}

// seedSync connects to one of the token's seeds and syncs the token realm's
// directory into a fresh directory keyed by the token's key (Join, Adopt).
// When every seed reached refuses by its summary rate the error is a
// *SyncBusyError.
func (s *Service) seedSync(ctx context.Context, token realmkey.JoinToken) (*session, realmdir.Directory, realmdir.Env, map[addressbook.Digest]position, error) {
	fail := func(err error) (*session, realmdir.Directory, realmdir.Env, map[addressbook.Digest]position, error) {
		return nil, realmdir.Directory{}, realmdir.Env{}, nil, err
	}
	if s.dialer == nil {
		return fail(ErrUnreachable)
	}
	root, err := realmkey.DeriveRoot(token.Key, token.RealmID, token.Epoch)
	if err != nil {
		return fail(realmstate.ErrInvalidArgument)
	}
	directoryKey, err := root.DirectoryKey()
	if err != nil {
		return fail(realmstate.ErrInvalidArgument)
	}
	env := realmdir.Env{Keys: tokenKeys{realm: token.RealmID, key: directoryKey}, Now: s.now()}
	var busy *SyncBusyError
	lastErr := ErrUnreachable
	for _, seed := range token.Seeds {
		locator := seedLocator(seed)
		credential, err := realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: seed.NodeID,
			InboundID: locator.InboundID, Protocol: seed.Inbound.Protocol})
		if err != nil {
			continue
		}
		for _, address := range orderedAddresses(locator) {
			candidate, err := s.dial(ctx, Target{Node: seed.NodeID, Locator: locator, Address: address, Credential: credential})
			if err != nil {
				continue
			}
			pulled, heads, err := s.pullForJoin(ctx, candidate, env, token)
			if err == nil {
				return candidate, pulled, env, heads, nil
			}
			_ = candidate.Close()
			if errors.Is(err, ErrTokenSuperseded) {
				return fail(err)
			}
			if wait, limited := IsRateLimited(err); limited {
				// The seed counts this node's calls by account and source,
				// so its other addresses refuse alike; another seed may
				// still answer.
				if busy == nil || wait < busy.RetryAfter {
					busy = &SyncBusyError{RetryAfter: wait}
				}
				break
			}
			lastErr = err
		}
	}
	if busy != nil {
		return fail(busy)
	}
	return fail(lastErr)
}

// childBundles packs every stored head of dir into sync batches.
func childBundles(dir realmdir.Directory, env realmdir.Env) []realmdir.Bundle {
	var out []realmdir.Bundle
	current := realmdir.Bundle{Format: realmdir.BundleFormat, Records: []json.RawMessage{}}
	size := 0
	for _, id := range dir.Realms() {
		state, _ := dir.State(id)
		for _, view := range state.Records(env.Now) {
			wire, ok := state.HeadWire(view.Header.StreamID)
			if !ok {
				continue
			}
			if size+len(wire) > realmdir.MaxBundleBytes && len(current.Records) > 0 {
				out = append(out, current)
				current = realmdir.Bundle{Format: realmdir.BundleFormat, Records: []json.RawMessage{}}
				size = 0
			}
			current.Records = append(current.Records, wire)
			size += len(wire)
		}
	}
	if len(current.Records) > 0 {
		out = append(out, current)
	}
	return out
}

// linkName is the child's display name for its link record, which must be
// a valid display name: the realm's name cut to the record limit, or the
// short form of its ID.
func linkName(name string, id realm.RealmID) string {
	for len(name) > 64 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	if name = strings.TrimSpace(name); name != "" {
		return name
	}
	return string(id)[:len(realm.RealmIDPrefix)+realm.RealmIDShortLength]
}

// linkVersion returns the greatest version of the child links stored for
// child, so the next write wins (12 §3.4).
func linkVersion(dir realmdir.Directory, env realmdir.Env, child realm.RealmID) uint64 {
	state, ok := dir.State(child)
	if !ok {
		return 0
	}
	var best uint64
	for _, view := range state.Records(env.Now) {
		if view.Header.Kind != addressbook.ChildLink {
			continue
		}
		var link realmdir.ChildLink
		if json.Unmarshal(view.Payload, &link) == nil {
			best = max(best, link.Version)
		}
	}
	return best
}

// currentLink returns the child link of child in force in view.
func currentLink(view realmdir.View, child realm.RealmID) (realmdir.RealmView, bool) {
	rv, ok := view.Realm(child)
	return rv, ok && rv.Parent != ""
}

// Release releases child, a child of parent, this node's realm (11 §11.3):
// a member of the child is asked to rotate it with parent and every ancestor
// above cut, and this node drops the child and what it holds below it. With
// no member of the child reachable nothing changes and the error is
// ErrUnreachable.
func (s *Service) Release(ctx context.Context, parent, child realm.RealmID) (realmstate.RealmInfo, error) {
	own, ok := s.store.Realm(parent)
	if !ok {
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	if own.Role != realmstate.RoleMember || own.Status != realmstate.StatusCurrent || own.Leaving {
		return realmstate.RealmInfo{}, realmstate.ErrNotMember
	}
	tree := own.Tree
	held, ok := s.heldRealm(tree, child)
	if !ok || held.Role != realmstate.RoleAncestor {
		return realmstate.RealmInfo{}, realmstate.ErrNotChild
	}
	dir, ok := s.directory(tree)
	if !ok {
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	dirView, err := dir.View(s.env())
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	if rv, ok := currentLink(dirView, child); !ok || rv.Parent != parent {
		return realmstate.RealmInfo{}, realmstate.ErrNotChild
	}
	request, err := s.store.SignTreeRequest(realmstate.TreeRelease, child, parent)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	if !s.deliverTree(ctx, tree, child, request, false) {
		return realmstate.RealmInfo{}, ErrUnreachable
	}
	view := stateViewOf(dirView)
	// Cut the directory while the child's keys still read its records.
	s.cutFromDirectory(tree, child, held.Epoch, realmstate.CutAbove(child, view))
	if _, err := s.store.DropBelow(child, view); err != nil {
		return realmstate.RealmInfo{}, err
	}
	_ = s.store.NoteTree(parent, realmstate.EventReleased, child)
	s.keysChanged()
	s.refreshRoutes()
	s.scheduleReconcile(tree)
	info, _ := s.store.Realm(parent)
	return info, nil
}

// deliverTree hands a release or dissolution request to the first member of
// realm h that takes it, or with all to every member it reaches.
func (s *Service) deliverTree(ctx context.Context, tree realm.TreeID, h realm.RealmID, request realmstate.TreeRequest, all bool) bool {
	dir, ok := s.directory(tree)
	if !ok {
		return false
	}
	delivered := false
	for _, p := range rawPeers(dir, s.now(), h, s.Self()) {
		sess, err := s.openTo(ctx, tree, h, 0, p)
		if err != nil {
			continue
		}
		var response TreeResponse
		err = sess.call(ctx, PathTree, TreeDelivery{Request: request}, &response)
		_ = sess.Close()
		if err == nil {
			delivered = true
			if !all {
				return true
			}
		}
	}
	return delivered
}

// cutFromDirectory removes from tree's directory what tied realm id to the
// realms in cut, as the rotation that cuts them will (realmdir
// ApplyRotations): the links and records their members wrote in id and
// below. The realm then leaves this node's view and is pruned.
func (s *Service) cutFromDirectory(tree realm.TreeID, id realm.RealmID, epoch realm.Epoch, cut []realm.RealmID) {
	if epoch < realm.FirstEpoch || len(cut) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, ok := s.dirs[tree]
	if !ok {
		return
	}
	env := s.env()
	if next, err := dir.ApplyRotations(env, []realmdir.Rotation{{Realm: id, From: epoch, To: epoch + 1, Cut: cut}}, s.now()); err == nil {
		dir = next
	}
	if next, _, err := dir.Prune(env); err == nil {
		dir = next
	}
	s.dirs[tree] = dir
	_ = s.saveLocked()
}

// Detach detaches this node's realm id from its parent (11 §11.3): the
// realm rotates with every ancestor cut, and so does every descendant the
// cut ancestors held. The cut ancestors are told by the rotation itself.
func (s *Service) Detach(ctx context.Context, id realm.RealmID) (realmstate.RealmInfo, error) {
	info, ok := s.store.Realm(id)
	if !ok {
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	if info.Role != realmstate.RoleMember {
		return realmstate.RealmInfo{}, realmstate.ErrNotMember
	}
	if _, err := s.writeBatch(info.Tree, func(view realmstate.View) (realmstate.RotationRecord, error) {
		return s.store.Detach(id, view)
	}); err != nil {
		return realmstate.RealmInfo{}, err
	}
	info, _ = s.store.Realm(id)
	return info, nil
}

// SetLastLayer marks or unmarks children of parent, this node's realm, as
// last layers (10 §6; D6: any member of the parent). It writes the child
// links; the rest follows from the tree: this node drops the keys of the
// realms it stops recognising, the children's members rotate the realms
// below a new mark that the cut realms held (cause last_layer), and on an
// unmark they hand those keys up again (11 §12).
func (s *Service) SetLastLayer(ctx context.Context, parent realm.RealmID, children []realm.RealmID, lastLayer bool) (realmstate.RealmInfo, error) {
	own, ok := s.store.Realm(parent)
	if !ok {
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	if own.Role != realmstate.RoleMember || own.Status != realmstate.StatusCurrent || own.Leaving {
		return realmstate.RealmInfo{}, realmstate.ErrNotMember
	}
	if len(children) == 0 || len(children) > realm.MaxTreeRealms {
		return realmstate.RealmInfo{}, realmstate.ErrInvalidArgument
	}
	tree := own.Tree
	s.mu.Lock()
	dir, held := s.dirs[tree]
	if !held {
		s.mu.Unlock()
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	env := s.env()
	view, err := dir.View(env)
	if err != nil {
		s.mu.Unlock()
		return realmstate.RealmInfo{}, err
	}
	for _, child := range children {
		rv, ok := currentLink(view, child)
		if !ok || rv.Parent != parent || !rv.Held {
			s.mu.Unlock()
			return realmstate.RealmInfo{}, realmstate.ErrNotChild
		}
	}
	changed := false
	for _, child := range children {
		rv, _ := view.Realm(child)
		if rv.LastLayer == lastLayer {
			continue
		}
		link := realmdir.ChildLink{ParentRealmID: parent, ChildRealmID: child, ChildDisplayName: linkName(rv.DisplayName, child),
			LastLayer: lastLayer, Version: linkVersion(dir, env, child) + 1}
		next, _, err := dir.Publish(ctx, env, s.signer, child, link)
		if err != nil {
			s.mu.Unlock()
			return realmstate.RealmInfo{}, err
		}
		dir, changed = next, true
	}
	if changed {
		s.dirs[tree] = dir
		_ = s.saveLocked()
		s.observeLocked(dir)
	}
	s.mu.Unlock()
	if !changed {
		info, _ := s.store.Realm(parent)
		return info, nil
	}
	s.refreshRoutes()
	s.reconcileTree(ctx, tree)
	s.goWork(func(ctx context.Context) {
		for _, child := range children {
			s.pushToRealm(ctx, tree, child)
		}
		s.pushTree(ctx, tree)
	})
	info, _ := s.store.Realm(parent)
	return info, nil
}

// dissolve tells, before the last member leaves realm info, each child it
// holds that its parent is gone (the child rotates with the dissolved realm
// and every ancestor cut, and becomes top-level) and the members of every
// ancestor holding its key to drop it (10 §2.4, 11 §11.3). Delivery is best
// effort: the leaver holds no key afterwards to try again with.
func (s *Service) dissolve(ctx context.Context, info realmstate.RealmInfo) {
	tree := info.Tree
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	view, err := dir.View(s.env())
	if err != nil {
		return
	}
	for _, rv := range view.Realms {
		if rv.Parent != info.ID || !rv.Held {
			continue
		}
		if request, err := s.store.SignTreeRequest(realmstate.TreeDissolve, rv.ID, info.ID); err == nil {
			s.deliverTree(ctx, tree, rv.ID, request, false)
		}
	}
	self, ok := view.Realm(info.ID)
	if !ok || self.Parent == "" {
		return
	}
	request, err := s.store.SignTreeRequest(realmstate.TreeDissolve, info.ID, self.Parent)
	if err != nil {
		return
	}
	holders, err := realm.KeyHolders(info.ID, view.Tree)
	if err != nil {
		return
	}
	for _, ancestor := range holders[1:] {
		// Every member of every holding ancestor drops the realm itself.
		s.deliverTree(ctx, tree, ancestor, request, true)
	}
}
