package realmfake

import (
	"context"
	"slices"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// The tree operations of the fake. Adopt, release and detach go to the
// node's realm state machine; the realm channel is missing, so an adopted
// realm is linked in this runtime's directory view only, a release reaches
// a member whenever the runtime is reachable, and a last-layer mark is
// written on the fixture tree (or on the link of a realm adopted here).

var (
	_ configops.RealmTreeRuntime  = (*Runtime)(nil)
	_ configops.RealmLinkObserver = (*Runtime)(nil)
	_ configops.RealmWayObserver  = (*Runtime)(nil)
)

type adoptedLink struct {
	parent    realm.RealmID
	lastLayer bool
}

// snapshot is the fixture tree as this node sees it, with the realms it
// adopted through the runtime linked under their parents.
func (r *Runtime) snapshot() realm.TreeSnapshot {
	snapshot := r.Tree.Snapshot(r.Node.Name)
	r.mu.Lock()
	adopted := make(map[realm.RealmID]adoptedLink, len(r.adopted))
	for id, link := range r.adopted {
		adopted[id] = link
	}
	r.mu.Unlock()
	ids := make([]realm.RealmID, 0, len(adopted))
	for id := range adopted {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		info, ok := r.Node.Store.Realm(id)
		if !ok {
			continue
		}
		entry := realm.TreeRealm{ID: id, Parent: adopted[id].parent, LastLayer: adopted[id].lastLayer, Epoch: info.Epoch}
		if members, err := r.Node.Store.Members(id); err == nil {
			for _, m := range members {
				entry.Members = append(entry.Members, m.Node)
			}
		}
		snapshot.Realms = append(snapshot.Realms, entry)
	}
	return snapshot
}

func (r *Runtime) adoptView(token realmkey.JoinToken) (realmstate.AdoptView, error) {
	child, err := r.joinView(token)
	if err != nil {
		return realmstate.AdoptView{}, err
	}
	return realmstate.AdoptView{Child: child, Own: realmstate.View{Tree: r.snapshot()}}, nil
}

func (r *Runtime) PreviewAdopt(_ context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.AdoptPreview, error) {
	views, err := r.adoptView(token)
	if err != nil {
		return realmstate.AdoptPreview{}, err
	}
	return r.Node.Store.PrepareAdopt(parent, token.RealmID, token.RealmName, token.Epoch, views)
}

func (r *Runtime) AdoptRealm(_ context.Context, parent realm.RealmID, token realmkey.JoinToken) (realmstate.RealmInfo, error) {
	r.record("adopt")
	views, err := r.adoptView(token)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	info, err := r.Node.Store.Adopt(parent, token, views)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	r.mu.Lock()
	r.adopted[info.ID] = adoptedLink{parent: parent}
	r.mu.Unlock()
	return info, nil
}

func (r *Runtime) ReleaseRealm(_ context.Context, parent, child realm.RealmID) error {
	r.record("release")
	if r.Unreachable {
		return configops.ErrNoMemberReachable
	}
	if _, err := r.Node.Store.DropBelow(child, realmstate.View{Tree: r.snapshot()}); err != nil {
		return err
	}
	r.mu.Lock()
	delete(r.adopted, child)
	r.mu.Unlock()
	return nil
}

func (r *Runtime) DetachRealm(_ context.Context, id realm.RealmID) (configops.RotationOutcome, error) {
	r.record("detach")
	record, err := r.Node.Store.Detach(id, realmstate.View{Tree: r.snapshot()})
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	return configops.RotationOutcome{FromEpoch: record.Header.FromEpoch, ToEpoch: record.Header.ToEpoch}, nil
}

func (r *Runtime) SetLastLayer(_ context.Context, _ realm.RealmID, children []realm.RealmID, lastLayer bool) error {
	r.record("last-layer")
	for _, child := range children {
		r.mu.Lock()
		link, adopted := r.adopted[child]
		if adopted {
			link.lastLayer = lastLayer
			r.adopted[child] = link
		}
		r.mu.Unlock()
		if adopted {
			continue
		}
		for _, fixture := range r.Tree.Realms() {
			if fixture.ID != child {
				continue
			}
			if lastLayer {
				r.Tree.MarkLastLayer(fixture)
			} else {
				r.Tree.UnmarkLastLayer(fixture)
			}
		}
	}
	return nil
}

// RealmLinks is configops.RealmLinkObserver: the samples set in Links.
func (r *Runtime) RealmLinks() map[identity.NodeID]configops.LinkView {
	return r.Links
}

// RealmWays is configops.RealmWayObserver: the ways set in Ways.
func (r *Runtime) RealmWays() map[realm.TreeID]map[identity.NodeID]configops.LinkView {
	return r.Ways
}
