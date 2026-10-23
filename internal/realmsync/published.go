package realmsync

import (
	"cmp"
	"encoding/json"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// PublishedInbound is one inbound locator a node published, as the
// directories of some node's state hold it.
type PublishedInbound struct {
	Tree realm.TreeID
	// Realm is the realm whose directory stream holds the record: the realm
	// the publisher belonged to when it signed it.
	Realm   realm.RealmID
	Locator realmdir.InboundLocator
}

// PublishedInbounds lists the live inbound locators node signed in the
// directories of a realm state (realmstate.Store.Directory()), whatever
// epoch they were written under, as rotation pushes and catch-up see them
// (rawPeers): a view would hide the inbounds of a member that is behind.
// It only reads. xtierprobe uses it on a copy of a node's state to find
// every inbound that state could dial.
func PublishedInbounds(directories json.RawMessage, node identity.NodeID, now time.Time) ([]PublishedInbound, error) {
	dirs, err := decodeDirectories(directories)
	if err != nil {
		return nil, err
	}
	var out []PublishedInbound
	for _, dir := range dirs {
		for _, id := range dir.Realms() {
			state, ok := dir.State(id)
			if !ok {
				continue
			}
			for _, record := range state.Records(now) {
				h := record.Header
				if h.Kind != addressbook.InboundLocator || record.Tombstone || record.Stale || identity.NodeID(h.SignerNodeID) != node {
					continue
				}
				var locator realmdir.InboundLocator
				if json.Unmarshal(record.Payload, &locator) != nil || locator.NodeID != node {
					continue
				}
				out = append(out, PublishedInbound{Tree: dir.Tree(), Realm: id, Locator: locator})
			}
		}
	}
	slices.SortFunc(out, func(a, b PublishedInbound) int {
		if c := cmp.Compare(a.Tree, b.Tree); c != 0 {
			return c
		}
		if c := cmp.Compare(a.Realm, b.Realm); c != 0 {
			return c
		}
		return cmp.Compare(a.Locator.InboundID, b.Locator.InboundID)
	})
	return out, nil
}
