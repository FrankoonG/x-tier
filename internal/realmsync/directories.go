package realmsync

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// The RealmDirectory statestore object holds the realm ledger and, beside
// it, one opaque document (realmstate.Store.Directory). realmsync keeps one
// realmdir.Directory per tree in that document (12 §6.3): trees never share
// records.

const directoriesFormat = "realmsync-directories-v1"

var errDirectories = errors.New("realmsync: stored directories are invalid")

type directoriesDocument struct {
	Format string            `json:"format"`
	Trees  []json.RawMessage `json:"trees"`
}

// decodeDirectories parses the stored document; an empty one is no trees.
func decodeDirectories(data []byte) (map[realm.TreeID]realmdir.Directory, error) {
	out := map[realm.TreeID]realmdir.Directory{}
	if len(data) == 0 {
		return out, nil
	}
	var doc directoriesDocument
	if decodeStrict(data, &doc) != nil || doc.Format != directoriesFormat || len(doc.Trees) > realm.MaxTreeRealms {
		return nil, errDirectories
	}
	for _, raw := range doc.Trees {
		directory, err := realmdir.Decode(raw)
		if err != nil {
			return nil, errors.Join(errDirectories, err)
		}
		if _, duplicate := out[directory.Tree()]; duplicate {
			return nil, errDirectories
		}
		out[directory.Tree()] = directory
	}
	return out, nil
}

// encodeDirectories writes the trees in a stable order.
func encodeDirectories(trees map[realm.TreeID]realmdir.Directory) ([]byte, error) {
	ids := make([]realm.TreeID, 0, len(trees))
	for id := range trees {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	doc := directoriesDocument{Format: directoriesFormat, Trees: []json.RawMessage{}}
	for _, id := range ids {
		raw, err := trees[id].Encode()
		if err != nil {
			return nil, err
		}
		doc.Trees = append(doc.Trees, raw)
	}
	return json.Marshal(doc)
}
