package realmtest

import (
	"path/filepath"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

// DefaultInboundID is the ID of the node inbound every fixture node has.
const DefaultInboundID = "node-in"

// maxSeedObjectBytes bounds the identity seed object ExportState copies.
const maxSeedObjectBytes = 64 << 10

// NodeConfig is everything a package test needs to stand in for one node:
// its schema v3 configuration (saved in its state store), its realm state,
// its keyring and the tree it sits in.
type NodeConfig struct {
	Name   string
	NodeID identity.NodeID
	// Realm is the node's realm in the tree.
	Realm realm.RealmID
	// Config has the node identity and one enabled VLESS node inbound,
	// DefaultInboundID, on an isolated loopback address. Tests change it
	// freely; it is saved to the state store as returned.
	Config     configstore.Config
	ConfigPath string
	State      *statestore.Store
	Store      *realmstate.Store
	// KeyRing is Tree.KeyRing for the node.
	KeyRing *realmkey.KeyRing
	// Tree is Tree.Snapshot for the node.
	Tree realm.TreeSnapshot
}

// NodeConfig builds, validates and saves the named node's configuration and
// returns it with the node's realm state.
func (tr *Tree) NodeConfig(name string) NodeConfig {
	tr.t.Helper()
	node := tr.Node(name)
	config := tr.config(node)
	if err := configstore.SaveStore(node.State, config); err != nil {
		tr.t.Fatalf("realmtest: save the config of %s: %v", name, err)
	}
	return NodeConfig{
		Name: name, NodeID: node.ID, Realm: node.realm.ID,
		Config: config, ConfigPath: node.ConfigPath, State: node.State, Store: node.Store,
		KeyRing: tr.KeyRing(name), Tree: tr.Snapshot(name),
	}
}

func (tr *Tree) config(node *Node) configstore.Config {
	tr.t.Helper()
	config := configstore.DefaultConfig()
	public := node.Identity.Public()
	config.Node = configstore.NodeConfig{NodeID: string(public.NodeID), PublicKey: public.PublicKey, DisplayName: node.Name}
	config.Inbounds = []configstore.InboundConfig{{
		ID: DefaultInboundID, Name: DefaultInboundID, Purpose: "node", Protocol: "vless",
		Listen: node.listen, Enabled: true,
	}}
	if err := configstore.Validate(config); err != nil {
		tr.t.Fatalf("realmtest: the config of %s is invalid: %v", node.Name, err)
	}
	return config
}

// ExportState writes the named node's state into a new state directory dir,
// the way the harness copies a node's state for the probe (15 §4.4): the
// saved configuration, the identity seed object, the realm ledger and the
// keyring of KeyRing (so it includes the tree material of the package
// comment). It returns the config path of the copy. The copy is for readers
// such as xtierprobe; a realm store opened on it drops the tree material its
// single-layer ledger does not list.
func (tr *Tree) ExportState(name, dir string) string {
	tr.t.Helper()
	node := tr.Node(name)
	dir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		tr.t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.json")
	state, err := statestore.Open(configPath)
	if err != nil {
		tr.t.Fatalf("realmtest: open the exported state of %s: %v", name, err)
	}
	defer state.Close()
	if err := configstore.SaveStore(state, tr.config(node)); err != nil {
		tr.t.Fatalf("realmtest: export the config of %s: %v", name, err)
	}
	seed, err := node.State.Read(statestore.IdentitySeed, maxSeedObjectBytes)
	if err != nil {
		tr.t.Fatalf("realmtest: read the seed object of %s: %v", name, err)
	}
	err = state.CreateExclusive(statestore.IdentitySeed, seed)
	clear(seed)
	if err != nil {
		tr.t.Fatalf("realmtest: export the seed object of %s: %v", name, err)
	}
	ledger, err := node.State.ReadRealmObject(statestore.RealmDirectory)
	if err != nil {
		tr.t.Fatalf("realmtest: read the realm ledger of %s: %v", name, err)
	}
	if ledger.Data != nil {
		if _, err := state.CommitRealmObject(statestore.RealmDirectory, 0, ledger.Data); err != nil {
			tr.t.Fatalf("realmtest: export the realm ledger of %s: %v", name, err)
		}
	}
	keys, err := tr.KeyRing(name).ExportSecret()
	if err != nil {
		tr.t.Fatalf("realmtest: export the keyring of %s: %v", name, err)
	}
	_, err = state.CommitRealmObject(statestore.RealmKeyring, 0, keys)
	clear(keys)
	if err != nil {
		tr.t.Fatalf("realmtest: write the keyring of %s: %v", name, err)
	}
	return configPath
}
