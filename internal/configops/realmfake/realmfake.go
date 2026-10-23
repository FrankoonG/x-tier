// Package realmfake is a configops.RealmRuntime over realmtest nodes, for
// tests of the control surface (controlserver, cli). Every operation goes to
// the node's real realm state machine; only the realm channel is missing: a
// join syncs with a sponsor node of another realmtest tree in-process, and a
// rotation is applied on this node alone.
//
// Tests only: production code never imports it, so release binaries never
// link it.
package realmfake

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/FrankoonG/x-tier/internal/configops"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmtest"
)

// Runtime is the realm service of one realmtest node.
type Runtime struct {
	T    testing.TB
	Tree *realmtest.Tree
	Node *realmtest.Node
	// Directory makes RealmDirectory answer with a view built from the
	// tree; Offline lists nodes it reports without presence.
	Directory bool
	Offline   map[identity.NodeID]bool
	// Addresses overrides the published inbound address of a node; the
	// default is a private 10.20.0.0/16 address (loopback is never
	// dialable, 12 §14.2).
	Addresses map[identity.NodeID]string
	Accounts  []configops.NodeAccount
	// Links are the direct samples RealmLinks reports, and Ways the
	// decided ways RealmWays reports per tree.
	Links map[identity.NodeID]configops.LinkView
	Ways  map[realm.TreeID]map[identity.NodeID]configops.LinkView
	// Unreachable makes every network step fail as the realm channel
	// would without a reachable peer.
	Unreachable bool
	// SyncLimit, when positive, is how many seed syncs (a join preview or
	// a join each take one) the sponsors serve before refusing like a seed
	// whose summary rate this node has used up (12 §6.2).
	SyncLimit int

	mu       sync.Mutex
	sponsors map[realm.RealmID]sponsor
	// adopted are the realms this node adopted through the runtime, with
	// their parent and last-layer mark; the fixture tree does not hold
	// them, so the directory view adds them.
	adopted map[realm.RealmID]adoptedLink
	calls   []string
	tokens  [][]byte
	syncs   int
}

type sponsor struct {
	tree *realmtest.Tree
	node *realmtest.Node
}

var _ configops.RealmRuntime = (*Runtime)(nil)

// New returns the runtime of node name in tree, with a directory view.
func New(t testing.TB, tree *realmtest.Tree, name string) *Runtime {
	return &Runtime{T: t, Tree: tree, Node: tree.Node(name), Directory: true, Offline: map[identity.NodeID]bool{},
		Addresses: map[identity.NodeID]string{}, sponsors: map[realm.RealmID]sponsor{},
		adopted: map[realm.RealmID]adoptedLink{}}
}

// Sponsor lets a token of the node's realm be joined through it.
func (r *Runtime) Sponsor(tree *realmtest.Tree, name string) {
	node := tree.Node(name)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sponsors[node.Realm().ID] = sponsor{tree: tree, node: node}
}

// Syncs counts the seed syncs the joins and previews took.
func (r *Runtime) Syncs() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.syncs
}

// Calls lists the state-changing runtime methods called, in order.
func (r *Runtime) Calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.calls)
}

func (r *Runtime) record(call string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, call)
}

func (r *Runtime) RealmState() configops.RealmState { return r.Node.Store }

func (r *Runtime) RealmDirectory(tree realm.TreeID) (realmdir.View, bool) {
	home := r.Node.Realm()
	if !r.Directory || home == nil || realm.TreeOf(home.ID) != tree {
		return realmdir.View{}, false
	}
	if info, ok := r.Node.Store.Realm(home.ID); !ok || info.Status != realmstate.StatusCurrent {
		return realmdir.View{}, false
	}
	snapshot := r.snapshot()
	view := realmdir.View{Self: home.ID, Tree: snapshot}
	for _, listed := range snapshot.Realms {
		// A real node holds the key of its realm and of every descendant
		// its realm recognises; the fixture's stores do not, so the view
		// says so from the tree.
		decision := realm.Evaluate(home.ID, listed.ID, snapshot)
		entry := realmdir.RealmView{ID: listed.ID, Parent: listed.Parent, LastLayer: listed.LastLayer, Epoch: listed.Epoch,
			Held: decision.Tier == realm.TierFullControl}
		for _, fixture := range r.Tree.Realms() {
			if fixture.ID == listed.ID {
				entry.DisplayName = fixture.Name
			}
		}
		if info, ok := r.Node.Store.Realm(listed.ID); ok && info.Role == realmstate.RoleAncestor {
			entry.DisplayName, entry.Held = info.Name, true
		}
		for _, node := range listed.Members {
			member := realmdir.Member{Node: node, Realm: listed.ID, ProfileEpoch: listed.Epoch,
				Profile: &realmdir.MemberProfile{NodeID: node, DisplayName: r.nameOf(node), Transit: realmdir.TransitOffer{Serve: true}}}
			if !r.Offline[node] {
				member.Presence = &realmdir.MemberPresence{NodeID: node}
				member.Inbounds = []realmdir.InboundLocator{{NodeID: node, InboundID: realmtest.DefaultInboundID, Purpose: "node", Protocol: "vless",
					Network: realmdir.LocatorNetwork{Stream: true}, Transport: realmdir.LocatorTransport{Type: "tcp"},
					Locators: []realmdir.Locator{{Address: r.addressOf(node)}}}}
			}
			entry.Members = append(entry.Members, member)
		}
		view.Realms = append(view.Realms, entry)
	}
	return view, true
}

func (r *Runtime) nameOf(id identity.NodeID) string {
	for _, node := range r.Tree.Nodes() {
		if node.ID == id {
			return node.Name
		}
	}
	return ""
}

func (r *Runtime) addressOf(id identity.NodeID) string {
	if address, ok := r.Addresses[id]; ok {
		return address
	}
	for index, node := range r.Tree.Nodes() {
		if node.ID == id {
			return fmt.Sprintf("10.20.%d.%d:443", index/250, index%250+1)
		}
	}
	return ""
}

func (r *Runtime) NodeAccounts() []configops.NodeAccount { return slices.Clone(r.Accounts) }

func (r *Runtime) CreateRealm(_ context.Context, name string) (realmstate.RealmInfo, error) {
	r.record("create")
	return r.Node.Store.Create(name)
}

func (r *Runtime) RenameRealm(_ context.Context, id realm.RealmID, name string) error {
	r.record("rename")
	return r.Node.Store.SetName(id, name)
}

func (r *Runtime) ExportToken(_ context.Context, id realm.RealmID) (realmkey.TokenText, error) {
	r.record("token")
	seed := realmkey.TokenSeed{NodeID: r.Node.ID, Inbound: realmkey.SeedInbound{InboundID: realmtest.DefaultInboundID, Protocol: realmkey.ProtocolVLESS,
		Locators: []string{r.Node.Listen()}, TLSCertSHA256: "0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"}}
	text, err := r.Node.Store.Token(id, []realmkey.TokenSeed{seed})
	if err == nil {
		r.mu.Lock()
		r.tokens = append(r.tokens, slices.Clone(text.Bytes()))
		r.mu.Unlock()
	}
	return text, err
}

func (r *Runtime) joinView(token realmkey.JoinToken) (realmstate.JoinView, error) {
	r.mu.Lock()
	found, ok := r.sponsors[token.RealmID]
	busy := ok && !r.Unreachable && r.SyncLimit > 0 && r.syncs >= r.SyncLimit
	if ok && !r.Unreachable && !busy {
		r.syncs++
	}
	r.mu.Unlock()
	if !ok || r.Unreachable {
		return realmstate.JoinView{}, configops.ErrSeedUnreachable
	}
	if busy {
		return realmstate.JoinView{}, fmt.Errorf("%w; retry in 10s", configops.ErrSyncBusy)
	}
	members, err := found.node.Store.Members(token.RealmID)
	if err != nil {
		return realmstate.JoinView{}, err
	}
	recipients := map[identity.NodeID]realmkey.RecipientPublicKey{}
	for _, member := range members {
		if key, ok := found.node.Store.RecipientKey(token.RealmID, member.Node); ok {
			recipients[member.Node] = key
		}
	}
	return realmstate.JoinView{Tree: found.tree.Snapshot(found.node.Name), Recipients: recipients}, nil
}

func (r *Runtime) PreviewJoin(_ context.Context, token realmkey.JoinToken) (realmstate.JoinPreview, error) {
	view, err := r.joinView(token)
	if err != nil {
		return realmstate.JoinPreview{}, err
	}
	return r.Node.Store.PrepareJoin(token, view)
}

func (r *Runtime) JoinRealm(_ context.Context, token realmkey.JoinToken) (realmstate.RealmInfo, error) {
	r.record("join")
	view, err := r.joinView(token)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	return r.Node.Store.Join(token, view)
}

func (r *Runtime) LeaveRealm(_ context.Context, id realm.RealmID, force bool) (configops.LeaveOutcome, error) {
	r.record("leave")
	if info, ok := r.Node.Store.Realm(id); ok && r.Unreachable && !force && info.Members > 1 && info.Status == realmstate.StatusCurrent {
		return configops.LeaveOutcome{}, configops.ErrNoMemberReachable
	}
	result, err := r.Node.Store.Leave(id, force)
	if err != nil {
		return configops.LeaveOutcome{}, err
	}
	return configops.LeaveOutcome{Removed: result.Removed, RequestDelivered: result.Request != nil}, nil
}

func (r *Runtime) KickMembers(_ context.Context, id realm.RealmID, nodes []identity.NodeID) (configops.RotationOutcome, error) {
	r.record("kick")
	record, err := r.Node.Store.Kick(id, nodes, realmstate.View{})
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	return configops.RotationOutcome{FromEpoch: record.Header.FromEpoch, ToEpoch: record.Header.ToEpoch}, nil
}

func (r *Runtime) RotateRealm(_ context.Context, id realm.RealmID) (configops.RotationOutcome, error) {
	r.record("rotate")
	record, err := r.Node.Store.Rotate(id, realmstate.View{})
	if err != nil {
		return configops.RotationOutcome{}, err
	}
	return configops.RotationOutcome{FromEpoch: record.Header.FromEpoch, ToEpoch: record.Header.ToEpoch}, nil
}

// Secrets lists every encoding of every realm key the node holds (all epochs
// in its keyring) and every token text this runtime exported: what the "keys
// never leave" scan (15 §4.2) looks for in API output.
func (r *Runtime) Secrets() [][]byte {
	var out [][]byte
	ring := r.Node.Store.KeyRing()
	for _, id := range ring.Realms() {
		for _, held := range ring.Epochs(id) {
			raw := held.Key.Bytes()
			out = append(out, Encodings(raw)...)
		}
	}
	r.mu.Lock()
	for _, token := range r.tokens {
		out = append(out, slices.Clone(token))
	}
	r.mu.Unlock()
	return out
}

// Encodings returns raw in every text encoding an API might use.
func Encodings(raw []byte) [][]byte {
	return [][]byte{
		[]byte(hex.EncodeToString(raw)),
		[]byte(base64.StdEncoding.EncodeToString(raw)),
		[]byte(base64.RawStdEncoding.EncodeToString(raw)),
		[]byte(base64.URLEncoding.EncodeToString(raw)),
		[]byte(base64.RawURLEncoding.EncodeToString(raw)),
		[]byte(base32.StdEncoding.EncodeToString(raw)),
		[]byte(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw)),
	}
}
