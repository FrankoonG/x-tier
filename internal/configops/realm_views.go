package configops

import (
	"cmp"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/route"
)

// The views below are the API form of /v1/domain/realms* (14 §11.1) and the
// output of `xtierctl realm`. They carry realm IDs, names, epochs, key
// fingerprints, rosters, tiers and public inbound addresses, and nothing
// derived from a key (11 §13.2). A value this node has not observed is
// absent or null, never zero (16 A-004).

// TierView is this node's tier over a realm or node: member, full_control,
// direct_forward, via_forward (with first_hop_realm) or visible. It comes
// from realm.Evaluate and nothing else (10 §4.2).
type TierView struct {
	Tier          string         `json:"tier"`
	FirstHopRealm realm.RealmID  `json:"first_hop_realm,omitempty"`
	Reasons       []realm.Reason `json:"tier_reasons,omitempty"`
}

// tierOf converts a decision; ok is false for one that must not be listed
// (invisible or invalid, realm.ErrUnlistedDecision).
func tierOf(d realm.Decision) (*TierView, bool) {
	if _, err := d.MarshalJSON(); err != nil {
		return nil, false
	}
	return &TierView{Tier: d.DisplayTier(), FirstHopRealm: d.FirstHopRealm, Reasons: slices.Clone(d.Reasons)}, true
}

func memberTier() *TierView {
	tier, _ := tierOf(realm.Decision{Tier: realm.TierFullControl, SameRealm: true, Reasons: []realm.Reason{{Code: realm.ReasonSameRealm}}})
	return tier
}

// RealmSummary is one realm as the overview lists it (16 §3.1).
type RealmSummary struct {
	RealmID   realm.RealmID `json:"realm_id"`
	Tree      realm.TreeID  `json:"tree"`
	Name      string        `json:"name"`
	Parent    realm.RealmID `json:"parent,omitempty"`
	LastLayer bool          `json:"last_layer"`
	// Held: this node holds the realm key. Role and Status are then the
	// realm store's; a realm only seen in the directory has neither.
	Held   bool              `json:"held"`
	Role   realmstate.Role   `json:"role,omitempty"`
	Status realmstate.Status `json:"status,omitempty"`
	// Tier is absent for a realm this node was removed from or left.
	*TierView
	Epoch       realm.Epoch `json:"epoch,omitempty"`
	Fingerprint string      `json:"fingerprint,omitempty"`
	Members     int         `json:"members"`
	// MembersOnline is null without a directory view.
	MembersOnline *int                        `json:"members_online"`
	MembersBehind int                         `json:"members_behind"`
	Leaving       bool                        `json:"leaving,omitempty"`
	RemovedBy     []identity.NodeID           `json:"removed_by,omitempty"`
	LastRotation  *realmstate.RotationSummary `json:"last_rotation,omitempty"`
	LatestEvent   *realmstate.Event           `json:"latest_event,omitempty"`
	// Split is set when the realm split (11 §10.5): the panel shows
	// "realm split" with both chains; nothing merges automatically.
	Split *realmstate.SplitInfo `json:"split,omitempty"`
}

// RealmList is GET /v1/domain/realms: every realm this node holds or was
// removed from, and every realm its directories show it (16 §9).
type RealmList struct {
	Realms []RealmSummary `json:"realms"`
	Trees  int            `json:"trees"`
}

// RealmDetail is /v1/domain/realms/show (16 §3.2).
type RealmDetail struct {
	RealmSummary
	Children  []RealmSummary  `json:"children"`
	Directory DirectoryStatus `json:"directory"`
}

// DirectoryStatus says whether this node has a directory view of the realm's
// tree and how complete it is (12 §6.2, §13.3).
type DirectoryStatus struct {
	Available    bool            `json:"available"`
	RealmsInView int             `json:"realms_in_view"`
	Dropped      []realm.RealmID `json:"dropped,omitempty"`
}

// MemberList is /v1/domain/realms/members (16 §3.3).
type MemberList struct {
	RealmID realm.RealmID `json:"realm_id"`
	Members []MemberView  `json:"members"`
}

// MemberView is one member of a realm.
type MemberView struct {
	NodeID      identity.NodeID `json:"node_id"`
	DisplayName string          `json:"display_name,omitempty"`
	Self        bool            `json:"self,omitempty"`
	Epoch       realm.Epoch     `json:"epoch,omitempty"`
	Behind      bool            `json:"behind"`
	// Online is null when this node has no directory view of the realm.
	Online *bool `json:"online"`
	// PublicAddress is null without a directory view; addresses are the
	// member's published inbound addresses (13 §3).
	PublicAddress *bool                  `json:"public_address"`
	Addresses     []AddressView          `json:"addresses,omitempty"`
	Transit       *realmdir.TransitOffer `json:"transit,omitempty"`
	// RoutesUsing counts this node's routes that pass through or end at it.
	RoutesUsing int      `json:"routes_using"`
	Link        LinkView `json:"link"`
}

// AddressView is one published inbound address.
type AddressView struct {
	InboundID string `json:"inbound_id"`
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Public    bool   `json:"public"`
}

// LinkView is how this node currently reaches another (16 §3.3, §4.7):
// direct, mapped, nested, handoff, none or unobserved. Via is the transit
// node of a mapped or nested way and Port the port it maps. Healthy,
// LatencyMS and SampledAt are absent when the observer has not measured
// them; they are never zero for "unknown" (16 A-004).
type LinkView struct {
	Shape     string          `json:"shape"`
	Via       identity.NodeID `json:"via,omitempty"`
	Port      uint16          `json:"port,omitempty"`
	Healthy   *bool           `json:"healthy,omitempty"`
	LatencyMS *float64        `json:"latency_ms,omitempty"`
	SampledAt *time.Time      `json:"sampled_at,omitempty"`
}

// Link shapes that are not a way of reaching the node. LinkNone is an
// observer's word that there is no current link; LinkUnobserved is the
// shape of a node no observer has measured yet (none, or not yet sampled),
// which says nothing about whether it can be reached (16 §4.4: unobserved
// is never shown as idle).
const (
	LinkNone       = "none"
	LinkUnobserved = "unobserved"
)

// Ways of reaching a node (13 §4: the planner's realisations). LinkHandoff
// is the way to a node this node's tier reaches only by forwarding
// (via_forward, 13 §8): a session ends at a member of the first-hop realm,
// which starts its own. Which member is chosen per session, so Via is
// empty, and what comes after the hand-off is not observed here.
const (
	LinkDirect  = "direct"
	LinkMapped  = "mapped"
	LinkNested  = "nested"
	LinkHandoff = "handoff"
)

// PlannedLink is the way the transit planner decided for a target (13
// §4.2) as the map shows it: shape is the realisation's (direct, mapped,
// nested or none), via its transit node, listen the host:port the relay
// maps for this node, and decided when it was chosen. ok is false for a
// shape the map does not know, or a relayed shape without its relay. The
// planner reports no health or latency of its own, so neither is set: they
// stay unobserved rather than guessed.
func PlannedLink(shape string, via identity.NodeID, listen string, decided time.Time) (LinkView, bool) {
	link := LinkView{Shape: shape}
	switch shape {
	case LinkDirect, LinkNone:
	case LinkNested, LinkMapped:
		if via == "" {
			return LinkView{}, false
		}
		link.Via = via
		if _, port, err := net.SplitHostPort(listen); err == nil && shape == LinkMapped {
			if value, err := strconv.ParseUint(port, 10, 16); err == nil {
				link.Port = uint16(value)
			}
		}
	default:
		return LinkView{}, false
	}
	if !decided.IsZero() {
		at := decided.UTC()
		link.SampledAt = &at
	}
	return link, true
}

// EventList is /v1/domain/realms/events, newest first (16 §3.5).
type EventList struct {
	RealmID realm.RealmID      `json:"realm_id"`
	Events  []realmstate.Event `json:"events"`
	Limit   int                `json:"limit"`
}

// CredentialList is /v1/domain/realms/credentials (16 §3.6): which accounts
// of this realm the node's inbounds carry, and the forward grants it holds.
// It names classes, epochs and states, never a credential.
type CredentialList struct {
	RealmID       realm.RealmID `json:"realm_id"`
	Accounts      []AccountView `json:"accounts"`
	ForwardGrants []GrantView   `json:"forward_grants"`
}

// AccountView is one node account on one inbound.
type AccountView struct {
	InboundID          string               `json:"inbound_id"`
	Protocol           string               `json:"protocol"`
	Class              realm.PrincipalClass `json:"class"`
	RealmID            realm.RealmID        `json:"realm_id"`
	Epoch              realm.Epoch          `json:"epoch"`
	Grantee            realm.RealmID        `json:"grantee,omitempty"`
	State              string               `json:"state"`
	RestartsOnRotation bool                 `json:"restarts_on_rotation"`
}

// GrantView is one forward grant this node holds (11 §7; M3): the ancestor
// it forwards to, the epochs it was issued for and whether those are the
// epochs the directory names now (active) or older ones (stale: it awaits a
// renewed grant, 11 §10.4).
type GrantView struct {
	Ancestor      realm.RealmID `json:"ancestor"`
	AncestorEpoch realm.Epoch   `json:"ancestor_epoch"`
	GranteeEpoch  realm.Epoch   `json:"grantee_epoch"`
	State         string        `json:"state"`
	*TierView
}

// Grant states.
const (
	GrantActive = "active"
	GrantStale  = "stale"
)

// RealmGrantReader is a realm state that holds forward grants: the keyring
// only lists them here, by realm and epoch, never their secret.
type RealmGrantReader interface {
	KeyRing() *realmkey.KeyRing
}

// TreeList is /v1/domain/realms/tree: the map's only data source (16 §4.7).
type TreeList struct {
	Trees []TreeView `json:"trees"`
}

// TreeView is one tree as this node sees it: the realms of its directory
// view (the tree it recognises, 12 §4.1), each with this node's tier and
// the reason chain from realm.Evaluate, and every member of them with how
// this node reaches it. Top is the top-level realm of the view, the one the
// panel names the tree after; Tree is this node's local key for it.
type TreeView struct {
	Tree      realm.TreeID    `json:"tree"`
	Top       realm.RealmID   `json:"top"`
	SelfRealm realm.RealmID   `json:"self_realm"`
	Realms    []RealmSummary  `json:"realms"`
	Nodes     []TreeNodeView  `json:"nodes"`
	Dropped   []realm.RealmID `json:"dropped,omitempty"`
}

// TreeNodeView is one node of the map.
type TreeNodeView struct {
	NodeID      identity.NodeID `json:"node_id"`
	DisplayName string          `json:"display_name,omitempty"`
	RealmID     realm.RealmID   `json:"realm_id"`
	Self        bool            `json:"self,omitempty"`
	*TierView
	Online        bool                  `json:"online"`
	Behind        bool                  `json:"behind"`
	PublicAddress bool                  `json:"public_address"`
	Transit       realmdir.TransitOffer `json:"transit"`
	Addresses     []AddressView         `json:"addresses,omitempty"`
	Link          LinkView              `json:"link"`
}

// LocalRealmSummary is the realm part of /v1/domain/local, replacing the
// old peer counts (16 §6.1).
type LocalRealmSummary struct {
	Available     bool           `json:"available"`
	Trees         int            `json:"trees"`
	Realms        int            `json:"realms"`
	Members       int            `json:"members"`
	MembersOnline *int           `json:"members_online"`
	MembersBehind int            `json:"members_behind"`
	Items         []RealmSummary `json:"items"`
}

// realmReader gathers the state, directories and links once per request.
type realmReader struct {
	runtime RealmRuntime
	state   RealmState
	infos   []realmstate.RealmInfo
	held    map[realm.RealmID]realmstate.RealmInfo
	self    map[realm.TreeID]realm.RealmID
	views   map[realm.TreeID]realmdir.View
	links   map[identity.NodeID]LinkView
	ways    map[realm.TreeID]map[identity.NodeID]LinkView
}

func newRealmReader(runtime RealmRuntime) (*realmReader, error) {
	if err := requireRuntime(runtime); err != nil {
		return nil, err
	}
	r := &realmReader{runtime: runtime, state: runtime.RealmState(), held: map[realm.RealmID]realmstate.RealmInfo{},
		self: map[realm.TreeID]realm.RealmID{}, views: map[realm.TreeID]realmdir.View{}}
	r.infos = r.state.Realms()
	for _, info := range r.infos {
		r.held[info.ID] = info
		if info.Role == realmstate.RoleMember && (info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind) {
			r.self[info.Tree] = info.ID
		}
	}
	for tree, self := range r.self {
		if view, ok := runtime.RealmDirectory(tree); ok && view.Self == self {
			r.views[tree] = view
		}
	}
	if observer, ok := runtime.(RealmLinkObserver); ok {
		r.links = observer.RealmLinks()
	}
	if observer, ok := runtime.(RealmWayObserver); ok {
		r.ways = observer.RealmWays()
	}
	return r, nil
}

// tier is this node's tier over id in tree, from the tree's directory when
// there is one and from membership otherwise.
func (r *realmReader) tier(tree realm.TreeID, id realm.RealmID) *TierView {
	self, member := r.self[tree]
	if !member {
		return nil
	}
	if view, ok := r.views[tree]; ok {
		tier, _ := tierOf(realm.Evaluate(self, id, view.Tree))
		return tier
	}
	if id == self {
		return memberTier()
	}
	return nil
}

// link is how this node reaches node in tree: the way the planner decided
// there, with the direct sample's health and latency when the way is
// direct; the direct sample alone without a decided way; unobserved
// without either. A node of a realm this node reaches only by forwarding
// (tier via_forward) is always handed off: its realm holds no account of
// this node's, so a direct sample says only that its port answers, and
// showing it as a direct way would be wrong (13 §8, 16 §4.7).
func (r *realmReader) link(tree realm.TreeID, node identity.NodeID, tier *TierView) LinkView {
	if tier != nil && tier.Tier == string(realm.TierViaForward) {
		return LinkView{Shape: LinkHandoff}
	}
	sample, sampled := r.links[node]
	sampled = sampled && sample.Shape != ""
	way, decided := r.ways[tree][node]
	switch {
	case decided && way.Shape == LinkDirect && sampled && sample.Shape == LinkDirect:
		way.Healthy, way.LatencyMS, way.SampledAt = sample.Healthy, sample.LatencyMS, sample.SampledAt
		return way
	case decided && way.Shape != "":
		return way
	case sampled:
		return sample
	}
	return LinkView{Shape: LinkUnobserved}
}

// summary combines what the store holds and the directory shows of id.
func (r *realmReader) summary(tree realm.TreeID, id realm.RealmID) (RealmSummary, bool) {
	info, held := r.held[id]
	if held {
		tree = info.Tree
	}
	view, hasView := r.views[tree]
	listed, inView := realmdir.RealmView{}, false
	if hasView {
		listed, inView = view.Realm(id)
	}
	if !held && !inView {
		return RealmSummary{}, false
	}
	out := RealmSummary{RealmID: id, Tree: tree}
	if inView {
		out.Name, out.Parent, out.LastLayer, out.Epoch = listed.DisplayName, listed.Parent, listed.LastLayer, listed.Epoch
		out.Members = len(listed.Members)
		online, behind := 0, 0
		for _, m := range listed.Members {
			if m.Presence != nil {
				online++
			}
			if m.Behind {
				behind++
			}
		}
		out.MembersOnline, out.MembersBehind = &online, behind
	}
	if held {
		out.Held, out.Role, out.Status = true, info.Role, info.Status
		out.Name, out.Parent, out.LastLayer, out.Epoch = cmp.Or(info.Name, out.Name), cmp.Or(info.Parent, out.Parent), info.LastLayer || out.LastLayer, info.Epoch
		out.Fingerprint, out.Members, out.MembersBehind = info.Fingerprint, info.Members, info.MembersBehind
		out.Leaving, out.RemovedBy, out.LastRotation, out.Split = info.Leaving, slices.Clone(info.RemovedBy), info.LastRotation, info.Split
		if events, err := r.state.Events(id); err == nil && len(events) > 0 {
			latest := events[len(events)-1]
			out.LatestEvent = &latest
		}
	}
	if !held || info.Status == realmstate.StatusCurrent || info.Status == realmstate.StatusBehind {
		out.TierView = r.tier(tree, id)
		if !held && out.TierView == nil {
			return RealmSummary{}, false
		}
	}
	return out, true
}

// list is every listable realm: held ones and the ones in view, by tree
// then ID.
func (r *realmReader) list() []RealmSummary {
	seen := map[realm.RealmID]bool{}
	out := []RealmSummary{}
	for _, info := range r.infos {
		if summary, ok := r.summary(info.Tree, info.ID); ok {
			out = append(out, summary)
			seen[info.ID] = true
		}
	}
	for tree, view := range r.views {
		for _, listed := range view.Realms {
			if seen[listed.ID] {
				continue
			}
			if summary, ok := r.summary(tree, listed.ID); ok {
				out = append(out, summary)
				seen[listed.ID] = true
			}
		}
	}
	slices.SortFunc(out, func(a, b RealmSummary) int {
		return cmp.Or(cmp.Compare(a.Tree, b.Tree), cmp.Compare(a.RealmID, b.RealmID))
	})
	return out
}

// find locates a listable realm by ID.
func (r *realmReader) find(id realm.RealmID) (RealmSummary, error) {
	if info, ok := r.held[id]; ok {
		summary, _ := r.summary(info.Tree, id)
		return summary, nil
	}
	for tree, view := range r.views {
		if _, ok := view.Realm(id); ok {
			if summary, ok := r.summary(tree, id); ok {
				return summary, nil
			}
		}
	}
	return RealmSummary{}, realmError(CodeRealmUnknown, realmstate.ErrUnknownRealm)
}

// ListRealms answers GET /v1/domain/realms.
func ListRealms(runtime RealmRuntime) (RealmList, error) {
	r, err := newRealmReader(runtime)
	if err != nil {
		return RealmList{}, err
	}
	realms := r.list()
	trees := map[realm.TreeID]bool{}
	for _, summary := range realms {
		trees[summary.Tree] = true
	}
	return RealmList{Realms: realms, Trees: len(trees)}, nil
}

// ShowRealm answers /v1/domain/realms/show.
func ShowRealm(runtime RealmRuntime, id realm.RealmID) (RealmDetail, error) {
	r, err := newRealmReader(runtime)
	if err != nil {
		return RealmDetail{}, err
	}
	summary, err := r.find(id)
	if err != nil {
		return RealmDetail{}, err
	}
	detail := RealmDetail{RealmSummary: summary, Children: []RealmSummary{}}
	if view, ok := r.views[summary.Tree]; ok {
		detail.Directory = DirectoryStatus{Available: true, RealmsInView: len(view.Realms), Dropped: slices.Clone(view.Dropped)}
		for _, listed := range view.Realms {
			if listed.Parent != id {
				continue
			}
			if child, ok := r.summary(summary.Tree, listed.ID); ok {
				detail.Children = append(detail.Children, child)
			}
		}
	}
	return detail, nil
}

// RealmMembers answers /v1/domain/realms/members. cfg counts the routes that
// use each member.
func RealmMembers(runtime RealmRuntime, cfg configstore.Config, id realm.RealmID) (MemberList, error) {
	r, err := newRealmReader(runtime)
	if err != nil {
		return MemberList{}, err
	}
	summary, err := r.find(id)
	if err != nil {
		return MemberList{}, err
	}
	directory := map[identity.NodeID]realmdir.Member{}
	view, hasView := r.views[summary.Tree]
	listed, inView := realmdir.RealmView{}, false
	if hasView {
		listed, inView = view.Realm(id)
	}
	for _, m := range listed.Members {
		directory[m.Node] = m
	}
	uses := routeUses(cfg)
	out := MemberList{RealmID: id, Members: []MemberView{}}
	add := func(node identity.NodeID, epoch realm.Epoch, behind, self bool) {
		member := MemberView{NodeID: node, Epoch: epoch, Behind: behind, Self: self, RoutesUsing: uses[node], Link: r.link(summary.Tree, node, summary.TierView)}
		if entry, ok := directory[node]; ok {
			online := entry.Presence != nil
			member.Online = &online
			if entry.Profile != nil {
				member.DisplayName = entry.Profile.DisplayName
				transit := entry.Profile.Transit
				member.Transit = &transit
			}
			member.Addresses = addressesOf(entry.Inbounds)
			public := slices.ContainsFunc(member.Addresses, func(a AddressView) bool { return a.Public })
			member.PublicAddress = &public
		} else if inView {
			offline, public := false, false
			member.Online, member.PublicAddress = &offline, &public
		}
		out.Members = append(out.Members, member)
	}
	if summary.Held {
		roster, err := r.state.Members(id)
		if err != nil {
			return MemberList{}, classify(err)
		}
		for _, m := range roster {
			add(m.Node, m.Epoch, m.Behind, m.Self)
		}
	} else {
		for _, m := range listed.Members {
			add(m.Node, m.ProfileEpoch, m.Behind, false)
		}
	}
	return out, nil
}

// RealmEvents answers /v1/domain/realms/events. Events exist only for realms
// whose key this node holds (12 §2.1).
func RealmEvents(runtime RealmRuntime, id realm.RealmID) (EventList, error) {
	if err := requireRuntime(runtime); err != nil {
		return EventList{}, err
	}
	events, err := runtime.RealmState().Events(id)
	if err != nil {
		return EventList{}, classify(err)
	}
	slices.Reverse(events)
	return EventList{RealmID: id, Events: events, Limit: realmstate.MaxEvents}, nil
}

// RealmCredentials answers /v1/domain/realms/credentials, optionally for one
// inbound.
func RealmCredentials(runtime RealmRuntime, id realm.RealmID, inboundID string) (CredentialList, error) {
	if err := requireRuntime(runtime); err != nil {
		return CredentialList{}, err
	}
	if _, ok := runtime.RealmState().Realm(id); !ok {
		return CredentialList{}, realmError(CodeRealmUnknown, realmstate.ErrUnknownRealm)
	}
	out := CredentialList{RealmID: id, Accounts: []AccountView{}, ForwardGrants: []GrantView{}}
	for _, account := range runtime.NodeAccounts() {
		if account.Realm != id && account.Grantee != id {
			continue
		}
		if inboundID != "" && account.InboundID != inboundID {
			continue
		}
		out.Accounts = append(out.Accounts, AccountView{InboundID: account.InboundID, Protocol: account.Protocol, Class: account.Class,
			RealmID: account.Realm, Epoch: account.Epoch, Grantee: account.Grantee, State: account.State, RestartsOnRotation: account.RestartsOnRotation})
	}
	slices.SortFunc(out.Accounts, func(a, b AccountView) int {
		return cmp.Or(cmp.Compare(a.InboundID, b.InboundID), cmp.Compare(a.Class, b.Class), cmp.Compare(b.Epoch, a.Epoch))
	})
	out.ForwardGrants = forwardGrants(runtime, id)
	return out, nil
}

// forwardGrants lists the forward grants this node holds as a member of id,
// one per ancestor: active when issued for the epochs id's directory names
// now for the ancestor and for id, stale otherwise.
func forwardGrants(runtime RealmRuntime, id realm.RealmID) []GrantView {
	out := []GrantView{}
	reader, ok := runtime.RealmState().(RealmGrantReader)
	info, held := runtime.RealmState().Realm(id)
	if !ok || !held || reader.KeyRing() == nil {
		return out
	}
	view, haveView := runtime.RealmDirectory(info.Tree)
	for _, grant := range reader.KeyRing().Grants() {
		if grant.Grantee() != id {
			continue
		}
		entry := GrantView{Ancestor: grant.Ancestor(), AncestorEpoch: grant.AncestorEpoch(), GranteeEpoch: grant.GranteeEpoch(), State: GrantStale}
		if haveView {
			ancestor, known := view.Tree.Realm(grant.Ancestor())
			grantee, own := view.Tree.Realm(id)
			if known && own && ancestor.Epoch == grant.AncestorEpoch() && grantee.Epoch == grant.GranteeEpoch() {
				entry.State = GrantActive
			}
			if tier, ok := tierOf(realm.Evaluate(id, grant.Ancestor(), view.Tree)); ok {
				entry.TierView = tier
			}
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b GrantView) int { return cmp.Compare(a.Ancestor, b.Ancestor) })
	return out
}

// RealmTrees answers /v1/domain/realms/tree for every tree this node is a
// member of when within is empty, otherwise for the one tree that contains
// realm within: this node's own realm there, the top-level realm the map is
// named after, or any realm it holds or sees in that tree.
func RealmTrees(runtime RealmRuntime, within realm.RealmID) (TreeList, error) {
	r, err := newRealmReader(runtime)
	if err != nil {
		return TreeList{}, err
	}
	trees := make([]realm.TreeID, 0, len(r.self))
	if within == "" {
		for id := range r.self {
			trees = append(trees, id)
		}
	} else if tree, ok := r.treeOf(within); ok {
		trees = append(trees, tree)
	} else {
		return TreeList{}, realmError(CodeRealmUnknown, realmstate.ErrUnknownRealm)
	}
	slices.Sort(trees)
	self := r.selfNode()
	out := TreeList{Trees: []TreeView{}}
	for _, id := range trees {
		out.Trees = append(out.Trees, r.treeView(id, self))
	}
	return out, nil
}

// treeOf finds the tree, among the ones this node is a member of, that
// contains realm id.
func (r *realmReader) treeOf(id realm.RealmID) (realm.TreeID, bool) {
	for tree, self := range r.self {
		if self == id {
			return tree, true
		}
	}
	if info, ok := r.held[id]; ok {
		if _, member := r.self[info.Tree]; member {
			return info.Tree, true
		}
	}
	for tree, view := range r.views {
		if _, ok := view.Realm(id); !ok {
			continue
		}
		// Only a realm the tree lists for this node: one the view carries
		// but this node may not see is not named back to it.
		if _, listable := r.summary(tree, id); listable {
			return tree, true
		}
	}
	return "", false
}

func (r *realmReader) selfNode() identity.NodeID {
	for _, id := range r.self {
		members, err := r.state.Members(id)
		if err != nil {
			continue
		}
		for _, m := range members {
			if m.Self {
				return m.Node
			}
		}
	}
	return ""
}

func (r *realmReader) treeView(tree realm.TreeID, self identity.NodeID) TreeView {
	out := TreeView{Tree: tree, Top: r.self[tree], SelfRealm: r.self[tree], Realms: []RealmSummary{}, Nodes: []TreeNodeView{}}
	if above := ancestorsOf(r, tree, r.self[tree]); len(above) > 0 {
		out.Top = above[len(above)-1]
	}
	view, ok := r.views[tree]
	if !ok {
		if summary, ok := r.summary(tree, r.self[tree]); ok {
			out.Realms = append(out.Realms, summary)
		}
		return out
	}
	out.Dropped = slices.Clone(view.Dropped)
	for _, listed := range view.Realms {
		summary, ok := r.summary(tree, listed.ID)
		if !ok {
			continue
		}
		out.Realms = append(out.Realms, summary)
		for _, m := range listed.Members {
			node := TreeNodeView{NodeID: m.Node, RealmID: listed.ID, Self: m.Node == self, TierView: summary.TierView,
				Online: m.Presence != nil, Behind: m.Behind, Addresses: addressesOf(m.Inbounds), Link: r.link(tree, m.Node, summary.TierView)}
			if m.Profile != nil {
				node.DisplayName, node.Transit = m.Profile.DisplayName, m.Profile.Transit
			}
			node.PublicAddress = slices.ContainsFunc(node.Addresses, func(a AddressView) bool { return a.Public })
			out.Nodes = append(out.Nodes, node)
		}
	}
	return out
}

// LocalRealms is the realm summary of /v1/domain/local. Without a realm
// service it reports Available false and nothing else.
func LocalRealms(runtime RealmRuntime) LocalRealmSummary {
	r, err := newRealmReader(runtime)
	if err != nil {
		return LocalRealmSummary{Items: []RealmSummary{}}
	}
	out := LocalRealmSummary{Available: true, Trees: len(r.self), Items: []RealmSummary{}}
	online, observed := 0, false
	for _, summary := range r.list() {
		if !summary.Held {
			continue
		}
		out.Items = append(out.Items, summary)
		if summary.Role != realmstate.RoleMember || (summary.Status != realmstate.StatusCurrent && summary.Status != realmstate.StatusBehind) {
			continue
		}
		out.Realms++
		out.Members += summary.Members
		out.MembersBehind += summary.MembersBehind
		if summary.MembersOnline != nil {
			online += *summary.MembersOnline
			observed = true
		}
	}
	if observed {
		out.MembersOnline = &online
	}
	return out
}

func addressesOf(inbounds []realmdir.InboundLocator) []AddressView {
	var out []AddressView
	for _, inbound := range inbounds {
		for _, locator := range inbound.Locators {
			if !locator.Dialable() {
				continue
			}
			out = append(out, AddressView{InboundID: inbound.InboundID, Protocol: inbound.Protocol, Address: locator.Address, Public: route.PublicAddress(locator.Address)})
		}
	}
	return out
}

// routeUses counts, per node, the route intents that pass through or end at
// it.
func routeUses(cfg configstore.Config) map[identity.NodeID]int {
	uses := map[identity.NodeID]int{}
	for _, intent := range cfg.RouteIntents {
		nodes := map[string]bool{intent.TerminalNodeID: true}
		for _, path := range intent.Paths {
			for _, hop := range path.Hops {
				nodes[hop.NodeID] = true
			}
		}
		for node := range nodes {
			if node != "" {
				uses[identity.NodeID(node)]++
			}
		}
	}
	return uses
}
