package realmsync

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// LocalInfo is what this node publishes about itself in every tree: its
// card and its node inbounds (12 §2.2). NodeID fields are filled in here.
type LocalInfo struct {
	DisplayName string
	Software    realmdir.Software
	Transit     realmdir.TransitOffer
	// MappingCapacity is how many more mappings this node accepts as a
	// transit node, published in its presence (13 §3).
	MappingCapacity uint64
	// Inbounds are the public descriptions of this node's enabled node and
	// both inbounds, at most realmdir.MaxLocatorsPerNode.
	Inbounds []realmdir.InboundLocator
}

// SetLocal replaces what this node publishes and republishes what changed.
func (s *Service) SetLocal(local LocalInfo) {
	s.mu.Lock()
	s.local = cloneLocal(local)
	changed := s.publishAllLocked()
	s.mu.Unlock()
	for _, tree := range changed {
		s.schedulePush(tree)
	}
}

func cloneLocal(local LocalInfo) LocalInfo {
	out := local
	out.Inbounds = make([]realmdir.InboundLocator, 0, len(local.Inbounds))
	for _, in := range local.Inbounds {
		in.Locators = slices.Clone(in.Locators)
		out.Inbounds = append(out.Inbounds, in)
	}
	return out
}

// publishAllLocked brings this node's records up to date in every tree and
// returns the trees that changed. The caller holds mu.
func (s *Service) publishAllLocked() []realm.TreeID {
	var changed []realm.TreeID
	for tree := range s.dirs {
		if s.publishLocked(tree) {
			changed = append(changed, tree)
		}
	}
	slices.Sort(changed)
	return changed
}

// publishLocked writes this node's own records in its realm of tree that are
// missing, changed, due for refresh or still under an older epoch (12 §3.3:
// a node republishes everything at once after it adopts a new epoch), and
// withdraws inbounds it no longer has. A realm this node is behind in, or
// no longer a current member of, is left alone: its records would be bound
// to a key the others have replaced. The caller holds mu.
func (s *Service) publishLocked(tree realm.TreeID) bool {
	dir, ok := s.dirs[tree]
	if !ok {
		return false
	}
	home := dir.Self()
	info, known := s.store.Realm(home)
	if !known || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent || info.Leaving {
		return false
	}
	env := s.env()
	self := s.Self()
	public := s.node.Public()
	var payloads []realmdir.Payload
	profile := realmdir.MemberProfile{NodeID: self, IdentityPublic: public.PublicKey,
		KeyAgreementPublic: base64.RawURLEncoding.EncodeToString(s.recipient[:]),
		DisplayName:        displayName(s.local.DisplayName, self), Software: s.local.Software, Transit: s.local.Transit}
	if s.due(dir, env, home, profile, realmdir.ProfileRefresh, info.Epoch) {
		payloads = append(payloads, profile)
	}
	presence := realmdir.MemberPresence{NodeID: self, MappingCapacity: s.local.MappingCapacity}
	if s.due(dir, env, home, presence, realmdir.PresenceRefresh, info.Epoch) {
		payloads = append(payloads, presence)
	}
	published := map[string]bool{}
	for index, in := range s.local.Inbounds {
		if index >= realmdir.MaxLocatorsPerNode {
			break
		}
		in.NodeID = self
		published[in.InboundID] = true
		if s.due(dir, env, home, in, realmdir.LocatorRefresh, info.Epoch) {
			payloads = append(payloads, in)
		}
	}
	for _, inbound := range ownLocatorIDs(dir, env, home, self) {
		if !published[inbound] {
			payloads = append(payloads, realmdir.LocatorRemoval{InboundID: inbound, Tombstone: true})
		}
	}
	if name := info.Name; name != "" {
		if current, version, ok := realmInfoAt(dir, env, home, info.Epoch); !ok {
			// None at this epoch: carry the effective name over the
			// rotation at the version it had (12 §3.4).
			payloads = append(payloads, realmdir.RealmInfo{RealmID: home, DisplayName: name, Version: max(version, 1)})
		} else if current == name && s.due(dir, env, home, realmdir.RealmInfo{RealmID: home, DisplayName: name, Version: version}, realmdir.RealmRefresh, info.Epoch) && ownsStream(dir, env, home, addressbook.RealmInfo, self, "") {
			payloads = append(payloads, realmdir.RealmInfo{RealmID: home, DisplayName: name, Version: version})
		}
	}
	changed := false
	for _, payload := range payloads {
		next, _, err := dir.Publish(context.Background(), env, s.signer, home, payload)
		if err != nil {
			continue
		}
		dir, changed = next, true
	}
	if !changed {
		return false
	}
	s.dirs[tree] = dir
	_ = s.saveLocked()
	s.observeLocked(dir)
	return true
}

// displayName is the card's name: the configured one, cut to the record
// limit at a rune boundary, or "node-" and the end of the NodeID.
func displayName(name string, node identity.NodeID) string {
	for len(name) > 64 {
		_, size := utf8.DecodeLastRuneInString(name)
		name = name[:len(name)-size]
	}
	if name = strings.TrimSpace(name); name != "" {
		return name
	}
	text := string(node)
	return "node-" + text[max(0, len(text)-8):]
}

// ownRecord returns this node's head of one stream in home.
func ownRecord(dir realmdir.Directory, env realmdir.Env, home realm.RealmID, kind addressbook.Kind, owner identity.NodeID, resource string) (addressbook.RecordView, bool) {
	state, ok := dir.State(home)
	if !ok {
		return addressbook.RecordView{}, false
	}
	stream, err := addressbook.StreamID(home, kind, string(owner), resource)
	if err != nil {
		return addressbook.RecordView{}, false
	}
	return state.Lookup(stream, env.Now)
}

func ownsStream(dir realmdir.Directory, env realmdir.Env, home realm.RealmID, kind addressbook.Kind, owner identity.NodeID, resource string) bool {
	_, ok := ownRecord(dir, env, home, kind, owner, resource)
	return ok
}

// due reports whether payload must be (re)published: no record yet, a
// different value, an older epoch, a tombstone, or a record past its
// refresh age.
func (s *Service) due(dir realmdir.Directory, env realmdir.Env, home realm.RealmID, payload realmdir.Payload, refresh time.Duration, epoch realm.Epoch) bool {
	if s.forceDue {
		return true
	}
	resource := ""
	if locator, ok := payload.(realmdir.InboundLocator); ok {
		resource = locator.InboundID
	}
	view, ok := ownRecord(dir, env, home, payload.Kind(), s.Self(), resource)
	if !ok || view.Tombstone || view.Stale || view.Header.RealmEpoch != epoch {
		return true
	}
	if env.Now.Unix() < 0 || uint64(env.Now.Unix()) >= view.Header.IssuedAt+uint64(refresh/time.Second) {
		return true
	}
	return !samePayload(view.Payload, payload)
}

// samePayload compares a stored payload with a candidate by their decoded
// form, so field order and encoding details do not matter.
func samePayload(stored json.RawMessage, candidate realmdir.Payload) bool {
	want, err := json.Marshal(candidate)
	if err != nil {
		return false
	}
	var a, b any
	if json.Unmarshal(stored, &a) != nil || json.Unmarshal(want, &b) != nil {
		return false
	}
	left, _ := json.Marshal(a)
	right, _ := json.Marshal(b)
	return string(left) == string(right)
}

// ownLocatorIDs lists the live inbound locators this node has in home.
func ownLocatorIDs(dir realmdir.Directory, env realmdir.Env, home realm.RealmID, self identity.NodeID) []string {
	state, ok := dir.State(home)
	if !ok {
		return nil
	}
	var out []string
	for _, view := range state.Records(env.Now) {
		h := view.Header
		if h.Kind != addressbook.InboundLocator || identity.NodeID(h.SignerNodeID) != self || view.Tombstone || view.Stale {
			continue
		}
		var locator realmdir.InboundLocator
		if json.Unmarshal(view.Payload, &locator) == nil && locator.InboundID != "" {
			out = append(out, locator.InboundID)
		}
	}
	slices.Sort(out)
	return out
}

// realmInfoAt returns the effective display name of home among the
// realm_info records under epoch, and the greatest version seen at any
// epoch.
func realmInfoAt(dir realmdir.Directory, env realmdir.Env, home realm.RealmID, epoch realm.Epoch) (string, uint64, bool) {
	state, ok := dir.State(home)
	if !ok {
		return "", 0, false
	}
	var name string
	var best, seen uint64
	var bestSigner string
	found := false
	for _, view := range state.Records(env.Now) {
		h := view.Header
		if h.Kind != addressbook.RealmInfo || view.Tombstone {
			continue
		}
		var info realmdir.RealmInfo
		if json.Unmarshal(view.Payload, &info) != nil {
			continue
		}
		seen = max(seen, info.Version)
		if h.RealmEpoch != epoch {
			continue
		}
		if !found || info.Version > best || info.Version == best && h.SignerNodeID > bestSigner {
			name, best, bestSigner, found = info.DisplayName, info.Version, h.SignerNodeID, true
		}
	}
	return name, seen, found
}
