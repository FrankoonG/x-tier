package realmsync

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// ErrTokenSuperseded reports a token whose epoch the seed members no longer
// accept: the realm rotated since the token was made.
var ErrTokenSuperseded = realmstate.ErrTokenSuperseded

// Create makes a new realm with this node as its only member and publishes
// this node's card in it.
func (s *Service) Create(name string) (realmstate.RealmInfo, error) {
	info, err := s.store.Create(name)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	dir, err := realmdir.New(info.ID)
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	s.mu.Lock()
	s.dirs[info.Tree] = dir
	_ = s.saveLocked()
	s.publishLocked(info.Tree)
	s.mu.Unlock()
	s.keysChanged()
	return info, nil
}

// JoinResult is what a join did or, for a dry run, would do.
type JoinResult struct {
	Preview realmstate.JoinPreview
	// Info is set when the join happened.
	Info *realmstate.RealmInfo
}

// tokenKeys is the key state of a node about to join: only the token's realm
// at the token's epoch.
type tokenKeys struct {
	realm realm.RealmID
	key   addressbook.MACKey
}

func (k tokenKeys) DirectoryKey(id realm.RealmID) (addressbook.MACKey, bool) {
	if id != k.realm {
		return nil, false
	}
	return k.key, true
}

func (tokenKeys) BaseRoster(realm.RealmID) []identity.NodeID { return nil }

// seedLocator describes a token seed's inbound as a locator. A token names
// no transport (11 §11.1 vs 12 §2.2), so seeds are raw TCP, or QUIC for
// Hysteria2.
func seedLocator(seed realmkey.TokenSeed) realmdir.InboundLocator {
	locator := realmdir.InboundLocator{NodeID: seed.NodeID, InboundID: seed.Inbound.InboundID, Purpose: "node",
		Protocol: string(seed.Inbound.Protocol), Network: realmdir.LocatorNetwork{Stream: true},
		Transport: realmdir.LocatorTransport{Type: "tcp"}}
	if seed.Inbound.Protocol == realmkey.ProtocolHysteria2 {
		locator.Transport.Type = "quic"
	}
	for _, address := range seed.Inbound.Locators {
		locator.Locators = append(locator.Locators, realmdir.Locator{Address: address})
	}
	if reality := seed.Inbound.Reality; reality != nil {
		locator.Security = realmdir.LocatorSecurity{Kind: "reality", RealityPublicKey: reality.PublicKey,
			RealityShortID: reality.ShortID, RealityServerName: reality.ServerName}
	} else {
		locator.Security = realmdir.LocatorSecurity{Kind: "tls", TLSCertSHA256: seed.Inbound.TLSCertSHA256}
	}
	return locator
}

// Join joins the token's realm (11 §11.1): connect to a seed member with the
// account the token's key derives and the server pin it carries, sync the
// realm's directory, check the join against it, then take the key and
// publish this node's card. dryRun stops after the check. The token value
// never leaves this call. Each call syncs with one seed once, so a caller
// must not dry-run first to apply: the apply checks the join itself. When
// every seed reached refuses by its summary rate, the error is a
// *SyncBusyError.
func (s *Service) Join(ctx context.Context, token realmkey.JoinToken, dryRun bool) (JoinResult, error) {
	if token.Key.IsZero() || !token.RealmID.Valid() || len(token.Seeds) == 0 {
		return JoinResult{}, realmstate.ErrInvalidArgument
	}
	sess, dir, env, theirs, err := s.seedSync(ctx, token)
	if err != nil {
		return JoinResult{}, err
	}
	defer sess.Close()
	view, err := dir.View(env)
	if err != nil {
		return JoinResult{}, err
	}
	if s.sharesTree(view.Tree, "") {
		return JoinResult{}, realmstate.ErrTreeConflict
	}
	joinView := realmstate.JoinView{Tree: view.Tree, Recipients: map[identity.NodeID]realmkey.RecipientPublicKey{}}
	if rv, ok := view.Realm(token.RealmID); ok {
		for _, m := range rv.Members {
			if m.Profile == nil {
				continue
			}
			if key, ok := decodeRecipient(m.Profile.KeyAgreementPublic); ok {
				joinView.Recipients[m.Node] = key
			}
		}
	}
	if dryRun {
		preview, err := s.store.PrepareJoin(token, joinView)
		return JoinResult{Preview: preview}, err
	}
	preview, err := s.store.PrepareJoin(token, joinView)
	if err != nil {
		return JoinResult{}, err
	}
	info, err := s.store.Join(token, joinView)
	if err != nil {
		return JoinResult{}, err
	}
	s.mu.Lock()
	s.dirs[info.Tree] = dir
	_ = s.saveLocked()
	s.observeLocked(dir)
	s.publishLocked(info.Tree)
	s.mu.Unlock()
	s.keysChanged()
	// The members the seed's directory brought are new route inputs: what
	// follows the route generation (link samples, transit leases) sees
	// them now rather than at the next maintenance round.
	s.refreshRoutes()
	// Announce the card on the seed connection, then to the others.
	_ = s.pushDirectory(ctx, info.Tree, sess, theirs)
	s.schedulePush(info.Tree)
	return JoinResult{Preview: preview, Info: &info}, nil
}

// sharesTree reports whether a realm of snapshot is in the view of a tree,
// other than except, in which this node is a member: snapshot is then part
// of that tree, and taking a realm of it would put this node in two realms
// of one tree (10 §3.3, 12 §3.3). The realmstate checks see only the
// joined or adopted realm's view, which does not show this node's realm when
// a last layer hides it: a member of D, below C's mark, taking P's token
// would otherwise pass, and P's control of the node would reach D. A view
// that cannot be read counts as shared.
func (s *Service) sharesTree(snapshot realm.TreeSnapshot, except realm.TreeID) bool {
	members := map[realm.RealmID]bool{}
	for _, id := range s.currentRealms() {
		members[id] = true
	}
	env := s.env()
	for _, tree := range s.Trees() {
		dir, ok := s.directory(tree)
		if tree == except || !ok || !members[dir.Self()] {
			continue
		}
		view, err := dir.View(env)
		if err != nil {
			return true
		}
		for _, listed := range view.Tree.Realms {
			if _, shared := snapshot.Realm(listed.ID); shared {
				return true
			}
		}
	}
	return false
}

// pullForJoin syncs the token realm's directory from a seed into a fresh
// directory keyed by the token's key.
func (s *Service) pullForJoin(ctx context.Context, sess *session, env realmdir.Env, token realmkey.JoinToken) (realmdir.Directory, map[addressbook.Digest]position, error) {
	dir, err := realmdir.New(token.RealmID)
	if err != nil {
		return realmdir.Directory{}, nil, err
	}
	var summary SummaryResponse
	if err := sess.call(ctx, PathSummary, SummaryRequest{View: token.RealmID}, &summary); err != nil {
		if IsForbidden(err) {
			// The token's account is stale on the seed: the realm rotated.
			return realmdir.Directory{}, nil, ErrTokenSuperseded
		}
		return realmdir.Directory{}, nil, err
	}
	if summary.Realm != token.RealmID {
		return realmdir.Directory{}, nil, errWire
	}
	if summary.Epoch != token.Epoch {
		return realmdir.Directory{}, nil, ErrTokenSuperseded
	}
	theirs := map[addressbook.Digest]position{}
	var want []addressbook.Digest
	for _, head := range summary.Heads {
		theirs[head.Stream] = position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}
		want = append(want, head.Stream)
	}
	source := realmdir.FromDialedPeer(sess.principal)
	for len(want) > 0 {
		var fetched FetchResponse
		if err := sess.call(ctx, PathFetch, FetchRequest{Streams: want[:min(len(want), MaxStreamsPerFetch)]}, &fetched); err != nil {
			return realmdir.Directory{}, nil, err
		}
		if len(fetched.Bundle.Records) == 0 {
			break
		}
		next, _, err := dir.Ingest(ctx, env, source, fetched.Bundle)
		if err != nil {
			return realmdir.Directory{}, nil, err
		}
		dir = next
		got := localHeads(dir, env.Now)
		var rest []addressbook.Digest
		for _, stream := range want {
			if _, ok := got[stream]; !ok {
				rest = append(rest, stream)
			}
		}
		if len(rest) >= len(want) {
			break
		}
		want = rest
	}
	return dir, theirs, nil
}

// LeaveResult says what Leave did.
type LeaveResult struct {
	// Removed: the local record is gone.
	Removed bool
	// Requested: a member accepted the leave request and rotates this node
	// out; the rotation arrives like any other.
	Requested bool
}

// Leave leaves a realm (11 §10.2). A realm this node was already removed
// from, or is the only member of, or force, is dropped locally. Otherwise a
// signed leave request goes to the first reachable member, which rotates
// this node out; with none reachable the realm stays "leaving" and the
// request is retried, or the caller uses force (11 K5).
func (s *Service) Leave(ctx context.Context, id realm.RealmID, force bool) (LeaveResult, error) {
	info, known := s.store.Realm(id)
	if known && info.Role != realmstate.RoleMember {
		// A descendant held as an ancestor is left by releasing it.
		return LeaveResult{}, realmstate.ErrNotMember
	}
	if known && !force && info.Status == realmstate.StatusCurrent && info.Members == 1 {
		// The last member leaves: the realm dissolves (10 §2.4).
		s.dissolve(ctx, info)
	}
	result, err := s.store.Leave(id, force)
	if err != nil {
		return LeaveResult{}, err
	}
	if result.Removed {
		s.forget(realm.TreeOf(id))
		s.keysChanged()
		return LeaveResult{Removed: true}, nil
	}
	s.setPendingLeave(id, *result.Request)
	if err := s.deliverLeave(ctx, id, *result.Request); err != nil {
		return LeaveResult{}, err
	}
	return LeaveResult{Requested: true}, nil
}

// deliverLeave hands a leave request to the first current member reached.
func (s *Service) deliverLeave(ctx context.Context, id realm.RealmID, request realmstate.LeaveRequest) error {
	tree := realm.TreeOf(id)
	dir, ok := s.directory(tree)
	if !ok {
		return ErrUnknownRealm
	}
	for _, p := range s.memberPeers(dir, id) {
		sess, err := s.open(ctx, id, request.Epoch, p)
		if err != nil {
			continue
		}
		var response LeaveResponse
		err = sess.call(ctx, PathLeave, LeaveDelivery{Request: request}, &response)
		_ = sess.Close()
		if err == nil {
			return nil
		}
		if errors.Is(err, errNoReply) && s.awaitLeft(ctx, id, request.Epoch) {
			// The member took the request and rotated this node out
			// before its reply came back: the rotation removes the
			// leaver's account, and the data plane closes the connection
			// the reply travels on (11 §10.7). The record it pushes at
			// once tells this node that it left.
			return nil
		}
	}
	return ErrUnreachable
}

// leaveConfirmWait bounds how long a leaver whose request went out but whose
// reply was lost waits for the rotation that removes it (awaitLeft). The
// member that served the request pushes that rotation at once.
const leaveConfirmWait = 5 * time.Second

// awaitLeft waits, at most leaveConfirmWait, until this node is no longer a
// member of id at epoch: it left or was removed, or the realm moved past
// the epoch the request was signed at. It reports whether that happened.
func (s *Service) awaitLeft(ctx context.Context, id realm.RealmID, epoch realm.Epoch) bool {
	wait, cancel := context.WithTimeout(ctx, leaveConfirmWait)
	defer cancel()
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	for {
		info, ok := s.store.Realm(id)
		if !ok || info.Epoch > epoch || (info.Status != realmstate.StatusCurrent && info.Status != realmstate.StatusBehind) {
			return true
		}
		select {
		case <-wait.Done():
			return false
		case <-tick.C:
		}
	}
}

// forget drops a tree's directory.
func (s *Service) forget(tree realm.TreeID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.dirs[tree]; ok {
		delete(s.dirs, tree)
		_ = s.saveLocked()
	}
}

// Kick removes nodes from a realm with one rotation and pushes it at once
// to every reachable key holder (10 §2.5, 11 §10.2). The realm may be this
// node's own or a descendant it holds (an ancestor acts as a member, 10
// §4.3); every descendant the removed nodes held a key of rotates with it
// (11 §10.4).
func (s *Service) Kick(id realm.RealmID, nodes []identity.NodeID) (realmstate.RealmInfo, error) {
	_, err := s.writeBatch(s.treeOf(id), func(view realmstate.View) (realmstate.RotationRecord, error) {
		return s.store.Kick(id, nodes, view)
	})
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	info, _ := s.store.Realm(id)
	return info, nil
}

// Rotate resets a realm's key without removing anyone (10 T1).
func (s *Service) Rotate(id realm.RealmID) (realmstate.RealmInfo, error) {
	_, err := s.writeBatch(s.treeOf(id), func(view realmstate.View) (realmstate.RotationRecord, error) {
		return s.store.Rotate(id, view)
	})
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	info, _ := s.store.Realm(id)
	return info, nil
}

// treeOf returns the tree in which this node holds id; a realm it holds no
// record of is keyed as its own tree.
func (s *Service) treeOf(id realm.RealmID) realm.TreeID {
	if info, ok := s.store.Realm(id); ok {
		return info.Tree
	}
	return realm.TreeOf(id)
}

// markRotated opens the fork window during which probeForks looks for
// concurrent records of the epoch just left.
func (s *Service) markRotated(id realm.RealmID) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.rotatedAt == nil {
		s.rotatedAt = map[realm.RealmID]time.Time{}
	}
	s.rotatedAt[id] = s.now()
}

func (s *Service) recentlyRotated(id realm.RealmID, _ realm.Epoch) bool {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	at, ok := s.rotatedAt[id]
	if !ok {
		return false
	}
	if s.now().Sub(at) > realmstate.ForkWindow {
		delete(s.rotatedAt, id)
		return false
	}
	return true
}

// Rename writes a new display name for a realm (a realm_info record with
// the next version, 12 §3.4).
func (s *Service) Rename(id realm.RealmID, name string) (realmstate.RealmInfo, error) {
	info, ok := s.store.Realm(id)
	if !ok {
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	if info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent {
		return realmstate.RealmInfo{}, realmstate.ErrNotMember
	}
	s.mu.Lock()
	dir, held := s.dirs[info.Tree]
	if !held {
		s.mu.Unlock()
		return realmstate.RealmInfo{}, ErrUnknownRealm
	}
	env := s.env()
	_, version, _ := realmInfoAt(dir, env, id, info.Epoch)
	next, _, err := dir.Publish(context.Background(), env, s.signer, id, realmdir.RealmInfo{RealmID: id, DisplayName: name, Version: version + 1})
	if err != nil {
		s.mu.Unlock()
		return realmstate.RealmInfo{}, realmstate.ErrInvalidArgument
	}
	s.dirs[info.Tree] = next
	err = s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return realmstate.RealmInfo{}, err
	}
	if err := s.store.SetName(id, name); err != nil {
		return realmstate.RealmInfo{}, err
	}
	s.schedulePush(info.Tree)
	info, _ = s.store.Realm(id)
	return info, nil
}

// MaxTokenSeeds is the most seed members a token names (11 §11.1).
const MaxTokenSeeds = 4

// Token encodes a join token for a realm (11 §11.1). This node is the first
// seed; other current members with a describable inbound follow. A token
// can only describe raw TCP inbounds with TLS or REALITY (or Hysteria2), so
// other inbounds are left out; with none at all the call fails.
func (s *Service) Token(id realm.RealmID) (realmkey.TokenText, error) {
	info, ok := s.store.Realm(id)
	if !ok {
		return realmkey.TokenText{}, ErrUnknownRealm
	}
	s.mu.Lock()
	local := cloneLocal(s.local)
	dir, held := s.dirs[info.Tree]
	s.mu.Unlock()
	var seeds []realmkey.TokenSeed
	self := s.Self()
	for _, in := range local.Inbounds {
		if seed, ok := tokenSeed(self, in); ok {
			seeds = append(seeds, seed)
			break
		}
	}
	if held {
		if view, err := dir.View(s.env()); err == nil {
			for _, p := range viewPeers(view, id, self) {
				if len(seeds) >= MaxTokenSeeds {
					break
				}
				for _, in := range p.inbounds {
					if seed, ok := tokenSeed(p.node, in); ok {
						seeds = append(seeds, seed)
						break
					}
				}
			}
		}
	}
	if len(seeds) == 0 {
		return realmkey.TokenText{}, ErrNoSeedInbound
	}
	return s.store.Token(id, seeds)
}

// tokenSeed describes an inbound for a token if the token format can.
func tokenSeed(node identity.NodeID, in realmdir.InboundLocator) (realmkey.TokenSeed, bool) {
	protocol := realmkey.Protocol(in.Protocol)
	switch {
	case protocol == realmkey.ProtocolHysteria2 && in.Transport.Type == "quic" && in.Security.Kind == "tls":
	case protocol != realmkey.ProtocolHysteria2 && in.Transport.Type == "tcp" && in.Flow == "" &&
		(in.Security.Kind == "tls" || in.Security.Kind == "reality"):
	default:
		return realmkey.TokenSeed{}, false
	}
	if in.Security.Kind == "tls" && in.Security.TLSServerName != "" {
		// The token carries no SNI; a server that needs one would refuse.
		return realmkey.TokenSeed{}, false
	}
	seed := realmkey.TokenSeed{NodeID: node, Inbound: realmkey.SeedInbound{InboundID: in.InboundID, Protocol: protocol}}
	for _, l := range in.Locators {
		seed.Inbound.Locators = append(seed.Inbound.Locators, l.Address)
	}
	if len(seed.Inbound.Locators) == 0 {
		return realmkey.TokenSeed{}, false
	}
	if in.Security.Kind == "reality" {
		seed.Inbound.Reality = &realmkey.RealityPin{PublicKey: in.Security.RealityPublicKey, ShortID: in.Security.RealityShortID,
			ServerName: in.Security.RealityServerName}
	} else {
		seed.Inbound.TLSCertSHA256 = in.Security.TLSCertSHA256
	}
	seed.Inbound.Locators = slices.Clip(seed.Inbound.Locators)
	return seed, true
}

// pendingLeave returns the leave request signed for id at epoch, if any.
func (s *Service) pendingLeave(id realm.RealmID, epoch realm.Epoch) (realmstate.LeaveRequest, bool) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	request, ok := s.leaves[id]
	return request, ok && request.Epoch == epoch
}

func (s *Service) setPendingLeave(id realm.RealmID, request realmstate.LeaveRequest) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.leaves == nil {
		s.leaves = map[realm.RealmID]realmstate.LeaveRequest{}
	}
	s.leaves[id] = request
}
