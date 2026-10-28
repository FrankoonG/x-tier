package realmsync

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// session is one realm-channel connection this node opened. Requests go one
// after another on it (HTTP/1.1 keep-alive).
type session struct {
	conn      net.Conn
	reader    *bufio.Reader
	writer    *bufio.Writer
	principal realm.Principal
	peer      identity.NodeID
}

func (c *session) Close() error { return c.conn.Close() }

// call sends one request and decodes the response.
func (c *session) call(ctx context.Context, path string, request, response any) error {
	deadline := time.Now().Add(CallTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if err := writeRequest(c.writer, path, request); err != nil {
		return err
	}
	err := readResponse(c.reader, response)
	var remote *ErrRemote
	if err != nil && !errors.As(err, &remote) {
		return fmt.Errorf("%w: %w", errNoReply, err)
	}
	return err
}

// errNoReply reports a request that was sent in full but whose reply never
// arrived or could not be read: the peer may have acted on it.
var errNoReply = errors.New("realmsync: the request was sent but no reply was read")

// peer is one other node of a realm with the inbounds this node may dial.
type peer struct {
	node     identity.NodeID
	inbounds []realmdir.InboundLocator
}

// rawPeers lists every other node with a live inbound locator in home,
// newest record per inbound, whatever epoch it was written under. Rotation
// pushes and catch-up need exactly that: they dial members with the
// credential of the epoch the member still holds, and a member that has not
// republished at this node's epoch yet is hidden from the view's inbounds.
func rawPeers(dir realmdir.Directory, now time.Time, home realm.RealmID, self identity.NodeID) []peer {
	state, ok := dir.State(home)
	if !ok {
		return nil
	}
	byNode := map[identity.NodeID][]realmdir.InboundLocator{}
	for _, view := range state.Records(now) {
		h := view.Header
		signer := identity.NodeID(h.SignerNodeID)
		if h.Kind != addressbook.InboundLocator || view.Tombstone || view.Stale || signer == self {
			continue
		}
		var locator realmdir.InboundLocator
		if json.Unmarshal(view.Payload, &locator) != nil || locator.NodeID != signer || !locator.Network.Stream {
			continue
		}
		byNode[signer] = append(byNode[signer], locator)
	}
	out := make([]peer, 0, len(byNode))
	for node, inbounds := range byNode {
		slices.SortFunc(inbounds, func(a, b realmdir.InboundLocator) int { return cmp.Compare(a.InboundID, b.InboundID) })
		out = append(out, peer{node: node, inbounds: inbounds})
	}
	slices.SortFunc(out, func(a, b peer) int { return cmp.Compare(a.node, b.node) })
	return out
}

// memberPeers lists the roster members of home with a live inbound, in
// random order, those whose card is at the realm's epoch first. Members
// still behind are kept: right after a rotation every other member looks
// behind until its republished card arrives, and the account of the new
// epoch reaches it anyway.
func (s *Service) memberPeers(dir realmdir.Directory, home realm.RealmID) []peer {
	roster, err := s.store.Members(home)
	if err != nil {
		return nil
	}
	behind := map[identity.NodeID]bool{}
	for _, m := range roster {
		behind[m.Node] = m.Behind
	}
	var current, late []peer
	for _, p := range rawPeers(dir, s.now(), home, s.Self()) {
		lagging, member := behind[p.node]
		switch {
		case !member:
		case lagging:
			late = append(late, p)
		default:
			current = append(current, p)
		}
	}
	rand.Shuffle(len(current), func(i, j int) { current[i], current[j] = current[j], current[i] })
	rand.Shuffle(len(late), func(i, j int) { late[i], late[j] = late[j], late[i] })
	return append(current, late...)
}

// viewPeers lists the current members of home with inbounds in view, for
// the seeds of a token.
func viewPeers(view realmdir.View, home realm.RealmID, self identity.NodeID) []peer {
	rv, ok := view.Realm(home)
	if !ok {
		return nil
	}
	var out []peer
	for _, m := range rv.Members {
		if m.Node == self || m.Behind || len(m.Inbounds) == 0 {
			continue
		}
		var inbounds []realmdir.InboundLocator
		for _, in := range m.Inbounds {
			if in.Network.Stream {
				inbounds = append(inbounds, in)
			}
		}
		if len(inbounds) > 0 {
			out = append(out, peer{node: m.Node, inbounds: inbounds})
		}
	}
	return out
}

// orderedAddresses returns a locator's addresses public first, then
// private, keeping the published order within each group (13 §4.2).
func orderedAddresses(locator realmdir.InboundLocator) []string {
	var public, private []string
	for _, l := range locator.Locators {
		host, _, err := net.SplitHostPort(l.Address)
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()) {
			private = append(private, l.Address)
		} else {
			public = append(public, l.Address)
		}
	}
	return append(public, private...)
}

// credential derives this node's account on one peer inbound from the key of
// id at epoch.
func (s *Service) credential(id realm.RealmID, epoch realm.Epoch, node identity.NodeID, locator realmdir.InboundLocator) (realmkey.InboundCredential, error) {
	held, ok := s.store.KeyRing().At(id, epoch)
	if !ok {
		return realmkey.InboundCredential{}, ErrDial
	}
	root, err := realmkey.DeriveRoot(held.Key, id, epoch)
	if err != nil {
		return realmkey.InboundCredential{}, ErrDial
	}
	return realmkey.DeriveInboundCredential(root, realmkey.InboundTarget{Node: node, InboundID: locator.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
}

// open dials one of the peer's inbounds with the key of id at epoch.
func (s *Service) open(ctx context.Context, id realm.RealmID, epoch realm.Epoch, p peer) (*session, error) {
	return s.openCredential(ctx, p, func(locator realmdir.InboundLocator) (realmkey.InboundCredential, error) {
		return s.credential(id, epoch, p.node, locator)
	})
}

// openWith dials one of the peer's inbounds with the account source derives
// for it: a realm root, or a forward grant (12 §5.3, child to parent).
func (s *Service) openWith(ctx context.Context, source realmkey.CredentialSource, p peer) (*session, error) {
	return s.openCredential(ctx, p, func(locator realmdir.InboundLocator) (realmkey.InboundCredential, error) {
		return realmkey.DeriveInboundCredential(source, realmkey.InboundTarget{Node: p.node, InboundID: locator.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
	})
}

// openCredential dials one of the peer's inbounds with the account derive
// returns for it.
func (s *Service) openCredential(ctx context.Context, p peer, derive func(realmdir.InboundLocator) (realmkey.InboundCredential, error)) (*session, error) {
	if s.dialer == nil {
		return nil, ErrDial
	}
	for _, locator := range p.inbounds {
		credential, err := derive(locator)
		if err != nil {
			continue
		}
		for _, address := range orderedAddresses(locator) {
			session, err := s.dial(ctx, Target{Node: p.node, Locator: locator, Address: address, Credential: credential})
			if err == nil {
				return session, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, ErrDial
}

func (s *Service) dial(ctx context.Context, target Target) (*session, error) {
	dialCtx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	conn, err := s.dialer.DialService(dialCtx, target, xraybridge.ServiceSync)
	if err != nil {
		return nil, err
	}
	return &session{conn: conn, reader: bufio.NewReaderSize(conn, 32<<10), writer: bufio.NewWriterSize(conn, 32<<10),
		principal: target.Credential.Principal(), peer: target.Node}, nil
}

// position is a stream head's place in its stream.
type position struct {
	epoch    realm.Epoch
	sequence uint64
	digest   addressbook.Digest
}

func (p position) newer(than position) bool {
	if p.epoch != than.epoch {
		return p.epoch > than.epoch
	}
	return p.sequence > than.sequence
}

// localHeads returns every stored head of the directory.
func localHeads(dir realmdir.Directory, now time.Time) map[addressbook.Digest]position {
	out := map[addressbook.Digest]position{}
	for _, id := range dir.Realms() {
		state, _ := dir.State(id)
		for _, view := range state.Records(now) {
			h := view.Header
			out[h.StreamID] = position{epoch: h.RealmEpoch, sequence: h.Sequence, digest: view.Digest}
		}
	}
	return out
}

// exchange runs summary, fetch and push with a peer of the session's realm
// (12 §5.2). The peer's epoch is returned so the caller can tell whether
// this node is behind.
func (s *Service) exchange(ctx context.Context, tree realm.TreeID, sess *session) (realm.Epoch, error) {
	dir, ok := s.directory(tree)
	if !ok {
		return 0, ErrUnknownRealm
	}
	home := dir.Self()
	var summary SummaryResponse
	if err := sess.call(ctx, PathSummary, SummaryRequest{View: home}, &summary); err != nil {
		return 0, err
	}
	if summary.Realm != home {
		return 0, errWire
	}
	if info, ok := s.store.Realm(home); ok && summary.Epoch > info.Epoch {
		_ = s.store.ObserveEpoch(home, summary.Epoch)
		return summary.Epoch, nil
	}
	theirs, err := s.pull(ctx, tree, sess, summary.Heads)
	if err != nil {
		return summary.Epoch, err
	}
	return summary.Epoch, s.pushDirectory(ctx, tree, sess, theirs)
}

// pull fetches the summarised heads this node lacks or holds older and
// ingests them with the source the session's account proves (12 §3.2). It
// returns the peer's heads for the push that follows.
func (s *Service) pull(ctx context.Context, tree realm.TreeID, sess *session, heads []realmdir.Head) (map[addressbook.Digest]position, error) {
	dir, ok := s.directory(tree)
	if !ok {
		return nil, ErrUnknownRealm
	}
	theirs := map[addressbook.Digest]position{}
	for _, head := range heads {
		theirs[head.Stream] = position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}
	}
	source := realmdir.FromDialedPeer(sess.principal)
	mine := localHeads(dir, s.now())
	var want []addressbook.Digest
	for _, head := range heads {
		if own, ok := mine[head.Stream]; !ok || theirs[head.Stream].newer(own) {
			want = append(want, head.Stream)
		}
	}
	for len(want) > 0 {
		batch := want[:min(len(want), MaxStreamsPerFetch)]
		var fetched FetchResponse
		if err := sess.call(ctx, PathFetch, FetchRequest{Streams: batch}, &fetched); err != nil {
			return theirs, err
		}
		if len(fetched.Bundle.Records) == 0 {
			break
		}
		if _, err := s.ingest(ctx, tree, source, fetched.Bundle); err != nil {
			return theirs, err
		}
		// Ask again for what did not fit in the batch.
		got := localHeads(s.mustDirectory(tree), s.now())
		var rest []addressbook.Digest
		for _, stream := range want {
			if own, ok := got[stream]; !ok || theirs[stream].newer(own) {
				rest = append(rest, stream)
			}
		}
		if len(rest) >= len(want) {
			break
		}
		want = rest
	}
	return theirs, nil
}

func (s *Service) mustDirectory(tree realm.TreeID) realmdir.Directory {
	dir, _ := s.directory(tree)
	return dir
}

// pushDirectory pushes the heads the peer lacks or holds older, from what
// this node may push to it (12 §5.3).
func (s *Service) pushDirectory(ctx context.Context, tree realm.TreeID, sess *session, theirs map[addressbook.Digest]position) error {
	dir, ok := s.directory(tree)
	if !ok {
		return ErrUnknownRealm
	}
	env := s.env()
	heads, err := dir.PushSet(env, sess.principal)
	if err != nil {
		return err
	}
	var streams []addressbook.Digest
	for _, head := range heads {
		mine := position{epoch: head.Epoch, sequence: head.Sequence, digest: head.Digest}
		if other, ok := theirs[head.Stream]; !ok || mine.newer(other) {
			streams = append(streams, head.Stream)
		}
	}
	return pushStreams(ctx, dir, env, sess, streams)
}

// pushStreams pushes the named heads of dir the session's account may
// receive, in batches.
func pushStreams(ctx context.Context, dir realmdir.Directory, env realmdir.Env, sess *session, streams []addressbook.Digest) error {
	for len(streams) > 0 {
		bundle, err := dir.PushBundle(env, sess.principal, streams)
		if err != nil {
			return err
		}
		if len(bundle.Records) == 0 {
			return nil
		}
		var pushed PushResponse
		if err := sess.call(ctx, PathPush, PushRequest{Bundle: &bundle}, &pushed); err != nil {
			return err
		}
		// Records go in request order up to the batch limit; drop what was
		// sent and continue with the rest.
		streams = streams[min(len(bundle.Records), len(streams)):]
	}
	return nil
}

// syncTree pulls from, and pushes to, one random current member of this
// node's realm in tree. It returns whether this node turned out to be
// behind.
func (s *Service) syncTree(ctx context.Context, tree realm.TreeID) bool {
	dir, ok := s.directory(tree)
	if !ok {
		return false
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Role != realmstate.RoleMember {
		return false
	}
	if info.Status == realmstate.StatusBehind {
		return true
	}
	if info.Status != realmstate.StatusCurrent {
		return false
	}
	for _, p := range s.memberPeers(dir, home) {
		sess, err := s.open(ctx, home, info.Epoch, p)
		if err != nil {
			continue
		}
		epoch, err := s.exchange(ctx, tree, sess)
		if err == nil && epoch <= info.Epoch && s.collectHandovers(ctx, tree, sess) {
			// The records of the realms just taken verify now.
			_, _ = s.exchange(ctx, tree, sess)
		}
		_ = sess.Close()
		if epoch > info.Epoch || IsForbidden(err) {
			// The peer rotated past this node's epoch: its account here is
			// stale and only catchup answers (11 §10.6).
			_ = s.store.ObserveEpoch(home, max(epoch, info.Epoch+1))
			return true
		}
		if err == nil {
			return false
		}
	}
	return false
}

// pushTree pushes this node's view to up to PushFanout current members, and
// along the tree to the parent and the children (syncLinks).
func (s *Service) pushTree(ctx context.Context, tree realm.TreeID) {
	s.pushTreeTo(ctx, tree, map[identity.NodeID]bool{})
	s.syncLinks(ctx, tree)
}

// pushTreeTo pushes this node's view to current members not in done until
// PushFanout members in done took it, adding each member that takes it. It
// returns how many members it tried that did not take it.
func (s *Service) pushTreeTo(ctx context.Context, tree realm.TreeID, done map[identity.NodeID]bool) int {
	dir, ok := s.directory(tree)
	if !ok {
		return 0
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Status != realmstate.StatusCurrent || info.Role != realmstate.RoleMember {
		return 0
	}
	failed := 0
	for _, p := range s.memberPeers(dir, home) {
		if len(done) >= PushFanout {
			return 0
		}
		if done[p.node] {
			continue
		}
		sess, err := s.open(ctx, home, info.Epoch, p)
		if err != nil {
			failed++
			continue
		}
		if _, err := s.exchange(ctx, tree, sess); err == nil {
			done[p.node] = true
		} else {
			failed++
		}
		_ = sess.Close()
	}
	return failed
}

// announce pushes tree's view right after this node adopted a new epoch:
// until its card republished at the epoch arrives, every other member sees
// it as behind and compiles no route towards it (12 §3.3), so the card goes
// out at once rather than after PushDebounce. A member whose listeners do
// not run the new epoch's accounts yet refuses the connection, and one may
// be briefly unreachable; both are tried again after announceRetry,
// doubling, instead of at the next periodic exchange.
func (s *Service) announce(ctx context.Context, tree realm.TreeID) {
	done := map[identity.NodeID]bool{}
	delay := s.announceRetry
	for attempt := 1; ; attempt++ {
		if s.pushTreeTo(ctx, tree, done) == 0 || attempt >= announceAttempts {
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay *= 2
	}
}

// catchupTree fetches the rotation chain of this node's realm in tree from
// former members through the accounts they keep for this node's epoch
// (stale on them, 11 §10.6) and applies it once two of them answered.
func (s *Service) catchupTree(ctx context.Context, tree realm.TreeID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusBehind {
		return
	}
	// Only members that know of a rotation past this node's epoch count as
	// sources: one still at it has nothing to tell and must not end the
	// catch-up.
	sources := map[identity.NodeID][]realmstate.RotationRecord{}
	for _, p := range rawPeers(dir, s.now(), home, s.Self()) {
		chain, err := s.fetchChain(ctx, home, info.Epoch, p)
		if err != nil || !movedPast(chain, info.Epoch) {
			continue
		}
		sources[p.node] = chain.Records
	}
	if len(sources) == 0 {
		return
	}
	before := info.Epoch
	applied, err := s.store.Catchup(home, sources, s.stateView(tree))
	if err != nil {
		return
	}
	s.afterApplied(ctx, home, before, applied)
}

// movedPast reports whether a catch-up answer tells of a rotation past
// epoch: the answering node holds a later epoch, or its chain has a record
// leaving epoch or a later one. A node the rotation removed answers at the
// epoch it was removed from, with the record that removed it (11 §10.5:
// the removed node is one of the former members a catch-up asks).
func movedPast(chain CatchupResponse, epoch realm.Epoch) bool {
	if chain.Epoch > epoch {
		return true
	}
	for _, record := range chain.Records {
		if record.Header.FromEpoch >= epoch {
			return true
		}
	}
	return false
}

// fetchChain calls catchup on a peer with the key of id at epoch.
func (s *Service) fetchChain(ctx context.Context, id realm.RealmID, epoch realm.Epoch, p peer) (CatchupResponse, error) {
	sess, err := s.open(ctx, id, epoch, p)
	if err != nil {
		return CatchupResponse{}, err
	}
	defer sess.Close()
	var chain CatchupResponse
	if err := sess.call(ctx, PathCatchup, struct{}{}, &chain); err != nil {
		return CatchupResponse{}, err
	}
	if chain.Realm != id {
		return CatchupResponse{}, errWire
	}
	return chain, nil
}

// probeForks looks for concurrent rotations of the epoch this node just
// left (11 §10.5): members that adopted a different record hold a different
// key for the new epoch, so the accounts of the new epoch do not meet, and
// only the old epoch's accounts (stale on both sides) still reach catchup.
// Every record found is applied as if pushed; the convergence rule settles
// them inside the fork window.
func (s *Service) probeForks(ctx context.Context, tree realm.TreeID) {
	dir, ok := s.directory(tree)
	if !ok {
		return
	}
	home := dir.Self()
	info, ok := s.store.Realm(home)
	if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent || info.LastRotation == nil {
		return
	}
	from := info.LastRotation.FromEpoch
	if info.LastRotation.ToEpoch != info.Epoch {
		return
	}
	peers := rawPeers(dir, s.now(), home, s.Self())
	if !s.recentlyRotated(home, info.Epoch) {
		// After the window a concurrent record is a split (or a removed
		// node's late counter-rotation, which the state machine refuses):
		// members on the other side of a long partition never republished
		// here, so they still look behind, and they answer catch-up for the
		// epoch this node left. Only they are asked (11 §10.5).
		peers = s.behindPeers(home, peers)
	}
	known := map[string]bool{}
	for _, record := range s.store.Chain(home, from) {
		if digest, err := record.Digest(); err == nil {
			known[digest] = true
		}
	}
	for _, p := range peers {
		chain, err := s.fetchChain(ctx, home, from, p)
		if err != nil {
			continue
		}
		for _, record := range chain.Records {
			digest, err := record.Digest()
			if err != nil || known[digest] || record.Header.Realm != home || record.Header.FromEpoch != from {
				continue
			}
			known[digest] = true
			s.applyRotation(ctx, record)
		}
	}
}

// behindPeers keeps the peers that are roster members of home still behind
// this node's epoch.
func (s *Service) behindPeers(home realm.RealmID, peers []peer) []peer {
	roster, err := s.store.Members(home)
	if err != nil {
		return nil
	}
	behind := map[identity.NodeID]bool{}
	for _, m := range roster {
		if m.Behind && !m.Self {
			behind[m.Node] = true
		}
	}
	out := peers[:0:0]
	for _, p := range peers {
		if behind[p.node] {
			out = append(out, p)
		}
	}
	return out
}

// pushRotation delivers a rotation record at once to every other node with
// a live inbound in the realm's directory, with the credential of the
// record's old epoch: the key holders that have not rotated yet still accept
// it as their realm account (12 §5.3). Removed nodes whose records are gone
// learn of it through catchup.
func (s *Service) pushRotation(ctx context.Context, record realmstate.RotationRecord) {
	s.pushRotationTo(ctx, record, s.rotationPeers(record.Header.Realm))
}

// rotationPeers is every other node with a live inbound in realm id's
// directory.
func (s *Service) rotationPeers(id realm.RealmID) []peer {
	dir, ok := s.directory(realm.TreeOf(id))
	if !ok || dir.Self() != id {
		return nil
	}
	return rawPeers(dir, s.now(), id, s.Self())
}

// pushRotationTo delivers record to peers, with the credential of the
// record's old epoch.
func (s *Service) pushRotationTo(ctx context.Context, record realmstate.RotationRecord, peers []peer) {
	id := record.Header.Realm
	limit := make(chan struct{}, rotationFanout)
	var wg sync.WaitGroup
	for _, p := range peers {
		wg.Add(1)
		limit <- struct{}{}
		go func(p peer) {
			defer wg.Done()
			defer func() { <-limit }()
			sess, err := s.open(ctx, id, record.Header.FromEpoch, p)
			if err != nil {
				return
			}
			defer sess.Close()
			var response PushResponse
			_ = sess.call(ctx, PathPush, PushRequest{Rotations: []realmstate.RotationRecord{record}}, &response)
		}(p)
	}
	wg.Wait()
}

// afterApplied finishes a change of a realm's keys: the directory follows
// the rotation (12 §3.3, §3.4), this node republishes under the new epoch,
// records written while settling are pushed, and the inbounds are rebuilt.
func (s *Service) afterApplied(ctx context.Context, id realm.RealmID, before realm.Epoch, applied realmstate.Applied) {
	s.afterAppliedBatch(ctx, s.treeOf(id), []appliedRealm{{id: id, before: before, applied: applied}})
}

// appliedRealm is one realm a received record or chain changed.
type appliedRealm struct {
	id      realm.RealmID
	before  realm.Epoch
	applied realmstate.Applied
}

// applyRotations applies rotation records received together, all of tree,
// then makes the directory follow everything they changed at once: a
// cascade shares one removed set and cut, and its realms must be followed
// in one step so the values in force are carried before the removed
// nodes' streams go (realmdir.Directory.ApplyRotations). It returns how
// many records were taken.
func (s *Service) applyRotations(ctx context.Context, tree realm.TreeID, records []realmstate.RotationRecord) int {
	var changed []appliedRealm
	var fresh []realmstate.RotationRecord
	taken := 0
	for _, record := range records {
		id := record.Header.Realm
		before, _ := s.store.Realm(id)
		applied, err := s.store.ApplyRotation(record, s.stateView(tree))
		if err != nil {
			s.park(tree, record, err)
			continue
		}
		taken++
		if applied.KeysChanged {
			s.markRotated(id)
		}
		if !applied.Duplicate {
			fresh = append(fresh, record)
		}
		changed = append(changed, appliedRealm{id: id, before: before.Epoch, applied: applied})
	}
	if len(changed) > 0 {
		s.afterAppliedBatch(ctx, tree, changed)
	}
	s.relayDown(tree, fresh)
	return taken
}

// applyRotation applies one rotation record received from a peer.
func (s *Service) applyRotation(ctx context.Context, record realmstate.RotationRecord) (realmstate.Applied, error) {
	id := record.Header.Realm
	tree := s.treeOf(id)
	before, _ := s.store.Realm(id)
	applied, err := s.store.ApplyRotation(record, s.stateView(tree))
	if err != nil {
		s.park(tree, record, err)
		return applied, err
	}
	if applied.KeysChanged {
		s.markRotated(id)
	}
	s.afterAppliedBatch(ctx, tree, []appliedRealm{{id: id, before: before.Epoch, applied: applied}})
	if !applied.Duplicate {
		s.relayDown(tree, []realmstate.RotationRecord{record})
	}
	return applied, nil
}

// afterAppliedBatch finishes changes of realms' keys in tree: a realm this
// node left at its request is dropped (11 §10.2), one it held as an
// ancestor and was cut or removed from is dropped with what lies below it
// (11 §12), and the directory follows the others in one step, this node
// republishes under the new epochs, records written while settling are
// pushed, the inbounds are rebuilt and the tree is reconciled.
func (s *Service) afterAppliedBatch(ctx context.Context, tree realm.TreeID, changed []appliedRealm) {
	befores := map[realm.RealmID]realm.Epoch{}
	var publish []realmstate.RotationRecord
	// replaced: realms whose key at the epoch this node held was replaced by
	// the convergence rule (11 §10.5 rule 6).
	var replaced []realm.RealmID
	keysChanged := false
	for _, c := range changed {
		info, known := s.store.Realm(c.id)
		if known && info.Status == realmstate.StatusLeft && info.Role == realmstate.RoleMember {
			// A member rotated this node out at its request: it deletes the
			// realm's keys and state now (11 §10.2).
			if result, err := s.store.Leave(c.id, false); err == nil && result.Removed {
				s.forget(realm.TreeOf(c.id))
				s.keysChanged()
				return
			}
		}
		if known && info.Role == realmstate.RoleAncestor && (info.Status == realmstate.StatusKicked || info.Status == realmstate.StatusLeft) {
			// A realm this node held as an ancestor rotated without it: its
			// realm was cut (a release, a detach, a last layer) or it was
			// removed. Nothing of that realm or below it stays here
			// (11 §12 "多余的封装不收"). The directory is cut first, while
			// the realm's keys still read its records: once they are gone
			// nothing would remove the links that kept the realm, and what
			// lies below it, in this node's view (15 tree/release-detach).
			view := s.stateView(tree)
			if last := info.LastRotation; last != nil {
				s.cutFromDirectory(tree, c.id, last.FromEpoch, last.Cut)
			}
			if _, err := s.store.DropBelow(c.id, view); err == nil {
				keysChanged = true
			}
			continue
		}
		s.noteSuspects(c.id, c.applied.Suspects)
		publish = append(publish, c.applied.Publish...)
		if c.applied.KeysChanged {
			if _, seen := befores[c.id]; !seen {
				befores[c.id] = c.before
			}
			if known && info.Epoch == c.before && info.LastRotation != nil && info.LastRotation.ToEpoch == info.Epoch {
				// The directory follows the chosen record as if the
				// realm had only now left the epoch before: the streams
				// of the members it removes go (the losing record may
				// have removed others), and the carried values are
				// rewritten under the chosen key.
				befores[c.id] = info.LastRotation.FromEpoch
				replaced = append(replaced, c.id)
			}
			keysChanged = true
		}
	}
	republished := false
	if len(befores) > 0 {
		republished = s.followAdopted(tree, befores, true)
	}
	if len(replaced) > 0 && s.followReplaced(tree, replaced) {
		republished = true
	}
	if keysChanged {
		s.keysChanged()
		s.refreshRoutes()
	}
	generation := s.store.KeyGeneration()
	if !republished && len(publish) == 0 {
		s.scheduleReconcile(tree)
		return
	}
	// As for a rotation this node wrote (finishRecords): what it announces
	// at the new epoch goes out once its own listeners take that epoch's
	// accounts.
	var jobs []pushJob
	if len(publish) > 0 {
		jobs = s.rotationJobs(tree, publish, s.stateView(tree))
	}
	s.goWork(func(ctx context.Context) {
		s.awaitInstalled(ctx, generation)
		s.runJobs(ctx, tree, jobs, nil)
		if republished {
			s.announce(ctx, tree)
		}
		s.reconcileTree(ctx, tree)
	})
}

// followReplaced republishes this node's own records when the convergence
// rule replaced its realm's key at the same epoch (11 §10.5 rule 6): those
// records, MACed with the losing key, carry the current epoch and so are
// never due, yet no longer verify for anyone holding the chosen key; this
// node looked behind to them until its 12 h refresh (15 tier/matrix: both
// members of E behind for good after two concurrent cascades). The carried
// values of the other realms are rewritten as the directory follows the
// chosen record (afterAppliedBatch). It reports whether any was
// republished.
func (s *Service) followReplaced(tree realm.TreeID, replaced []realm.RealmID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir, held := s.dirs[tree]
	if !held || !slices.Contains(replaced, dir.Self()) {
		return false
	}
	s.forceDue = true
	defer func() { s.forceDue = false }()
	return s.publishLocked(tree)
}

// followRotation applies the realm's last adopted rotation to its
// directory and republishes this node's records. It reports whether any
// record was republished; the caller announces them (announce).
func (s *Service) followRotation(id realm.RealmID, before realm.Epoch) bool {
	return s.followAdopted(s.treeOf(id), map[realm.RealmID]realm.Epoch{id: before}, true)
}
