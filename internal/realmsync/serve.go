package realmsync

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// Conn is an admitted realm-channel connection as the data plane hands it
// over (dataplane.RealmConn satisfies it). Principal re-reads the current
// principal table and must be called for every request: ok is false once the
// account is gone, its class changed, or its key was replaced.
type Conn interface {
	net.Conn
	Service() string
	Principal() (realm.Principal, bool)
	Handle() string
	Source() netip.Addr
}

// ErrServiceUnavailable reports a realm-channel service this build does not
// serve: control is remote full control (14 WP2.10) and transit is port
// mapping (M4).
var ErrServiceUnavailable = errors.New("realmsync: realm-channel service is not available")

const (
	// idleTimeout closes a connection with no request for this long.
	idleTimeout = 2 * time.Minute
	// requestTimeout bounds reading one request and writing its response.
	requestTimeout = 60 * time.Second
)

type streamKey struct {
	handle string
	source netip.Prefix
}

// sourcePrefix groups IPv6 sources by /64 and IPv4 by address, as the data
// plane's per-source limits do.
func sourcePrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if !addr.IsValid() {
		return netip.Prefix{}
	}
	bits := 32
	if addr.Is6() {
		bits = 64
	}
	prefix, _ := addr.Prefix(bits)
	return prefix
}

// ServeConn serves one realm-channel connection until the peer closes it,
// it idles out, the principal stops resolving, or ctx ends. Only the sync
// service is served here.
func (s *Service) ServeConn(ctx context.Context, conn Conn) error {
	if conn == nil {
		return ErrServiceUnavailable
	}
	defer conn.Close()
	if conn.Service() != xraybridge.ServiceSync {
		return ErrServiceUnavailable
	}
	key := streamKey{handle: conn.Handle(), source: sourcePrefix(conn.Source())}
	if !s.enterStream(key) {
		return nil
	}
	defer s.leaveStream(key)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	limited := &requestLimiter{reader: conn}
	reader := bufio.NewReaderSize(limited, 32<<10)
	writer := bufio.NewWriterSize(conn, 32<<10)
	for {
		if ctx.Err() != nil {
			return nil
		}
		// Headers are bounded by the header budget plus what the buffer
		// already holds; the body gets its own budget below.
		limited.reset(MaxHeaderBytes)
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := reader.Peek(1); err != nil {
			return nil
		}
		_ = conn.SetDeadline(time.Now().Add(requestTimeout))
		request, err := http.ReadRequest(reader)
		if err != nil {
			return nil
		}
		// The body may be larger than the header budget.
		limited.reset(MaxBodyBytes + MaxHeaderBytes)
		body, err := readBody(request.Body, request.ContentLength)
		if err != nil {
			// Closing the body would drain it; the connection ends instead.
			_ = writeResponse(writer, http.StatusRequestEntityTooLarge, errorBody{Error: CodeBadRequest})
			return nil
		}
		_ = request.Body.Close()
		// The principal is read for this request, never cached from the
		// first one (12 §10.3).
		principal, ok := conn.Principal()
		if !ok {
			_ = writeResponse(writer, http.StatusForbidden, errorBody{Error: CodeForbidden})
			return nil
		}
		status, response := s.handle(ctx, principal, key.source, request, body)
		if err := writeResponse(writer, status, response); err != nil {
			return nil
		}
		if request.Close {
			return nil
		}
	}
}

func (s *Service) enterStream(key streamKey) bool {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.streams[key] >= MaxStreamsPerPrincipal {
		return false
	}
	s.streams[key]++
	return true
}

func (s *Service) leaveStream(key streamKey) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.streams[key] <= 1 {
		delete(s.streams, key)
		return
	}
	s.streams[key]--
}

// allowSummary applies the summary rate (12 §6.2) to one (principal,
// source) as a bucket of SummaryBurst calls refilled at one per
// SummaryInterval (see SummaryBurst for why it is not one call per
// interval). s.summaries holds, per key, the time at which the bucket is
// full again; a key whose bucket is full is dropped. A refusal returns how
// long until the next call is served, never more than SummaryInterval.
func (s *Service) allowSummary(key streamKey) (bool, time.Duration) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	now := s.now()
	for known, full := range s.summaries {
		if !full.After(now) {
			delete(s.summaries, known)
		}
	}
	full, ok := s.summaries[key]
	if !ok {
		full = now
	}
	if next := full.Add(-(SummaryBurst - 1) * SummaryInterval); next.After(now) {
		return false, next.Sub(now)
	}
	s.summaries[key] = full.Add(SummaryInterval)
	return true, 0
}

func refuse(status int, code string) (int, any) { return status, errorBody{Error: code} }

// handle dispatches one request by path and principal class (12 §10.2):
// stale accounts reach catchup, and push only rotation records of the epoch
// this node has just left (servePriorPush); grant accounts never deliver
// rotations or leave requests.
func (s *Service) handle(ctx context.Context, p realm.Principal, source netip.Prefix, request *http.Request, body []byte) (int, any) {
	if request.Method != http.MethodPost {
		return refuse(http.StatusMethodNotAllowed, CodeBadRequest)
	}
	switch p.Class {
	case realm.ClassRealm, realm.ClassGrant, realm.ClassStale:
	default:
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	if p.Validate() != nil {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	if request.URL.Path == PathCatchup {
		return s.serveCatchup(p, body)
	}
	if request.URL.Path == PathPush && (p.Class == realm.ClassStale || p.Class == realm.ClassRealm) && s.previousEpoch(p) {
		return s.servePriorPush(ctx, p, body)
	}
	if p.Class == realm.ClassStale || !s.currentEpoch(p) {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	dir, ok := s.directory(p.Tree)
	if !ok || dir.Self() != p.Realm {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	switch request.URL.Path {
	case PathSummary:
		return s.serveSummary(dir, p, source, body)
	case PathFetch:
		return s.serveFetch(dir, p, body)
	case PathPush:
		return s.servePush(ctx, p, body)
	case PathLeave:
		return s.serveLeave(ctx, p, body)
	case PathTree:
		return s.serveTree(ctx, p, body)
	case PathHandovers:
		return s.serveHandovers(p, source, body)
	}
	return refuse(http.StatusNotFound, CodeNotFound)
}

// currentEpoch reports whether a realm or grant principal was derived at the
// epoch of its realm this node holds now. The data plane demotes a replaced
// epoch's accounts to stale only when it applies the new realm generation;
// until then, and for as long as that apply keeps failing, the old account
// still resolves as realm or grant. A kicked node must not use that window:
// there is no grace period and an old epoch reaches catchup only (11 §10.7,
// 12 §12.2), so the service checks the epoch itself.
//
// A forward grant is a function of both epochs (11 §4.2), so a grant account
// is current only while this node holds the grantee's key at the grantee
// epoch the account was derived for, as the inbound compiler derives it: a
// member kicked out of the grantee still holds the old grant, and the
// grantee's rotation alone must end it here too.
func (s *Service) currentEpoch(p realm.Principal) bool {
	info, ok := s.store.Realm(p.Realm)
	if !ok || info.Epoch != p.Epoch {
		return false
	}
	if p.Class != realm.ClassGrant {
		return true
	}
	keys := s.store.KeyRing()
	if keys == nil {
		return false
	}
	grantee, ok := keys.Current(p.Grantee)
	return ok && grantee.Epoch == p.GranteeEpoch
}

// previousEpoch reports whether a principal was derived at the epoch of its
// realm this node has just left: this node holds the realm at the next one.
func (s *Service) previousEpoch(p realm.Principal) bool {
	info, ok := s.store.Realm(p.Realm)
	return ok && info.Role == realmstate.RoleMember && p.Epoch+1 == info.Epoch
}

// servePriorPush takes rotation records of the epoch this node has just left
// from a principal of that epoch (11 §10.5 rule 1). Two members that rotate
// at once each push their record with the old epoch's account, and whoever
// applied the other record first already holds that account as stale: were
// the push refused, every node would keep the record it saw first and the
// realm would fork silently. A record taken here is judged with the one
// already adopted (realmstate.ApplyRotation: the fork window, the disputed
// initiators, resolve), so a removed member's counter-rotation can only do
// what the convergence rule allows. Nothing else is accepted: no directory
// batch, no record of another realm or epoch.
func (s *Service) servePriorPush(ctx context.Context, p realm.Principal, body []byte) (int, any) {
	var request PushRequest
	if decodeStrict(body, &request) != nil || len(request.Rotations) > MaxRotationsPerPush {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	if request.Bundle != nil || len(request.Rotations) == 0 {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	dir, ok := s.directory(p.Tree)
	if !ok || dir.Self() != p.Realm {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	response := PushResponse{}
	for _, record := range request.Rotations {
		if record.Header.Realm != p.Realm || record.Header.FromEpoch != p.Epoch {
			continue
		}
		if _, err := s.applyRotation(ctx, record); err == nil {
			response.Rotations++
		}
	}
	info, _ := s.store.Realm(p.Realm)
	response.Epoch = info.Epoch
	return http.StatusOK, response
}

func (s *Service) serveSummary(dir realmdir.Directory, p realm.Principal, source netip.Prefix, body []byte) (int, any) {
	var request SummaryRequest
	if decodeStrict(body, &request) != nil {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	if request.View != dir.Self() {
		return refuse(http.StatusNotFound, CodeNotFound)
	}
	// Every member uses the same realm account, so the rate is per
	// (principal, source), as 12 §6.2 counts it.
	handle, _ := p.Handle()
	if ok, wait := s.allowSummary(streamKey{handle: handle, source: source}); !ok {
		return http.StatusTooManyRequests, errorBody{Error: CodeRateLimited, RetryAfter: retrySeconds(wait)}
	}
	heads, err := dir.Summary(s.env(), p)
	if err != nil {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	info, _ := s.store.Realm(dir.Self())
	if heads == nil {
		heads = []realmdir.Head{}
	}
	return http.StatusOK, SummaryResponse{Realm: dir.Self(), Epoch: info.Epoch, Heads: heads}
}

func (s *Service) serveFetch(dir realmdir.Directory, p realm.Principal, body []byte) (int, any) {
	var request FetchRequest
	if decodeStrict(body, &request) != nil || len(request.Streams) > MaxStreamsPerFetch {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	bundle, err := dir.Fetch(s.env(), p, request.Streams)
	if err != nil {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	return http.StatusOK, FetchResponse{Bundle: bundle}
}

// servePush ingests a batch with the source the account proves (12 §3.2):
// a realm account vouches for this node's realm, a grant account for
// nothing, so a descendant pushes only what this node verifies by MAC.
// Rotation and hand-over records come from realm and grant accounts of this
// node's tree, for realms it holds there: a rotation proves itself by the
// MAC of the epoch it leaves and its signature, a hand-over by its signature
// and the tree (realmstate.Store.ApplyHandover), so a descendant's member
// can deliver its realm's rotation up to the ancestors holding the key
// (11 §10.2).
func (s *Service) servePush(ctx context.Context, p realm.Principal, body []byte) (int, any) {
	var request PushRequest
	if decodeStrict(body, &request) != nil || len(request.Rotations) > MaxRotationsPerPush || len(request.Handovers) > MaxHandoversPerPush {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	if (len(request.Rotations) > 0 || len(request.Handovers) > 0) && p.Class != realm.ClassRealm && p.Class != realm.ClassGrant {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	if p.Class == realm.ClassGrant && slices.ContainsFunc(request.Rotations, func(r realmstate.RotationRecord) bool { return r.Header.Realm == p.Realm }) {
		// A descendant delivers the rotations of its own realm and below,
		// never of the realm that granted it.
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	response := PushResponse{}
	var held []realmstate.RotationRecord
	for _, record := range request.Rotations {
		if info, ok := s.store.Realm(record.Header.Realm); ok && info.Tree == p.Tree {
			held = append(held, record)
		}
	}
	response.Rotations = s.applyRotations(ctx, p.Tree, held)
	for _, record := range request.Handovers {
		result, err := s.store.ApplyHandover(p.Tree, record, s.stateView(p.Tree))
		if err != nil {
			continue
		}
		response.Handovers++
		response.Taken = append(response.Taken, result.Held...)
		for _, key := range record.Header.Keys {
			s.noteSuspects(key.Realm, result.Suspects)
		}
		if len(result.Installed) > 0 {
			s.keysChanged()
			s.scheduleReconcile(p.Tree)
		}
	}
	if request.Bundle != nil {
		result, err := s.ingest(ctx, p.Tree, realmdir.FromServedPeer(p), *request.Bundle)
		if err != nil {
			return refuse(http.StatusBadRequest, CodeBadRequest)
		}
		response.Applied, response.Duplicate, response.Skipped = result.Applied, result.Duplicate, len(result.Skipped)
		if result.Applied > 0 {
			s.schedulePush(p.Tree)
		}
	}
	info, _ := s.store.Realm(p.Realm)
	response.Epoch = info.Epoch
	return http.StatusOK, response
}

// serveLeave executes another member's signed leave request: this node
// rotates the leaver out and pushes the record at once (11 §10.2). The
// leaver itself never generates the next key.
func (s *Service) serveLeave(ctx context.Context, p realm.Principal, body []byte) (int, any) {
	if p.Class != realm.ClassRealm {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	var request LeaveDelivery
	if decodeStrict(body, &request) != nil || request.Request.Realm != p.Realm || request.Request.Epoch != p.Epoch {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	_, err := s.writeBatch(p.Tree, func(view realmstate.View) (realmstate.RotationRecord, error) {
		return s.store.RotateForLeave(request.Request, view)
	})
	if err != nil {
		return refuse(http.StatusConflict, CodeUnavailable)
	}
	after, _ := s.store.Realm(p.Realm)
	return http.StatusOK, LeaveResponse{Epoch: after.Epoch}
}

// serveTree acts on a release or dissolution request (11 §11.3). On a
// member of the child, reached with the child's realm account, the child
// rotates with every ancestor cut; on a member of the dissolved realm's
// parent, reached with the dissolved realm's grant, the dissolved realm is
// dropped. Who asked is checked against this node's view (realmstate).
func (s *Service) serveTree(_ context.Context, p realm.Principal, body []byte) (int, any) {
	var delivery TreeDelivery
	if decodeStrict(body, &delivery) != nil {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	request := delivery.Request
	if info, ok := s.store.Realm(request.Realm); !ok || info.Tree != p.Tree {
		// A request names a realm of the principal's tree only: an account
		// of one tree never acts on a realm this node keeps in another.
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	switch {
	case p.Class == realm.ClassRealm && p.Realm == request.Realm:
		_, err := s.writeBatch(p.Tree, func(view realmstate.View) (realmstate.RotationRecord, error) {
			return s.store.ExecuteTreeRequest(request, view)
		})
		if err != nil {
			return refuse(http.StatusConflict, CodeUnavailable)
		}
	case p.Class == realm.ClassGrant && request.Kind == realmstate.TreeDissolve && p.Grantee == request.Realm:
		info, _ := s.store.Realm(request.Realm)
		view := s.stateView(p.Tree)
		if _, err := s.store.DropDissolved(request, view); err != nil {
			return refuse(http.StatusConflict, CodeUnavailable)
		}
		s.cutFromDirectory(p.Tree, request.Realm, info.Epoch, realmstate.CutAbove(request.Realm, view))
		s.keysChanged()
		s.refreshRoutes()
	default:
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	info, _ := s.store.Realm(p.Realm)
	return http.StatusOK, TreeResponse{Epoch: info.Epoch}
}

// serveCatchup returns the rotation chain the principal may fetch, decided
// by the principal alone (realm.Principal.CatchupScope), never by the
// request: a former grant gets the grantee's chain, never this realm's.
func (s *Service) serveCatchup(p realm.Principal, body []byte) (int, any) {
	var request struct{}
	if len(body) > 0 && decodeStrict(body, &request) != nil {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	chain, from, ok := p.CatchupScope()
	if !ok {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	dir, held := s.directory(p.Tree)
	if !held || dir.Self() != p.Realm {
		return refuse(http.StatusForbidden, CodeForbidden)
	}
	info, known := s.store.Realm(chain)
	if !known {
		return refuse(http.StatusNotFound, CodeNotFound)
	}
	records := s.store.Chain(chain, from)
	if records == nil {
		records = []realmstate.RotationRecord{}
	}
	return http.StatusOK, CatchupResponse{Realm: chain, Epoch: info.Epoch, Records: records}
}

// requestLimiter fails reads past a per-request budget, bounding headers
// and bodies before any parsing allocates for them.
type requestLimiter struct {
	reader    io.Reader
	remaining int64
}

var errRequestTooLarge = errors.New("realmsync: request exceeds the size limit")

func (l *requestLimiter) reset(budget int64) { l.remaining = budget }

func (l *requestLimiter) Read(p []byte) (int, error) {
	if l.remaining <= 0 {
		return 0, errRequestTooLarge
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.reader.Read(p)
	l.remaining -= int64(n)
	return n, err
}
