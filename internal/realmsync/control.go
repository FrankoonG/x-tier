package realmsync

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// Remote full control (11 §14, 14 WP2.10). A member's daemon reaches another
// node it has full control of through that node's node inbound, with the
// account derived from the target realm's current key, and names the control
// service (control.xtier.invalid:1). The connection carries HTTP/1.1 with the
// target's /v1/domain/* contract. The target trusts nothing but the principal
// Xray authenticated: only a current-epoch realm account of its own realm in
// that tree may call control, checked again for every request, and the
// request is run by the target's control server and never relayed to a third
// node. There is no request signature on top of Xray (11 §14.3, owner
// decision 3); the self-reported origin NodeID is for display only.

// Limits and headers of the control service.
const (
	// MaxControlBodyBytes bounds a control request body; it equals the
	// control server's request limit.
	MaxControlBodyBytes = 1 << 20
	// MaxControlResponseBytes bounds a control response body; it equals
	// controlapi.MaxResponseBytes.
	MaxControlResponseBytes = 4 << 20
	// MaxControlStreams bounds concurrent control connections of one
	// principal from one source prefix.
	MaxControlStreams = 8
	// ControlRequestTimeout bounds one control request on the target, from
	// its first byte to the end of the response. It covers the control
	// server's mutation budget.
	ControlRequestTimeout = 45 * time.Second
	// controlDialTimeout bounds reaching the target.
	controlDialTimeout = 10 * time.Second
	// ControlHost is the Host of every control request.
	ControlHost = "control" + xraybridge.ReservedTargetSuffix
	// OriginNodeHeader carries the caller's self-reported NodeID. It is
	// shown in the target's audit record and never authorises anything
	// (11 §14.1, 14 P8).
	OriginNodeHeader = "X-Xtier-Origin-Node"
	// controlPathPrefix is the only path family the control service serves.
	controlPathPrefix = "/v1/domain/"
	// controlStreamPrefix keeps control connections out of the sync
	// service's per-principal stream count.
	controlStreamPrefix = "control\x00"
)

var (
	// ErrNotFullControl reports a target this node has no full control of
	// in any tree it is a current member of: unknown, in another realm, a
	// sibling, or this node is itself behind, kicked or leaving.
	ErrNotFullControl = errors.New("realmsync: this node does not have full control of the target node")
	// ErrControlSelf reports a remote control request addressed to this
	// node itself.
	ErrControlSelf = errors.New("realmsync: remote control target is this node")
	// ErrControlRequest reports a control request this side will not send.
	ErrControlRequest = errors.New("realmsync: invalid remote control request")
	// ErrControlOutcomeUnknown reports a control request that may have
	// reached the target without a complete answer: a mutation's outcome
	// is unknown and must be read back before a retry.
	ErrControlOutcomeUnknown = errors.New("realmsync: remote control request outcome is unknown")
)

// ControlCaller is what the target knows about a control request's caller:
// the principal Xray authenticated, read for this request, and the NodeID
// the caller claims, for display only.
type ControlCaller struct {
	Principal realm.Principal
	// Handle is the account handle (not secret, 12 §9.3).
	Handle string
	// Source is the connection's source address, for display only.
	Source netip.Addr
	// ClaimedNode is the caller's self-reported NodeID, empty when absent
	// or malformed. It is never used to authorise.
	ClaimedNode identity.NodeID
}

// ControlHandler runs one remote control request on the target (the control
// server). The request body is already read and bounded; w buffers at most
// MaxControlResponseBytes.
type ControlHandler func(w http.ResponseWriter, r *http.Request, caller ControlCaller)

// ControlRequest is one /v1/domain/* request for another node.
type ControlRequest struct {
	Method      string
	Path        string
	ContentType string
	Body        []byte
}

// ControlResponse is the target's answer as it sent it.
type ControlResponse struct {
	Status      int
	ContentType string
	Body        []byte
}

// controlAllowed is the target's check of a caller (12 §10.2, 11 §14.1): a
// valid realm-class principal of this node's realm in its tree, at the
// epoch this node holds now, while this node is a current member. The data
// plane demotes a replaced epoch only when it applies the next generation,
// and a node that is itself behind cannot tell a kicked caller from a
// member, so both states refuse. A node leaving the realm no longer takes
// orders from it: its operator has withdrawn the trust, and the realm keeps
// its accounts only until a member rotates.
func (s *Service) controlAllowed(p realm.Principal) bool {
	if p.Class != realm.ClassRealm || p.Tier != realm.TierFullControl || p.Validate() != nil {
		return false
	}
	info, ok := s.store.Realm(p.Realm)
	if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent || info.Leaving || info.Epoch != p.Epoch {
		return false
	}
	dir, held := s.directory(p.Tree)
	return held && dir.Self() == p.Realm
}

// ServeControl serves one control connection until the caller closes it, it
// idles out, the principal stops qualifying, or ctx ends. Every request is
// checked against the principal table as it is now, never as it was when the
// connection opened (12 §10.3).
func (s *Service) ServeControl(ctx context.Context, conn Conn, handler ControlHandler) error {
	if conn == nil {
		return ErrServiceUnavailable
	}
	defer conn.Close()
	if conn.Service() != xraybridge.ServiceControl || handler == nil {
		return ErrServiceUnavailable
	}
	key := streamKey{handle: controlStreamPrefix + conn.Handle(), source: sourcePrefix(conn.Source())}
	if !s.enterControlStream(key) {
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
		limited.reset(MaxHeaderBytes)
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		if _, err := reader.Peek(1); err != nil {
			return nil
		}
		_ = conn.SetDeadline(time.Now().Add(ControlRequestTimeout))
		request, err := http.ReadRequest(reader)
		if err != nil {
			return nil
		}
		limited.reset(MaxControlBodyBytes + MaxHeaderBytes)
		body, err := readControlBody(request.Body, request.ContentLength)
		if err != nil {
			_ = writeResponse(writer, http.StatusRequestEntityTooLarge, errorBody{Error: CodeBadRequest})
			return nil
		}
		_ = request.Body.Close()
		principal, ok := conn.Principal()
		if !ok || !s.controlAllowed(principal) {
			_ = writeResponse(writer, http.StatusForbidden, errorBody{Error: CodeForbidden})
			return nil
		}
		if !validControlRequest(request.Method, request.URL.Path, request.URL.RawQuery, request.URL.RawPath, request.URL.Fragment) {
			_ = writeResponse(writer, http.StatusBadRequest, errorBody{Error: CodeBadRequest})
			return nil
		}
		caller := ControlCaller{Principal: principal, Handle: conn.Handle(), Source: conn.Source(), ClaimedNode: claimedNode(request.Header)}
		status, contentType, payload := runControl(ctx, handler, request, body, caller)
		if err := writeControlResponse(writer, status, contentType, payload); err != nil {
			return nil
		}
		if request.Close {
			return nil
		}
	}
}

// enterControlStream counts a control connection against MaxControlStreams.
func (s *Service) enterControlStream(key streamKey) bool {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	if s.streams[key] >= MaxControlStreams {
		return false
	}
	s.streams[key]++
	return true
}

func validControlRequest(method, path, query, rawPath, fragment string) bool {
	switch method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	return query == "" && rawPath == "" && fragment == "" && strings.HasPrefix(path, controlPathPrefix) &&
		!strings.ContainsAny(path, "?#\\\x00") && !strings.Contains(path, "/../") && !strings.HasSuffix(path, "/..")
}

func claimedNode(header http.Header) identity.NodeID {
	values := header.Values(OriginNodeHeader)
	if len(values) != 1 {
		return ""
	}
	node, err := identity.ParseNodeID(values[0])
	if err != nil {
		return ""
	}
	return node
}

func readControlBody(body io.Reader, declared int64) ([]byte, error) {
	if declared > MaxControlBodyBytes {
		return nil, errWire
	}
	data, err := io.ReadAll(io.LimitReader(body, MaxControlBodyBytes+1))
	if err != nil || len(data) > MaxControlBodyBytes {
		return nil, errWire
	}
	return data, nil
}

// runControl hands one request to the handler with its own deadline and
// collects the bounded answer. A panicking handler answers 500.
func runControl(ctx context.Context, handler ControlHandler, request *http.Request, body []byte, caller ControlCaller) (status int, contentType string, payload []byte) {
	requestCtx, cancel := context.WithTimeout(ctx, ControlRequestTimeout)
	defer cancel()
	inner := request.WithContext(requestCtx)
	inner.Body = io.NopCloser(bytes.NewReader(body))
	inner.ContentLength = int64(len(body))
	inner.RequestURI = ""
	inner.RemoteAddr = ""
	recorder := &controlRecorder{header: http.Header{}}
	defer func() {
		if recover() != nil {
			status, contentType, payload = http.StatusInternalServerError, "application/json", []byte(`{"error":"unavailable"}`)
		}
	}()
	handler(recorder, inner, caller)
	if recorder.overflow {
		return http.StatusInternalServerError, "application/json", []byte(`{"error":"unavailable"}`)
	}
	if recorder.status == 0 {
		recorder.status = http.StatusOK
	}
	return recorder.status, recorder.header.Get("Content-Type"), recorder.body.Bytes()
}

// controlRecorder buffers a handler's answer up to MaxControlResponseBytes.
type controlRecorder struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	overflow bool
}

func (r *controlRecorder) Header() http.Header { return r.header }

func (r *controlRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
}

func (r *controlRecorder) Write(data []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	if r.body.Len()+len(data) > MaxControlResponseBytes {
		r.overflow = true
		return len(data), nil
	}
	return r.body.Write(data)
}

func writeControlResponse(w *bufio.Writer, status int, contentType string, body []byte) error {
	if status < 100 || status > 599 {
		status, contentType, body = http.StatusInternalServerError, "application/json", []byte(`{"error":"unavailable"}`)
	}
	if contentType == "" {
		contentType = "application/json"
	}
	response := http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {contentType}, "Cache-Control": {"no-store"}},
		ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body)),
	}
	if err := response.Write(w); err != nil {
		return err
	}
	return w.Flush()
}

// controlTarget finds how this node may reach target with full control: the
// first tree, in order, in which this node is a current member and
// realm.Evaluate gives full_control over the target's realm (10 §4.2, the
// single source of tiers). It returns the target's realm, the epoch of the
// key to derive the account from, and the target's inbounds.
func (s *Service) controlTarget(target identity.NodeID) (realm.RealmID, realm.Epoch, peer, error) {
	if target == s.Self() {
		return "", 0, peer{}, ErrControlSelf
	}
	now := s.now()
	for _, tree := range s.Trees() {
		dir, ok := s.directory(tree)
		if !ok {
			continue
		}
		home := dir.Self()
		info, ok := s.store.Realm(home)
		if !ok || info.Role != realmstate.RoleMember || info.Status != realmstate.StatusCurrent || info.Leaving {
			continue
		}
		view, err := dir.View(s.env())
		if err != nil {
			continue
		}
		targetRealm, ok := view.Tree.RealmOf(target)
		if !ok {
			continue
		}
		if decision := realm.Evaluate(home, targetRealm, view.Tree); decision.Tier != realm.TierFullControl {
			continue
		}
		key, ok := s.store.KeyRing().Current(targetRealm)
		if !ok || (targetRealm == home && key.Epoch != info.Epoch) {
			continue
		}
		return targetRealm, key.Epoch, controlPeer(view, dir, now, targetRealm, target, s.Self()), nil
	}
	return "", 0, peer{}, ErrNotFullControl
}

// controlPeer lists the target's stream inbounds: the current ones from the
// view, or, while its card is not yet at the realm's epoch (right after a
// rotation), the newest it published.
func controlPeer(view realmdir.View, dir realmdir.Directory, now time.Time, id realm.RealmID, target, self identity.NodeID) peer {
	if rv, ok := view.Realm(id); ok {
		for _, m := range rv.Members {
			if m.Node != target {
				continue
			}
			var inbounds []realmdir.InboundLocator
			for _, in := range m.Inbounds {
				if in.Network.Stream && in.NodeID == target {
					inbounds = append(inbounds, in)
				}
			}
			if len(inbounds) > 0 {
				return peer{node: target, inbounds: inbounds}
			}
		}
	}
	for _, p := range rawPeers(dir, now, id, self) {
		if p.node == target {
			return p
		}
	}
	return peer{node: target}
}

// RemoteControl sends one /v1/domain/* request to target over the realm
// channel and returns its answer (11 §14.1). It refuses targets this node
// has no full control of; it never caches, retries or relays. Errors:
// ErrControlSelf, ErrNotFullControl, ErrControlRequest, ErrUnreachable (no
// inbound of the target answered: the request was not delivered),
// ErrControlOutcomeUnknown (the request may have been delivered) and
// ErrClosed.
func (s *Service) RemoteControl(ctx context.Context, target identity.NodeID, request ControlRequest) (ControlResponse, error) {
	if s.isClosed() {
		return ControlResponse{}, ErrClosed
	}
	if !validControlRequest(request.Method, request.Path, "", "", "") || len(request.Body) > MaxControlBodyBytes {
		return ControlResponse{}, ErrControlRequest
	}
	id, epoch, p, err := s.controlTarget(target)
	if err != nil {
		return ControlResponse{}, err
	}
	sess, err := s.openControl(ctx, id, epoch, p)
	if err != nil {
		return ControlResponse{}, ErrUnreachable
	}
	defer sess.Close()
	return sess.control(ctx, s.Self(), request)
}

func (s *Service) isClosed() bool {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	return s.closed
}

// openControl dials one of the peer's inbounds for the control service with
// the key of id at epoch.
func (s *Service) openControl(ctx context.Context, id realm.RealmID, epoch realm.Epoch, p peer) (*session, error) {
	if s.dialer == nil {
		return nil, ErrDial
	}
	for _, locator := range p.inbounds {
		credential, err := s.credential(id, epoch, p.node, locator)
		if err != nil {
			continue
		}
		for _, address := range orderedAddresses(locator) {
			dialCtx, cancel := context.WithTimeout(ctx, controlDialTimeout)
			conn, err := s.dialer.DialService(dialCtx, Target{Node: p.node, Locator: locator, Address: address, Credential: credential}, xraybridge.ServiceControl)
			cancel()
			if err == nil {
				return &session{conn: conn, reader: bufio.NewReaderSize(conn, 32<<10), writer: bufio.NewWriterSize(conn, 32<<10),
					principal: credential.Principal(), peer: p.node}, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	}
	return nil, ErrDial
}

// control sends one control request on the session and reads the answer.
// Once the connection is open, any failure leaves the outcome unknown.
func (c *session) control(ctx context.Context, origin identity.NodeID, request ControlRequest) (ControlResponse, error) {
	deadline := time.Now().Add(ControlRequestTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = c.conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	outgoing, err := http.NewRequest(request.Method, "http://"+ControlHost+request.Path, bytes.NewReader(request.Body))
	if err != nil {
		return ControlResponse{}, ErrControlRequest
	}
	if len(request.Body) > 0 {
		contentType := request.ContentType
		if contentType == "" {
			contentType = "application/json"
		}
		outgoing.Header.Set("Content-Type", contentType)
	}
	outgoing.Header.Set(OriginNodeHeader, origin.String())
	outgoing.Close = true
	if err := outgoing.Write(c.writer); err != nil {
		return ControlResponse{}, ErrControlOutcomeUnknown
	}
	if err := c.writer.Flush(); err != nil {
		return ControlResponse{}, ErrControlOutcomeUnknown
	}
	response, err := http.ReadResponse(c.reader, outgoing)
	if err != nil {
		return ControlResponse{}, ErrControlOutcomeUnknown
	}
	defer response.Body.Close()
	if response.ContentLength > MaxControlResponseBytes {
		return ControlResponse{}, ErrControlOutcomeUnknown
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, MaxControlResponseBytes+1))
	if err != nil || len(body) > MaxControlResponseBytes {
		return ControlResponse{}, ErrControlOutcomeUnknown
	}
	return ControlResponse{Status: response.StatusCode, ContentType: response.Header.Get("Content-Type"), Body: body}, nil
}
