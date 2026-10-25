// Command xtierprobe is a test-only tool (15 §4.4, 14 WP2.11); it is never
// part of a release. Given a copy of a node's state and a target NodeID, it
// dials every inbound the target published, as that state's directories
// hold them, with every credential the state can compute (each realm key
// and superseded key it holds, each forward grant), and asks each realm
// service once: carrier, sync, control, transit and catch-up (12 §10.2). It
// prints one line per attempt saying whether the target accepted it.
//
// A node's own route compiler never tries a path it has no right to, so
// only a probe like this shows that the target's inbound itself refuses
// (15 §1 rule 4). It reads real key material: credentials stay in their
// redacting carriers until an outbound is built in memory, the output names
// credentials only by realm and epoch, and the state copy is opened
// read-only where it can be (a restored state writes its first open to the
// copy, never to the node's own state).
//
// Usage:
//
//	xtierprobe --config <copy>/xtier.json --target <node-id> --json
//	    [--inbounds-from <other copy>/xtier.json] [--control-relay <node-id>]
//	    [--transit-to <node-id>] [--handoff-to <node-id>]
//
// Each published inbound is reached at the first of its addresses that
// answers, public addresses first (13 §4.2). --inbounds-from reads the
// published inbounds of the target, and of the --transit-to node, from
// another state copy when the probing state does not see them (10 §5: an
// invisible node still has every credential tried against it); the
// credentials stay those of --config. --control-relay asks the target, once
// per credential, for a control request naming another node onward
// (service control_relay; 11 §14.1: control is never passed on).
// --transit-to asks the target for a port mapping to, and one nested dial
// towards, that node's published inbound (services transit_map and
// nesting; 13 §5.4, 10 §3.6). --handoff-to opens one rendr session over a
// carrier whose business OPEN names that node as its Exit (service
// handoff; 13 §8.2): accepted when the target answers it, refused when it
// resets the session unanswered, as the hand-off rules of 12 §10.2 do.
//
// The JSON contract is the one x-tier-regress pkg/xprobe codes against.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/realmsync"
	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/statestore"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// Outcomes of one attempt (x-tier-regress pkg/xprobe).
const (
	outcomeAccepted   = "accepted"
	outcomeStaleOnly  = "stale_catchup_only"
	outcomeXrayReject = "xray_rejected"
	outcomeBridgeDeny = "bridge_refused"
	outcomeNoRoute    = "unreachable"
)

// Services probed, in order. Catch-up is a call of the sync service.
const serviceCatchup = "catchup"

// Optional services: a control request naming another node, a map request
// and a nested dial towards another node.
const (
	serviceControlRelay = "control_relay"
	serviceTransitMap   = "transit_map"
	serviceNesting      = "nesting"
	serviceHandoff      = "handoff"
)

var services = []string{serviceCatchup, xraybridge.ServiceSync, xraybridge.ServiceControl, xraybridge.ServiceCarrier, xraybridge.ServiceTransit}

const (
	defaultTimeout = 150 * time.Second
	tcpTimeout     = 5 * time.Second
	answerTimeout  = 8 * time.Second
	// heldOpen is how long a stream service (carrier, transit) must keep a
	// connection open without data to count as accepted: it then waits for
	// a carrier preface, whereas a refused request is closed at once.
	heldOpen = 2 * time.Second
)

type result struct {
	Credential string `json:"credential"`
	Class      string `json:"class"`
	Inbound    string `json:"inbound"`
	Address    string `json:"address"`
	Service    string `json:"service"`
	Outcome    string `json:"outcome"`
	Detail     string `json:"detail,omitempty"`
}

type report struct {
	OK      bool     `json:"ok"`
	Prober  string   `json:"prober"`
	Target  string   `json:"target"`
	Results []result `json:"results"`
}

type failure struct {
	OK      bool   `json:"ok"`
	Code    string `json:"error_code"`
	Message string `json:"error"`
}

func main() {
	// Xray writes its log to standard output; the report owns it.
	out := os.Stdout
	os.Stdout = os.Stderr
	os.Exit(run(os.Args[1:], out))
}

func run(args []string, out io.Writer) int {
	flags := flag.NewFlagSet("xtierprobe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	config := flags.String("config", "", "")
	target := flags.String("target", "", "")
	_ = flags.Bool("json", true, "")
	timeout := flags.Duration("timeout", defaultTimeout, "")
	inboundsFrom := flags.String("inbounds-from", "", "")
	controlRelay := flags.String("control-relay", "", "")
	transitTo := flags.String("transit-to", "", "")
	handoffTo := flags.String("handoff-to", "", "")
	if flags.Parse(args) != nil || flags.NArg() != 0 || *config == "" || *target == "" {
		return fail(out, "probe.arguments", "usage: xtierprobe --config <state copy>/xtier.json --target <node-id> --json "+
			"[--inbounds-from <state copy>/xtier.json] [--control-relay <node-id>] [--transit-to <node-id>] [--handoff-to <node-id>]")
	}
	targetID, err := identity.ParseNodeID(*target)
	if err != nil {
		return fail(out, "probe.target_invalid", "the target is not a NodeID")
	}
	var extra extras
	if *controlRelay != "" {
		if extra.relay, err = identity.ParseNodeID(*controlRelay); err != nil {
			return fail(out, "probe.arguments", "--control-relay is not a NodeID")
		}
	}
	if *handoffTo != "" {
		if extra.handoffTo, err = identity.ParseNodeID(*handoffTo); err != nil {
			return fail(out, "probe.arguments", "--handoff-to is not a NodeID")
		}
	}
	if *transitTo != "" {
		if extra.transitTo, err = identity.ParseNodeID(*transitTo); err != nil {
			return fail(out, "probe.arguments", "--transit-to is not a NodeID")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	state, err := openState(*config)
	if err != nil {
		return fail(out, "probe.state_unavailable", err.Error())
	}
	defer state.close()
	var other *probeState
	if *inboundsFrom != "" {
		if other, err = openState(*inboundsFrom); err != nil {
			return fail(out, "probe.state_unavailable", "--inbounds-from: "+err.Error())
		}
		defer other.close()
	}
	published := func(node identity.NodeID) ([]realmsync.PublishedInbound, error) {
		inbounds, err := realmsync.PublishedInbounds(state.realms.Directory(), node, time.Now())
		if err != nil || len(inbounds) > 0 || other == nil {
			return inbounds, err
		}
		return realmsync.PublishedInbounds(other.realms.Directory(), node, time.Now())
	}
	inbounds, err := published(targetID)
	if err != nil {
		return fail(out, "probe.directory_unavailable", "the state's directories could not be read")
	}
	if extra.transitTo != "" {
		if extra.transitInbounds, err = published(extra.transitTo); err != nil {
			return fail(out, "probe.directory_unavailable", "the state's directories could not be read")
		}
	}
	dialer, err := realmsync.NewXrayDialer(ctx)
	if err != nil {
		return fail(out, "probe.xray_unavailable", "the private Xray instance did not start")
	}
	defer dialer.Close()
	results := probe(ctx, dialer, tcpDial, targetID, credentialSources(state.realms.KeyRing()), inbounds, extra)
	return write(out, report{OK: true, Prober: string(state.node), Target: string(targetID), Results: results})
}

func fail(out io.Writer, code, message string) int {
	_ = json.NewEncoder(out).Encode(failure{Code: code, Message: message})
	fmt.Fprintln(os.Stderr, code+": "+message)
	return 1
}

func write(out io.Writer, r report) int {
	if r.Results == nil {
		r.Results = []result{}
	}
	if err := json.NewEncoder(out).Encode(r); err != nil {
		return 1
	}
	return 0
}

// probeState is the opened state copy.
type probeState struct {
	store  *statestore.Store
	node   identity.NodeID
	realms *realmstate.Store
}

func (s *probeState) close() { _ = s.store.Close() }

// readOnly lets the realm state machine read the copy and refuses every
// write, so a probe never changes even the copy it was given.
type readOnly struct{ store *statestore.Store }

var errReadOnly = errors.New("xtierprobe: the state copy is read-only")

func (r readOnly) ReadRealmObject(object statestore.Object) (statestore.RealmObjectState, error) {
	return r.store.ReadRealmObject(object)
}

func (readOnly) CommitRealmObject(statestore.Object, uint64, []byte) (uint64, error) {
	return 0, errReadOnly
}

func openState(config string) (*probeState, error) {
	path, err := configstore.CanonicalPath(config)
	if err != nil {
		return nil, errors.New("the config path is not usable")
	}
	store, err := statestore.Open(path)
	if err != nil {
		return nil, errors.New("the state copy could not be opened")
	}
	seed, err := identity.LoadStoreSeed(store)
	if err != nil {
		_ = store.Close()
		return nil, errors.New("the state copy has no identity seed")
	}
	node, err := identity.FromSeed(seed)
	if err != nil {
		_ = store.Close()
		return nil, errors.New("the identity seed is invalid")
	}
	recipient, err := realmkey.DeriveRecipientKey(seed)
	if err != nil {
		_ = store.Close()
		return nil, errors.New("the recipient key could not be derived")
	}
	realms, err := realmstate.Open(realmstate.Config{State: readOnly{store: store}, Identity: node, Recipient: recipient})
	if errors.Is(err, errReadOnly) {
		// Opening wants to write (a restored state records it was restored):
		// let it write the copy, never the node's own state.
		realms, err = realmstate.Open(realmstate.Config{State: store, Identity: node, Recipient: recipient})
	}
	if err != nil {
		_ = store.Close()
		return nil, errors.New("the realm state could not be read")
	}
	return &probeState{store: store, node: node.NodeID(), realms: realms}, nil
}

// credential is one source of derived accounts the state holds. Label and
// class are public: realm and epoch, never key material.
type credential struct {
	label  string
	class  string
	source realmkey.CredentialSource
}

// credentialSources lists every key and grant in ring: each realm's current
// key (class realm) and superseded keys still held (class stale), and each
// forward grant (class grant).
func credentialSources(ring *realmkey.KeyRing) []credential {
	var out []credential
	for _, id := range ring.Realms() {
		for index, held := range ring.Epochs(id) {
			root, err := realmkey.DeriveRoot(held.Key, id, held.Epoch)
			if err != nil {
				continue
			}
			class := string(realm.ClassRealm)
			if index > 0 {
				class = string(realm.ClassStale)
			}
			out = append(out, credential{label: fmt.Sprintf("realm:%s:%d", id, held.Epoch), class: class, source: root})
		}
	}
	for _, grant := range ring.Grants() {
		out = append(out, credential{label: fmt.Sprintf("grant:%s:%d:%s:%d", grant.Ancestor(), grant.AncestorEpoch(), grant.Grantee(), grant.GranteeEpoch()),
			class: string(realm.ClassGrant), source: grant})
	}
	return out
}

// serviceDialer is realmsync.XrayDialer, or a fake in tests.
type serviceDialer interface {
	DialService(ctx context.Context, target realmsync.Target, service string) (net.Conn, error)
	DialAddress(ctx context.Context, target realmsync.Target, address string) (net.Conn, error)
}

// extras are the optional requests: a control request naming relay onward,
// and a mapping and a nested dial towards transitTo's first published
// stream inbound.
type extras struct {
	relay           identity.NodeID
	transitTo       identity.NodeID
	transitInbounds []realmsync.PublishedInbound
	handoffTo       identity.NodeID
}

// services lists the services probed with these extras.
func (e extras) services() []string {
	out := slices.Clone(services)
	if e.relay != "" {
		out = append(out, serviceControlRelay)
	}
	if e.transitTo != "" {
		out = append(out, serviceTransitMap, serviceNesting)
	}
	if e.handoffTo != "" {
		out = append(out, serviceHandoff)
	}
	return out
}

// transitTarget is the inbound and address of transitTo the map request
// and the nested dial name: its first stream inbound, at its first
// dialable address in route order. Empty when the probe knows none: the
// request still names the node, which a transit node outside its tree does
// not know either.
func (e extras) transitTarget() (inbound, address string) {
	for _, published := range e.transitInbounds {
		if !published.Locator.Network.Stream || published.Locator.Transport.Type == "quic" {
			continue
		}
		if addresses := candidateAddresses(published.Locator); len(addresses) > 0 {
			return published.Locator.InboundID, addresses[0]
		}
	}
	return "", ""
}

// candidateAddresses are the addresses of locator the client rule lets the
// probe dial, public before private (13 §4.2), then as published.
func candidateAddresses(locator realmdir.InboundLocator) []string {
	var public, private []string
	for _, l := range locator.Locators {
		if realmsync.DialableAddress(locator, l.Address) != nil {
			continue
		}
		if route.PublicAddress(l.Address) {
			public = append(public, l.Address)
		} else {
			private = append(private, l.Address)
		}
	}
	return append(public, private...)
}

func tcpDial(ctx context.Context, address string) error {
	ctx, cancel := context.WithTimeout(ctx, tcpTimeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

// answer is what one service attempt got back.
type answer struct {
	// responded: an HTTP response came back, or a stream service held the
	// connection open; the account passed Xray.
	responded bool
	// status is the HTTP status of a request-response service.
	status int
	detail string
	// untried: the probe had nothing to send (a nested dial towards a node
	// whose inbound it does not know); the row says unreachable.
	untried bool
}

// reachableAddress is the first address of locator that takes a TCP
// connection, in route order; a QUIC inbound's first dialable address,
// which only the attempt itself can test. False with the first candidate
// and why when none does.
func reachableAddress(ctx context.Context, reach func(context.Context, string) error, locator realmdir.InboundLocator) (string, bool, string) {
	addresses := candidateAddresses(locator)
	if len(addresses) == 0 {
		return "", false, "no dialable address"
	}
	if locator.Transport.Type == "quic" {
		return addresses[0], true, ""
	}
	for _, address := range addresses {
		if reach(ctx, address) == nil {
			return address, true, ""
		}
	}
	return addresses[0], false, "TCP connection failed"
}

// probe tries every credential on every inbound and service.
func probe(ctx context.Context, dialer serviceDialer, reach func(context.Context, string) error, target identity.NodeID, credentials []credential, inbounds []realmsync.PublishedInbound, extra extras) []result {
	var out []result
	probed := extra.services()
	for _, inbound := range inbounds {
		locator := inbound.Locator
		address, reachable, detail := reachableAddress(ctx, reach, locator)
		for _, c := range credentials {
			if !reachable {
				for _, service := range probed {
					out = append(out, result{Credential: c.label, Class: c.class, Inbound: locator.InboundID, Address: address, Service: service, Outcome: outcomeNoRoute, Detail: detail})
				}
				continue
			}
			account, err := realmkey.DeriveInboundCredential(c.source, realmkey.InboundTarget{Node: target, InboundID: locator.InboundID, Protocol: realmkey.Protocol(locator.Protocol)})
			if err != nil {
				continue
			}
			answers := map[string]answer{}
			for _, service := range probed {
				answers[service] = attempt(ctx, dialer, realmsync.Target{Node: target, Locator: locator, Address: address, Credential: account}, inbound.Realm, service, extra)
			}
			out = append(out, classify(c, locator.InboundID, address, answers)...)
		}
	}
	return out
}

// classify turns the answers of one credential on one inbound into
// outcomes. An account Xray rejects never gets any answer, from any
// service; an account it accepts gets one from at least the services its
// class may use. So a service that refused (closed the connection, or
// answered 403) an account that got an answer somewhere was refused above
// Xray, by the bridge or the service owner (12 §10.2-10.3), and an account
// that reached catch-up and nothing else is the stale demotion of 11 §10.6.
func classify(c credential, inbound, address string, answers map[string]answer) []result {
	accepted := map[string]bool{}
	passedXray, others := false, false
	for service, a := range answers {
		passedXray = passedXray || a.responded
		switch service {
		case serviceControlRelay, serviceTransitMap, serviceHandoff:
			// These are accepted only by doing what they ask: a 2xx answer.
			accepted[service] = a.responded && a.status >= 200 && a.status < 300
		default:
			accepted[service] = a.responded && a.status != http.StatusForbidden
		}
		others = others || (accepted[service] && service != serviceCatchup)
	}
	catchupOnly := accepted[serviceCatchup] && !others
	ordered := slices.Clone(services)
	for _, service := range []string{serviceControlRelay, serviceTransitMap, serviceNesting, serviceHandoff} {
		if _, asked := answers[service]; asked {
			ordered = append(ordered, service)
		}
	}
	out := make([]result, 0, len(ordered))
	for _, service := range ordered {
		r := result{Credential: c.label, Class: c.class, Inbound: inbound, Address: address, Service: service, Detail: answers[service].detail}
		switch {
		case answers[service].untried:
			r.Outcome = outcomeNoRoute
		case accepted[service]:
			r.Outcome = outcomeAccepted
		case catchupOnly:
			r.Outcome = outcomeStaleOnly
		case passedXray:
			r.Outcome = outcomeBridgeDeny
		default:
			r.Outcome = outcomeXrayReject
		}
		out = append(out, r)
	}
	return out
}

// attempt asks one service once.
func attempt(ctx context.Context, dialer serviceDialer, target realmsync.Target, view realm.RealmID, service string, extra extras) answer {
	channel := service
	switch service {
	case serviceCatchup:
		channel = xraybridge.ServiceSync
	case serviceControlRelay:
		channel = xraybridge.ServiceControl
	case serviceTransitMap:
		channel = xraybridge.ServiceTransit
	}
	dialCtx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	var conn net.Conn
	var err error
	if service == serviceHandoff {
		return handOff(dialCtx, dialer, target, extra.handoffTo)
	}
	if service == serviceNesting {
		_, address := extra.transitTarget()
		if address == "" {
			return answer{untried: true, detail: "the probe knows no published stream inbound of the transit node"}
		}
		conn, err = dialer.DialAddress(dialCtx, target, address)
	} else {
		conn, err = dialer.DialService(dialCtx, target, channel)
	}
	if err != nil {
		return answer{detail: "outbound could not be built"}
	}
	defer conn.Close()
	switch service {
	case serviceControlRelay:
		return askWith(conn, http.MethodGet, "http://"+realmsync.ControlHost+"/v1/domain/local", nil,
			map[string]string{controlapi.TargetNodeHeader: string(extra.relay)})
	case serviceTransitMap:
		inbound, address := extra.transitTarget()
		body, _ := json.Marshal(realmsync.MapRequest{TargetNode: extra.transitTo, TargetInboundID: inbound, TargetLocator: address, Protocol: forwarding.TCP})
		return ask(conn, http.MethodPost, "http://"+realmsync.TransitHost+realmsync.PathTransitMap, body)
	case serviceNesting:
		return hold(conn)
	case serviceCatchup:
		return ask(conn, http.MethodPost, "http://sync.xtier.invalid"+realmsync.PathCatchup, []byte(`{}`))
	case xraybridge.ServiceSync:
		body, _ := json.Marshal(realmsync.SummaryRequest{View: view})
		return ask(conn, http.MethodPost, "http://sync.xtier.invalid"+realmsync.PathSummary, body)
	case xraybridge.ServiceControl:
		return ask(conn, http.MethodGet, "http://"+realmsync.ControlHost+"/v1/domain/local", nil)
	default:
		return hold(conn)
	}
}

// within runs exchange on conn and closes conn when limit passes first; the
// Xray client connection does not honour deadlines, so closing it is what
// ends a blocked read. timedOut reports that the limit ended it.
func within(conn net.Conn, limit time.Duration, exchange func() answer) (result answer, timedOut bool) {
	done := make(chan answer, 1)
	go func() { done <- exchange() }()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case result = <-done:
		return result, false
	case <-timer.C:
		_ = conn.Close()
		<-done
		return answer{}, true
	}
}

// ask sends one HTTP request and reads the status of the answer.
func ask(conn net.Conn, method, url string, body []byte) answer {
	return askWith(conn, method, url, body, nil)
}

// askWith is ask with extra request headers. A refusal's detail carries the
// error code its body names, when it names one.
func askWith(conn net.Conn, method, url string, body []byte, headers map[string]string) answer {
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return answer{detail: "request could not be built"}
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	result, timedOut := within(conn, answerTimeout, func() answer {
		if err := request.Write(conn); err != nil {
			return answer{detail: "closed before the request"}
		}
		response, err := http.ReadResponse(bufio.NewReader(conn), request)
		if err != nil {
			return answer{detail: "closed without an answer"}
		}
		data, _ := io.ReadAll(io.LimitReader(response.Body, 16<<10))
		_ = response.Body.Close()
		detail := fmt.Sprintf("HTTP %d", response.StatusCode)
		if code := refusalCode(data); response.StatusCode >= 300 && code != "" {
			detail += " " + code
		}
		return answer{responded: true, status: response.StatusCode, detail: detail}
	})
	if timedOut {
		return answer{detail: "no answer in time"}
	}
	return result
}

// refusalCode is the error code an answer's JSON body names: error_code
// (a control answer) or error (a realm channel or transit answer). Only a
// code-shaped value is kept.
func refusalCode(data []byte) string {
	var body struct {
		ErrorCode string `json:"error_code"`
		Error     string `json:"error"`
	}
	if json.Unmarshal(data, &body) != nil {
		return ""
	}
	code := body.ErrorCode
	if code == "" {
		code = body.Error
	}
	if len(code) > 64 || !strings.Contains(code, ".") || strings.ContainsAny(code, " \t\n") {
		return ""
	}
	return code
}

// hold waits for a stream service to close a connection it refused; one
// it accepted stays open, waiting for the client.
func hold(conn net.Conn) answer {
	result, timedOut := within(conn, heldOpen, func() answer {
		var one [1]byte
		if _, err := conn.Read(one[:]); err != nil {
			return answer{detail: "closed without an answer"}
		}
		return answer{responded: true, detail: "answered"}
	})
	if timedOut {
		return answer{responded: true, detail: "held open, waiting for the client"}
	}
	return result
}

// handoffTimeout bounds one hand-off attempt: the hand-off node may compile
// its onward leg within the session's handshake (15 s) first.
const handoffTimeout = 25 * time.Second

// handoffProbeHost is the destination a hand-off attempt names. It never
// resolves (RFC 6761): the exit, if the flow gets there, answers egress
// unavailable, which still proves the hand-off node handed it off.
const handoffProbeHost = "handoff-probe.invalid"

// handOff opens one rendr session over a carrier to target whose business
// OPEN names Exit [to] (13 §8.2) and reports whether the target answered
// it. A hand-off node that refuses under the rules of 12 §10.2 resets the
// session unanswered (rendradapter.ErrRefused); one that hands off answers,
// with success or with the exit's egress failure.
func handOff(ctx context.Context, dialer serviceDialer, target realmsync.Target, to identity.NodeID) answer {
	ctx, cancel := context.WithTimeout(ctx, handoffTimeout)
	defer cancel()
	runtime, err := rendradapter.NewRuntime(ctx)
	if err != nil {
		return answer{detail: "the rendr runtime did not start"}
	}
	defer runtime.Close()
	binding := &rendradapter.CarrierBinding{Dial: func(attempt context.Context) (net.Conn, error) {
		return dialer.DialService(attempt, target, xraybridge.ServiceCarrier)
	}}
	conn, err := runtime.DialWithCarrier(ctx, "probe-handoff", rendradapter.Destination{Host: handoffProbeHost, Port: 9, Exit: []identity.NodeID{to}}, binding)
	switch {
	case err == nil:
		_ = conn.Close()
		return answer{responded: true, status: http.StatusOK, detail: "handed off"}
	case rendradapter.TerminalAnswered(err):
		return answer{responded: true, status: http.StatusOK, detail: "handed off, the exit's egress failed"}
	default:
		return answer{detail: "reset unanswered"}
	}
}
