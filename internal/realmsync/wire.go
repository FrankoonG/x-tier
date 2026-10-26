package realmsync

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
	"github.com/FrankoonG/x-tier/internal/realmdir"
)

// Paths of the sync service calls.
const (
	PathSummary = "/v1/sync/summary"
	PathFetch   = "/v1/sync/fetch"
	PathPush    = "/v1/sync/push"
	PathLeave   = "/v1/sync/leave"
	PathCatchup = "/v1/sync/catchup"
	// PathTree carries a release or dissolution request across a parent
	// link (11 §11.3).
	PathTree = "/v1/sync/tree"
	// PathHandovers hands a member the keys sealed to it on request: one
	// that nobody can dial (behind a NAT, or refused by a firewall) is
	// never reached by the hand-over push, and only pulls (11 §10.6,
	// §11.2; 12 §2.1).
	PathHandovers = "/v1/sync/handovers"
)

// Wire limits. A request carries at most one directory batch
// (realmdir.MaxBundleBytes) plus a few rotation records, each bounded by
// realmstate.MaxRecordBytes; JSON escaping of the raw records roughly
// doubles them in the worst case.
const (
	// MaxBodyBytes bounds one request or response body.
	MaxBodyBytes = 4 << 20
	// MaxHeaderBytes bounds the request line and headers of one request.
	MaxHeaderBytes = 8 << 10
	// MaxRotationsPerPush bounds the rotation records of one push. A
	// cascade goes in as few pushes as the body limit allows, so a
	// receiver follows it in one step (applyRotations).
	MaxRotationsPerPush = 16
	// MaxHandoversPerPush bounds the hand-over records of one push.
	MaxHandoversPerPush = 4
	// MaxStreamsPerFetch bounds the streams one fetch may name.
	MaxStreamsPerFetch = 4096
)

// Fixed error codes of the sync service. They never say why beyond the code
// and never echo request bytes.
const (
	CodeForbidden   = "forbidden"
	CodeNotFound    = "not_found"
	CodeBadRequest  = "bad_request"
	CodeRateLimited = "rate_limited"
	CodeUnavailable = "unavailable"
)

// SummaryRequest asks for the heads of view_realm, which must be the serving
// node's realm in the tree of the account used.
type SummaryRequest struct {
	View realm.RealmID `json:"view_realm"`
}

// SummaryResponse lists the heads the caller may receive, with the epoch the
// serving node holds its realm at: a caller at an older epoch is behind.
type SummaryResponse struct {
	Realm realm.RealmID   `json:"realm_id"`
	Epoch realm.Epoch     `json:"epoch"`
	Heads []realmdir.Head `json:"heads"`
}

// FetchRequest names the streams the caller lacks or holds older.
type FetchRequest struct {
	Streams []addressbook.Digest `json:"streams"`
}

// FetchResponse carries the records of the requested streams the caller may
// receive, at most realmdir.MaxBundleBytes.
type FetchResponse struct {
	Bundle realmdir.Bundle `json:"bundle"`
}

// PushRequest delivers records. Rotations and hand-overs are accepted from
// realm and grant accounts of the serving node's tree, for realms the
// serving node holds; each record proves itself (MAC and signature for a
// rotation, signature and the tree for a hand-over).
type PushRequest struct {
	Bundle    *realmdir.Bundle            `json:"bundle,omitempty"`
	Rotations []realmstate.RotationRecord `json:"rotations,omitempty"`
	Handovers []realmstate.HandoverRecord `json:"handovers,omitempty"`
}

// PushResponse counts what a push did. Skipped records are only counted.
type PushResponse struct {
	Applied   int `json:"applied"`
	Duplicate int `json:"duplicate"`
	Skipped   int `json:"skipped"`
	Rotations int `json:"rotations"`
	// Handovers counts the hand-over records the node verified; Taken
	// lists the realms of them whose keys it holds now at their epochs.
	Handovers int             `json:"handovers,omitempty"`
	Taken     []realm.RealmID `json:"taken,omitempty"`
	Epoch     realm.Epoch     `json:"epoch"`
}

// HandoversRequest asks the serving node for a hand-over of the keys it
// holds that node, a member of the realm the account proves (the grantee,
// for a grant account), should hold and is not known to hold. Taken
// confirms the copies node took from records this node handed it before.
type HandoversRequest struct {
	Node  identity.NodeID `json:"node_id"`
	Taken []HandoverTaken `json:"taken,omitempty"`
}

// HandoverTaken names the realms node took from one hand-over record.
type HandoverTaken struct {
	Record realmstate.HandoverRecord `json:"record"`
	Realms []realm.RealmID           `json:"realms"`
}

// HandoversResponse carries at most one hand-over record, sealed to the
// node the request names only.
type HandoversResponse struct {
	Handovers []realmstate.HandoverRecord `json:"handovers"`
}

// TreeDelivery carries a signed release or dissolution request (11 §11.3).
type TreeDelivery struct {
	Request realmstate.TreeRequest `json:"request"`
}

// TreeResponse says the serving node acted on the request.
type TreeResponse struct {
	Epoch realm.Epoch `json:"epoch"`
}

// LeaveDelivery carries a member's signed leave request (11 §10.2).
type LeaveDelivery struct {
	Request realmstate.LeaveRequest `json:"request"`
}

// LeaveResponse says that the serving member rotated the leaver out; the
// rotation record follows the normal rotation push.
type LeaveResponse struct {
	Epoch realm.Epoch `json:"epoch"`
}

// CatchupResponse is the rotation chain the caller's principal may fetch
// (realm.Principal.CatchupScope), forks included, and the epoch the serving
// node holds that realm at.
type CatchupResponse struct {
	Realm   realm.RealmID               `json:"realm_id"`
	Epoch   realm.Epoch                 `json:"epoch"`
	Records []realmstate.RotationRecord `json:"records"`
}

type errorBody struct {
	Error string `json:"error"`
	// RetryAfter is set on rate_limited: whole seconds until the next
	// summary is served. Older builds omit it.
	RetryAfter int `json:"retry_after,omitempty"`
}

// ErrRemote reports an error status from the peer; Code is one of the fixed
// codes.
type ErrRemote struct {
	Status int
	Code   string
	// RetryAfter is the peer's wait for a rate_limited refusal, bounded
	// by SummaryInterval whatever the peer sent; zero when it named none.
	RetryAfter time.Duration
}

// IsRateLimited reports a refusal by the peer's summary rate and the wait
// it named.
func IsRateLimited(err error) (time.Duration, bool) {
	var remote *ErrRemote
	if errors.As(err, &remote) && remote.Status == http.StatusTooManyRequests && remote.Code == CodeRateLimited {
		return remote.RetryAfter, true
	}
	return 0, false
}

func (e *ErrRemote) Error() string {
	return "realmsync: peer refused the call: " + strconv.Itoa(e.Status) + " " + e.Code
}

// IsForbidden reports a refusal by principal class, which is how a peer that
// has rotated past the caller's epoch answers anything but catchup.
func IsForbidden(err error) bool {
	var remote *ErrRemote
	return errors.As(err, &remote) && remote.Status == http.StatusForbidden
}

var errWire = errors.New("realmsync: malformed message")

// decodeStrict decodes exactly one JSON value with no unknown fields.
func decodeStrict(data []byte, into any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(into) != nil {
		return errWire
	}
	if decoder.Decode(new(any)) != io.EOF {
		return errWire
	}
	return nil
}

// readBody reads at most MaxBodyBytes of body.
func readBody(body io.Reader, declared int64) ([]byte, error) {
	if declared > MaxBodyBytes {
		return nil, errWire
	}
	data, err := io.ReadAll(io.LimitReader(body, MaxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBodyBytes {
		return nil, errWire
	}
	return data, nil
}

// writeRequest writes one request on the channel.
func writeRequest(w *bufio.Writer, path string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if len(payload) > MaxBodyBytes {
		return fmt.Errorf("%w: request too large", errWire)
	}
	request, err := http.NewRequest(http.MethodPost, "http://sync.xtier.invalid"+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if err := request.Write(w); err != nil {
		return err
	}
	return w.Flush()
}

// readResponse reads one response and decodes its body into out.
func readResponse(r *bufio.Reader, out any) error {
	response, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	data, err := readBody(response.Body, response.ContentLength)
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		var body errorBody
		_ = json.Unmarshal(data, &body)
		code := body.Error
		switch code {
		case CodeForbidden, CodeNotFound, CodeBadRequest, CodeRateLimited, CodeUnavailable:
		default:
			code = "unknown"
		}
		remote := &ErrRemote{Status: response.StatusCode, Code: code}
		if code == CodeRateLimited && body.RetryAfter > 0 {
			remote.RetryAfter = min(time.Duration(body.RetryAfter)*time.Second, SummaryInterval)
		}
		return remote
	}
	return decodeStrict(data, out)
}

// writeResponse writes one response with a JSON body.
func writeResponse(w *bufio.Writer, status int, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		status, payload = http.StatusInternalServerError, []byte(`{"error":"unavailable"}`)
	}
	response := http.Response{
		StatusCode: status, ProtoMajor: 1, ProtoMinor: 1,
		Header:        http.Header{"Content-Type": {"application/json"}, "Cache-Control": {"no-store"}},
		ContentLength: int64(len(payload)), Body: io.NopCloser(bytes.NewReader(payload)),
	}
	if err := response.Write(w); err != nil {
		return err
	}
	return w.Flush()
}
