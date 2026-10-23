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

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// The transit service (13 §5.2, 12 §10.2), reached on a node inbound at the
// reserved target transit.xtier.invalid:1 by realm and grant principals. It
// is not a DomainRoute and is never proxied by the web bridge. Its one call
// asks for a port mapping; there is no renew or release: the transit node
// renews a lease while it carries flows and reclaims it when idle (13 §5.5).

// Paths of the transit service.
const (
	PathTransitMap = "/v1/transit/map"
	// TransitHost is the Host of every transit request.
	TransitHost = xraybridge.ServiceTransit + xraybridge.ReservedTargetSuffix
	// MaxTransitBodyBytes bounds a transit request or response body.
	MaxTransitBodyBytes = 4 << 10
)

// Error codes of the transit service (13 §5.2). Like the sync codes they
// never say more than the code.
const (
	// CodeTransitDisabled: the node does not serve transit or port mapping,
	// or has no published address to map on for the requester.
	CodeTransitDisabled = "transit.disabled"
	// CodeTransitTargetUnknown: the requester's tree names no such target.
	CodeTransitTargetUnknown = "transit.target_unknown"
	// CodeTransitTargetUnverified: the target address is refused by class
	// or could not be proved to be the named inbound.
	CodeTransitTargetUnverified = "transit.target_unverified"
	// CodeTransitCapacity: a lease budget is exhausted.
	CodeTransitCapacity = "transit.capacity"
)

// MapRequest asks for a mapping to one published inbound address. The
// address is the target's locator exactly as published.
type MapRequest struct {
	TargetNode      identity.NodeID     `json:"target_node"`
	TargetInboundID string              `json:"target_inbound_id"`
	TargetLocator   string              `json:"target_locator"`
	Protocol        forwarding.Protocol `json:"protocol"`
}

// MapResponse names the lease: where to connect, and how long a flow may
// idle. The listen address is only ever returned to the requester; it is
// not published (13 §7.4).
type MapResponse struct {
	LeaseID      string `json:"lease_id"`
	Listen       string `json:"listen"`
	IdleTimeoutS int    `json:"idle_timeout_s"`
}

// TransitError is a refusal by a transit node: an HTTP status and one of the
// transit or sync codes.
type TransitError struct {
	Status int
	Code   string
}

func (e *TransitError) Error() string {
	return "realmsync: transit node refused the call: " + strconv.Itoa(e.Status) + " " + e.Code
}

// IsTransitCode reports a refusal with the given code.
func IsTransitCode(err error, code string) bool {
	var refusal *TransitError
	return errors.As(err, &refusal) && refusal.Code == code
}

func knownTransitCode(code string) bool {
	switch code {
	case CodeTransitDisabled, CodeTransitTargetUnknown, CodeTransitTargetUnverified, CodeTransitCapacity,
		CodeForbidden, CodeNotFound, CodeBadRequest, CodeUnavailable:
		return true
	}
	return false
}

// writeTransitRequest writes one transit request.
func writeTransitRequest(w *bufio.Writer, path string, body any) error {
	payload, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if len(payload) > MaxTransitBodyBytes {
		return fmt.Errorf("%w: request too large", errWire)
	}
	request, err := http.NewRequest(http.MethodPost, "http://"+TransitHost+path, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if err := request.Write(w); err != nil {
		return err
	}
	return w.Flush()
}

// readTransitResponse reads one transit response into out, or the refusal.
func readTransitResponse(r *bufio.Reader, out any) error {
	response, err := http.ReadResponse(r, nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.ContentLength > MaxTransitBodyBytes {
		return errWire
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxTransitBodyBytes+1))
	if err != nil {
		return err
	}
	if len(data) > MaxTransitBodyBytes {
		return errWire
	}
	if response.StatusCode != http.StatusOK {
		var body errorBody
		_ = json.Unmarshal(data, &body)
		code := body.Error
		if !knownTransitCode(code) {
			code = "unknown"
		}
		return &TransitError{Status: response.StatusCode, Code: code}
	}
	return decodeStrict(data, out)
}
