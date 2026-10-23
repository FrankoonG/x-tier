package transit

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/route"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
)

// errTrial reports a trial that did not get through. It never carries the
// builder's or the dialer's text, which may quote an account.
var errTrial = errors.New("transit: trial did not reach the target's realm service")

// XrayTrial tries realisations through a private Xray instance (13 §4.3):
// it installs the outbound chain a compiled lane would use, with this
// node's own credential for every hop, and opens a stream through it to
// the last hop's realm service, which must answer over HTTP. The node
// inbound drops a credential it does not accept and the client refuses a
// server that does not match its pin, so an answer proves the whole
// realisation. It does not open a rendr session; the realm service
// stands in for the carrier target on the same inbound.
//
// The instance is separate from the data plane's: trials must not touch
// the data plane's generations.
type XrayTrial struct {
	mu      sync.Mutex
	runtime *xrayrt.Runtime
	next    uint64
}

// NewXrayTrial starts the private instance.
func NewXrayTrial(ctx context.Context) (*XrayTrial, error) {
	runtime, err := xrayrt.StartRuntime(ctx)
	if err != nil {
		return nil, err
	}
	return &XrayTrial{runtime: runtime}, nil
}

// Close stops the private instance.
func (x *XrayTrial) Close() error {
	if x == nil || x.runtime == nil {
		return nil
	}
	return x.runtime.Close()
}

// trialService is the realm-channel service a trial asks for; every node
// serves it to realm and grant accounts (12 §10.2).
var trialService = xraybridge.ServiceSync + xraybridge.ReservedTargetSuffix + ":" + strconv.Itoa(xraybridge.ReservedTargetPort)

// Try is Trial.
func (x *XrayTrial) Try(ctx context.Context, planning *xrayconfig.RoutePlanning, tree realm.TreeID, hops []route.HopPlan) error {
	if x == nil || x.runtime == nil || planning == nil {
		return errTrial
	}
	x.mu.Lock()
	x.next++
	tag := "transit-trial-" + strconv.FormatUint(x.next, 10)
	outbounds, err := planning.Outbounds(tag, tree, hops)
	if err != nil {
		x.mu.Unlock()
		return errTrial
	}
	generation, err := xrayrt.NewGenerationConfig(outbounds)
	if err != nil {
		x.mu.Unlock()
		return errTrial
	}
	if _, err := x.runtime.Apply(ctx, generation); err != nil {
		x.mu.Unlock()
		return errTrial
	}
	// The pin keeps this generation's outbounds while later trials apply
	// their own, so only the install is serialised, not the dial.
	pin, err := x.runtime.PinStream(tag)
	x.mu.Unlock()
	if err != nil {
		return errTrial
	}
	defer pin.Close()
	conn, err := pin.Dial(ctx, trialService)
	if err != nil || conn == nil {
		return errTrial
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	deadline := time.Now().Add(TrialTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	request := "GET " + probePath + " HTTP/1.1\r\nHost: " + xraybridge.ServiceSync + xraybridge.ReservedTargetSuffix + "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return errTrial
	}
	response, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(conn, 16<<10), 4<<10), nil)
	if err != nil {
		return errTrial
	}
	_ = response.Body.Close()
	if response.ProtoMajor != 1 || response.StatusCode < 100 || response.StatusCode > 599 {
		return errTrial
	}
	return nil
}
