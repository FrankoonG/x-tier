package transit

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/FrankoonG/x-tier/internal/realmkey"
)

// Probe is one verification dial (13 §5.4 rule 3): this node's own
// credential for the target inbound, the inbound as its owner published and
// signed it (protocol, transport and server pin), and the exact address to
// dial, which Locator lists as its only address.
type Probe struct {
	Node       identity.NodeID
	Locator    realmdir.InboundLocator
	Address    string
	Credential realmkey.InboundCredential
}

// Prober proves a target inbound: nil only when the server at Address
// matched the pin and accepted Credential.
type Prober interface {
	Probe(ctx context.Context, probe Probe) error
}

// ProberFunc adapts a function to Prober.
type ProberFunc func(ctx context.Context, probe Probe) error

// Probe calls f.
func (f ProberFunc) Probe(ctx context.Context, probe Probe) error { return f(ctx, probe) }

// ServiceDialer opens a realm-channel stream to the probed inbound through
// an Xray client that pins the server and authenticates with the probe's
// credential, naming the reserved target of service (12 §10.2); the
// realm service's dialer (realmsync.XrayDialer.DialService) does.
type ServiceDialer func(ctx context.Context, probe Probe, service string) (net.Conn, error)

// ProbeService is the realm-channel service a probe asks for. Every node
// serves it to realm and grant accounts, which are the accounts a relay
// holds for a target it may forward to.
const ProbeService = "sync"

// probePath is the request a probe sends. The sync service answers it with
// an error (it serves POST only), which is all a probe needs.
const probePath = "/v1/transit/probe"

// errProbe reports a probe that did not prove the target. It never carries
// the dialer's text or anything the server sent.
var errProbe = errors.New("transit: probe did not reach the target's realm service")

// ChannelProber proves a target by reaching its realm service: it dials the
// sync service through dial and sends one HTTP request. Xray drops a
// connection whose credential the inbound does not accept (fallbacks are
// off on node inbounds, 12 §8) and the client refuses a server whose
// certificate or REALITY key does not match the pin, so any HTTP response
// means the address is the target's inbound and it accepted this node's
// account. The response itself is read and discarded.
func ChannelProber(dial ServiceDialer) Prober {
	return ProberFunc(func(ctx context.Context, probe Probe) error {
		if dial == nil || probe.Credential.IsZero() {
			return errProbe
		}
		conn, err := dial(ctx, probe, ProbeService)
		if err != nil || conn == nil {
			return errProbe
		}
		defer conn.Close()
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
		defer stop()
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		request := "GET " + probePath + " HTTP/1.1\r\nHost: " + ProbeService + ".xtier.invalid\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
		if _, err := io.WriteString(conn, request); err != nil {
			return errProbe
		}
		response, err := http.ReadResponse(bufio.NewReaderSize(io.LimitReader(conn, 16<<10), 4<<10), nil)
		if err != nil {
			return errProbe
		}
		_ = response.Body.Close()
		if response.ProtoMajor != 1 || response.StatusCode < 100 || response.StatusCode > 599 {
			return errProbe
		}
		return nil
	})
}
