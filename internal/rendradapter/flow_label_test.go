package rendradapter

import (
	"context"
	"io"
	"net"
	"testing"
)

// A client flow dialled on a route reports the route and the node it ends
// at (16 §4.6: the flow drawer opens the map there); the accepted end, which
// knows no node (10 §4.5), reports neither.
func TestClientFlowsNameTheirRouteAndTerminal(t *testing.T) {
	server, client := newTestRuntime(t), newTestRuntime(t)
	echo := startEcho(t)
	if err := server.SetDialers(func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }, func(ctx context.Context, _ EgressRequest) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}); err != nil {
		t.Fatal(err)
	}
	dial := streamDialerToRuntime(server)
	lane := &CarrierBinding{Name: "p1", Dial: func(ctx context.Context) (net.Conn, error) { return dial(ctx, "labelled", carrierTarget) }}
	group := &CarrierBinding{Name: "to-c1", Strategy: "selector", Terminal: "xtier-v2-ed25519-terminal", Children: []*CarrierBinding{lane}, Release: func() error { return nil }}
	conn, err := client.DialWithCarrier(context.Background(), "labelled", destinationFromAddr(t, echo.Addr().String()), group)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	flows := client.Flows()
	if len(flows) != 1 || flows[0].Route != "to-c1" || flows[0].TerminalNode != "xtier-v2-ed25519-terminal" {
		t.Fatalf("client flows %+v", flows)
	}
	for _, flow := range server.Flows() {
		if flow.Route != "" || flow.TerminalNode != "" {
			t.Fatalf("an accepted flow names a route: %+v", flow)
		}
	}
}
