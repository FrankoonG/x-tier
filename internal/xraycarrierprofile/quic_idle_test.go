package xraycarrierprofile

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/app/proxyman"
)

// A Hysteria 2 carrier idles longer than rendr keeps a session waiting for
// a carrier (13 §9.5): QUIC takes the smaller of both ends' idle timeouts,
// so both the inbound and the outbound set it.
func TestHysteriaCarrierIdlesBeyondTheRendrRetain(t *testing.T) {
	certs := certificates(t)
	p := testProfile("hysteria")
	node := testAccount("hysteria", "node")
	in, err := BuildInbound(p, InboundOptions{Tag: "xtier-inbound/node/carrier", Listen: "127.0.0.1:19443", Nodes: []Account{node}, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := in.Config.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	inbound := receiver.(*proxyman.ReceiverConfig).StreamSettings.QuicParams
	out, err := BuildOutbound(p, OutboundOptions{Tag: "xtier-peer/carrier", Endpoint: "127.0.0.1:19443", Account: node, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	sender, err := out.SenderSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	outbound := sender.(*proxyman.SenderConfig).StreamSettings.QuicParams
	for name, params := range map[string]any{"inbound": inbound, "outbound": outbound} {
		if params == nil {
			t.Fatalf("%s has Xray's default QUIC idle timeout", name)
		}
	}
	for _, seconds := range []int64{inbound.MaxIdleTimeout, outbound.MaxIdleTimeout} {
		if time.Duration(seconds)*time.Second < 60*time.Second {
			t.Fatalf("QUIC idle timeout %d s", seconds)
		}
	}
	// Other protocols are left alone.
	tcp, err := BuildInbound(testProfile("vless"), InboundOptions{Tag: "xtier-inbound/node/carrier", Listen: "127.0.0.1:19443",
		Nodes: []Account{testAccount("vless", "node")}, Certificates: certs})
	if err != nil {
		t.Fatal(err)
	}
	receiver, err = tcp.Config.ReceiverSettings.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	if receiver.(*proxyman.ReceiverConfig).StreamSettings.QuicParams != nil {
		t.Fatal("a TCP carrier got QUIC parameters")
	}
}
