package xrayconfig

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realmkey"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/transport"

	_ "github.com/xtls/xray-core/proxy/vless/inbound"
	_ "github.com/xtls/xray-core/proxy/vless/outbound"
)

// authenticatedEcho answers each connection with the account Xray
// authenticated it as, then echoes.
type authenticatedEcho struct{}

func (authenticatedEcho) Start() error                         { return nil }
func (authenticatedEcho) Close() error                         { return nil }
func (authenticatedEcho) Tag() string                          { return "authenticated-echo" }
func (authenticatedEcho) SenderSettings() *serial.TypedMessage { return nil }
func (authenticatedEcho) ProxySettings() *serial.TypedMessage  { return nil }
func (authenticatedEcho) Dispatch(ctx context.Context, link *transport.Link) {
	email := ""
	if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.User != nil {
		email = inbound.User.Email
	}
	line := buf.New()
	_, _ = line.WriteString(email + "\n")
	if link.Writer.WriteMultiBuffer(buf.MultiBuffer{line}) != nil {
		common.Interrupt(link.Reader)
		return
	}
	_ = buf.Copy(link.Reader, link.Writer)
	common.Close(link.Writer)
}

type vlessSession struct {
	conn   net.Conn
	reader *bufio.Reader
	email  string
}

func dialNodeVLESS(t *testing.T, address, id string) (vlessSession, error) {
	t.Helper()
	host, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)
	settings, _ := json.Marshal(map[string]any{"address": host, "port": port, "id": id, "encryption": "none"})
	raw := json.RawMessage(settings)
	outbound, err := (&conf.OutboundDetourConfig{Tag: "client", Protocol: "vless", Settings: &raw}).Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := core.New(&core.Config{
		App:      []*serial.TypedMessage{serial.ToTypedMessage(&dispatcher.Config{}), serial.ToTypedMessage(&proxyman.InboundConfig{}), serial.ToTypedMessage(&proxyman.OutboundConfig{})},
		Outbound: []*core.OutboundHandlerConfig{outbound},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := core.Dial(ctx, client, xnet.TCPDestination(xnet.ParseAddress("192.0.2.1"), 9))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	session := vlessSession{conn: conn, reader: bufio.NewReader(conn)}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("hello\n")); err != nil {
		return session, err
	}
	line, err := session.reader.ReadString('\n')
	if err != nil {
		return session, err
	}
	session.email = strings.TrimSuffix(line, "\n")
	if echo, err := session.reader.ReadString('\n'); err != nil || echo != "hello\n" {
		return session, errors.New("no echo")
	}
	return session, nil
}

func (s vlessSession) echo(payload string) error {
	_ = s.conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := s.conn.Write([]byte(payload + "\n")); err != nil {
		return err
	}
	got, err := s.reader.ReadString('\n')
	if err != nil {
		return err
	}
	if got != payload+"\n" {
		return errors.New("wrong echo")
	}
	return nil
}

// The rotation acceptance of 14 WP2.4 on a real Xray listener: after a
// rotation the new account authenticates as the new handle, the old one only
// as its stale handle (which may reach catchup only), the user's established
// connection survives because the listener is not restarted, and once the
// catch-up window closes the old account is refused by Xray itself.
func TestRotationOnALiveBothListener(t *testing.T) {
	ring := realmkey.NewKeyRing()
	r := newTestRealm(t, ring, 1, compileClock.Add(-time.Hour))
	node := testNodeID(t)
	realms := &NodeRealms{Node: node, Keys: ring, Realms: []realm.RealmID{r.id}}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	cfg, in := bothFixture(testUUID)
	in.Listen = address
	compile := func(now time.Time) (*core.InboundHandlerConfig, map[string]realm.Principal) {
		t.Helper()
		built, principals, _, _, _, err := compileNodeInbound(cfg, in, bothTag, nil, realms, now)
		if err != nil {
			t.Fatal(err)
		}
		return built, principals
	}
	first, _ := compile(compileClock)
	runtime, err := xrayrt.StartRuntime(context.Background(), xrayrt.StartOptions{DefaultOutbound: authenticatedEcho{}, Inbounds: []*core.InboundHandlerConfig{first}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	user, err := dialNodeVLESS(t, address, testUUID)
	if err != nil || user.email != configstore.ManagedUserPrincipal(cfg.Users["alice"], "vless") {
		t.Fatalf("user session: %q %v", user.email, err)
	}
	oldAccount := derivedAccount(t, r, 1, node, "shared", realmkey.ProtocolVLESS)
	if member, err := dialNodeVLESS(t, address, oldAccount); err != nil || member.email != handleOf(r, 1) {
		t.Fatalf("member before rotation: %q %v", member.email, err)
	}

	key, _ := realmkey.GenerateKey()
	if err := ring.Install(r.id, 2, key, compileClock); err != nil {
		t.Fatal(err)
	}
	r.keys = append(r.keys, key)
	second, principals := compile(compileClock)
	previous := []*core.InboundHandlerConfig{first}
	next := []*core.InboundHandlerConfig{second}
	if len(xrayrt.RetainedInbounds(previous, next)) != 1 {
		t.Fatal("rotation would quiesce the listener")
	}
	if err := runtime.ReplaceInbounds(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	if err := user.echo("after-rotation"); err != nil {
		t.Fatalf("user connection dropped by rotation: %v", err)
	}
	if member, err := dialNodeVLESS(t, address, derivedAccount(t, r, 2, node, "shared", realmkey.ProtocolVLESS)); err != nil || member.email != handleOf(r, 2) || principals[member.email].Class != realm.ClassRealm {
		t.Fatalf("new account: %q %v", member.email, err)
	}
	if stale, err := dialNodeVLESS(t, address, oldAccount); err != nil || stale.email != handleOf(r, 1) || principals[stale.email].Class != realm.ClassStale {
		t.Fatalf("old account must authenticate only as its stale handle: %q %v", stale.email, err)
	}

	third, _ := compile(compileClock.Add(realmkey.CatchupWindow + time.Hour))
	if err := runtime.ReplaceInbounds(context.Background(), []*core.InboundHandlerConfig{third}); err != nil {
		t.Fatal(err)
	}
	if _, err := dialNodeVLESS(t, address, oldAccount); err == nil {
		t.Fatal("old account accepted after the catch-up window")
	}
	if err := user.echo("after-window"); err != nil {
		t.Fatalf("user connection dropped when the stale account went: %v", err)
	}
}
