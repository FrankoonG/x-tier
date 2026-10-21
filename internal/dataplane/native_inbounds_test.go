package dataplane

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"golang.org/x/net/proxy"
)

func nativeTestInbound(id, protocol, address string, settings any) configstore.InboundConfig {
	raw, _ := json.Marshal(settings)
	return configstore.InboundConfig{ID: id, Name: id, Protocol: protocol, Purpose: "user", Listen: address,
		Enabled: true, Native: &configstore.NativeInbound{Settings: raw}}
}

func TestNativeMultipleSOCKSListenersHaveIndependentLifecycleAndAuth(t *testing.T) {
	origin := startEchoOrigin(t)
	first, second := reserveAddress(t), reserveAddress(t)
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{
		nativeTestInbound("first", "socks", first, map[string]any{"auth": "password", "accounts": []map[string]string{{"user": "first-user", "pass": "first-password"}}}),
		nativeTestInbound("second", "socks", second, map[string]any{"auth": "password", "accounts": []map[string]string{{"user": "second-user", "pass": "second-password"}}}),
	}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	check := func(address, user, password string, success bool) {
		t.Helper()
		dialer, err := proxy.SOCKS5("tcp", address, &proxy.Auth{User: user, Password: password}, &net.Dialer{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		conn, err := dialer.(proxy.ContextDialer).DialContext(ctx, "tcp", origin)
		if !success {
			if err == nil {
				conn.Close()
				t.Fatal("unauthorized or disabled listener accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		assertConnEcho(t, conn, []byte("native multi-inbound echo"))
	}
	check(first, "first-user", "first-password", true)
	check(second, "second-user", "second-password", true)
	check(first, "second-user", "second-password", false)
	check(second, "first-user", "first-password", false)
	stableDialer, err := proxy.SOCKS5("tcp", second, &proxy.Auth{User: "second-user", Password: "second-password"}, &net.Dialer{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	stableConn, err := stableDialer.Dial("tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer stableConn.Close()
	assertConnEcho(t, stableConn, []byte("before changing other listener"))
	for _, in := range cfg.NodeInbound {
		assertBoundListener(t, plane.Status(), configstore.InboundRuntimeTag(in), in.Listen)
	}
	cfg.Revision++
	cfg.NodeInbound[0].Enabled = false
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	check(first, "first-user", "first-password", false)
	check(second, "second-user", "second-password", true)
	assertConnEcho(t, stableConn, []byte("while other listener disabled"))
	cfg.Revision++
	cfg.NodeInbound = cfg.NodeInbound[1:]
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	check(second, "second-user", "second-password", true)
	assertConnEcho(t, stableConn, []byte("after other listener removed"))
	for _, listener := range plane.Status().Listeners {
		if listener.Tag == "xtier-inbound/user/first" {
			t.Fatal("deleted listener remains in runtime status")
		}
	}
}

func TestNativeHTTPAndMixedProxyConnectCarryBytes(t *testing.T) {
	for _, protocol := range []string{"http", "mixed"} {
		t.Run(protocol, func(t *testing.T) {
			origin := startEchoOrigin(t)
			address := reserveAddress(t)
			cfg := configstore.DefaultConfig()
			settings := map[string]any{"accounts": []map[string]string{{"user": "operator", "pass": "private-password"}}}
			if protocol == "mixed" {
				settings["auth"] = "password"
			}
			cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("proxy", protocol, address, settings)}
			plane, err := Start(context.Background(), cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { closePlane(t, plane) })
			conn, err := net.DialTimeout("tcp", address, 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", origin, origin, base64.StdEncoding.EncodeToString([]byte("operator:private-password")))
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != 200 {
				t.Fatalf("CONNECT status %d", response.StatusCode)
			}
			payload := []byte("native HTTP CONNECT echo")
			if _, err = conn.Write(payload); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(payload))
			if _, err = io.ReadFull(reader, got); err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("CONNECT payload failed: %v", err)
			}
		})
	}
}

func TestNativeSOCKSUDPAssociatePreservesDatagrams(t *testing.T) {
	origin, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, address, err := origin.ReadFrom(buffer)
			if err != nil {
				return
			}
			origin.WriteTo(buffer[:n], address)
		}
	}()
	address := reserveAddress(t)
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("udp", "socks", address, map[string]any{"auth": "noauth", "udp": true, "ip": "127.0.0.1"})}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	control, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	control.SetDeadline(time.Now().Add(3 * time.Second))
	control.Write([]byte{5, 1, 0})
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(control, greeting); err != nil || !bytes.Equal(greeting, []byte{5, 0}) {
		t.Fatal("SOCKS greeting failed")
	}
	control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil || reply[1] != 0 || reply[3] != 1 {
		t.Fatalf("UDP associate failed: %v", err)
	}
	relay := net.JoinHostPort(net.IP(reply[4:8]).String(), fmt.Sprint(binary.BigEndian.Uint16(reply[8:10])))
	udp, err := net.DialTimeout("udp", relay, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udp.SetDeadline(time.Now().Add(3 * time.Second))
	target := origin.LocalAddr().(*net.UDPAddr)
	header := []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(header[8:10], uint16(target.Port))
	for _, payload := range [][]byte{[]byte("one datagram"), bytes.Repeat([]byte{0xab}, 1800)} {
		if _, err := udp.Write(append(append([]byte{}, header...), payload...)); err != nil {
			t.Fatal(err)
		}
		buffer := make([]byte, 4096)
		n, err := udp.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if n < 10 || !bytes.Equal(buffer[10:n], payload) {
			t.Fatal("UDP payload framing changed")
		}
	}
}

func TestNamedNodeListenersScopeCarrierCredentials(t *testing.T) {
	first, second := reserveAddress(t), reserveAddress(t)
	cfg := terminalConfig(first)
	firstIn := cfg.NodeInbound[0]
	firstIn.ID = "node-a"
	firstIn.Protocol = "vless"
	firstIn.Kind = ""
	secondIn := firstIn
	secondIn.ID = "node-b"
	secondIn.Listen = second
	cfg.NodeInbound = []configstore.InboundConfig{firstIn, secondIn}
	compiled, err := xrayconfig.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(compiled.Inbounds) != 2 || len(compiled.CarrierPeers) != 2 {
		t.Fatalf("named carrier listeners collapsed: %d/%d", len(compiled.Inbounds), len(compiled.CarrierPeers))
	}
	for _, in := range cfg.NodeInbound {
		tag := configstore.InboundRuntimeTag(in)
		if compiled.Routes[tag].Kind != xrayconfig.RouteCarrier {
			t.Fatal("missing scoped carrier route")
		}
	}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	for _, in := range cfg.NodeInbound {
		assertBoundListener(t, plane.Status(), configstore.InboundRuntimeTag(in), in.Listen)
	}
	origin := startEchoOrigin(t)
	entry := entryConfig(reserveAddress(t), second)
	a, err := Start(context.Background(), entry)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, a) })
	assertSOCKSEcho(t, entry.NodeInbound[0].Listen, origin)
	cfg.Revision++
	cfg.NodeInbound = cfg.NodeInbound[1:]
	if err := plane.Apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	assertSOCKSEcho(t, entry.NodeInbound[0].Listen, origin)
}
