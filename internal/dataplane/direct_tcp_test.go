package dataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
)

// This exercises the assembled native SOCKS/Xray/Direct path. The origin cannot
// reply until the native user's request EOF reaches the actual TCP socket.
func TestNativeDirectTCPEOFDeliversFinal99KiBReply(t *testing.T) {
	for _, domain := range []bool{false, true} {
		t.Run(map[bool]string{false: "literal", true: "local-DNS"}[domain], func(t *testing.T) {
			testNativeDirectEOF(t, domain)
		})
	}
}

func testNativeDirectEOF(t *testing.T, domain bool) {
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	request := bytes.Repeat([]byte("request-before-half-close/"), 300)
	reply := make([]byte, 99<<10)
	for index := range reply {
		reply[index] = byte(index % 251)
	}
	originDone := make(chan error, 1)
	go func() {
		connection, err := origin.Accept()
		if err != nil {
			originDone <- err
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
		input, err := io.ReadAll(connection)
		if err != nil || !bytes.Equal(input, request) {
			originDone <- fmt.Errorf("origin request EOF/payload: %w", err)
			return
		}
		n, err := connection.Write(reply)
		if err == nil && n != len(reply) {
			err = io.ErrShortWrite
		}
		if err == nil {
			err = connection.(*net.TCPConn).CloseWrite()
		}
		originDone <- err
	}()
	address := reserveAddress(t)
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("direct-eof", "socks", address, map[string]any{"auth": "noauth"})}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	destination := origin.Addr().String()
	if domain {
		_, port, _ := net.SplitHostPort(destination)
		destination = net.JoinHostPort("localhost", port)
	}
	connection := dialNativeSOCKSTCP(t, address, destination)
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := connection.Write(request); err != nil || n != len(request) {
		t.Fatal("native request Write did not accept its complete payload", n, err)
	}
	if err := connection.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	actual, err := io.ReadAll(connection)
	if err != nil || !bytes.Equal(actual, reply) {
		t.Fatalf("native request EOF did not deliver exact final reply: received=%d want=%d err=%v", len(actual), len(reply), err)
	}
	for range 3 {
		if n, err := connection.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Fatal("native response EOF was not persistent", n, err)
		}
	}
	select {
	case err := <-originDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("origin did not finish its half-close flow", ctx.Err())
	}
}

func TestNativeDirectAuthorityAcceptsOnlyCurrentlyAppliedNativeTag(t *testing.T) {
	plane := new(Plane)
	ctx := func(tag string) context.Context {
		return session.ContextWithInbound(context.Background(), &session.Inbound{Tag: tag})
	}
	routes := &routeTable{kinds: map[string]xrayconfig.RouteKind{
		"native": xrayconfig.RouteNativeDirect, "carrier": xrayconfig.RouteCarrier,
		"grant-user": xrayconfig.RouteUser, "native-peer": xrayconfig.RouteNativePeer,
	}}
	routes.nativeInbounds = map[string]*core.InboundHandlerConfig{"native": {Tag: "native"}}
	plane.storeRoutesLocked(routes)
	admitted, finish, err := plane.admitNativeDirect(ctx("native"))
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	if err := plane.authorizeNativeDirect(admitted); err != nil {
		t.Fatal(err)
	}
	if err := plane.authorizeNativeDirect(ctx("native")); err == nil {
		t.Fatal("tag alone substituted for an admitted native lifetime")
	}
	for _, tag := range []string{"", "unknown", "carrier", "grant-user", "native-peer"} {
		if err := plane.authorizeNativeDirect(ctx(tag)); err == nil {
			t.Fatalf("route %q bypassed native Direct authority", tag)
		}
	}
	if err := plane.authorizeNativeDirect(context.Background()); err == nil {
		t.Fatal("a context without native ingress obtained Direct authority")
	}
	// The callback reads the applied view on every call; a retained tag is not
	// enough once the route was removed or changed to a peer/carrier route.
	plane.routes.Store(&routeTable{kinds: map[string]xrayconfig.RouteKind{"native": xrayconfig.RouteCarrier}})
	if err := plane.authorizeNativeDirect(admitted); err == nil {
		t.Fatal("retained native tag survived its applied route change")
	}
	plane.routes.Store(newEmptyRouteTable())
	if err := plane.authorizeNativeDirect(admitted); err == nil {
		t.Fatal("removed native tag retained Direct authority")
	}
}

func TestNativeDirectOriginEOFLeavesRequestDirectionWritable(t *testing.T) {
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	originDone := make(chan error, 1)
	go func() {
		connection, err := origin.Accept()
		if err != nil {
			originDone <- err
			return
		}
		defer connection.Close()
		_ = connection.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := connection.Write([]byte("response-before-request")); err != nil {
			originDone <- err
			return
		}
		if err := connection.(*net.TCPConn).CloseWrite(); err != nil {
			originDone <- err
			return
		}
		request, err := io.ReadAll(connection)
		if err == nil && string(request) != "request-after-response-EOF" {
			err = fmt.Errorf("origin received %d unexpected request bytes", len(request))
		}
		originDone <- err
	}()
	address := reserveAddress(t)
	cfg := configstore.DefaultConfig()
	cfg.NodeInbound = []configstore.InboundConfig{nativeTestInbound("response-eof", "socks", address, map[string]any{"auth": "noauth"})}
	plane, err := Start(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePlane(t, plane) })
	connection := dialNativeSOCKSTCP(t, address, origin.Addr().String())
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	response, err := io.ReadAll(connection)
	if err != nil || string(response) != "response-before-request" {
		t.Fatal("origin response EOF did not reach the native client", err)
	}
	request := []byte("request-after-response-EOF")
	if n, err := connection.Write(request); err != nil || n != len(request) {
		t.Fatal("response EOF destroyed the native request direction", n, err)
	}
	if err := connection.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-originDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("origin did not receive the request sent after response EOF")
	}
}

func dialNativeSOCKSTCP(t *testing.T, address, destination string) *net.TCPConn {
	t.Helper()
	connection, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = connection.Close() })
	_ = connection.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var greeting [2]byte
	if _, err := io.ReadFull(connection, greeting[:]); err != nil || greeting != [2]byte{5, 0} {
		t.Fatal("native SOCKS greeting failed", err)
	}
	host, portString, err := net.SplitHostPort(destination)
	if err != nil || len(host) > 255 {
		t.Fatal("invalid fixture destination", err)
	}
	port, err := strconv.Atoi(portString)
	if err != nil {
		t.Fatal(err)
	}
	wire := append([]byte{5, 1, 0, 3, byte(len(host))}, host...)
	wire = binary.BigEndian.AppendUint16(wire, uint16(port))
	if _, err := connection.Write(wire); err != nil {
		t.Fatal(err)
	}
	var reply [4]byte
	if _, err := io.ReadFull(connection, reply[:]); err != nil || reply[0] != 5 || reply[1] != 0 {
		t.Fatal("native SOCKS connect failed", err)
	}
	remaining := 0
	switch reply[3] {
	case 1:
		remaining = 4 + 2
	case 4:
		remaining = 16 + 2
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(connection, length[:]); err != nil {
			t.Fatal(err)
		}
		remaining = int(length[0]) + 2
	default:
		t.Fatal("native SOCKS response address family is invalid")
	}
	if _, err := io.ReadFull(connection, make([]byte, remaining)); err != nil {
		t.Fatal(err)
	}
	return connection.(*net.TCPConn)
}
