//go:build !wasm && !openbsd

package xraybridge

import (
	"context"
	"net"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
)

func TestStreamCancellationStopsPublicReadVReader(t *testing.T) {
	left, right := net.Pipe()
	defer right.Close()
	input := &blockingPacketInput{Conn: left, started: make(chan struct{})}
	upstream, origin := net.Pipe()
	defer origin.Close()
	handler := mustStartHandler(t, Config{Tag: "readv", Routes: map[string]RouteKind{"in": RouteUserEgress}, UserEgress: userEgressFunc(func(context.Context, UserRequest) (net.Conn, error) { return upstream, nil })})
	// ReadVReader's first read uses its public io.Reader. With an encoded
	// protocol writer there may be no socket closer in the output direction.
	reader := &buf.TimeoutWrapperReader{Reader: &buf.BufferedReader{Reader: buf.NewReadVReader(input, nil, nil)}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		handler.Dispatch(requestContext(ctx, "in", "user", tcpTarget("example.test", 443), new(errorTracker)), &transport.Link{Reader: reader, Writer: buf.Discard})
		close(done)
	}()
	waitClosed(t, input.started, "readv input start")
	cancel()
	waitClosed(t, done, "readv input dispatch")
}
