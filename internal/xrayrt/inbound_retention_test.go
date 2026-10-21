package xrayrt

import (
	"context"
	"testing"

	"github.com/xtls/xray-core/core"
)

func TestInboundQuiesceRetainsUnchangedHandlerIdentity(t *testing.T) {
	addresses := reserveDistinctRuntimeAddresses(t, 3)
	previous := []*core.InboundHandlerConfig{testSOCKSInbound("first", addresses[0]), testSOCKSInbound("second", addresses[1])}
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: previous})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = runtime.Close() })
	second, err := runtime.inbound.GetHandler(context.Background(), "second")
	if err != nil {
		t.Fatal(err)
	}
	next := []*core.InboundHandlerConfig{testSOCKSInbound("first", addresses[2]), testSOCKSInbound("second", addresses[1])}
	retained := RetainedInbounds(previous, next)
	if len(retained) != 1 || retained[0].Tag != "second" {
		t.Fatal("wrong quiesce set")
	}
	if err := runtime.ReplaceInbounds(context.Background(), retained); err != nil {
		t.Fatal(err)
	}
	current, err := runtime.inbound.GetHandler(context.Background(), "second")
	if err != nil || current != second {
		t.Fatal("quiesce replaced unchanged handler")
	}
	if err := runtime.ReplaceInbounds(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	current, err = runtime.inbound.GetHandler(context.Background(), "second")
	if err != nil || current != second {
		t.Fatal("apply replaced unchanged handler")
	}
	assertRuntimeSOCKSState(t, addresses[0], false)
	assertRuntimeSOCKSState(t, addresses[1], true)
	assertRuntimeSOCKSState(t, addresses[2], true)
}
