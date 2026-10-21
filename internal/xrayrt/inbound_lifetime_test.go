package xrayrt

import (
	"context"
	"errors"
	"testing"

	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featureinbound "github.com/xtls/xray-core/features/inbound"
)

func managedLifetime(t *testing.T, runtime *Runtime, tag string) (*lifetimeInboundHandler, context.Context) {
	t.Helper()
	handler, err := runtime.inbound.GetHandler(context.Background(), tag)
	if err != nil {
		t.Fatal(err)
	}
	owned, ok := handler.(*lifetimeInboundHandler)
	if !ok || owned.lifetime == nil {
		t.Fatalf("managed handler lacks its creation lifetime: %T", handler)
	}
	ctx := context.WithValue(owned.lifetime.ctx, inboundLifetimeKey{}, owned.lifetime)
	ctx = session.ContextWithInbound(ctx, &session.Inbound{Tag: tag})
	return owned, ctx
}

func TestInboundCreationContextRetainsActualCoreAndListenerAuthority(t *testing.T) {
	type callerKey struct{}
	parent := context.WithValue(context.Background(), callerKey{}, "caller-value")
	address := reserveDistinctRuntimeAddresses(t, 1)[0]
	runtime, err := StartRuntime(parent, StartOptions{Inbounds: []*core.InboundHandlerConfig{testSOCKSInbound("initial", address)}})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	owned, ctx := managedLifetime(t, runtime, "initial")
	if core.FromContext(runtime.inboundContext) != runtime.instance || core.FromContext(owned.lifetime.ctx) != runtime.instance {
		t.Fatal("pinned factory context lost the actual owning core")
	}
	if _, ok := runtime.inboundContext.Value("cone").(bool); !ok {
		t.Fatal("factory capture lost the core's UDP creation policy")
	}
	if runtime.inboundContext.Value(callerKey{}) != "caller-value" {
		t.Fatal("factory capture lost parent context values")
	}
	if !runtime.ValidInboundContext(ctx, "initial") {
		t.Fatal("initial managed listener token was not valid")
	}
	if (&Runtime{instance: runtime.instance}).ValidInboundContext(ctx, "initial") {
		t.Fatal("another Runtime reused the listener token")
	}
	if runtime.ValidInboundContext(ctx, "other") {
		t.Fatal("a token authorized another actual tag")
	}
	if runtime.ValidInboundContext(session.ContextWithInbound(context.Background(), &session.Inbound{Tag: "initial"}), "initial") {
		t.Fatal("request tag substituted for a creation token")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.ValidInboundContext(context.WithoutCancel(ctx), "initial") {
		t.Fatal("stripping request cancellation revived a closed listener token")
	}
}

func TestInboundLifetimeRetainsOnlyUnchangedHandler(t *testing.T) {
	addresses := reserveDistinctRuntimeAddresses(t, 3)
	configs := []*core.InboundHandlerConfig{testSOCKSInbound("changed", addresses[0]), testSOCKSInbound("stable", addresses[1])}
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: configs})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	oldChanged, oldContext := managedLifetime(t, runtime, "changed")
	oldStable, stableContext := managedLifetime(t, runtime, "stable")
	next := []*core.InboundHandlerConfig{testSOCKSInbound("changed", addresses[2]), configs[1]}
	if err := runtime.ReplaceInbounds(context.Background(), next); err != nil {
		t.Fatal(err)
	}
	newChanged, newContext := managedLifetime(t, runtime, "changed")
	newStable, _ := managedLifetime(t, runtime, "stable")
	if oldChanged == newChanged || oldChanged.lifetime == newChanged.lifetime || runtime.ValidInboundContext(oldContext, "changed") {
		t.Fatal("changed handler reused or revived its old listener lifetime")
	}
	if oldStable != newStable || !runtime.ValidInboundContext(stableContext, "stable") || !runtime.ValidInboundContext(newContext, "changed") {
		t.Fatal("replacement invalidated an unchanged listener or failed to activate a new one")
	}
	if err := runtime.ReplaceInbounds(context.Background(), configs); err != nil {
		t.Fatal(err)
	}
	restored, restoredContext := managedLifetime(t, runtime, "changed")
	if restored.lifetime == oldChanged.lifetime || runtime.ValidInboundContext(context.WithoutCancel(oldContext), "changed") || !runtime.ValidInboundContext(restoredContext, "changed") {
		t.Fatal("restoring the old configuration resurrected an earlier listener lifetime")
	}
}

type lifetimeFailAddManager struct {
	featureinbound.Manager
	failed *lifetimeInboundHandler
}

func (m *lifetimeFailAddManager) AddHandler(ctx context.Context, handler featureinbound.Handler) error {
	if m.failed == nil {
		m.failed = handler.(*lifetimeInboundHandler)
		return errors.New("injected listener lifetime installation failure")
	}
	return m.Manager.AddHandler(ctx, handler)
}

func TestInboundRollbackRebuildsFreshLifetimeAndRevokesFailedCandidate(t *testing.T) {
	addresses := reserveDistinctRuntimeAddresses(t, 2)
	configs := []*core.InboundHandlerConfig{testSOCKSInbound("managed", addresses[0])}
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: configs})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	old, oldContext := managedLifetime(t, runtime, "managed")
	faults := &lifetimeFailAddManager{Manager: runtime.inbound}
	runtime.inbound = faults
	if err := runtime.ReplaceInbounds(context.Background(), []*core.InboundHandlerConfig{testSOCKSInbound("managed", addresses[1])}); err == nil {
		t.Fatal("injected installation failure did not trigger rollback")
	}
	restored, ctx := managedLifetime(t, runtime, "managed")
	if restored == old || restored.lifetime == old.lifetime || runtime.ValidInboundContext(oldContext, "managed") || !runtime.ValidInboundContext(ctx, "managed") {
		t.Fatal("rollback reused a revoked listener identity instead of rebuilding it")
	}
	if faults.failed == nil || faults.failed.lifetime.ctx.Err() == nil {
		t.Fatal("uninstalled candidate retained live listener authority")
	}
	assertRuntimeSOCKSState(t, addresses[0], true)
	assertRuntimeSOCKSState(t, addresses[1], false)
}
