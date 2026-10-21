package xrayrt

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featureinbound "github.com/xtls/xray-core/features/inbound"
)

type rejectedInstanceStart struct{ featureinbound.Handler }

func (rejectedInstanceStart) Start() error { return errors.New("injected inbound Start failure") }

// Models the pinned WireGuard/TUN boundary: it retains the real core and
// handler tag while detaching protocol-specific context values/cancellation.
func detachedInstanceRequest(runtime *Runtime, actualTag string) context.Context {
	ctx := core.ToBackgroundDetachedContext(runtime.inboundContext)
	return session.ContextWithInbound(ctx, &session.Inbound{Tag: actualTag, Name: "synthetic-detached-protocol"})
}

func TestInboundInstanceTagBindsDetachedRequestAndExpiresWithListener(t *testing.T) {
	config := testSOCKSInbound("managed", reserveDistinctRuntimeAddresses(t, 1)[0])
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: []*core.InboundHandlerConfig{config}, InboundInstanceTags: []string{"managed"}})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	handler, _ := managedLifetime(t, runtime, "managed")
	actual := handler.lifetime.actualTag
	if actual == "managed" || handler.Tag() != "managed" {
		t.Fatal("concrete handler identity was exposed as or reused the logical name")
	}
	if logical, ok := runtime.ResolveInboundInstanceTag(actual); !ok || logical != "managed" {
		t.Fatal("active identity did not resolve")
	}
	for _, ctx := range []context.Context{detachedInstanceRequest(runtime, "managed"), session.ContextWithInbound(context.Background(), &session.Inbound{Tag: actual}), context.WithValue(detachedInstanceRequest(runtime, actual), inboundLifetimeKey{}, &inboundLifetime{})} {
		if _, release, err := runtime.BindNativeInbound(ctx); err == nil {
			release()
			t.Fatal("logical tag, missing core or foreign receipt accepted")
		}
	}
	original := detachedInstanceRequest(runtime, actual)
	bound, release, err := runtime.BindNativeInbound(original)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if session.InboundFromContext(original).Tag != actual || session.InboundFromContext(bound).Tag != "managed" || !runtime.ValidInboundContext(bound, "managed") {
		t.Fatal("bound request changed original metadata or lost authority")
	}
	if id, ok := runtime.InboundInstanceTag(bound); !ok || id != actual {
		t.Fatal("bound actual identity missing")
	}
	if err = runtime.ReplaceInbounds(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-bound.Done():
	case <-time.After(time.Second):
		t.Fatal("detached request did not inherit listener cancellation")
	}
	if _, ok := runtime.ResolveInboundInstanceTag(actual); ok {
		t.Fatal("closed handler retained map authority")
	}
	if runtime.ValidInboundContext(context.WithoutCancel(bound), "managed") {
		t.Fatal("clearing request cancellation revived listener")
	}
	if _, release, err := runtime.BindNativeInbound(original); err == nil {
		release()
		t.Fatal("old actual identity rebound after removal")
	}
	release()
}

func TestInboundInstanceCandidatesAndFailedStartNeverResolve(t *testing.T) {
	address := reserveDistinctRuntimeAddresses(t, 1)[0]
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: []*core.InboundHandlerConfig{testSOCKSInbound("active", address)}, InboundInstanceTags: []string{"active"}})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	candidates, err := runtime.createInboundHandlers([]*core.InboundHandlerConfig{testSOCKSInbound("candidate", address)}, map[string]bool{"candidate": true})
	if err != nil {
		t.Fatal(err)
	}
	candidate := candidates[0].(*lifetimeInboundHandler)
	defer candidate.Close()
	if _, ok := runtime.ResolveInboundInstanceTag(candidate.lifetime.actualTag); ok {
		t.Fatal("uninstalled candidate resolved")
	}
	// Linux Xray can share a listener through SO_REUSEPORT; an occupied port
	// is not a portable way to force Start failure. Inject that result exactly.
	candidate.Handler = rejectedInstanceStart{candidate.Handler}
	if err = candidate.Start(); err == nil {
		t.Fatal("injected Start failure was ignored")
	}
	if _, ok := runtime.ResolveInboundInstanceTag(candidate.lifetime.actualTag); ok {
		t.Fatal("failed Start exposed map authority")
	}
	if _, release, err := runtime.BindNativeInbound(detachedInstanceRequest(runtime, candidate.lifetime.actualTag)); err == nil {
		release()
		t.Fatal("failed candidate admitted a request")
	}
}

func TestInboundInstanceRollbackUsesFreshIdentityAndPreservesLogicalFacade(t *testing.T) {
	addresses := reserveDistinctRuntimeAddresses(t, 2)
	configs := []*core.InboundHandlerConfig{testSOCKSInbound("managed", addresses[0])}
	options := InboundOptions{InstanceTags: []string{"managed"}}
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: configs, InboundInstanceTags: options.InstanceTags})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	old, _ := managedLifetime(t, runtime, "managed")
	oldTag := old.lifetime.actualTag
	faults := &lifetimeFailAddManager{Manager: runtime.inbound}
	runtime.inbound = faults
	if err = runtime.ReplaceInbounds(context.Background(), []*core.InboundHandlerConfig{testSOCKSInbound("managed", addresses[1])}, options); err == nil {
		t.Fatal("injected install failure accepted")
	}
	restored, _ := managedLifetime(t, runtime, "managed")
	if restored.lifetime.actualTag == oldTag || restored.Tag() != "managed" {
		t.Fatal("rollback reused old identity or lost facade")
	}
	if _, ok := runtime.ResolveInboundInstanceTag(oldTag); ok {
		t.Fatal("rollback resurrected old tag")
	}
	if faults.failed == nil {
		t.Fatal("fault was not exercised")
	}
	if _, ok := runtime.ResolveInboundInstanceTag(faults.failed.lifetime.actualTag); ok {
		t.Fatal("failed candidate survived rollback")
	}
	bound, release, err := runtime.BindNativeInbound(detachedInstanceRequest(runtime, restored.lifetime.actualTag))
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if !runtime.ValidInboundContext(bound, "managed") {
		t.Fatal("restored handler unavailable")
	}
	assertRuntimeSOCKSState(t, addresses[0], true)
	assertRuntimeSOCKSState(t, addresses[1], false)
}

func TestInboundInstanceSelectionChangeRebuildsUnchangedProtocol(t *testing.T) {
	config := testSOCKSInbound("managed", reserveDistinctRuntimeAddresses(t, 1)[0])
	configs := []*core.InboundHandlerConfig{config}
	options := InboundOptions{InstanceTags: []string{"managed"}}
	runtime, err := StartRuntime(context.Background(), StartOptions{Inbounds: configs, InboundInstanceTags: options.InstanceTags})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	first, _ := managedLifetime(t, runtime, "managed")
	firstTag := first.lifetime.actualTag
	if err = runtime.ReplaceInbounds(context.Background(), configs, options); err != nil {
		t.Fatal(err)
	}
	retained, _ := managedLifetime(t, runtime, "managed")
	if retained != first {
		t.Fatal("identical mode replaced handler")
	}
	if err = runtime.ReplaceInbounds(context.Background(), configs); err != nil {
		t.Fatal(err)
	}
	plain, _ := managedLifetime(t, runtime, "managed")
	if plain == first || plain.lifetime.instanced {
		t.Fatal("instance selection change retained old handler")
	}
	if _, ok := runtime.ResolveInboundInstanceTag(firstTag); ok {
		t.Fatal("mode change retained authority")
	}
	if err = runtime.ReplaceInbounds(context.Background(), configs, options); err != nil {
		t.Fatal(err)
	}
	last, _ := managedLifetime(t, runtime, "managed")
	if last.lifetime.actualTag == firstTag || !last.lifetime.instanced {
		t.Fatal("return to instance mode revived earlier identity")
	}
}
