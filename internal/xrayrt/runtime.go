package xrayrt

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	featureinbound "github.com/xtls/xray-core/features/inbound"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/blackhole"
	"github.com/xtls/xray-core/transport"
	"google.golang.org/protobuf/proto"

	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/proxy/blackhole"
)

const (
	blockedDefaultTag      = "x-tier-blocked-default"
	inboundRecoveryTimeout = 5 * time.Second
	runtimeShutdownTimeout = 15 * time.Second
	forceShutdownTimeout   = 5 * time.Second
)

var ErrShutdownForced = errors.New("xrayrt: shutdown required force-closing the Xray core")

// Runtime owns X-Tier's single long-lived Xray instance. Generation changes
// add and drain handlers inside this instance; they never replace it.
type Runtime struct {
	decorateInbound func(context.Context, string) context.Context
	instance        *core.Instance
	manager         *Manager
	inbound         featureinbound.Manager
	inboundContext  context.Context
	// unregisterDialer removes the instance from the dialer proxy managers.
	unregisterDialer func()

	inboundMu           sync.Mutex
	inboundConfigs      []*core.InboundHandlerConfig
	inboundWire         []byte
	inboundInstanceTags map[string]bool
	instanceInbounds    sync.Map // actual instance tag -> *inboundLifetime

	closeGate contextGate
	closeMu   sync.Mutex
	closeDone chan struct{}
	closing   bool
	closed    bool
	closeErr  error
}

type StartOptions struct {
	InboundContext       func(context.Context, string) context.Context
	DefaultOutbound      featureoutbound.Handler
	FixedOutbounds       []featureoutbound.Handler
	FixedOutboundConfigs []*core.OutboundHandlerConfig
	Inbounds             []*core.InboundHandlerConfig
	InboundInstanceTags  []string
}

// InboundOptions selects only the logical inbounds whose protocol dispatch must
// carry a fresh, non-reused instance tag. Other inbound pipelines keep their
// existing tags and admission contracts.
type InboundOptions struct{ InstanceTags []string }

func StartRuntime(ctx context.Context, options ...StartOptions) (*Runtime, error) {
	if ctx == nil {
		return nil, errors.New("xrayrt: nil runtime context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(options) > 1 {
		return nil, errors.New("xrayrt: multiple start options")
	}
	var opts StartOptions
	if len(options) == 1 {
		opts = options[0]
	}
	_, err := canonicalInboundWire(opts.Inbounds)
	if err != nil {
		return nil, err
	}
	instance, err := core.NewWithContext(ctx, baseRuntimeConfig(opts))
	if err != nil {
		return nil, fmt.Errorf("xrayrt: create Xray instance: %w", err)
	}
	// core.New pointed Xray's system dialer at this instance alone; point it
	// at every live runtime again (dialer_proxy.go).
	unregisterDialer := dialerProxies.register(instance)
	started := false
	defer func() {
		if !started {
			unregisterDialer()
		}
	}()
	if opts.DefaultOutbound != nil {
		feature := instance.GetFeature(featureoutbound.ManagerType())
		outboundManager, ok := feature.(featureoutbound.Manager)
		if !ok || outboundManager == nil {
			_ = instance.Close()
			return nil, errors.New("xrayrt: Xray outbound manager is not registered")
		}
		if err := outboundManager.AddHandler(ctx, opts.DefaultOutbound); err != nil {
			_ = instance.Close()
			return nil, fmt.Errorf("xrayrt: install default outbound: %w", err)
		}
		for index, handler := range opts.FixedOutbounds {
			if handler == nil {
				_ = instance.Close()
				return nil, fmt.Errorf("xrayrt: fixed outbound %d is nil", index)
			}
			if err := outboundManager.AddHandler(ctx, handler); err != nil {
				_ = instance.Close()
				return nil, fmt.Errorf("xrayrt: install fixed outbound %q: %w", handler.Tag(), err)
			}
		}
		for _, config := range opts.FixedOutboundConfigs {
			object, createErr := core.CreateObject(instance, proto.Clone(config).(*core.OutboundHandlerConfig))
			if createErr != nil {
				_ = instance.Close()
				return nil, errors.New("xrayrt: create native outbound failed")
			}
			handler, ok := object.(featureoutbound.Handler)
			if !ok || handler == nil {
				_ = instance.Close()
				return nil, errors.New("xrayrt: native outbound did not create a handler")
			}
			if err := outboundManager.AddHandler(ctx, handler); err != nil {
				_ = handler.Close()
				_ = instance.Close()
				return nil, errors.New("xrayrt: install native outbound failed")
			}
		}
	} else if len(opts.FixedOutbounds) != 0 || len(opts.FixedOutboundConfigs) != 0 {
		_ = instance.Close()
		return nil, errors.New("xrayrt: fixed outbounds require a default outbound")
	}
	if err := instance.Start(); err != nil {
		_ = instance.Close()
		return nil, fmt.Errorf("xrayrt: start Xray instance: %w", err)
	}
	manager, err := NewInstanceManager(instance)
	if err != nil {
		_ = instance.Close()
		return nil, err
	}
	inboundFeature := instance.GetFeature(featureinbound.ManagerType())
	inboundManager, ok := inboundFeature.(featureinbound.Manager)
	if !ok || inboundManager == nil {
		_ = manager.CloseNow()
		_ = instance.Close()
		return nil, errors.New("xrayrt: Xray inbound manager is not registered")
	}
	object, err := core.CreateObject(instance, &runtimeContextConfig{})
	if err != nil {
		_ = manager.CloseNow()
		_ = instance.Close()
		return nil, fmt.Errorf("xrayrt: capture inbound creation context: %w", err)
	}
	creation, ok := object.(runtimeCreationContext)
	if !ok || creation.Context == nil || core.FromContext(creation.Context) != instance {
		_ = manager.CloseNow()
		_ = instance.Close()
		return nil, errors.New("xrayrt: inbound creation context belongs to another core")
	}
	runtime := &Runtime{
		decorateInbound:  opts.InboundContext,
		instance:         instance,
		manager:          manager,
		inbound:          inboundManager,
		inboundContext:   creation.Context,
		unregisterDialer: unregisterDialer,
	}
	if err := runtime.ReplaceInbounds(ctx, opts.Inbounds, InboundOptions{InstanceTags: opts.InboundInstanceTags}); err != nil {
		return nil, errors.Join(fmt.Errorf("xrayrt: install initial inbounds: %w", err), runtime.Close())
	}
	started = true
	return runtime, nil
}

// The public config factory receives the real instance context, including
// upstream values such as the UDP "cone" policy. Capture it through a unique
// package-owned config type instead of reading instance fields or synthesizing
// a core.XrayKey. The factory is registered once during package initialization.
type runtimeContextConfig struct{}
type runtimeCreationContext struct{ context.Context }

func init() {
	common.Must(common.RegisterConfig((*runtimeContextConfig)(nil), func(ctx context.Context, _ any) (any, error) {
		return runtimeCreationContext{ctx}, nil
	}))
}

type inboundLifetimeKey struct{}
type inboundLifetime struct {
	owner      *Runtime
	tag        string
	ctx        context.Context
	cancel     context.CancelFunc
	actualTag  string
	generation string
	instanced  bool
	active     atomic.Bool
}

func (h *lifetimeInboundHandler) Tag() string { return h.lifetime.tag }

func (h *lifetimeInboundHandler) Start() error {
	if h.lifetime.ctx.Err() != nil {
		return ErrClosed
	}
	if err := h.Handler.Start(); err != nil {
		return err
	}
	if h.lifetime.ctx.Err() != nil {
		return errors.Join(ErrClosed, h.Close())
	}
	if h.lifetime.instanced {
		if previous, loaded := h.lifetime.owner.instanceInbounds.LoadOrStore(h.lifetime.actualTag, h.lifetime); loaded && previous != h.lifetime {
			return errors.Join(errors.New("xrayrt: inbound instance tag collision"), h.Close())
		}
	}
	h.lifetime.active.Store(true)
	return nil
}

type lifetimeInboundHandler struct {
	featureinbound.Handler
	lifetime *inboundLifetime
	once     sync.Once
	closeErr error
}

func (h *lifetimeInboundHandler) Close() error {
	h.once.Do(func() {
		h.lifetime.cancel()
		h.lifetime.active.Store(false)
		if h.lifetime.instanced {
			h.lifetime.owner.instanceInbounds.CompareAndDelete(h.lifetime.actualTag, h.lifetime)
		}
		h.closeErr = h.Handler.Close()
	})
	return h.closeErr
}

func (h *lifetimeInboundHandler) GetInbound() proxy.Inbound {
	if underlying, ok := h.Handler.(interface{ GetInbound() proxy.Inbound }); ok {
		return underlying.GetInbound()
	}
	return nil
}

// ValidInboundContext accepts only a context inherited from this Runtime's
// actual handler creation. Reusing a tag or replaying a context from a removed
// listener cannot manufacture a new lifetime. No private fields are exposed.
func (r *Runtime) ValidInboundContext(ctx context.Context, tag string) bool {
	if r == nil || ctx == nil || ctx.Err() != nil {
		return false
	}
	lifetime, ok := ctx.Value(inboundLifetimeKey{}).(*inboundLifetime)
	inbound := session.InboundFromContext(ctx)
	if !ok || lifetime == nil || lifetime.owner != r || lifetime.tag != tag || lifetime.ctx.Err() != nil || !lifetime.active.Load() || inbound == nil || inbound.Tag != tag {
		return false
	}
	if lifetime.instanced {
		current, exists := r.instanceInbounds.Load(lifetime.actualTag)
		return exists && current == lifetime
	}
	return true
}

func (r *Runtime) instanceInbound(actualTag string) (*inboundLifetime, bool) {
	if r == nil {
		return nil, false
	}
	value, ok := r.instanceInbounds.Load(actualTag)
	if !ok {
		return nil, false
	}
	lifetime, ok := value.(*inboundLifetime)
	return lifetime, ok && lifetime != nil && lifetime.owner == r && lifetime.instanced && lifetime.actualTag == actualTag && lifetime.active.Load() && lifetime.ctx.Err() == nil
}

// ResolveInboundInstanceTag maps only a currently started instance tag. Static
// logical tags and tags from closed or uninstalled handlers are never accepted.
func (r *Runtime) ResolveInboundInstanceTag(actualTag string) (string, bool) {
	lifetime, ok := r.instanceInbound(actualTag)
	if !ok {
		return "", false
	}
	return lifetime.tag, true
}

// BindNativeInbound restores a request-scoped lifetime for protocols such as
// WireGuard/TUN whose public Xray path deliberately detaches context values but
// preserves the concrete handler's tag and owning core. This is permitted only
// for a live, non-reused actual tag; a logical tag or claimed payload is not a
// substitute. The original inbound metadata is copied, including Conn, and
// the potentially shared Conn is never closed or otherwise modified here.
func (r *Runtime) BindNativeInbound(ctx context.Context) (context.Context, func(), error) {
	deny := func() (context.Context, func(), error) {
		return nil, nil, errors.New("xrayrt: native inbound instance is not active")
	}
	if r == nil || ctx == nil || ctx.Err() != nil || core.FromContext(ctx) != r.instance {
		return deny()
	}
	inbound := session.InboundFromContext(ctx)
	if inbound == nil {
		return deny()
	}
	lifetime, ok := r.instanceInbound(inbound.Tag)
	if !ok {
		return deny()
	}
	if original := ctx.Value(inboundLifetimeKey{}); original != nil && original != lifetime {
		return deny()
	}
	bound, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	stop := context.AfterFunc(lifetime.ctx, func() { defer close(done); cancel() })
	var once sync.Once
	finish := func() {
		once.Do(func() {
			if stop() {
				close(done)
			}
			<-done
			cancel()
		})
	}
	metadata := *inbound
	metadata.Tag = lifetime.tag
	bound = session.ContextWithInbound(bound, &metadata)
	bound = context.WithValue(bound, inboundLifetimeKey{}, lifetime)
	if !r.ValidInboundContext(bound, lifetime.tag) {
		finish()
		return deny()
	}
	return bound, finish, nil
}

func (r *Runtime) InboundInstanceTag(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	lifetime, ok := ctx.Value(inboundLifetimeKey{}).(*inboundLifetime)
	if !ok || lifetime == nil || !lifetime.instanced || !r.ValidInboundContext(ctx, lifetime.tag) {
		return "", false
	}
	return lifetime.actualTag, true
}

// DispatchFixed forwards an already-authorized native ingress to a fixed Xray
// handler. The caller owns ingress authorization; Xray owns TCP/UDP framing.
func (r *Runtime) DispatchFixed(ctx context.Context, tag string, link *transport.Link) error {
	if r == nil || r.instance == nil {
		return ErrClosed
	}
	manager, ok := r.instance.GetFeature(featureoutbound.ManagerType()).(featureoutbound.Manager)
	if !ok {
		return errors.New("xrayrt: outbound manager is unavailable")
	}
	handler := manager.GetHandler(tag)
	if handler == nil {
		return errors.New("xrayrt: fixed outbound is unavailable")
	}
	handler.Dispatch(ctx, link)
	return nil
}

func (r *Runtime) Apply(ctx context.Context, config GenerationConfig) (uint64, error) {
	if r == nil || r.manager == nil {
		return 0, ErrClosed
	}
	return r.manager.Apply(ctx, config)
}

func (r *Runtime) RetryCleanup() error {
	if r == nil || r.manager == nil {
		return ErrClosed
	}
	return r.manager.RetryCleanup()
}

// EquivalentInbounds compares two complete desired inbound sets using the
// same canonical encoding that ReplaceInbounds uses for no-op detection. Node
// account changes count: the caller must still call ReplaceInbounds to apply
// them, which swaps them in place (RetainedInbounds) rather than restarting
// the listener.
func EquivalentInbounds(left, right []*core.InboundHandlerConfig) (bool, error) {
	left, right = canonicalInbounds(left), canonicalInbounds(right)
	leftWire, err := canonicalInboundWire(left)
	if err != nil {
		return false, err
	}
	rightWire, err := canonicalInboundWire(right)
	if err != nil {
		return false, err
	}
	return bytes.Equal(leftWire, rightWire), nil
}

// RetainedInbounds identifies listeners that keep their handler: those whose
// configuration is unchanged, and those whose only change is in node accounts
// (planAccountSwap), which ReplaceInbounds swaps in place. Callers can quiesce
// only the others before publishing new routing authority. A retained entry
// is the previous config, so quiescing does not yet change its accounts.
func RetainedInbounds(previous, next []*core.InboundHandlerConfig) []*core.InboundHandlerConfig {
	previous, next = canonicalInbounds(previous), canonicalInbounds(next)
	byTag := make(map[string]*core.InboundHandlerConfig, len(next))
	for _, config := range next {
		if config != nil {
			byTag[config.Tag] = config
		}
	}
	var result []*core.InboundHandlerConfig
	for _, config := range previous {
		if config == nil {
			continue
		}
		following := byTag[config.Tag]
		if proto.Equal(config, following) {
			result = append(result, proto.Clone(config).(*core.InboundHandlerConfig))
		} else if _, swappable := planAccountSwap(config, following); swappable {
			result = append(result, proto.Clone(config).(*core.InboundHandlerConfig))
		}
	}
	return result
}

func (r *Runtime) Dial(ctx context.Context, outboundTag, address string) (net.Conn, error) {
	if r == nil || r.manager == nil {
		return nil, ErrClosed
	}
	return r.manager.Dial(ctx, outboundTag, "tcp", address)
}

// DialFixed uses a process-lifetime handler that is not part of a reloadable
// generation. It is reserved for X-Tier-owned internal handlers.
func (r *Runtime) DialFixed(ctx context.Context, outboundTag, address string) (net.Conn, error) {
	if r == nil || r.instance == nil || !r.instance.IsRunning() {
		return nil, ErrClosed
	}
	return NewXrayStreamDialer(r.instance)(ctx, outboundTag, "tcp", address)
}

// ReplaceInbounds installs a complete desired inbound set in the same Xray
// instance. Unchanged listeners retain their handlers, and so do listeners
// whose only change is in node accounts: those are swapped in place through
// Xray's account manager, so a realm rotation does not drop the users of a
// both listener (12 §12.3). A failed swap rebuilds that listener from its new
// config. Only changed/removed listeners are stopped; rollback may rebuild the
// complete previous set.
func (r *Runtime) ReplaceInbounds(ctx context.Context, configs []*core.InboundHandlerConfig, options ...InboundOptions) error {
	if r == nil || r.instance == nil || r.inbound == nil {
		return ErrClosed
	}
	if ctx == nil {
		return errors.New("xrayrt: nil inbound context")
	}
	configs = canonicalInbounds(configs)
	wire, err := canonicalInboundWire(configs)
	if err != nil {
		return err
	}
	instanceTags, err := selectedInstanceTags(configs, options)
	if err != nil {
		return err
	}
	if err := r.closeGate.lock(ctx); err != nil {
		return err
	}
	defer r.closeGate.unlock()
	r.closeMu.Lock()
	closing := r.closing || r.closed
	r.closeMu.Unlock()
	if closing || !r.instance.IsRunning() {
		return ErrClosed
	}

	r.inboundMu.Lock()
	defer r.inboundMu.Unlock()
	actualTags := handlerTags(r.inbound.ListHandlers(ctx))
	if bytes.Equal(wire, r.inboundWire) && equalTags(actualTags, inboundTags(configs)) && equalInstanceTags(instanceTags, r.inboundInstanceTags) {
		return nil
	}
	oldByTag := make(map[string]*core.InboundHandlerConfig, len(r.inboundConfigs))
	for _, config := range r.inboundConfigs {
		oldByTag[config.Tag] = config
	}
	actual := make(map[string]bool, len(actualTags))
	for _, tag := range actualTags {
		actual[tag] = true
	}
	retained := make(map[string]bool)
	swaps := make(map[string]accountSwap)
	var swapped []*core.InboundHandlerConfig
	var changed []*core.InboundHandlerConfig
	for _, config := range configs {
		old := oldByTag[config.Tag]
		kept := actual[config.Tag] && old != nil && instanceTags[config.Tag] == r.inboundInstanceTags[config.Tag]
		if kept && proto.Equal(old, config) {
			retained[config.Tag] = true
		} else if swap, ok := planAccountSwap(old, config); kept && ok {
			retained[config.Tag] = true
			swaps[config.Tag] = swap
			swapped = append(swapped, config)
		} else {
			changed = append(changed, config)
		}
	}
	candidates, err := r.createInboundHandlers(changed, instanceTags)
	if err != nil {
		return err
	}
	oldConfigs := cloneInboundConfigs(r.inboundConfigs)
	oldInstanceTags := r.inboundInstanceTags
	oldTags := actualTags
	allTags := appendUniqueTags(oldTags, inboundTags(configs)...)
	for _, tag := range oldTags {
		if retained[tag] {
			continue
		}
		if err := r.inbound.RemoveHandler(ctx, tag); err != nil {
			cause := fmt.Errorf("xrayrt: remove inbound %q: %w", tag, err)
			disposeErr := closeInboundHandlers(candidates)
			return errors.Join(r.restoreOrFailStopped(oldConfigs, allTags, oldInstanceTags, cause), disposeErr)
		}
	}
	installed := make(map[string]bool, len(candidates))
	for _, handler := range candidates {
		if err := r.inbound.AddHandler(ctx, handler); err != nil {
			if current, getErr := r.inbound.GetHandler(ctx, handler.Tag()); getErr == nil && current == handler {
				installed[handler.Tag()] = true
			}
			cause := fmt.Errorf("xrayrt: install inbound %q: %w", handler.Tag(), err)
			disposeErr := closeUninstalledInboundHandlers(candidates, installed)
			return errors.Join(r.restoreOrFailStopped(oldConfigs, allTags, oldInstanceTags, cause), disposeErr)
		}
		installed[handler.Tag()] = true
	}
	for _, config := range swapped {
		if r.swapAccounts(ctx, config.Tag, swaps[config.Tag]) == nil {
			continue
		}
		if err := r.rebuildInbound(ctx, config, instanceTags); err != nil {
			return r.restoreOrFailStopped(oldConfigs, allTags, oldInstanceTags, fmt.Errorf("xrayrt: rebuild inbound %q after a failed account swap: %w", config.Tag, err))
		}
	}
	r.inboundConfigs = cloneInboundConfigs(configs)
	r.inboundWire = bytes.Clone(wire)
	r.inboundInstanceTags = instanceTags
	return nil
}

func selectedInstanceTags(configs []*core.InboundHandlerConfig, options []InboundOptions) (map[string]bool, error) {
	if len(options) > 1 {
		return nil, errors.New("xrayrt: multiple inbound options")
	}
	selected := make(map[string]bool)
	if len(options) == 0 {
		return selected, nil
	}
	known := make(map[string]bool, len(configs))
	for _, config := range configs {
		known[config.Tag] = true
	}
	for _, tag := range options[0].InstanceTags {
		if !known[tag] || selected[tag] {
			return nil, errors.New("xrayrt: invalid inbound instance tag selection")
		}
		selected[tag] = true
	}
	return selected, nil
}

func equalInstanceTags(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for tag := range left {
		if !right[tag] {
			return false
		}
	}
	return true
}

func (r *Runtime) Status() Status {
	if r == nil || r.manager == nil {
		return Status{Closed: true, StrictStreamOutbound: true, Draining: []GenerationStatus{}}
	}
	return r.manager.Status()
}

// ManagedInboundTags returns the inbound handlers represented by the last
// successful install or restore operation. A fail-stopped replacement clears
// this set, so callers never mistake desired listeners for active listeners.
func (r *Runtime) ManagedInboundTags() []string {
	if r == nil || r.instance == nil || !r.instance.IsRunning() {
		return []string{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r.inboundMu.Lock()
	tags := handlerTags(r.inbound.ListHandlers(ctx))
	r.inboundMu.Unlock()
	sort.Strings(tags)
	return tags
}

func handlerTags(handlers []featureinbound.Handler) []string {
	tags := make([]string, 0, len(handlers))
	for _, handler := range handlers {
		if handler != nil {
			tags = append(tags, handler.Tag())
		}
	}
	sort.Strings(tags)
	return tags
}

func equalTags(left, right []string) bool {
	left = append([]string(nil), left...)
	right = append([]string(nil), right...)
	sort.Strings(left)
	sort.Strings(right)
	return slices.Equal(left, right)
}

// Close force-closes the process runtime after generation bookkeeping is
// closed. Hot reload drain happens before this boundary; daemon shutdown may
// terminate any remaining leased connections.
func (r *Runtime) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), runtimeShutdownTimeout)
	defer cancel()
	return r.CloseContext(ctx)
}

// CloseContext only closes the Xray core after generation work is quiescent.
// A deadline can bound an attempt, but an incomplete attempt leaves the core
// alive and may be retried with the same Runtime.
func (r *Runtime) CloseContext(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(ErrShutdownIncomplete, errors.New("xrayrt: nil runtime shutdown context"))
	}
	if err := r.closeGate.lock(ctx); err != nil {
		return errors.Join(ErrShutdownIncomplete, err)
	}

	r.closeMu.Lock()
	if r.closing {
		done := r.closeDone
		r.closeMu.Unlock()
		r.closeGate.unlock()
		return r.waitForClose(ctx, done)
	}
	r.closeMu.Unlock()

	var managerErr error
	if r.manager != nil {
		managerErr = r.manager.CloseNowContext(ctx)
		if errors.Is(managerErr, ErrShutdownIncomplete) {
			r.closeGate.unlock()
			return managerErr
		}
	}
	if err := ctx.Err(); err != nil {
		r.closeGate.unlock()
		return errors.Join(managerErr, ErrShutdownIncomplete, err)
	}

	r.closeMu.Lock()
	r.closing = true
	r.closeDone = make(chan struct{})
	done := r.closeDone
	r.closeMu.Unlock()
	go r.closeCore(managerErr, done)
	r.closeGate.unlock()
	return r.waitForClose(ctx, done)
}

// ForceClose closes the process-owned Xray core even when generation cleanup
// cannot reach quiescence. It is a final daemon-shutdown boundary, not a hot
// reload cleanup mechanism.
func (r *Runtime) ForceClose() error {
	ctx, cancel := context.WithTimeout(context.Background(), forceShutdownTimeout)
	defer cancel()
	return r.ForceCloseContext(ctx)
}

// ForceCloseContext first gives generation bookkeeping one final bounded
// cleanup attempt, then closes the core regardless of that result. The forced
// sentinel remains in the returned error so process supervisors can observe
// that shutdown was not graceful.
func (r *Runtime) ForceCloseContext(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return errors.Join(ErrShutdownForced, ErrShutdownIncomplete, errors.New("xrayrt: nil forced shutdown context"))
	}
	gateErr := r.closeGate.lock(ctx)
	if gateErr != nil {
		done := r.beginCoreClose(errors.Join(ErrShutdownForced, ErrShutdownIncomplete, gateErr))
		return errors.Join(ErrShutdownForced, gateErr, r.waitForClose(ctx, done))
	}

	r.closeMu.Lock()
	if r.closed {
		err := r.closeErr
		r.closeMu.Unlock()
		r.closeGate.unlock()
		return err
	}
	if r.closing {
		done := r.closeDone
		r.closeMu.Unlock()
		r.closeGate.unlock()
		return r.waitForClose(ctx, done)
	}
	r.closeMu.Unlock()

	var managerErr error
	if r.manager != nil {
		managerErr = r.manager.CloseNowContext(ctx)
	}
	done := r.beginCoreClose(errors.Join(ErrShutdownForced, managerErr))
	r.closeGate.unlock()
	return r.waitForClose(ctx, done)
}

func (r *Runtime) beginCoreClose(cause error) <-chan struct{} {
	r.closeMu.Lock()
	defer r.closeMu.Unlock()
	if r.closing {
		return r.closeDone
	}
	if r.closed {
		done := make(chan struct{})
		close(done)
		return done
	}
	r.closing = true
	r.closeDone = make(chan struct{})
	done := r.closeDone
	go r.closeCore(cause, done)
	return done
}

func (r *Runtime) closeCore(managerErr error, done chan struct{}) {
	closeErr := managerErr
	if r.unregisterDialer != nil {
		r.unregisterDialer()
	}
	if r.instance != nil {
		closeErr = errors.Join(closeErr, r.instance.Close())
	}
	r.closeMu.Lock()
	r.closeErr = closeErr
	r.closed = true
	close(done)
	r.closeMu.Unlock()
}

func (r *Runtime) waitForClose(ctx context.Context, done <-chan struct{}) error {
	select {
	case <-done:
		r.closeMu.Lock()
		defer r.closeMu.Unlock()
		return r.closeErr
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}

func baseRuntimeConfig(opts StartOptions) *core.Config {
	config := &core.Config{
		App: []*serial.TypedMessage{
			serial.ToTypedMessage(&dispatcher.Config{}),
			serial.ToTypedMessage(&proxyman.InboundConfig{}),
			serial.ToTypedMessage(&proxyman.OutboundConfig{}),
		},
	}
	if opts.DefaultOutbound == nil {
		config.Outbound = []*core.OutboundHandlerConfig{{
			Tag:           blockedDefaultTag,
			ProxySettings: serial.ToTypedMessage(&blackhole.Config{}),
		}}
	}
	return config
}

func (r *Runtime) createInboundHandlers(configs []*core.InboundHandlerConfig, instanceTags map[string]bool) ([]featureinbound.Handler, error) {
	handlers := make([]featureinbound.Handler, 0, len(configs))
	for _, config := range configs {
		if r.inboundContext == nil || core.FromContext(r.inboundContext) != r.instance {
			return nil, errors.Join(errors.New("xrayrt: inbound creation context is unavailable"), closeInboundHandlers(handlers))
		}
		ctx, cancel := context.WithCancel(r.inboundContext)
		actual := proto.Clone(config).(*core.InboundHandlerConfig)
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			cancel()
			return nil, errors.Join(errors.New("xrayrt: inbound generation unavailable"), closeInboundHandlers(handlers))
		}
		if instanceTags[config.Tag] {
			var nonce [16]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				cancel()
				return nil, errors.Join(errors.New("xrayrt: inbound instance entropy unavailable"), closeInboundHandlers(handlers))
			}
			actual.Tag = "xtier-native-instance/" + hex.EncodeToString(nonce[:])
		}
		lifetime := &inboundLifetime{owner: r, tag: config.Tag, actualTag: actual.Tag, generation: hex.EncodeToString(generation[:]), instanced: instanceTags[config.Tag], ctx: ctx, cancel: cancel}
		ctx = context.WithValue(ctx, inboundLifetimeKey{}, lifetime)
		if r.decorateInbound != nil {
			ctx = r.decorateInbound(ctx, config.Tag)
		}
		object, err := common.CreateObject(ctx, actual)
		if err != nil {
			cancel()
			return nil, errors.Join(fmt.Errorf("xrayrt: create inbound %q: %w", config.Tag, err), closeInboundHandlers(handlers))
		}
		handler, ok := object.(featureinbound.Handler)
		if !ok || handler == nil {
			cancel()
			return nil, errors.Join(fmt.Errorf("xrayrt: inbound %q did not create a handler", config.Tag), closeInboundHandlers(handlers))
		}
		handlers = append(handlers, &lifetimeInboundHandler{Handler: handler, lifetime: lifetime})
	}
	return handlers, nil
}

func (r *Runtime) restoreOrFailStopped(configs []*core.InboundHandlerConfig, managedTags []string, instanceTags map[string]bool, cause error) error {
	ctx, cancel := context.WithTimeout(context.Background(), inboundRecoveryTimeout)
	defer cancel()
	cleanupErr := r.stopInboundTags(ctx, managedTags)
	handlers, err := r.createInboundHandlers(configs, instanceTags)
	if err == nil {
		installed := make(map[string]bool, len(handlers))
		for _, handler := range handlers {
			addErr := r.inbound.AddHandler(ctx, handler)
			if addErr != nil {
				if current, getErr := r.inbound.GetHandler(ctx, handler.Tag()); getErr == nil && current == handler {
					installed[handler.Tag()] = true
				}
				err = fmt.Errorf("xrayrt: restore inbound %q: %w", handler.Tag(), addErr)
				break
			}
			installed[handler.Tag()] = true
		}
		if err == nil {
			r.inboundConfigs = cloneInboundConfigs(configs)
			r.inboundWire, _ = canonicalInboundWire(configs)
			r.inboundInstanceTags = instanceTags
			return errors.Join(cause, cleanupErr)
		}
		cleanupErr = errors.Join(cleanupErr, r.stopInboundTags(ctx, managedTags), closeUninstalledInboundHandlers(handlers, installed))
	} else {
		err = fmt.Errorf("xrayrt: rebuild previous inbounds: %w", err)
	}
	r.inboundConfigs = nil
	r.inboundWire = nil
	r.inboundInstanceTags = nil
	cleanupErr = errors.Join(cleanupErr, r.stopInboundTags(ctx, managedTags))
	return errors.Join(cause, ErrInboundFailStopped, err, cleanupErr)
}

func (r *Runtime) stopInboundTags(ctx context.Context, tags []string) error {
	wanted := make(map[string]bool, len(tags))
	for _, tag := range tags {
		wanted[tag] = true
	}
	var result error
	for _, handler := range r.inbound.ListHandlers(ctx) {
		if handler == nil || !wanted[handler.Tag()] {
			continue
		}
		if err := r.inbound.RemoveHandler(ctx, handler.Tag()); err != nil {
			result = errors.Join(result, fmt.Errorf("xrayrt: stop inbound %q: %w", handler.Tag(), err), handler.Close())
		}
	}
	return result
}

func canonicalInboundWire(configs []*core.InboundHandlerConfig) ([]byte, error) {
	cloned := cloneInboundConfigs(configs)
	tags := make(map[string]struct{}, len(cloned))
	for index, config := range cloned {
		if config == nil {
			return nil, fmt.Errorf("xrayrt: inbound[%d] is nil", index)
		}
		if err := validateInboundTag(config.Tag); err != nil {
			return nil, fmt.Errorf("xrayrt: invalid inbound tag %q: %w", config.Tag, err)
		}
		if _, exists := tags[config.Tag]; exists {
			return nil, fmt.Errorf("xrayrt: duplicate inbound tag %q", config.Tag)
		}
		tags[config.Tag] = struct{}{}
		if config.ReceiverSettings == nil || config.ProxySettings == nil {
			return nil, fmt.Errorf("xrayrt: inbound %q settings are incomplete", config.Tag)
		}
		if _, err := typedMessageInstance(config.ReceiverSettings, "inbound "+config.Tag+" receiver_settings"); err != nil {
			return nil, err
		}
		if _, err := typedMessageInstance(config.ProxySettings, "inbound "+config.Tag+" proxy_settings"); err != nil {
			return nil, err
		}
	}
	wire, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&core.Config{Inbound: cloned})
	if err != nil {
		return nil, fmt.Errorf("xrayrt: encode inbounds: %w", err)
	}
	return wire, nil
}

func validateInboundTag(tag string) error {
	if strings.HasPrefix(tag, "xtier-inbound/") {
		parts := strings.Split(tag, "/")
		if len(parts) != 3 || (parts[1] != "user" && parts[1] != "node" && parts[1] != "both") || len(parts[2]) == 0 || len(parts[2]) > 64 {
			return errors.New("invalid named inbound tag")
		}
		return validateGenerationTag(parts[2])
	}
	return validateGenerationTag(tag)
}

// canonicalInbounds returns configs cloned with every typed message
// re-encoded deterministically. A typed message carries its value as bytes,
// and protobuf encodes maps in no fixed order, so two builds of one inbound
// (a SOCKS inbound with several accounts) compared unequal about half the
// time: an apply that changed another inbound, or none, then rebuilt that
// listener and refused connections for a moment (15 soak/mixed-2h: the
// user SOCKS listener closed and bound again at every reload). A config
// that does not canonicalize is kept as given.
func canonicalInbounds(configs []*core.InboundHandlerConfig) []*core.InboundHandlerConfig {
	cloned := cloneInboundConfigs(configs)
	for index, config := range cloned {
		if config == nil {
			continue
		}
		canonical := proto.Clone(config).(*core.InboundHandlerConfig)
		if canonicalizeMessage(canonical.ProtoReflect(), "inbound", 0) == nil {
			cloned[index] = canonical
		}
	}
	return cloned
}

func cloneInboundConfigs(configs []*core.InboundHandlerConfig) []*core.InboundHandlerConfig {
	cloned := make([]*core.InboundHandlerConfig, len(configs))
	for index, config := range configs {
		if config != nil {
			cloned[index] = proto.Clone(config).(*core.InboundHandlerConfig)
		}
	}
	return cloned
}

func inboundTags(configs []*core.InboundHandlerConfig) []string {
	tags := make([]string, 0, len(configs))
	for _, config := range configs {
		if config != nil && config.Tag != "" {
			tags = append(tags, config.Tag)
		}
	}
	return tags
}

func appendUniqueTags(tags []string, more ...string) []string {
	result := append([]string(nil), tags...)
	seen := make(map[string]bool, len(result)+len(more))
	for _, tag := range result {
		seen[tag] = true
	}
	for _, tag := range more {
		if !seen[tag] {
			result = append(result, tag)
			seen[tag] = true
		}
	}
	return result
}

func closeInboundHandlers(handlers []featureinbound.Handler) error {
	var result error
	for _, handler := range handlers {
		if handler != nil {
			result = errors.Join(result, handler.Close())
		}
	}
	return result
}

func closeUninstalledInboundHandlers(handlers []featureinbound.Handler, installed map[string]bool) error {
	var result error
	for _, handler := range handlers {
		if handler != nil && !installed[handler.Tag()] {
			result = errors.Join(result, handler.Close())
		}
	}
	return result
}
