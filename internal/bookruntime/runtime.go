// Package bookruntime owns the daemon's direct bootstrap listener, client
// admission and mutation cancellation barrier. It creates no identities, grants
// no implicit membership, and does not install received foreign-book state.
package bookruntime

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/bootstrapauth"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/enrollment"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/statestore"
)

var (
	ErrConfig             = errors.New("bookruntime: invalid configuration")
	ErrAddress            = errors.New("bookruntime: an explicit IP address and nonzero port are required")
	ErrIdentity           = errors.New("bookruntime: protected identity does not match existing configuration")
	ErrPaused             = errors.New("bookruntime: bootstrap admission is paused")
	ErrClosed             = errors.New("bookruntime: bootstrap runtime is closed")
	ErrCapacity           = errors.New("bookruntime: bootstrap admission capacity reached")
	ErrShutdownIncomplete = errors.New("bookruntime: bootstrap shutdown is incomplete")
	ErrListener           = errors.New("bookruntime: bootstrap listener stopped unexpectedly")
)

type Options struct {
	BookID      string
	InboundID   string
	Listen      string
	Limits      bootstrapauth.Limits
	MaxClients  int
	MaxAccepted int
	DialTimeout time.Duration
}

type Status struct {
	Addr        string `json:"addr,omitempty"`
	Paused      bool   `json:"paused"`
	Closed      bool   `json:"closed"`
	ServerInUse int    `json:"server_in_use"`
	ClientInUse int    `json:"client_in_use"`
	LastError   string `json:"last_error,omitempty"`
}

type Runtime struct {
	ctx                            context.Context
	cancel                         context.CancelFunc
	store                          *statestore.Store // owned by the daemon, never closed here
	options                        Options
	listener                       net.Listener
	addr                           string
	acceptDone                     chan struct{}
	closeDone                      chan struct{}
	closeOnce                      sync.Once
	gate                           chan struct{}
	jobs                           sync.WaitGroup
	refreshJobs                    sync.WaitGroup
	mu                             sync.Mutex
	changed                        chan struct{}
	paused, closed, listenerFailed bool
	version                        uint64
	generation                     context.Context
	cancelGeneration               context.CancelFunc
	buildCancel                    context.CancelFunc
	owner                          *bootstrapauth.ServerOwner
	ingress                        bootstrapauth.ActualIngress
	accepted, clients              int
	lastError                      string
	closeErr                       error
	stopParent                     func() bool
}

func normalize(options Options) (Options, error) {
	if options.Limits == (bootstrapauth.Limits{}) {
		options.Limits = bootstrapauth.Limits{MaxSessions: 8, SessionBudget: 10 * time.Second, AuthorizationBudget: time.Second, MonitorInterval: 50 * time.Millisecond}
	}
	l := options.Limits
	if l.MaxSessions < 1 || l.MaxSessions > 128 || l.SessionBudget <= 0 || l.SessionBudget > time.Minute || l.AuthorizationBudget <= 0 || l.AuthorizationBudget > time.Second || l.MonitorInterval <= 0 || l.MonitorInterval > time.Second {
		return Options{}, ErrConfig
	}
	if options.MaxClients == 0 {
		options.MaxClients = 8
	}
	if options.MaxAccepted == 0 {
		options.MaxAccepted = l.MaxSessions
	}
	if options.DialTimeout == 0 {
		options.DialTimeout = min(3*time.Second, l.SessionBudget)
	}
	if options.MaxClients < 1 || options.MaxClients > 128 || options.MaxAccepted < 1 || options.MaxAccepted > 128 || options.DialTimeout <= 0 || options.DialTimeout > l.SessionBudget {
		return Options{}, ErrConfig
	}
	disabled := options.Listen == "" && options.BookID == "" && options.InboundID == ""
	if !disabled {
		if options.Listen == "" || len(options.BookID) != 64 || options.BookID != strings.ToLower(options.BookID) || !inboundToken(options.InboundID) {
			return Options{}, ErrConfig
		}
		if _, err := hex.DecodeString(options.BookID); err != nil {
			return Options{}, ErrConfig
		}
		if _, err := literalAddress(options.Listen, true); err != nil {
			return Options{}, err
		}
	}
	return options, nil
}

func inboundToken(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, c := range value {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._:/-", c) {
			continue
		}
		return false
	}
	return true
}
func literalAddress(value string, listen bool) (string, error) {
	address, err := netip.ParseAddrPort(value)
	ip := address.Addr().Unmap()
	if err != nil || address.Port() == 0 || address.Addr().Zone() != "" || ip.IsMulticast() || !listen && ip.IsUnspecified() {
		return "", ErrAddress
	}
	return address.String(), nil
}

// New takes no ownership of store. With no server options it starts only a
// client controller, without reading or initializing identity/configuration.
// An enabled server verifies current protected material before binding a port.
func New(ctx context.Context, store *statestore.Store, options Options) (*Runtime, error) {
	if ctx == nil || store == nil {
		return nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	options, err := normalize(options)
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	r := &Runtime{ctx: owned, cancel: cancel, store: store, options: options, acceptDone: make(chan struct{}), closeDone: make(chan struct{}), gate: make(chan struct{}, 1), changed: make(chan struct{}), paused: true}
	r.gate <- struct{}{}
	if err := r.Resume(ctx); err != nil {
		cancel()
		return nil, err
	}
	if options.Listen != "" {
		address, _ := literalAddress(options.Listen, true)
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
		if err != nil {
			r.invalidate()
			if r.owner != nil {
				_ = r.owner.Close(context.Background())
			}
			cancel()
			return nil, err
		}
		r.listener = listener
		r.addr = listener.Addr().String()
		go r.acceptLoop()
	} else {
		close(r.acceptDone)
	}
	r.mu.Lock()
	r.stopParent = context.AfterFunc(ctx, r.initiateClose)
	r.mu.Unlock()
	if err := ctx.Err(); err != nil {
		_ = r.Close(context.Background())
		return nil, err
	}
	return r, nil
}

func loadManager(ctx context.Context, store *statestore.Store) (*bookstore.Manager, identity.NodeID, error) {
	var root *identity.Identity
	err := configstore.WithStoreLock(store, func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		cfg, err := configstore.LoadStoreExisting(store)
		if err != nil {
			return errors.Join(ErrIdentity, err)
		}
		root, err = identity.LoadStore(store)
		if err != nil {
			return errors.Join(ErrIdentity, err)
		}
		if cfg.Node.NodeID != root.NodeID().String() || cfg.Node.PublicKey != root.Public().PublicKey {
			return ErrIdentity
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	manager, err := bookstore.NewManager(store, root)
	return manager, root.NodeID(), err
}

func (r *Runtime) notifyLocked() { close(r.changed); r.changed = make(chan struct{}) }
func (r *Runtime) lockGate(ctx context.Context) error {
	if ctx == nil {
		return ErrConfig
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-r.gate:
		return nil
	}
}
func (r *Runtime) unlockGate() { r.gate <- struct{}{} }

// invalidate is the synchronous admission barrier. It never waits on store or
// network work and cancels both current jobs and a concurrent owner rebuild.
func (r *Runtime) invalidate() {
	r.mu.Lock()
	r.paused = true
	r.version++
	generation, build := r.cancelGeneration, r.buildCancel
	r.notifyLocked()
	r.mu.Unlock()
	if generation != nil {
		generation()
	}
	if build != nil {
		build()
	}
}

func (r *Runtime) waitJobs(ctx context.Context) error {
	for {
		r.mu.Lock()
		empty := r.accepted == 0 && r.clients == 0
		changed := r.changed
		r.mu.Unlock()
		if empty {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.Join(ErrShutdownIncomplete, ctx.Err())
		case <-changed:
		}
	}
}
func (r *Runtime) drain(ctx context.Context) error {
	r.mu.Lock()
	owner := r.owner
	r.mu.Unlock()
	if owner != nil {
		if err := owner.Close(ctx); err != nil {
			return errors.Join(ErrShutdownIncomplete, err)
		}
	}
	if err := r.waitJobs(ctx); err != nil {
		return err
	}
	r.mu.Lock()
	if r.owner == owner {
		r.owner = nil
	}
	r.mu.Unlock()
	return nil
}

// Pause blocks new admissions before waiting for old jobs. Timeout leaves it
// failed closed, with the owner retained for a later join/Close attempt.
func (r *Runtime) Pause(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrConfig
	}
	r.invalidate()
	if err := r.lockGate(ctx); err != nil {
		// Also retire any Resume that started while this call was waiting.
		r.invalidate()
		return errors.Join(ErrShutdownIncomplete, err)
	}
	defer r.unlockGate()
	// A Resume already queued at the gate may have published after the first
	// invalidation. Close admission again while holding the lifecycle gate.
	r.invalidate()
	if err := r.drain(ctx); err != nil {
		r.setError("pause_incomplete")
		return err
	}
	return nil
}

// Resume rebuilds from current protected state before admitting any job. The
// native listener stays bound. A concurrent Pause/Close cancels this rebuild and
// invalidates its publication ticket; old keys/owners can never be revived.
func (r *Runtime) Resume(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrConfig
	}
	// Take the ticket before queuing. A Pause that wins the gate must also
	// retire an earlier Resume still waiting to enter it.
	r.mu.Lock()
	version := r.version
	r.mu.Unlock()
	return r.resumeAtVersion(ctx, version)
}

func (r *Runtime) resumeAtVersion(ctx context.Context, version uint64) error {
	if err := r.lockGate(ctx); err != nil {
		return err
	}
	defer r.unlockGate()
	r.mu.Lock()
	if r.closed || r.ctx.Err() != nil {
		r.mu.Unlock()
		return ErrClosed
	}
	if r.listenerFailed {
		r.mu.Unlock()
		return ErrListener
	}
	if r.version != version {
		r.mu.Unlock()
		return ErrPaused
	}
	if !r.paused {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	if err := r.drain(ctx); err != nil {
		r.setError("resume_incomplete")
		return err
	}
	buildCtx, cancel := context.WithCancel(r.ctx)
	stopCaller := context.AfterFunc(ctx, cancel)
	r.mu.Lock()
	stale := r.version != version || r.closed
	if !stale {
		r.buildCancel = cancel
	}
	r.mu.Unlock()
	if stale {
		stopCaller()
		cancel()
		return ErrPaused
	}
	var owner *bootstrapauth.ServerOwner
	var ingress bootstrapauth.ActualIngress
	var err error
	if r.options.Listen != "" {
		var manager *bookstore.Manager
		var node identity.NodeID
		manager, node, err = loadManager(buildCtx, r.store)
		if err == nil {
			owner, err = manager.NewBootstrapServer(buildCtx, r.options.BookID, r.options.InboundID, buildCtx, r.options.Limits)
		}
		ingress = bootstrapauth.ActualIngress{Helper: node, InboundID: r.options.InboundID, Service: enrollment.BootstrapService}
	}
	stopCaller()
	r.mu.Lock()
	r.buildCancel = nil
	if err == nil && (buildCtx.Err() != nil || ctx.Err() != nil || r.closed || r.version != version) {
		err = ErrPaused
	}
	if err == nil {
		r.owner = owner
		r.ingress = ingress
		r.generation = buildCtx
		r.cancelGeneration = cancel
		r.paused = false
		r.lastError = ""
		r.notifyLocked()
	} else {
		r.lastError = "resume_failed"
	}
	r.mu.Unlock()
	if err != nil {
		cancel()
		if owner != nil {
			_ = owner.Close(context.Background())
		}
		return err
	}
	return nil
}

func (r *Runtime) begin(ctx context.Context, server bool) (context.Context, context.Context, *bootstrapauth.ServerOwner, bootstrapauth.ActualIngress, func(), error) {
	if ctx == nil {
		return nil, nil, nil, bootstrapauth.ActualIngress{}, nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, bootstrapauth.ActualIngress{}, nil, err
	}
	r.mu.Lock()
	if r.closed || r.ctx.Err() != nil {
		r.mu.Unlock()
		return nil, nil, nil, bootstrapauth.ActualIngress{}, nil, ErrClosed
	}
	if r.paused || r.generation == nil || r.generation.Err() != nil {
		r.mu.Unlock()
		return nil, nil, nil, bootstrapauth.ActualIngress{}, nil, ErrPaused
	}
	if server && (r.owner == nil || r.accepted >= r.options.MaxAccepted) || !server && r.clients >= r.options.MaxClients {
		r.mu.Unlock()
		return nil, nil, nil, bootstrapauth.ActualIngress{}, nil, ErrCapacity
	}
	generation, owner, ingress := r.generation, r.owner, r.ingress
	if server {
		r.accepted++
	} else {
		r.clients++
	}
	r.jobs.Add(1)
	r.notifyLocked()
	r.mu.Unlock()
	jobCtx, cancel := context.WithTimeout(ctx, r.options.Limits.SessionBudget)
	stopGeneration := context.AfterFunc(generation, cancel)
	var once sync.Once
	finish := func() {
		once.Do(func() {
			stopGeneration()
			cancel()
			r.mu.Lock()
			if server {
				r.accepted--
			} else {
				r.clients--
			}
			r.notifyLocked()
			r.mu.Unlock()
			r.jobs.Done()
		})
	}
	return jobCtx, generation, owner, ingress, finish, nil
}

func watchConnection(ctx context.Context, conn net.Conn) func() {
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { defer close(done); _ = conn.Close() })
	return func() {
		if stop() {
			close(done)
		}
		<-done
	}
}

func (r *Runtime) acceptLoop() {
	defer close(r.acceptDone)
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			r.mu.Lock()
			closing := r.closed
			if !closing {
				r.listenerFailed = true
				r.lastError = "listener_failed"
			}
			r.mu.Unlock()
			if !closing {
				r.invalidate()
			}
			return
		}
		ctx, generation, owner, ingress, finish, err := r.begin(r.ctx, true)
		if err != nil {
			_ = conn.Close()
			continue
		}
		go func() {
			var ticket uint64
			var refresh bool
			func() {
				defer finish()
				defer conn.Close()
				stop := watchConnection(ctx, conn)
				defer stop()
				outcome, err := owner.Accept(ctx, conn, ingress)
				if err != nil && ctx.Err() == nil {
					r.setError("server_exchange_failed")
				}
				if outcome.State == "commit-unknown" || outcome.State == "membership-prepared" && len(outcome.Checkpoint) != 0 {
					// Accept has finished sending Result and retired its receipt.
					// Register ownership before the current job can finish.
					ticket, refresh = r.queueRefresh(owner, generation)
				}
			}()
			if refresh {
				defer r.refreshJobs.Done()
				// The current job is now joined, so draining the retired owner
				// cannot wait on this worker's own accepted/client slot.
				refreshCtx, cancel := context.WithTimeout(r.ctx, r.options.Limits.SessionBudget)
				defer cancel()
				_ = r.resumeAtVersion(refreshCtx, ticket)
			}
		}()
	}
}

// queueRefresh closes admission only for the exact generation that may have
// committed. An external Pause/Close or an earlier refresh makes it a no-op.
// Callers must finish their current job before rebuilding, and join refreshJobs.
func (r *Runtime) queueRefresh(owner *bootstrapauth.ServerOwner, generation context.Context) (uint64, bool) {
	r.mu.Lock()
	if r.closed || r.paused || r.listenerFailed || r.ctx.Err() != nil || r.owner != owner || r.generation != generation {
		r.mu.Unlock()
		return 0, false
	}
	r.paused = true
	r.version++
	ticket := r.version
	cancel := r.cancelGeneration
	r.refreshJobs.Add(1)
	r.notifyLocked()
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return ticket, true
}

// RunClient performs one complete exchange using the locally selected pending
// request. The configured target is a literal address supplied by local CLI;
// this function does no helper discovery or DNS fallback. Join v2 installs the
// verified local book atomically before reporting joined; v1 stays prepared.
func (r *Runtime) RunClient(ctx context.Context, requestID string, proofWire, inviteWire []byte, targetAddr, inboundID string) (bootstrapauth.Outcome, error) {
	if r == nil {
		return bootstrapauth.Outcome{}, ErrConfig
	}
	address, err := literalAddress(targetAddr, false)
	if err != nil {
		return bootstrapauth.Outcome{}, err
	}
	if !inboundToken(inboundID) || len(proofWire) > bookstore.MaxInitialCheckpointProofBytes || len(inviteWire) > bookstore.MaxDirectBootstrapInviteBytes {
		return bootstrapauth.Outcome{}, ErrConfig
	}
	jobCtx, generation, _, _, finish, err := r.begin(ctx, false)
	if err != nil {
		return bootstrapauth.Outcome{}, err
	}
	defer finish()
	manager, _, err := loadManager(jobCtx, r.store)
	if err != nil {
		r.setError("client_identity_unavailable")
		return bootstrapauth.Outcome{}, err
	}
	cfg, release, err := manager.PrepareBootstrapClient(jobCtx, requestID, proofWire, inviteWire, inboundID, generation, r.options.Limits)
	if err != nil {
		r.setError("client_prepare_failed")
		return bootstrapauth.Outcome{}, err
	}
	defer release()
	conn, err := (&net.Dialer{Timeout: r.options.DialTimeout}).DialContext(jobCtx, "tcp", address)
	if err != nil {
		r.setError("client_dial_failed")
		return bootstrapauth.Outcome{}, err
	}
	defer conn.Close()
	stop := watchConnection(jobCtx, conn)
	defer stop()
	result, err := bootstrapauth.RunClient(jobCtx, conn, cfg)
	if err != nil && jobCtx.Err() == nil {
		r.setError("client_exchange_failed")
	}
	if err == nil && result.State == "membership-prepared" && cfg.Join.Version() == enrollment.OperationalJoinVersion {
		_, err = manager.AcceptJoinResult(jobCtx, requestID, inviteWire, result.Membership, result.Checkpoint, time.Now().UTC())
		if err == nil {
			result.State, result.Reason = "joined", "local-book-installed"
		} else {
			result.Reason = "local-install-failed-readback-required"
			r.setError("client_install_failed")
			if errors.Is(err, statestore.ErrCommitOutcomeUnknown) {
				result.State = "commit-unknown"
			}
		}
	}
	return result, err
}

func (r *Runtime) setError(code string) {
	r.mu.Lock()
	if !r.closed {
		r.lastError = code
	}
	r.mu.Unlock()
}
func (r *Runtime) Status() Status {
	if r == nil {
		return Status{Paused: true, Closed: true, LastError: "runtime_unavailable"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return Status{Addr: r.addr, Paused: r.paused, Closed: r.closed, ServerInUse: r.accepted, ClientInUse: r.clients, LastError: r.lastError}
}

func (r *Runtime) initiateClose() {
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		r.paused = true
		r.version++
		generation, build, stopParent := r.cancelGeneration, r.buildCancel, r.stopParent
		r.notifyLocked()
		r.mu.Unlock()
		if stopParent != nil {
			stopParent()
		}
		r.cancel()
		if generation != nil {
			generation()
		}
		if build != nil {
			build()
		}
		if r.listener != nil {
			_ = r.listener.Close()
		}
		go func() {
			_ = r.lockGate(context.Background())
			err := r.drain(context.Background())
			r.jobs.Wait()
			// closed prevents registration. A queued refresh observes canceled
			// r.ctx instead of waiting for this held gate; a builder that already
			// held the gate had to finish before cleanup could acquire it.
			r.refreshJobs.Wait()
			<-r.acceptDone
			r.mu.Lock()
			r.closeErr = err
			r.mu.Unlock()
			r.unlockGate()
			close(r.closeDone)
		}()
	})
}

// Close initiates permanent shutdown even with an already-ended caller budget.
// A timeout is explicitly incomplete; a later Close can join the same cleanup.
func (r *Runtime) Close(ctx context.Context) error {
	if r == nil {
		return nil
	}
	if ctx == nil {
		return ErrConfig
	}
	r.initiateClose()
	select {
	case <-r.closeDone:
		r.mu.Lock()
		err := r.closeErr
		r.mu.Unlock()
		return err
	default:
	}
	select {
	case <-r.closeDone:
		r.mu.Lock()
		err := r.closeErr
		r.mu.Unlock()
		return err
	case <-ctx.Done():
		return errors.Join(ErrShutdownIncomplete, ctx.Err())
	}
}
