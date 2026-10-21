package forwarding

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"sync"
	"time"
)

type record struct {
	View                View         `json:"view"`
	ScopeDigest         string       `json:"scope_digest"`
	AuthorityGeneration string       `json:"authority_generation"`
	SourceProofDigest   string       `json:"source_proof_digest"`
	Kernel              *KernelLease `json:"kernel,omitempty"`
}
type journal struct {
	Version uint32   `json:"version"`
	Records []record `json:"records"`
}
type resource interface {
	Activate(context.Context) error
	Close(context.Context) error
	Stats() Statistics
}
type Statistics struct {
	Bytes, Packets, Dropped uint64
	ActiveFlows             int
	Available               bool
	Closed                  bool
}
type entry struct {
	record      record
	evidence    Evidence
	runtime     resource
	cancel      context.CancelFunc
	monitorDone chan struct{}
}
type Owner struct {
	options        Options
	ctx            context.Context
	cancel         context.CancelFunc
	instance       string
	gate           chan struct{}
	mu             sync.Mutex
	entries        map[string]*entry
	closed, failed bool
	jobs           sync.WaitGroup
	stopParent     func() bool
}

func ScopeDigest(spec Spec) string {
	spec = cloneSpec(spec)
	spec.ExpiresAt = time.Time{}
	raw, _ := json.Marshal(spec)
	sum := sha256.Sum256(append([]byte("xtier/forwarding-scope/v1\x00"), raw...))
	return hex.EncodeToString(sum[:])
}
func newID() (string, error) {
	var value [16]byte
	_, err := rand.Read(value[:])
	return hex.EncodeToString(value[:]), err
}

func New(ctx context.Context, options Options) (*Owner, error) {
	if ctx == nil || ctx.Err() != nil || options.Store == nil || options.Authorize == nil {
		return nil, ErrInvalid
	}
	if options.MaxLeases == 0 {
		options.MaxLeases = MaxLeases
	}
	if options.MaxFlows == 0 {
		options.MaxFlows = MaxFlows
	}
	if options.MaxReservedBytes == 0 {
		options.MaxReservedBytes = 1 << 40
	}
	if options.ByteRate == 0 {
		options.ByteRate = 1 << 30
	}
	if options.PacketRate == 0 {
		options.PacketRate = 1 << 20
	}
	if options.OpenRate == 0 {
		options.OpenRate = 1 << 16
	}
	if options.MaxLeases < 1 || options.MaxLeases > MaxLeases || options.MaxFlows < 1 || options.MaxFlows > MaxFlows {
		return nil, ErrInvalid
	}
	instance, err := newID()
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	o := &Owner{options: options, ctx: owned, cancel: cancel, instance: instance, gate: make(chan struct{}, 1), entries: map[string]*entry{}}
	raw, err := options.Store.Load(ctx)
	if err != nil {
		cancel()
		return nil, ErrJournal
	}
	prior, err := decodeJournal(raw)
	if err != nil {
		cancel()
		return nil, err
	}
	for _, r := range prior.Records {
		r.View.Handle.OwnerGeneration = instance
		r.View.Handle.Fence++
		r.View.State = "recovery_required"
		r.View.PeerVerified = false
		o.entries[r.View.Handle.ID] = &entry{record: r}
	}
	if err := o.save(ctx); err != nil {
		cancel()
		return nil, err
	}
	o.stopParent = context.AfterFunc(ctx, func() {
		cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
		defer stop()
		_ = o.Close(cleanup)
	})
	return o, nil
}

func decodeJournal(raw []byte) (journal, error) {
	if len(raw) == 0 {
		return journal{Version: 1, Records: []record{}}, nil
	}
	if len(raw) > MaxJournalBytes {
		return journal{}, ErrJournal
	}
	var j journal
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&j) != nil || decoder.Decode(new(any)) != io.EOF || j.Version != 1 || j.Records == nil || len(j.Records) > MaxLeases {
		return journal{}, ErrJournal
	}
	canonical, err := json.Marshal(j)
	if err != nil || !bytes.Equal(canonical, raw) {
		return journal{}, ErrJournal
	}
	seen := map[string]bool{}
	for _, r := range j.Records {
		v := r.View
		if seen[v.Handle.ID] || v.Handle.ID != v.Spec.ID || ValidateSpec(v.Spec) != nil || !validHex(v.Handle.OwnerGeneration, 16) || !validHex(v.Handle.Generation, 16) || v.Handle.Fence == 0 || v.Handle.Fence == ^uint64(0) || r.ScopeDigest != ScopeDigest(v.Spec) || r.AuthorityGeneration == "" || len(r.AuthorityGeneration) > 128 || v.PeerVerified {
			return journal{}, ErrJournal
		}
		if v.Backend != KernelNFT && v.Backend != UserspacePacket && v.Backend != UserspaceStream {
			return journal{}, ErrJournal
		}
		if v.Backend == KernelNFT {
			if r.Kernel == nil || validateKernelLease(*r.Kernel) != nil || r.Kernel.Spec.ID != v.Spec.ID {
				return journal{}, ErrJournal
			}
			left, _ := json.Marshal(v.Spec)
			right, _ := json.Marshal(r.Kernel.Spec)
			if !bytes.Equal(left, right) {
				return journal{}, ErrJournal
			}
		} else if r.Kernel != nil {
			return journal{}, ErrJournal
		}
		seen[v.Handle.ID] = true
		switch v.State {
		case "preparing", "active", "renewing", "revoking", "uncertain", "recovery_required":
		default:
			return journal{}, ErrJournal
		}
		if v.Binding != ExactTuple && v.Binding != SourcePrefix || v.Binding == ExactTuple && (!validHex(r.SourceProofDigest, 32) || v.Spec.Ingress.SourcePort == 0 || v.Spec.Ingress.Prefix.Bits() != v.Spec.Ingress.Prefix.Addr().BitLen()) {
			return journal{}, ErrJournal
		}
	}
	return j, nil
}
func ValidateJournal(raw []byte) error { _, err := decodeJournal(raw); return err }

func (o *Owner) lock(ctx context.Context) error {
	if o == nil || ctx == nil {
		return ErrInvalid
	}
	select {
	case o.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (o *Owner) unlock() { <-o.gate }
func (o *Owner) save(ctx context.Context) error {
	o.mu.Lock()
	j := journal{Version: 1, Records: make([]record, 0, len(o.entries))}
	for _, e := range o.entries {
		j.Records = append(j.Records, e.record)
	}
	o.mu.Unlock()
	sort.Slice(j.Records, func(i, k int) bool { return j.Records[i].View.Handle.ID < j.Records[k].View.Handle.ID })
	raw, err := json.Marshal(j)
	if err != nil || len(raw) > MaxJournalBytes {
		return ErrJournal
	}
	if err := o.options.Store.Save(ctx, raw); err != nil {
		o.mu.Lock()
		o.failed = true
		o.mu.Unlock()
		return ErrJournal
	}
	return nil
}
func (o *Owner) saveFinal() error {
	ctx, cancel := context.WithTimeout(context.Background(), OperationTimeout)
	defer cancel()
	return o.save(ctx)
}
func (o *Owner) authorize(ctx context.Context, spec Spec, phase Phase) (Evidence, error) {
	limited, cancel := context.WithTimeout(ctx, AuthorizationTimeout)
	defer cancel()
	e, err := o.options.Authorize(limited, cloneSpec(spec), phase)
	if err != nil || limited.Err() != nil || e.Revocation == nil || e.Revocation.Err() != nil || e.ScopeDigest != ScopeDigest(spec) || e.Generation == "" || len(e.Generation) > 128 || !e.ValidUntil.After(time.Now()) {
		return Evidence{}, ErrDenied
	}
	if e.Binding != ExactTuple && e.Binding != SourcePrefix {
		return Evidence{}, ErrDenied
	}
	if e.Binding == ExactTuple && (spec.Ingress.Prefix.Bits() != spec.Ingress.Prefix.Addr().BitLen() || spec.Ingress.SourcePort == 0 || !validHex(e.SourceProofDigest, 32)) {
		return Evidence{}, ErrDenied
	}
	if spec.RequireExactIngress && e.Binding != ExactTuple {
		return Evidence{}, ErrDenied
	}
	return e, nil
}
func sameEvidence(a, b Evidence) bool {
	return a.ScopeDigest == b.ScopeDigest && a.Generation == b.Generation && a.Binding == b.Binding && a.SourceProofDigest == b.SourceProofDigest
}

func (o *Owner) reserveBudget(spec Spec) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.entries) >= o.options.MaxLeases {
		return ErrCapacity
	}
	bytes, rate, packets, opens := spec.Limits.MaxBytes, spec.Limits.ByteRate, uint64(spec.Limits.PacketRate), uint64(spec.Limits.OpenRate)
	flows := spec.Limits.MaxFlows
	for _, e := range o.entries {
		s := e.record.View.Spec
		if s.ID == spec.ID || s.Protocol == spec.Protocol && s.Listen == spec.Listen {
			return ErrCapacity
		}
		if s.Kernel != nil && spec.Kernel != nil && (s.Kernel.ConntrackZone == spec.Kernel.ConntrackZone || s.Kernel.FlowMark == spec.Kernel.FlowMark) {
			return ErrCapacity
		}
		bytes += s.Limits.MaxBytes
		rate += s.Limits.ByteRate
		packets += uint64(s.Limits.PacketRate)
		opens += uint64(s.Limits.OpenRate)
		flows += s.Limits.MaxFlows
	}
	if bytes > o.options.MaxReservedBytes || rate > o.options.ByteRate || packets > o.options.PacketRate || opens > o.options.OpenRate || flows > o.options.MaxFlows {
		return ErrCapacity
	}
	return nil
}

func (o *Owner) Create(ctx context.Context, spec Spec) (View, error) {
	if ctx == nil {
		return View{}, ErrInvalid
	}
	ctx, cancelOperation := context.WithTimeout(ctx, OperationTimeout)
	defer cancelOperation()
	if err := o.lock(ctx); err != nil {
		return View{}, err
	}
	defer o.unlock()
	if o.closed || o.ctx.Err() != nil {
		return View{}, ErrClosed
	}
	if o.failed {
		return View{}, ErrJournal
	}
	spec = cloneSpec(spec)
	if ValidateSpec(spec) != nil || !spec.ExpiresAt.After(time.Now()) || spec.ExpiresAt.After(time.Now().Add(MaxLeaseLifetime)) {
		return View{}, ErrInvalid
	}
	if err := o.reserveBudget(spec); err != nil {
		return View{}, err
	}
	evidence, err := o.authorize(ctx, spec, CreatePhase)
	if err != nil {
		return View{}, err
	}
	if spec.ExpiresAt.After(evidence.ValidUntil) {
		spec.ExpiresAt = evidence.ValidUntil
	}
	var attempts []Attempt
	for _, backend := range normalizedPreference(spec) {
		attempt := Attempt{Backend: backend}
		if backend == KernelNFT && spec.Protocol == UDP && evidence.Binding != ExactTuple {
			attempt.Reason = "kernel_udp_requires_verified_exact_tuple"
			attempts = append(attempts, attempt)
			continue
		}
		if err := backendCompatible(backend, spec, o.options.Kernel); err != nil {
			attempt.Reason = reason(err)
			attempts = append(attempts, attempt)
			continue
		}
		generation, err := newID()
		if err != nil {
			return View{}, err
		}
		view := View{Handle: Handle{ID: spec.ID, OwnerGeneration: o.instance, Generation: generation, Fence: 1}, Spec: spec, Backend: backend, Binding: evidence.Binding, State: "preparing", Attempts: append([]Attempt(nil), attempts...), Accounting: "charged_opaque_payload_bytes", PacketRateEnforced: backend != UserspaceStream, AmplificationCreditEnforced: backend == UserspacePacket, CountersAvailable: backend != KernelNFT}
		view.Semantics = PacketEndToEnd
		if backend == UserspaceStream {
			view.Semantics = StreamSplit
		}
		if backend == KernelNFT {
			view.Semantics = EndToEnd
			view.Accounting = "network_packet_bytes"
		}
		e := &entry{record: record{View: view, ScopeDigest: evidence.ScopeDigest, AuthorityGeneration: evidence.Generation, SourceProofDigest: evidence.SourceProofDigest}, evidence: evidence}
		if backend == KernelNFT {
			k, err := newKernelLease(spec)
			if err != nil {
				return View{}, err
			}
			e.record.Kernel = &k
		}
		o.mu.Lock()
		o.entries[spec.ID] = e
		o.mu.Unlock()
		if err := o.save(ctx); err != nil {
			return view, err
		}
		leaseCtx, cancel := context.WithCancel(o.ctx)
		e.cancel = cancel
		var resource resource
		if backend == KernelNFT {
			resource, err = startKernel(ctx, o.options.Kernel, *e.record.Kernel)
		} else {
			resource, err = startUserspace(leaseCtx, spec, evidence, backend, func(ctx context.Context) error {
				fresh, err := o.authorize(ctx, spec, FlowPhase)
				if err != nil || !sameEvidence(fresh, evidence) {
					return ErrDenied
				}
				return nil
			})
		}
		o.mu.Lock()
		e.runtime = resource
		o.mu.Unlock()
		if err != nil {
			cancel()
			attempt.Reason = reason(err)
			attempts = append(attempts, attempt)
			if errors.Is(err, ErrUncertain) {
				o.mu.Lock()
				e.record.View.State = "uncertain"
				e.record.View.Attempts = attempts
				o.mu.Unlock()
				_ = o.saveFinal()
				return e.record.View, err
			}
			o.mu.Lock()
			delete(o.entries, spec.ID)
			o.mu.Unlock()
			if err := o.saveFinal(); err != nil {
				return view, err
			}
			continue
		}
		fresh, verifyErr := o.authorize(ctx, spec, ReadyPhase)
		if verifyErr != nil || !sameEvidence(fresh, evidence) {
			err = ErrDenied
		} else if !fresh.ValidUntil.After(time.Now()) || spec.ExpiresAt.After(fresh.ValidUntil) {
			err = ErrDenied
		}
		if err != nil {
			cancel()
			closeCtx, stop := context.WithTimeout(context.Background(), OperationTimeout)
			closeErr := resource.Close(closeCtx)
			stop()
			if closeErr != nil {
				o.mu.Lock()
				e.record.View.State = "uncertain"
				o.mu.Unlock()
				_ = o.saveFinal()
				return e.record.View, errors.Join(err, closeErr, ErrUncertain)
			}
			o.mu.Lock()
			delete(o.entries, spec.ID)
			o.mu.Unlock()
			_ = o.saveFinal()
			return view, err
		}
		if err := resource.Activate(ctx); err != nil {
			cancel()
			cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
			closeErr := resource.Close(cleanup)
			stop()
			o.mu.Lock()
			e.record.View.State = "uncertain"
			o.mu.Unlock()
			_ = o.saveFinal()
			return detachedView(e.record.View), errors.Join(ErrUncertain, err, closeErr)
		}
		fresh, err = o.authorize(ctx, spec, ReadyPhase)
		if err != nil || !sameEvidence(fresh, evidence) || spec.ExpiresAt.After(fresh.ValidUntil) {
			cancel()
			cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
			closeErr := resource.Close(cleanup)
			stop()
			o.mu.Lock()
			e.record.View.State = "uncertain"
			o.mu.Unlock()
			_ = o.saveFinal()
			return detachedView(e.record.View), errors.Join(ErrDenied, closeErr)
		}
		attempt.Selected = true
		attempts = append(attempts, attempt)
		o.mu.Lock()
		e.record.View.State = "active"
		e.record.View.Attempts = attempts
		view = e.record.View
		o.mu.Unlock()
		if err := o.saveFinal(); err != nil {
			cancel()
			cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
			closeErr := resource.Close(cleanup)
			stop()
			o.mu.Lock()
			e.record.View.State = "uncertain"
			view = e.record.View
			o.mu.Unlock()
			return view, errors.Join(ErrUncertain, err, closeErr)
		}
		e.monitorDone = make(chan struct{})
		go o.monitor(e, leaseCtx)
		return detachedView(view), nil
	}
	return View{Spec: spec, Attempts: attempts}, ErrNoBackend
}

func backendCompatible(backend Backend, spec Spec, kernel KernelDriver) error {
	switch backend {
	case KernelNFT:
		if kernel == nil || spec.Kernel == nil {
			return &UnsupportedError{"kernel_driver_or_reserved_resources"}
		}
	case UserspaceStream:
		if spec.Protocol != TCP || spec.RequireEndToEndTCP || spec.RequireWirePacketRate {
			return &UnsupportedError{"stream_split_or_wire_packet_rate"}
		}
	case UserspacePacket:
		if spec.Protocol != UDP || spec.RequireWirePacketRate {
			return &UnsupportedError{"udp_datagrams_not_wire_fragments"}
		}
	default:
		return ErrInvalid
	}
	return nil
}
func reason(err error) string {
	var unsupported *UnsupportedError
	if errors.As(err, &unsupported) {
		return unsupported.Reason
	}
	switch {
	case errors.Is(err, ErrCapacity):
		return "capacity"
	case errors.Is(err, ErrDenied):
		return "denied"
	case errors.Is(err, ErrOwnership):
		return "ownership_mismatch"
	case errors.Is(err, ErrUncertain):
		return "outcome_uncertain"
	default:
		return "backend_failed"
	}
}
func detachedView(v View) View {
	v.Spec = cloneSpec(v.Spec)
	v.Attempts = append([]Attempt(nil), v.Attempts...)
	return v
}

func (o *Owner) monitor(e *entry, ctx context.Context) {
	defer close(e.monitorDone)
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		o.mu.Lock()
		view := e.record.View
		o.mu.Unlock()
		if !time.Now().Before(view.Spec.ExpiresAt) {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-e.evidence.Revocation.Done():
			goto revoke
		case <-ticker.C:
		}
		if e.runtime.Stats().Closed {
			break
		}
		check, cancel := context.WithTimeout(ctx, AuthorizationTimeout)
		fresh, err := o.authorize(check, view.Spec, MonitorPhase)
		cancel()
		if err != nil || !sameEvidence(fresh, e.evidence) || view.Spec.ExpiresAt.After(fresh.ValidUntil) {
			break
		}
	}
revoke:
	// A monitor must not join itself through Revoke; the separate retirement
	// job acquires owner serialization after this monitor returns.
	o.mu.Lock()
	if o.closed {
		o.mu.Unlock()
		return
	}
	o.jobs.Add(1)
	o.mu.Unlock()
	go func() {
		defer o.jobs.Done()
		if err := o.lock(o.ctx); err != nil {
			return
		}
		defer o.unlock()
		cleanup, cancel := context.WithTimeout(context.Background(), OperationTimeout)
		defer cancel()
		o.mu.Lock()
		current := o.entries[e.record.View.Handle.ID]
		view := e.record.View
		o.mu.Unlock()
		if current != e || o.closed {
			return
		}
		// Renewal may have won owner serialization after the old timer fired.
		// Recheck the current absolute lease instead of losing retirement to a
		// stale public fence or killing a successfully renewed generation.
		fresh, err := o.authorize(cleanup, view.Spec, MonitorPhase)
		if time.Now().Before(view.Spec.ExpiresAt) && err == nil && sameEvidence(fresh, e.evidence) && !view.Spec.ExpiresAt.After(fresh.ValidUntil) && !e.runtime.Stats().Closed {
			<-e.monitorDone
			e.monitorDone = make(chan struct{})
			go o.monitor(e, ctx)
			return
		}
		_ = o.revokeLocked(cleanup, e)
	}()
}

func (o *Owner) find(handle Handle) (*entry, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	e := o.entries[handle.ID]
	if e == nil || handle.OwnerGeneration != o.instance || e.record.View.Handle != handle {
		return nil, ErrStale
	}
	return e, nil
}

func (o *Owner) Renew(ctx context.Context, handle Handle, expires time.Time) (View, error) {
	if ctx == nil {
		return View{}, ErrInvalid
	}
	ctx, cancelOperation := context.WithTimeout(ctx, OperationTimeout)
	defer cancelOperation()
	if err := o.lock(ctx); err != nil {
		return View{}, err
	}
	defer o.unlock()
	if o.closed {
		return View{}, ErrClosed
	}
	if o.failed {
		return View{}, ErrJournal
	}
	e, err := o.find(handle)
	if err != nil {
		return View{}, err
	}
	if e.runtime == nil || e.record.View.State != "active" || !time.Now().Before(e.record.View.Spec.ExpiresAt) {
		return e.record.View, ErrStale
	}
	if e.record.View.Handle.Fence == ^uint64(0) {
		return e.record.View, ErrStale
	}
	if !expires.After(time.Now()) || expires.After(time.Now().Add(MaxLeaseLifetime)) {
		return e.record.View, ErrInvalid
	}
	spec := cloneSpec(e.record.View.Spec)
	spec.ExpiresAt = expires
	fresh, err := o.authorize(ctx, spec, RenewPhase)
	if err != nil || !sameEvidence(fresh, e.evidence) || expires.After(fresh.ValidUntil) {
		cleanupErr := o.revokeLocked(ctx, e)
		return detachedView(e.record.View), errors.Join(ErrDenied, cleanupErr)
	}
	o.mu.Lock()
	e.record.View.Handle.Fence++
	e.record.View.Spec = spec
	e.record.View.State = "renewing"
	if e.record.Kernel != nil {
		e.record.Kernel.Spec = spec
	}
	o.mu.Unlock()
	if err := o.save(ctx); err != nil {
		e.cancel()
		cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
		closeErr := e.runtime.Close(cleanup)
		stop()
		return e.record.View, errors.Join(err, closeErr)
	}
	if e.record.Kernel != nil {
		err = o.options.Kernel.Renew(ctx, *e.record.Kernel)
	} else {
		e.runtime.(*userspaceLease).renew(expires)
	}
	if err == nil {
		checked, checkErr := o.authorize(ctx, spec, ReadyPhase)
		if checkErr != nil || !sameEvidence(checked, e.evidence) || spec.ExpiresAt.After(checked.ValidUntil) {
			err = ErrDenied
		}
	}
	if err != nil {
		e.cancel()
		cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
		closeErr := e.runtime.Close(cleanup)
		stop()
		o.mu.Lock()
		e.record.View.State = "uncertain"
		o.mu.Unlock()
		_ = o.saveFinal()
		return e.record.View, errors.Join(ErrUncertain, err, closeErr)
	}
	o.mu.Lock()
	e.record.View.State = "active"
	view := e.record.View
	o.mu.Unlock()
	if err := o.saveFinal(); err != nil {
		e.cancel()
		cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
		closeErr := e.runtime.Close(cleanup)
		stop()
		return view, errors.Join(ErrUncertain, err, closeErr)
	}
	return detachedView(view), nil
}

func (o *Owner) Revoke(ctx context.Context, handle Handle) error {
	if ctx == nil {
		return ErrInvalid
	}
	ctx, cancelOperation := context.WithTimeout(ctx, OperationTimeout)
	defer cancelOperation()
	if err := o.lock(ctx); err != nil {
		return err
	}
	defer o.unlock()
	e, err := o.find(handle)
	if err != nil {
		return err
	}
	return o.revokeLocked(ctx, e)
}
func (o *Owner) revokeLocked(ctx context.Context, e *entry) error {
	o.mu.Lock()
	if e.record.View.Handle.Fence < ^uint64(0) {
		e.record.View.Handle.Fence++
	}
	e.record.View.State = "revoking"
	o.mu.Unlock()
	if err := o.saveFinal(); err != nil {
		if e.cancel != nil {
			e.cancel()
		}
		if e.runtime != nil {
			cleanup, stop := context.WithTimeout(context.Background(), OperationTimeout)
			closeErr := e.runtime.Close(cleanup)
			stop()
			return errors.Join(err, closeErr)
		}
		return err
	}
	if e.cancel != nil {
		e.cancel()
	}
	if e.runtime != nil {
		if err := e.runtime.Close(ctx); err != nil {
			o.mu.Lock()
			e.record.View.State = "uncertain"
			o.mu.Unlock()
			_ = o.saveFinal()
			return errors.Join(ErrUncertain, err)
		}
	} else if e.record.Kernel != nil {
		if o.options.Kernel == nil {
			return &UnsupportedError{"kernel_cleanup_driver"}
		}
		if err := o.options.Kernel.Remove(ctx, *e.record.Kernel); err != nil {
			o.mu.Lock()
			e.record.View.State = "uncertain"
			o.mu.Unlock()
			_ = o.saveFinal()
			return errors.Join(ErrUncertain, err)
		}
	}
	if e.monitorDone != nil {
		select {
		case <-e.monitorDone:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	o.mu.Lock()
	delete(o.entries, e.record.View.Handle.ID)
	o.mu.Unlock()
	return o.saveFinal()
}
func (o *Owner) Recover(ctx context.Context, handle Handle) error { return o.Revoke(ctx, handle) }

func (o *Owner) Status(ctx context.Context) ([]View, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrInvalid
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	views := make([]View, 0, len(o.entries))
	for _, e := range o.entries {
		v := detachedView(e.record.View)
		if e.runtime != nil {
			stats := e.runtime.Stats()
			v.Bytes, v.Packets, v.Dropped, v.ActiveFlows = stats.Bytes, stats.Packets, stats.Dropped, stats.ActiveFlows
			v.CountersAvailable = stats.Available
		}
		if o.failed {
			v.State = "journal_unavailable"
		}
		views = append(views, v)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Handle.ID < views[j].Handle.ID })
	return views, nil
}

func (o *Owner) Counters(ctx context.Context, handle Handle) (Statistics, error) {
	if err := o.lock(ctx); err != nil {
		return Statistics{}, err
	}
	defer o.unlock()
	e, err := o.find(handle)
	if err != nil {
		return Statistics{}, err
	}
	if e.record.Kernel != nil {
		reader, ok := o.options.Kernel.(KernelCounterReader)
		if !ok {
			return Statistics{}, ErrUnsupported
		}
		return reader.Counters(ctx, *e.record.Kernel)
	}
	if e.runtime == nil {
		return Statistics{}, ErrClosed
	}
	return e.runtime.Stats(), nil
}
func (o *Owner) Close(ctx context.Context) error {
	if err := o.lock(ctx); err != nil {
		return err
	}
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	o.cancel()
	o.mu.Lock()
	entries := make([]*entry, 0, len(o.entries))
	for _, e := range o.entries {
		entries = append(entries, e)
	}
	o.mu.Unlock()
	var result error
	for _, e := range entries {
		result = errors.Join(result, o.revokeLocked(ctx, e))
	}
	o.unlock()
	done := make(chan struct{})
	go func() { o.jobs.Wait(); close(done) }()
	select {
	case <-done:
		if o.stopParent != nil {
			o.stopParent()
		}
		return result
	case <-ctx.Done():
		return errors.Join(result, ctx.Err())
	}
}
