package rendradapter

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"sync"
)

// CarrierBinding is captured before the application session dials. Production
// bindings pin an immutable Xray generation for initial and recovered paths.
// Ownership transfers to DialWithCarrier/DialPacketWithCarrier even on error.
type CarrierBinding struct {
	Dial    func(context.Context) (net.Conn, error)
	Release func() error
	// ExpectedRuntime is a frozen, verified terminal proof expectation. When
	// set, the subsequent Rendr HELLO must agree before any business OPEN.
	ExpectedRuntime [16]byte
	// Authority owns the complete logical application flow, across all carrier
	// redials. A permission generation cancellation closes and joins that flow.
	Authority context.Context
	// Groups contain complete independently pinned end-to-end lanes. All leaves
	// must prove the same terminal Runtime before returning factory success.
	Name        string
	Strategy    string
	Children    []*CarrierBinding
	PeakTargets []string
}

const carrierBindingPrefix = "xtier-session:"

func carrierRelease(binding *CarrierBinding) func() {
	releases := []func() error{}
	seen := map[*CarrierBinding]bool{}
	pending := []*CarrierBinding{binding}
	for len(pending) > 0 {
		b := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if b == nil || seen[b] {
			continue
		}
		seen[b] = true
		if b.Release != nil {
			releases = append(releases, b.Release)
		}
		pending = append(pending, b.Children...)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			for n := len(releases) - 1; n >= 0; n-- {
				_ = releases[n]()
			}
		})
	}
}

func (r *Runtime) bindCarrier(peerTag string, binding *CarrierBinding, release func()) (string, func(), error) {
	if binding == nil {
		r.dialMu.RLock()
		dialer := r.streamDialer
		r.dialMu.RUnlock()
		if dialer == nil {
			return "", nil, errors.New("rendradapter: carrier dialer unavailable")
		}
		binding = &CarrierBinding{Dial: func(ctx context.Context) (net.Conn, error) { return dialer(ctx, peerTag, carrierTarget) }}
	}
	if binding.Dial == nil {
		return "", nil, errors.New("rendradapter: carrier binding is incomplete")
	}
	captured := *binding
	binding = &captured
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", nil, errors.New("rendradapter: carrier binding entropy unavailable")
	}
	token := carrierBindingPrefix + hex.EncodeToString(raw[:])
	r.bindingsMu.Lock()
	if r.closing.Load() || len(r.bindings) >= MaxClientSessions*MaxGroupLeaves {
		r.bindingsMu.Unlock()
		return "", nil, ErrSessionCapacity
	}
	r.bindings[token] = binding
	r.bindingsMu.Unlock()
	var once sync.Once
	return token, func() {
		once.Do(func() { r.bindingsMu.Lock(); delete(r.bindings, token); r.bindingsMu.Unlock(); release() })
	}, nil
}

func (r *Runtime) dialBoundCarrier(ctx context.Context, token string) (net.Conn, error) {
	r.bindingsMu.Lock()
	binding := r.bindings[token]
	r.bindingsMu.Unlock()
	if binding == nil {
		return nil, net.ErrClosed
	}
	return binding.Dial(ctx)
}
