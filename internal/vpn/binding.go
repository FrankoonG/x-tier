// Package vpn binds authenticated tunnel instances to managed users. Source
// addresses constrain an already trusted ingress; they are not credentials.
package vpn

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/userruntime"
)

var (
	ErrUnsupported   = errors.New("vpn: platform or required capability unsupported")
	ErrConfiguration = errors.New("vpn: configuration invalid")
	ErrDenied        = errors.New("vpn: authenticated tunnel binding required")
	ErrLifecycle     = errors.New("vpn: owned service lifecycle failed")
	ErrClosed        = errors.New("vpn: service closed")
)

// WireGuardPeer must be read from the exact configuration installed in the
// device. PublicKey is the authenticated peer key, never a claimed packet field.
type WireGuardPeer struct {
	PublicKey  string
	AllowedIPs []netip.Prefix
}

type nativeUser struct {
	id, principal string
	prefixes      []netip.Prefix
}

// NativeBinding is a capability for one immutable WireGuard device or one
// administratively assigned local TUN. Keep it private to that device's packet
// and flow callbacks. Never expose Resolve as a control/network API, install it
// on a shared raw socket, or carry it across replacement of the device.
//
// WireGuard-go validates both the peer MAC and cryptokey source routing before
// delivering plaintext to its owned TUN. Exact disjoint AllowedIPs below make
// a lookup inside that callback attributable to a unique authenticated peer.
type NativeBinding struct {
	ctx       context.Context
	cancel    context.CancelFunc
	inbound   string
	protocol  string
	users     []nativeUser
	runtime   *userruntime.Manager
	closeOnce sync.Once
}

func NewNativeBinding(ctx context.Context, cfg configstore.Config, serviceID string, installed []WireGuardPeer, runtime *userruntime.Manager) (*NativeBinding, error) {
	if ctx == nil || ctx.Err() != nil || runtime == nil || configstore.ValidateVPN(cfg) != nil {
		return nil, ErrConfiguration
	}
	s, ok := cfg.VPN[serviceID]
	if !ok || !s.Enabled || s.Protocol != "wireguard" && s.Protocol != "tun" {
		return nil, ErrDenied
	}
	n := &NativeBinding{inbound: serviceID, protocol: s.Protocol, runtime: runtime}
	for _, b := range s.Users {
		u := cfg.Users[b.UserID]
		if !configstore.UserEligible(u, s.Protocol, time.Now()) {
			continue
		}
		entry := nativeUser{id: u.ID, principal: u.Credentials[s.Protocol].Secret}
		for _, a := range b.Addresses {
			p, e := netip.ParsePrefix(a)
			if e != nil {
				return nil, ErrConfiguration
			}
			entry.prefixes = append(entry.prefixes, p)
		}
		n.users = append(n.users, entry)
	}
	if s.Protocol == "tun" {
		if len(installed) != 0 || len(n.users) != 1 {
			return nil, ErrConfiguration
		}
	} else {
		if len(installed) != len(n.users) {
			return nil, ErrConfiguration
		}
		seen := map[string]bool{}
		for _, p := range installed {
			if seen[p.PublicKey] {
				return nil, ErrConfiguration
			}
			seen[p.PublicKey] = true
			match := false
			for _, u := range n.users {
				if p.PublicKey == u.principal && equalPrefixes(p.AllowedIPs, u.prefixes) {
					match = true
					break
				}
			}
			if !match {
				return nil, ErrConfiguration
			}
		}
	}
	n.ctx, n.cancel = context.WithCancel(ctx)
	return n, nil
}

func equalPrefixes(a, b []netip.Prefix) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[netip.Prefix]bool{}
	for _, p := range a {
		if !p.IsValid() || p != p.Masked() || !slices.Contains(b, p) || seen[p] {
			return false
		}
		seen[p] = true
	}
	return true
}

// Resolve is valid only after the owning device authenticates/decrypts ingress.
// The caller must use the same live capability in its flow acquisition callback.
func (n *NativeBinding) Resolve(source netip.Addr) (string, error) {
	if n == nil || n.ctx == nil || n.ctx.Err() != nil || !source.IsValid() || source.Is4In6() {
		return "", ErrDenied
	}
	for _, u := range n.users {
		for _, p := range u.prefixes {
			if p.Contains(source) {
				return u.id, nil
			}
		}
	}
	return "", ErrDenied
}
func (n *NativeBinding) Acquire(ctx context.Context, source netip.Addr, info userruntime.SessionInfo) (*userruntime.Lease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrDenied
	}
	id, err := n.Resolve(source)
	if err != nil {
		return nil, err
	}
	owned, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(n.ctx, cancel)
	info.InboundID = n.inbound
	l, err := n.runtime.Acquire(owned, id, info)
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	context.AfterFunc(l.Context(), func() { stop(); cancel() })
	return l, nil
}
func (n *NativeBinding) Close() error {
	if n != nil && n.cancel != nil {
		n.closeOnce.Do(n.cancel)
	}
	return nil
}
