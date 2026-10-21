package dataplane

import (
	"context"
	"errors"
	"net"
	"slices"

	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
)

func releaseCarrierTree(b *rendradapter.CarrierBinding) {
	if b == nil {
		return
	}
	for _, c := range b.Children {
		releaseCarrierTree(c)
	}
	if b.Release != nil {
		_ = b.Release()
	}
}

// Called under applyMu: every lane pins the same published outbound generation.
// Lane recovery reuses these pins and can never look up a replacement route.
func (p *Plane) routeCarrierLocked(ctx context.Context, routes *routeTable, binding xrayconfig.DirectRouteBinding, network string, first *xrayrt.StreamLease, release func() error) (*rendradapter.CarrierBinding, error) {
	if len(binding.Lanes) == 0 {
		raw := &rendradapter.CarrierBinding{Dial: func(attempt context.Context) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return first.Dial(attempt, "127.0.0.1:1")
		}, Release: release}
		return p.wrapSecureCarrierLocked(ctx, routes, binding.OutboundTag, network, raw), nil
	}
	group := &rendradapter.CarrierBinding{Name: binding.ID, Strategy: binding.Strategy, PeakTargets: slices.Clone(binding.PeakTargets), Release: release, Authority: ctx}
	for index, lane := range binding.Lanes {
		pin := first
		var err error
		if index > 0 {
			pin, err = p.xray.PinStream(lane.OutboundTag)
			if err != nil {
				releaseCarrierTree(group)
				return nil, err
			}
		}
		done := pin.Close
		if index == 0 {
			done = func() error { return nil }
		}
		raw := &rendradapter.CarrierBinding{Dial: func(attempt context.Context) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return pin.Dial(attempt, "127.0.0.1:1")
		}, Release: done}
		if len(lane.Path.Hops) > 1 { // Circuit wrapper is installed by the secure generation.
			raw = p.wrapCircuitCarrierLocked(ctx, routes, lane, network, raw)
		} else {
			raw = p.wrapSecureCarrierLocked(ctx, routes, lane.OutboundTag, network, raw)
		}
		raw.Name = lane.ID
		if raw.ExpectedRuntime == ([16]byte{}) {
			releaseCarrierTree(raw)
			releaseCarrierTree(group)
			return nil, errors.New("dataplane: every group lane requires a verified terminal runtime")
		}
		group.Children = append(group.Children, raw)
	}
	return group, nil
}
