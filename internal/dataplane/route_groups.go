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

// errMultiHopLane refuses a route path through intermediate nodes: relay
// circuits are removed and transit paths are not implemented yet.
var errMultiHopLane = errors.New("dataplane: multi-hop route paths are unavailable")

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
		return raw, nil
	}
	for _, lane := range binding.Lanes {
		if len(lane.Path.Hops) > 1 {
			// A multi-hop lane was a relay circuit. Without it the lane would
			// end at its first hop and exit there, so it fails closed.
			if release != nil {
				_ = release()
			}
			return nil, errMultiHopLane
		}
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
		}, Release: done, Name: lane.ID}
		// Every lane of one group must reach the same terminal. That is not
		// pinned here: Rendr v2 binds the session to the instance that
		// answered its OPEN and refuses a lane that reaches another one
		// (instance_mismatch), so a mis-pointed lane carries nothing.
		group.Children = append(group.Children, raw)
	}
	return group, nil
}
