package dataplane

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/FrankoonG/x-tier/internal/rendradapter"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
	"github.com/FrankoonG/x-tier/internal/xrayrt"
)

// ErrRouteNotReady refuses a session on a route that has no way to its
// terminal yet, or none at all.
var ErrRouteNotReady = errors.New("dataplane: route is not ready")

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
// A lane through intermediate hops dials the last outbound of its nested
// chain (xrayconfig, 13 §6.1), which reaches the path's terminal itself.
// Lanes through a common intermediate node share a fate group (13 §9.4).
//
// A route with no path to its terminal, or whose way the transit planner
// has not decided yet, refuses the session at once: its outbound only
// drops bytes, and a session through it would wait out Rendr's
// NoPathGrace before failing (15 transit/no-path: an explicit failure,
// not a timeout).
func (p *Plane) routeCarrierLocked(ctx context.Context, routes *routeTable, binding xrayconfig.DirectRouteBinding, network string, first *xrayrt.StreamLease, release func() error) (*rendradapter.CarrierBinding, error) {
	switch binding.State {
	case xrayconfig.RouteStateUnavailable, xrayconfig.RouteStateWaitingForTransit:
		_ = release()
		return nil, fmt.Errorf("%w: %s", ErrRouteNotReady, binding.State)
	}
	if len(binding.Lanes) == 0 {
		raw := &rendradapter.CarrierBinding{Dial: func(attempt context.Context) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, net.ErrClosed
			}
			return first.Dial(attempt, rendradapter.CarrierTarget)
		}, Release: release}
		return raw, nil
	}
	group := &rendradapter.CarrierBinding{Name: binding.ID, Strategy: binding.Strategy, Release: release, Authority: ctx}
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
			return pin.Dial(attempt, rendradapter.CarrierTarget)
		}, Release: done, Name: lane.ID, FateGroup: lane.FateGroup}
		// The transit planner hears how the lane's carriers fare (13 §4.4).
		if lane.Observer != nil {
			raw.Observer = lane.Observer
		}
		// Every lane of one group must reach the same terminal. That is not
		// pinned here: Rendr v2 binds the session to the instance that
		// answered its OPEN and refuses a lane that reaches another one
		// (instance_mismatch), so a mis-pointed lane carries nothing.
		group.Children = append(group.Children, raw)
	}
	return group, nil
}
