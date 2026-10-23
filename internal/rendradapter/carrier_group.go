package rendradapter

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/FrankoonG/rendr/v2"
)

// MaxGroupLeaves bounds one group; Rendr v2 also accepts at most 16 carrier
// factories per Peer and 16 carriers per session.
const MaxGroupLeaves = 16

// MaxGroupDepth is 1: Rendr v2 scheduling is flat (one Mode over one factory
// set), so a group may only contain leaves. Nested groups fail closed.
const MaxGroupDepth = 1

// MaxFateGroup bounds a leaf's fate group name; rendr's NewPeer refuses a
// longer one.
const MaxFateGroup = 64

// ErrUnsupportedGroup reports a group shape whose v1 semantics Rendr v2
// cannot honour. It is returned before any carrier is dialled.
var ErrUnsupportedGroup = errors.New("rendradapter: path group shape is unsupported by rendr v2")

// cloneCarrierGroup freezes shape and callbacks before any factory executes.
// Cycles, aliases and duplicate path names cannot be interpreted as a
// best-effort group. Shapes that
// Rendr v2 cannot schedule faithfully (nested groups) fail closed instead of
// degrading to a different scheduling policy.
func cloneCarrierGroup(binding *CarrierBinding) (*CarrierBinding, error) {
	if binding == nil {
		return nil, nil
	}
	seen := map[*CarrierBinding]bool{}
	names := map[string]bool{}
	leaves := 0
	var visit func(*CarrierBinding, int) (*CarrierBinding, error)
	visit = func(b *CarrierBinding, depth int) (*CarrierBinding, error) {
		if b == nil || seen[b] {
			return nil, errors.New("rendradapter: invalid carrier group ownership")
		}
		seen[b] = true
		copy := *b
		copy.Children = nil
		if len(b.Children) == 0 {
			leaves++
			if leaves > MaxGroupLeaves || b.Dial == nil {
				return nil, ErrSessionCapacity
			}
			if depth > 0 {
				if b.Name == "" || len(b.Name) > 128 || names[b.Name] {
					return nil, errors.New("rendradapter: group leaf lacks a unique name")
				}
				names[b.Name] = true
				// Leaves need no pinned terminal: Rendr v2 binds the session
				// to the instance that answered its OPEN and refuses a lane
				// that reaches another one (instance_mismatch).
			}
			if b.Strategy != "" {
				return nil, errors.New("rendradapter: leaf cannot own group strategy")
			}
			if len(b.FateGroup) > MaxFateGroup {
				return nil, errors.New("rendradapter: fate group name is too long")
			}
			return &copy, nil
		}
		if b.Dial != nil || len(b.Children) > MaxGroupLeaves || b.FateGroup != "" || b.Observer != nil {
			return nil, errors.New("rendradapter: ambiguous carrier group")
		}
		if depth >= MaxGroupDepth {
			return nil, fmt.Errorf("%w: nested groups (rendr v2 scheduling is flat)", ErrUnsupportedGroup)
		}
		switch b.Strategy {
		case "selector", "race", "bond":
		default:
			return nil, errors.New("rendradapter: invalid group strategy")
		}
		for _, child := range b.Children {
			frozen, err := visit(child, depth+1)
			if err != nil {
				return nil, err
			}
			copy.Children = append(copy.Children, frozen)
		}
		return &copy, nil
	}
	return visit(binding, 0)
}

// carrierAuthority derives a context that ends with parent or with any
// Authority in the binding tree.
func carrierAuthority(parent context.Context, binding *CarrierBinding) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stops := []func() bool{}
	var add func(*CarrierBinding)
	add = func(b *CarrierBinding) {
		if b == nil {
			return
		}
		if b.Authority != nil {
			if b.Authority.Err() != nil {
				cancel()
			}
			stops = append(stops, context.AfterFunc(b.Authority, cancel))
		}
		for _, c := range b.Children {
			add(c)
		}
	}
	add(binding)
	return ctx, func() {
		for _, stop := range stops {
			stop()
		}
		cancel()
	}
}

// groupMode maps a frozen group strategy onto a Rendr v2 session mode.
func groupMode(binding *CarrierBinding) rendr.Mode {
	if binding == nil || len(binding.Children) == 0 {
		return rendr.ModeSelector
	}
	switch binding.Strategy {
	case "race":
		return rendr.ModeRace
	case "bond":
		return rendr.ModeBond
	default:
		return rendr.ModeSelector
	}
}

// peerConfig builds the Peer factory set for one logical flow. Every lane
// is gated by the flow's authority; retiring the returned gate stops all
// further lane dials of the flow.
func (r *Runtime) peerConfig(peerTag string, binding *CarrierBinding, authority context.Context) (rendr.PeerConfig, rendr.Mode, *laneGate, error) {
	leaves := []*CarrierBinding{binding}
	if binding != nil && len(binding.Children) != 0 {
		leaves = binding.Children
	}
	gate := &laneGate{authority: authority, opening: true, lanes: len(leaves), failed: map[int]bool{}}
	carriers := make([]rendr.Carrier, 0, len(leaves))
	for index, leaf := range leaves {
		var dial func(context.Context) (net.Conn, error)
		var fateGroup string
		var observer LaneObserver
		if leaf != nil {
			fateGroup, observer = leaf.FateGroup, leaf.Observer
		}
		if leaf != nil && leaf.Dial != nil {
			dial = leaf.Dial
		} else {
			fallback, err := r.defaultLaneDial(peerTag)
			if err != nil {
				return rendr.PeerConfig{}, 0, nil, err
			}
			dial = fallback
		}
		name := peerTag
		if leaf != nil && leaf.Name != "" {
			name = leaf.Name
		}
		if len(leaves) > 1 && (leaf == nil || leaf.Name == "") {
			name = fmt.Sprintf("%s-%d", peerTag, index)
		}
		carriers = append(carriers, r.laneCarrier(index, name, fateGroup, observer, dial, gate))
	}
	return rendr.PeerConfig{Carriers: carriers}, groupMode(binding), gate, nil
}
