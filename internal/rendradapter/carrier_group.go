package rendradapter

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/FrankoonG/rendr"
)

const MaxGroupLeaves = 16
const MaxGroupDepth = 4

// cloneCarrierGroup freezes shape, runtime expectations and callbacks before
// any factory executes. Cycles, aliases, duplicate path names and unverified
// mixed terminals cannot be interpreted as a best-effort group.
func cloneCarrierGroup(binding *CarrierBinding) (*CarrierBinding, error) {
	if binding == nil {
		return nil, nil
	}
	seen := map[*CarrierBinding]bool{}
	names := map[string]bool{}
	leaves := 0
	expected := [16]byte{}
	var visit func(*CarrierBinding, int) (*CarrierBinding, error)
	visit = func(b *CarrierBinding, depth int) (*CarrierBinding, error) {
		if b == nil || seen[b] || depth > MaxGroupDepth {
			return nil, errors.New("rendradapter: invalid carrier group ownership")
		}
		seen[b] = true
		copy := *b
		copy.Children = nil
		copy.PeakTargets = append([]string(nil), b.PeakTargets...)
		if len(b.Children) == 0 {
			leaves++
			if leaves > MaxGroupLeaves || b.Dial == nil {
				return nil, ErrSessionCapacity
			}
			if depth > 0 {
				if b.Name == "" || len(b.Name) > 128 || names[b.Name] || b.ExpectedRuntime == ([16]byte{}) {
					return nil, errors.New("rendradapter: group leaf lacks a unique verified terminal")
				}
				names[b.Name] = true
				if expected == ([16]byte{}) {
					expected = b.ExpectedRuntime
				}
				if expected != b.ExpectedRuntime {
					return nil, errors.New("rendradapter: group terminal runtimes differ")
				}
			}
			if b.Strategy != "" || len(b.PeakTargets) != 0 {
				return nil, errors.New("rendradapter: leaf cannot own group strategy")
			}
			return &copy, nil
		}
		if b.Dial != nil || len(b.Children) > MaxGroupLeaves {
			return nil, errors.New("rendradapter: ambiguous carrier group")
		}
		switch b.Strategy {
		case "selector", "race", "bond", "peak":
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
		if b.Strategy != "peak" && len(b.PeakTargets) != 0 {
			return nil, errors.New("rendradapter: peak targets require peak strategy")
		}
		for _, name := range b.PeakTargets {
			found := false
			for _, c := range b.Children {
				found = found || c.Name == name
			}
			if !found {
				return nil, errors.New("rendradapter: peak target is not an immediate child")
			}
		}
		return &copy, nil
	}
	copy, err := visit(binding, 0)
	if err == nil && len(copy.Children) != 0 {
		copy.ExpectedRuntime = expected
	}
	return copy, err
}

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

func (r *Runtime) bindCarrierTarget(peerTag string, binding *CarrierBinding, release func()) (rendr.Target, func(), error) {
	cleanups := []func(){}
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			for n := len(cleanups) - 1; n >= 0; n-- {
				cleanups[n]()
			}
			release()
		})
	}
	var build func(*CarrierBinding, string, int) (rendr.Target, error)
	build = func(b *CarrierBinding, name string, depth int) (rendr.Target, error) {
		if b == nil || len(b.Children) == 0 {
			token, done, err := r.bindCarrier(peerTag, b, func() {})
			if err != nil {
				return nil, err
			}
			cleanups = append(cleanups, done)
			return rendr.Path(name, rendr.PathSpec{Transport: xrayStreamFactory, Address: token, Opts: map[string]string{"name": name}}), nil
		}
		children := make([]rendr.Target, 0, len(b.Children))
		for index, child := range b.Children {
			childName := child.Name
			if childName == "" {
				childName = fmt.Sprintf("%s-%d", name, index)
			}
			t, err := build(child, childName, depth+1)
			if err != nil {
				return nil, err
			}
			children = append(children, t)
		}
		switch b.Strategy {
		case "race":
			return rendr.Race(name, children), nil
		case "bond":
			return rendr.Bond(name, children), nil
		case "peak":
			if len(b.PeakTargets) == 0 {
				return rendr.Selector(name, children), nil
			}
			return rendr.Selector(name, children, rendr.PeakTransfer{Targets: append([]string(nil), b.PeakTargets...)}), nil
		default:
			return rendr.Selector(name, children), nil
		}
	}
	root, err := build(binding, peerTag, 0)
	if err != nil {
		cleanup()
		return nil, func() {}, err
	}
	return root, cleanup, nil
}
