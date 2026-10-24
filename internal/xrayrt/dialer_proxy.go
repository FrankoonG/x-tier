package xrayrt

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	featureoutbound "github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport/internet"
)

// Xray resolves an outbound's sockopt.dialerProxy through one process-wide
// outbound manager, which every new core instance replaces with its own
// (internet.InitSystemDialer in core.New). X-Tier runs several instances in
// one process (the data plane, the realm channel's dialer, the transit
// planner's trials), so the outer hop of a nested chain (13 §6.1) was looked
// up in whichever instance started last: the data plane's nested route
// lanes found no outer outbound once the trial instance had started.
//
// Every runtime therefore registers its instance's outbound manager here,
// and the system dialer is pointed at dialerProxies, which resolves a tag
// in every live instance. Outbound tags are qualified with their generation
// and carry their runtime's own logical names (route-, lane-, transit-trial-,
// realm-channel-), so a tag names one handler; a tag two live instances
// both have is resolved by neither, and the dial fails closed.

var dialerProxies = &sharedOutboundManager{}

// sharedOutboundManager is the outbound manager Xray's system dialer
// resolves dialer proxies with: the managers of the live runtimes.
type sharedOutboundManager struct {
	mu       sync.Mutex
	managers []featureoutbound.Manager
}

var errSharedManagerReadOnly = errors.New("xrayrt: the shared dialer proxy manager only resolves tags")

// register adds instance's outbound manager and points the system dialer at
// the shared manager again, with instance's DNS client, as core.New did. It
// returns the function that removes the manager when the runtime closes.
func (s *sharedOutboundManager) register(instance *core.Instance) func() {
	manager, _ := instance.GetFeature(featureoutbound.ManagerType()).(featureoutbound.Manager)
	client, _ := instance.GetFeature(dns.ClientType()).(dns.Client)
	s.mu.Lock()
	if manager != nil {
		s.managers = append(s.managers, manager)
	}
	s.mu.Unlock()
	if client != nil {
		internet.InitSystemDialer(client, s)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.managers = slices.DeleteFunc(s.managers, func(m featureoutbound.Manager) bool { return m == manager })
		})
	}
}

// GetHandler resolves tag in the live managers: the one handler of that
// tag, nil when none or more than one instance has it.
func (s *sharedOutboundManager) GetHandler(tag string) featureoutbound.Handler {
	s.mu.Lock()
	managers := slices.Clone(s.managers)
	s.mu.Unlock()
	var found featureoutbound.Handler
	for _, manager := range managers {
		if handler := manager.GetHandler(tag); handler != nil {
			if found != nil {
				return nil
			}
			found = handler
		}
	}
	return found
}

func (s *sharedOutboundManager) GetDefaultHandler() featureoutbound.Handler { return nil }

func (s *sharedOutboundManager) AddHandler(context.Context, featureoutbound.Handler) error {
	return errSharedManagerReadOnly
}

func (s *sharedOutboundManager) RemoveHandler(context.Context, string) error {
	return errSharedManagerReadOnly
}

func (s *sharedOutboundManager) ListHandlers(context.Context) []featureoutbound.Handler { return nil }

func (s *sharedOutboundManager) Type() interface{} { return featureoutbound.ManagerType() }

func (s *sharedOutboundManager) Start() error { return nil }

func (s *sharedOutboundManager) Close() error { return nil }
