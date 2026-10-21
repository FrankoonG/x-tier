package dataplane

import "github.com/FrankoonG/x-tier/internal/rendradapter"

func (p *Plane) FlowStatus() []rendradapter.ObservedFlow {
	if p == nil {
		return nil
	}
	runtime := p.currentRendr()
	if provider, ok := runtime.(interface {
		Flows() []rendradapter.ObservedFlow
	}); ok {
		return provider.Flows()
	}
	return []rendradapter.ObservedFlow{}
}
