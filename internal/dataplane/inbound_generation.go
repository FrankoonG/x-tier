package dataplane

import (
	"context"
	"errors"
	"github.com/FrankoonG/x-tier/internal/xrayconfig"
)

func (p *Plane) NodeInboundGeneration(ctx context.Context, tag string) (string, error) {
	if p == nil || ctx == nil {
		return "", errors.New("dataplane: inbound unavailable")
	}
	p.applyMu.RLock()
	defer p.applyMu.RUnlock()
	routes := p.routes.Load()
	if routes == nil || routes.kinds[tag] != xrayconfig.RouteCarrier || p.xray == nil {
		return "", errors.New("dataplane: active node inbound required")
	}
	return p.xray.InboundGeneration(ctx, tag)
}
