// Package localview builds the topology this node can describe on its own.
// Until realm directories exist (M2) that is the local node alone.
package localview

import (
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
)

func TopologyFromConfig(cfg configstore.Config) route.Topology {
	local := route.NodeID(cfg.Node.NodeID)
	t := route.Topology{Local: local}
	if local != "" {
		t.AddNode(route.Node{
			ID:            local,
			DisplayName:   cfg.Node.DisplayName,
			RendrCapable:  cfg.Node.RendrCapable,
			InstanceID:    cfg.Node.RendrInstanceID,
			Disabled:      cfg.Node.Disabled,
			DisabledCause: cfg.Node.DisabledCause,
		})
	}
	return t
}
