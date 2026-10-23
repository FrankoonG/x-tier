package daemon

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/FrankoonG/x-tier/internal/dataplane"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// The bridge's refusal counters reach daemon status (15 §10): a refusal
// proof names them as the refuser's reason. They carry the inbound tag
// and a fixed reason only.
func TestStatusCarriesNodeRefusals(t *testing.T) {
	status := xrayStatusFrom(dataplane.Status{NodeRefusals: []xraybridge.Rejection{
		{InboundTag: "xtier-inbound/node/node-in", Reason: "service_refused", Count: 3},
	}})
	if len(status.NodeRefusals) != 1 || status.NodeRefusals[0].Reason != "service_refused" || status.NodeRefusals[0].Count != 3 {
		t.Fatalf("node refusals = %+v", status.NodeRefusals)
	}
	empty, err := json.Marshal(xrayStatusFrom(dataplane.Status{}))
	if err != nil || !strings.Contains(string(empty), `"node_refusals":[]`) {
		t.Fatalf("status without refusals: %s %v", empty, err)
	}
}
