package cli

import (
	"testing"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/route"
)

type fixedRouteChecker struct{ plan error }

func (fixedRouteChecker) CheckRouteIntent(configstore.Config, string) error { return nil }
func (c fixedRouteChecker) PlanRouteIntent(configstore.Config, string) error  { return c.plan }

// Route explain names a planning refusal, its path and hop; a route that
// plans, or a runtime that cannot plan, adds nothing.
func TestExplainPlanningNamesTheRefusal(t *testing.T) {
	payload := map[string]any{"configured_candidate_available": true}
	ExplainPlanning(payload, fixedRouteChecker{plan: &route.CompileError{Code: route.CodeHopUnknown, Path: "p1", Node: "xtier-v2-ed25519-o"}}, configstore.Config{}, "r")
	detail, _ := payload["planning_error"].(map[string]any)
	if payload["configured_error"] != route.CodeHopUnknown || payload["configured_candidate_available"] != false ||
		detail["path_id"] != "p1" || detail["node_id"] != "xtier-v2-ed25519-o" {
		t.Fatalf("payload = %+v", payload)
	}
	for _, runtime := range []any{fixedRouteChecker{}, nil, "not a checker"} {
		payload := map[string]any{}
		ExplainPlanning(payload, runtime, configstore.Config{}, "r")
		if len(payload) != 0 {
			t.Fatalf("%v added %+v", runtime, payload)
		}
	}
}
