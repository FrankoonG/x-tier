package daemon

import "testing"

// The realm runtime runs the transit planner, and every route compile gets
// it with the realm inputs (13 §4.1); without a realm runtime there is no
// planner and routes compile without transit.
func TestRealmRuntimeRunsTheTransitPlanner(t *testing.T) {
	d, _, _ := realmTestDaemon(t, true)
	runtime := d.currentRealmRuntime()
	if runtime == nil || runtime.planner == nil || runtime.trial == nil {
		t.Fatalf("no planner with the realm runtime: %+v", runtime)
	}
	if routes := d.routeRealms(runtime.service); routes.Transit != runtime.planner {
		t.Fatalf("route inputs carry %T, not the planner", routes.Transit)
	}
	status, ok := d.TransitPlanStatus()
	if !ok || len(status.Targets) != 0 || len(status.Mappings) != 0 {
		t.Fatalf("status %+v ok %v", status, ok)
	}
	if d.transitPlanGeneration() != runtime.planner.Generation() {
		t.Fatal("the realm inputs do not follow the planner's generation")
	}
	service := runtime.service
	if err := d.stopRealmRuntime(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-runtime.plannerDone:
	default:
		t.Fatal("the planner outlived the realm runtime")
	}
	if _, ok := d.TransitPlanStatus(); ok || d.transitPlanGeneration() != 0 {
		t.Fatal("a planner without a realm runtime")
	}
	if routes := d.routeRealms(service); routes.Transit != nil {
		t.Fatal("routes got a stopped planner")
	}
}
