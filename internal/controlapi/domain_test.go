package controlapi

import (
	"net/http"
	"testing"
)

func TestDomainRouteSetIsClosedAndVersioned(t *testing.T) {
	routes := DomainRoutes()
	// The browser-reachable surface is an explicit, reviewed list: adding a
	// route must also add it here.
	want := map[string]bool{}
	for _, key := range expectedDomainRoutes {
		want[key] = true
	}
	if len(routes) != len(want) {
		t.Fatalf("domain route count=%d, want %d", len(routes), len(want))
	}
	for _, route := range routes {
		if !want[route.Method+" "+route.Path] {
			t.Fatalf("unreviewed domain route %s %s", route.Method, route.Path)
		}
	}
	seen := make(map[string]bool)
	for _, route := range routes {
		key := route.Method + " " + route.Path
		if seen[key] {
			t.Fatalf("duplicate domain route %s", key)
		}
		seen[key] = true
		if route.Path[:3] != "/v1" {
			t.Fatalf("unversioned domain route %s", route.Path)
		}
		if got, ok := LookupDomainRoute(route.Path, route.Method); !ok || got != route {
			t.Fatalf("route lookup failed for %s", key)
		}
	}
	if _, ok := LookupDomainRoute(CommandPath, http.MethodPost); ok {
		t.Fatal("CLI command endpoint was included in the browser domain route set")
	}
	if IsDomainPath(CommandPath) {
		t.Fatal("CLI command endpoint was classified as a domain path")
	}
}

var expectedDomainRoutes = []string{
	"GET /v1/domain/local",
	"GET /v1/domain/status",
	"GET /v1/domain/identity",
	"POST /v1/domain/identity/init",
	"PATCH /v1/domain/identity",
	"GET /v1/domain/settings",
	"PATCH /v1/domain/settings",
	"GET /v1/domain/inbounds",
	"PUT /v1/domain/inbounds",
	"POST /v1/domain/inbounds",
	"PATCH /v1/domain/inbounds",
	"DELETE /v1/domain/inbounds",
	"GET /v1/domain/inbound-protocols",
	"PATCH /v1/domain/inbounds/state",
	"POST /v1/domain/runtime/reload",
	"POST /v1/domain/config/restore-last-good",
	"POST /v1/domain/batch",
	// Users
	"GET /v1/domain/users",
	"PUT /v1/domain/users",
	"DELETE /v1/domain/users",
	"PATCH /v1/domain/users/state",
	"POST /v1/domain/users/reset-traffic",
	"POST /v1/domain/users/runtime",
	"POST /v1/domain/users/kick",
	"POST /v1/domain/users/share",
	// Routing rules
	"GET /v1/domain/rules",
	"PUT /v1/domain/rules",
	"DELETE /v1/domain/rules",
	"PATCH /v1/domain/rules/state",
	"POST /v1/domain/rules/preview",
	// DNS
	"GET /v1/domain/dns",
	"PUT /v1/domain/dns",
	"POST /v1/domain/dns/resolve",
	// Geodata
	"GET /v1/domain/geodata",
	"DELETE /v1/domain/geodata",
	// Route intents
	"GET /v1/domain/routes",
	"PUT /v1/domain/routes",
	"DELETE /v1/domain/routes",
	"PATCH /v1/domain/routes/state",
	"POST /v1/domain/routes/explain",
	"PUT /v1/domain/routes/binding",
	"DELETE /v1/domain/routes/binding",
	// Flows
	"POST /v1/domain/flows",
	// Transit
	"GET /v1/domain/transit",
	// VPN
	"GET /v1/domain/vpn",
	"PUT /v1/domain/vpn",
	"DELETE /v1/domain/vpn",
	"PATCH /v1/domain/vpn/state",
	"POST /v1/domain/vpn/status",
	"POST /v1/domain/vpn/capabilities",
	// Forwarding
	// Node security
	// Connectivity
	"GET /v1/domain/connectivity",
	"PUT /v1/domain/connectivity",
	"DELETE /v1/domain/connectivity",
	"GET /v1/domain/connectivity/interfaces",
	"POST /v1/domain/connectivity/probe",
	"POST /v1/domain/connectivity/mappings/status",
	"POST /v1/domain/connectivity/mappings",
	"PATCH /v1/domain/connectivity/mappings",
	"DELETE /v1/domain/connectivity/mappings",
	// Realms
	"GET /v1/domain/realms",
	"POST /v1/domain/realms/show",
	"POST /v1/domain/realms/members",
	"POST /v1/domain/realms/events",
	"POST /v1/domain/realms/credentials",
	"POST /v1/domain/realms/tree",
	"POST /v1/domain/realms/create",
	"POST /v1/domain/realms/rename",
	"POST /v1/domain/realms/token",
	"POST /v1/domain/realms/join",
	"POST /v1/domain/realms/leave",
	"POST /v1/domain/realms/kick",
	"POST /v1/domain/realms/rotate",
	"POST /v1/domain/realms/adopt",
	"POST /v1/domain/realms/release",
	"POST /v1/domain/realms/detach",
	"POST /v1/domain/realms/last-layer",
}
