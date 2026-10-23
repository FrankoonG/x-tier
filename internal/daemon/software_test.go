package daemon

import (
	"runtime/debug"
	"strings"
	"testing"
)

// Every node publishes a non-empty Rendr version: peers plan a route that
// ends at a member only when its profile says it runs Rendr (localview), so
// an empty card made every realm route terminal_not_rendr.
func TestSoftwareCardNamesRendr(t *testing.T) {
	if software := localSoftware(); software.Rendr == "" || software.Xray == "" || software.XTier == "" {
		t.Fatalf("software card %+v has an empty version", software)
	}
	if software := softwareFrom(nil, false); software.Rendr != rendrMajor {
		t.Fatalf("without build info the Rendr version is %q", software.Rendr)
	}
	info := &debug.BuildInfo{Main: debug.Module{Version: "v0.9.0"}, Deps: []*debug.Module{{Path: rendrModule, Version: "v2.0.0"}}}
	if software := softwareFrom(info, true); software.XTier != "v0.9.0" || software.Rendr != "v2.0.0" {
		t.Fatalf("software card %+v", software)
	}
	long := &debug.BuildInfo{Main: debug.Module{Version: strings.Repeat("v", 80)}}
	if software := softwareFrom(long, true); len(software.XTier) > 64 {
		t.Fatal("a long version exceeds the directory limit")
	}
}
