package daemon

import (
	"runtime/debug"
	"sync"

	"github.com/FrankoonG/x-tier/internal/realmdir"
	"github.com/xtls/xray-core/core"
)

// rendrModule is the Rendr module every x-tier node embeds.
const rendrModule = "github.com/FrankoonG/rendr/v2"

// rendrMajor names the embedded Rendr when the binary carries no module
// information (a test binary, or a build without it).
const rendrMajor = "v2"

var localSoftware = sync.OnceValue(func() realmdir.Software {
	return softwareFrom(debug.ReadBuildInfo())
})

// softwareFrom is the software card this node publishes in its member
// profile (12 §2.2). Peers read a non-empty rendr_version as "this member
// runs Rendr" and only then plan a route that ends there (localview), so
// it is never empty: every x-tier node embeds Rendr v2.
func softwareFrom(info *debug.BuildInfo, ok bool) realmdir.Software {
	software := realmdir.Software{XTier: "devel", Rendr: rendrMajor, Xray: core.Version()}
	if !ok || info == nil {
		return software
	}
	if version := info.Main.Version; version != "" && version != "(devel)" {
		software.XTier = version
	}
	for _, dependency := range info.Deps {
		if dependency.Path == rendrModule && dependency.Version != "" {
			software.Rendr = dependency.Version
			if dependency.Replace != nil && dependency.Replace.Version != "" {
				software.Rendr = dependency.Replace.Version
			}
		}
	}
	return clampSoftware(software)
}

// clampSoftware keeps every version within what the directory accepts.
func clampSoftware(software realmdir.Software) realmdir.Software {
	clamp := func(value string) string {
		if len(value) > 64 {
			return value[:64]
		}
		return value
	}
	software.XTier, software.Rendr, software.Xray = clamp(software.XTier), clamp(software.Rendr), clamp(software.Xray)
	return software
}
