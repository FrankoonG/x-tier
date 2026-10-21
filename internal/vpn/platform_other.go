//go:build !linux

package vpn

import (
	"context"
	"runtime"

	"github.com/FrankoonG/x-tier/internal/configstore"
)

const hostRunsIPsec = false

func Detect(context.Context, string, Options) Capabilities {
	return Capabilities{Platform: runtime.GOOS, Missing: []string{"Linux IPsec/PPP lifecycle"}}
}
func startPlatform(context.Context, configstore.Config, string, Options) (Service, error) {
	return nil, ErrUnsupported
}
func sendHookPlatform(context.Context, string, string, []string) error { return ErrUnsupported }
