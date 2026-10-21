//go:build linux

package forwarding

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"
)

func nativeKernelPlatform() error { return nil }
func nativeKernelHostCheck(ctx context.Context, k KernelLease) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrClosed
	}
	setting := "/proc/sys/net/ipv4/ip_forward"
	if k.Family == "ip6" {
		setting = "/proc/sys/net/ipv6/conf/all/forwarding"
	}
	raw, err := os.ReadFile(setting)
	if err != nil || strings.TrimSpace(string(raw)) != "1" {
		return &UnsupportedError{"kernel_ip_forwarding_disabled"}
	}
	for _, required := range []struct {
		name    string
		address netip.Addr
	}{{k.Spec.Kernel.IngressInterface, k.Spec.Listen.Addr()}, {k.Spec.Kernel.EgressInterface, k.Spec.SourceIP}} {
		iface, err := net.InterfaceByName(required.name)
		if err != nil || iface.Flags&net.FlagUp == 0 {
			return &UnsupportedError{"kernel_interface_unavailable"}
		}
		addresses, err := iface.Addrs()
		if err != nil {
			return err
		}
		found := false
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err == nil && prefix.Addr().Unmap() == required.address {
				found = true
			}
		}
		if !found {
			return &UnsupportedError{"kernel_interface_source_mismatch"}
		}
	}
	return nil
}
