//go:build !linux

package forwarding

import "context"

func nativeKernelPlatform() error                              { return &UnsupportedError{"kernel_nftables_requires_linux"} }
func nativeKernelHostCheck(context.Context, KernelLease) error { return nativeKernelPlatform() }
