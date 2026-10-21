//go:build !windows

package dataplane

import "syscall"

var meshAddressInUse error = syscall.EADDRINUSE
