//go:build !windows

package bookruntime

import "syscall"

var addressInUse error = syscall.EADDRINUSE
