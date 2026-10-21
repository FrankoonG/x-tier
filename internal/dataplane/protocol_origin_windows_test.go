package dataplane

import "golang.org/x/sys/windows"

// Winsock reports WSAEADDRINUSE, not syscall's synthetic POSIX EADDRINUSE.
var meshAddressInUse error = windows.WSAEADDRINUSE
