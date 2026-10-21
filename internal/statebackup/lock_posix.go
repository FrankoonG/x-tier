//go:build !windows

package statebackup

import (
	"golang.org/x/sys/unix"
	"os"
)

func lockRestore(file *os.File) error   { return unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
func unlockRestore(file *os.File) error { return unix.Flock(int(file.Fd()), unix.LOCK_UN) }
