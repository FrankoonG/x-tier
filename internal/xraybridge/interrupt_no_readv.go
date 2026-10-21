//go:build wasm || openbsd

package xraybridge

func interruptNativeReader(any, int) bool { return false }
