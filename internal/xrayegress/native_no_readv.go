//go:build wasm || openbsd

package xrayegress

func interruptNativeReadV(any, int) bool { return false }
