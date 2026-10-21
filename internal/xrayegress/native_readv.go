//go:build !wasm && !openbsd

package xrayegress

import "github.com/xtls/xray-core/common/buf"

func interruptNativeReadV(object any, depth int) bool {
	reader, ok := object.(*buf.ReadVReader)
	if !ok {
		return false
	}
	interruptNativeObject(reader.Reader, depth+1)
	return true
}
