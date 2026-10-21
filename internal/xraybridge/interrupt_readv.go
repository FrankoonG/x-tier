//go:build !wasm && !openbsd

package xraybridge

import "github.com/xtls/xray-core/common/buf"

func interruptNativeReader(object any, depth int) bool {
	reader, ok := object.(*buf.ReadVReader)
	if !ok {
		return false
	}
	interruptLinkObject(reader.Reader, depth+1)
	return true
}
