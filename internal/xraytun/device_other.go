//go:build !linux

package xraytun

import upstream "github.com/xtls/xray-core/proxy/tun"

func openDevice(*upstream.Config) (PacketDevice, int, error) { return nil, 0, ErrUnsupported }
func startDevice(PacketDevice, int) error                    { return ErrUnsupported }
