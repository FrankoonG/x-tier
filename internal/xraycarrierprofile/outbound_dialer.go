package xraycarrierprofile

import (
	"errors"
	"strings"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"google.golang.org/protobuf/proto"
)

// ErrDialerProxy reports an outbound that cannot be nested inside another.
var ErrDialerProxy = errors.New("xraycarrierprofile: outbound cannot dial through another outbound")

// WithDialerProxy returns a copy of outbound whose own transport dials
// through the outbound tagged proxy (Xray's streamSettings.sockopt.
// dialerProxy, 13 §6.1). Only the underlying connection is handed over:
// the outbound's protocol, transport and TLS or REALITY still run end to
// end over it, so the proxy carries ciphertext it cannot read.
// proxySettings.tag is never used, because it replaces the outbound's
// transport and security instead; an outbound that already has it, or a
// different dialer proxy, is refused.
func WithDialerProxy(outbound *core.OutboundHandlerConfig, proxy string) (*core.OutboundHandlerConfig, error) {
	if outbound == nil || outbound.SenderSettings == nil || strings.TrimSpace(proxy) == "" || proxy == outbound.Tag {
		return nil, ErrDialerProxy
	}
	message, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		return nil, ErrDialerProxy
	}
	sender, ok := message.(*proxyman.SenderConfig)
	if !ok || sender.ProxySettings != nil || sender.StreamSettings == nil {
		return nil, ErrDialerProxy
	}
	sender = proto.Clone(sender).(*proxyman.SenderConfig)
	if sender.StreamSettings.SocketSettings == nil {
		sender.StreamSettings.SocketSettings = &internet.SocketConfig{}
	}
	if current := sender.StreamSettings.SocketSettings.DialerProxy; current != "" && current != proxy {
		return nil, ErrDialerProxy
	}
	sender.StreamSettings.SocketSettings.DialerProxy = proxy
	nested := proto.Clone(outbound).(*core.OutboundHandlerConfig)
	nested.SenderSettings = serial.ToTypedMessage(sender)
	return nested, nil
}

// DialerProxy returns the dialer proxy of outbound, empty when it dials
// directly.
func DialerProxy(outbound *core.OutboundHandlerConfig) string {
	if outbound == nil || outbound.SenderSettings == nil {
		return ""
	}
	message, err := outbound.SenderSettings.GetInstance()
	if err != nil {
		return ""
	}
	sender, ok := message.(*proxyman.SenderConfig)
	if !ok || sender.StreamSettings == nil || sender.StreamSettings.SocketSettings == nil {
		return ""
	}
	return sender.StreamSettings.SocketSettings.DialerProxy
}
