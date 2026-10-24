package xrayrt

import (
	"strings"
	"sync/atomic"

	xlog "github.com/xtls/xray-core/common/log"
)

// AuthFailure counts the connections Xray refused on any inbound since the
// process started because the client's credential matched no account, by
// protocol (15 §10: a refusal at Xray's authentication moves a counter).
// It names no account, credential, source or inbound.
type AuthFailure struct {
	Protocol string
	Count    uint64
}

// authFailurePatterns are the texts of the reason Xray's inbounds give in
// the rejected access record they log, once per connection, when a client
// presents a credential no account of theirs holds. The first that matches
// a record counts it. Other rejections (not the protocol, a bad header)
// are not authentication failures.
var authFailurePatterns = []struct {
	protocol string
	text     string
}{
	{"vless", "invalid request user id"},
	{"trojan", "not a valid user"},
	{"vmess", "invalid user"},
	{"shadowsocks", "failed to match an user"},
}

// authFailureProtocols lists each protocol once, in a fixed order.
var authFailureProtocols = []string{"vless", "trojan", "vmess", "shadowsocks"}

var authFailureCounts [4]atomic.Uint64

// countAuthFailure counts message if it is an access record of an
// authentication refusal.
func countAuthFailure(message xlog.Message) {
	access, ok := message.(*xlog.AccessMessage)
	if !ok || access.Status != xlog.AccessRejected || access.Reason == nil {
		return
	}
	reason := access.String()
	for _, pattern := range authFailurePatterns {
		if !strings.Contains(reason, pattern.text) {
			continue
		}
		for index, protocol := range authFailureProtocols {
			if protocol == pattern.protocol {
				authFailureCounts[index].Add(1)
			}
		}
		return
	}
}

// AuthFailures returns the authentication refusals counted so far, one row
// per protocol, zero rows included.
func AuthFailures() []AuthFailure {
	out := make([]AuthFailure, 0, len(authFailureProtocols))
	for index, protocol := range authFailureProtocols {
		out = append(out, AuthFailure{Protocol: protocol, Count: authFailureCounts[index].Load()})
	}
	return out
}
