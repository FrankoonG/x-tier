package xrayrt

import (
	"testing"

	"github.com/xtls/xray-core/common/errors"
	xlog "github.com/xtls/xray-core/common/log"
)

func authFailureCount(protocol string) uint64 {
	for _, row := range AuthFailures() {
		if row.Protocol == protocol {
			return row.Count
		}
	}
	return 0
}

// A refused credential is counted once per connection, from the rejected
// access record its inbound logs (15 §10); the "connection ends" line that
// follows it, and other rejections, are not counted.
func TestXrayAuthenticationRefusalsAreCountedOnce(t *testing.T) {
	handler := credentialRedactingHandler{next: &recordingLogHandler{}}
	before := map[string]uint64{}
	for _, protocol := range authFailureProtocols {
		before[protocol] = authFailureCount(protocol)
	}
	reject := func(reason string) {
		handler.Handle(&xlog.AccessMessage{From: "192.0.2.7:1", Status: xlog.AccessRejected, Reason: errors.New(reason)})
	}
	reject("invalid request user id: 6C1E8D4A-55AA-8F00-9B11-0123456789AB")
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Info, Content: errors.New("connection ends").Base(errors.New("invalid request user id: x"))})
	reject("not a valid user")
	reject("not trojan protocol")
	reject("invalid user")
	reject("failed to match an user")
	handler.Handle(&xlog.AccessMessage{From: "192.0.2.7:1", To: "tcp:example.com:443", Status: xlog.AccessAccepted, Reason: errors.New("invalid user")})
	want := map[string]uint64{"vless": 1, "trojan": 1, "vmess": 1, "shadowsocks": 1}
	for _, protocol := range authFailureProtocols {
		if got := authFailureCount(protocol) - before[protocol]; got != want[protocol] {
			t.Errorf("%s: counted %d, want %d", protocol, got, want[protocol])
		}
	}
}
