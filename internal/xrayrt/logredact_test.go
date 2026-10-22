package xrayrt

import (
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/errors"
	xlog "github.com/xtls/xray-core/common/log"
)

type recordingLogHandler struct{ lines []string }

func (h *recordingLogHandler) Handle(message xlog.Message) {
	h.lines = append(h.lines, message.String())
}

func TestXrayLogNeverCarriesAPresentedUUID(t *testing.T) {
	const presented = "6C1E8D4A-55AA-8F00-9B11-0123456789AB"
	recorder := &recordingLogHandler{}
	handler := credentialRedactingHandler{next: recorder}
	for _, uuid := range []string{presented, strings.ToLower(presented), strings.ReplaceAll(presented, "-", "")} {
		handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Info, Content: errors.New("invalid request user id: " + uuid)})
		handler.Handle(&xlog.AccessMessage{From: "127.0.0.1:1", To: "tcp:192.0.2.1:9", Status: xlog.AccessRejected, Reason: errors.New("invalid request user id: " + uuid)})
	}
	handler.Handle(&xlog.GeneralMessage{Severity: xlog.Severity_Info, Content: "accepted email: r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:1"})
	if len(recorder.lines) != 7 {
		t.Fatalf("handled %d lines, want 7", len(recorder.lines))
	}
	for _, line := range recorder.lines[:6] {
		if strings.Contains(strings.ToLower(strings.ReplaceAll(line, "-", "")), strings.ToLower(strings.ReplaceAll(presented, "-", ""))) || !strings.Contains(line, "[REDACTED]") {
			t.Fatalf("line kept the UUID: %q", line)
		}
	}
	if !strings.Contains(recorder.lines[6], "r:AAAAAAAAAAAAAAAAAAAAAAAAAA:m:1") {
		t.Fatal("a handle was redacted")
	}
}
