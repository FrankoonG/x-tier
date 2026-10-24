package xrayrt

import (
	"regexp"

	xlog "github.com/xtls/xray-core/common/log"
)

// uuidText matches a UUID in the spellings Xray prints and accepts.
var uuidText = regexp.MustCompile(`(?i)[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}`)

// redactedLogMessage is a log line with credentials removed.
type redactedLogMessage string

func (m redactedLogMessage) String() string { return string(m) }

// credentialRedactingHandler keeps account credentials out of Xray's log. A
// VLESS listener that refuses a client writes the UUID the client presented
// into its error ("invalid request user id: ..."), and on a node listener
// that UUID may be a valid credential of another inbound or epoch (11 §13.3).
// Every UUID-shaped text in a message is replaced; nothing x-tier logs
// through Xray needs one.
type credentialRedactingHandler struct{ next xlog.Handler }

func (h credentialRedactingHandler) Handle(message xlog.Message) {
	if message == nil {
		return
	}
	countAuthFailure(message)
	text := message.String()
	if uuidText.MatchString(text) {
		message = redactedLogMessage(uuidText.ReplaceAllString(text, "[REDACTED]"))
	}
	h.next.Handle(message)
}

// Xray registers a plain stdout handler when its log package loads; this
// package's init runs after it and wraps that output. A configuration that
// installs Xray's log app would replace the handler; x-tier's runtime never
// installs one (baseRuntimeConfig).
func init() {
	xlog.RegisterHandler(credentialRedactingHandler{next: xlog.NewLogger(xlog.CreateStdoutLogWriter())})
}
