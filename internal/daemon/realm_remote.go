package daemon

import (
	"encoding/json"
	"net/http"

	"github.com/FrankoonG/x-tier/internal/controlapi"
	"github.com/FrankoonG/x-tier/internal/publicerr"
	"github.com/FrankoonG/x-tier/internal/realmsync"
)

// serveRemoteControl runs a remote full-control request (14 WP2.10) on this
// node's control server. The realm service has already admitted the caller
// as a current realm account of this node's realm; the control server
// decides which routes it may call.
func (d *Daemon) serveRemoteControl(w http.ResponseWriter, r *http.Request, caller realmsync.ControlCaller) {
	d.serverMu.RLock()
	server := d.server
	d.serverMu.RUnlock()
	if server == nil {
		const code = "domain.remote_unavailable"
		body, _ := json.Marshal(controlapi.DomainError{APIVersion: controlapi.DomainAPIVersion, ErrorCode: code, Message: publicerr.MessageCode(code)})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write(body)
		return
	}
	server.ServeRemoteControl(w, r, caller)
}
