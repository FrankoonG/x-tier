package dataplane

import (
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/realm"
)

// principalAdmission records one admitted node-account stream: the account
// it authenticated with, the principal that account resolved to, and the
// source prefix it counts against. Revocation compares principal with the
// current table; the counters key on the handle, which names realm, epoch
// and grantee but no node.
type principalAdmission struct {
	inboundTag string
	handle     string
	principal  realm.Principal
	// fingerprint is the public fingerprint of the realm key the account
	// was derived from when it was admitted.
	fingerprint string
	// service is the service the stream was admitted for: carrier, or a
	// realm-channel service.
	service string
	source  netip.Prefix
	runtime rendrRuntime
}

// admissionTable is the set of admitted streams of one kind with their
// global, per-principal and per-source counts. The owner serialises access.
type admissionTable struct {
	active     map[*closeObservedConn]principalAdmission
	principals map[string]int
	sources    map[netip.Prefix]int
}

func (t *admissionTable) init() {
	if t.active == nil {
		t.active = make(map[*closeObservedConn]principalAdmission)
	}
	if t.principals == nil {
		t.principals = make(map[string]int)
	}
	if t.sources == nil {
		t.sources = make(map[netip.Prefix]int)
	}
}

// admit registers conn unless a limit is reached.
func (t *admissionTable) admit(conn *closeObservedConn, admission principalAdmission, global, perPrincipal, perSource int) bool {
	t.init()
	if len(t.active) >= global || t.principals[admission.handle] >= perPrincipal || t.sources[admission.source] >= perSource {
		return false
	}
	t.active[conn] = admission
	t.principals[admission.handle]++
	t.sources[admission.source]++
	return true
}

func (t *admissionTable) release(conn *closeObservedConn) {
	admission, ok := t.active[conn]
	if !ok {
		return
	}
	delete(t.active, conn)
	if t.principals[admission.handle]--; t.principals[admission.handle] <= 0 {
		delete(t.principals, admission.handle)
	}
	if t.sources[admission.source]--; t.sources[admission.source] <= 0 {
		delete(t.sources, admission.source)
	}
}

// classCount reports how many admitted streams were admitted under a
// principal of class.
func (t *admissionTable) classCount(class realm.PrincipalClass) int {
	count := 0
	for _, admission := range t.active {
		if admission.principal.Class == class {
			count++
		}
	}
	return count
}

func (t *admissionTable) matching(match func(principalAdmission) bool) []*closeObservedConn {
	conns := make([]*closeObservedConn, 0)
	for conn, admission := range t.active {
		if match(admission) {
			conns = append(conns, conn)
		}
	}
	return conns
}
