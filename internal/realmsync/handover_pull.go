package realmsync

import (
	"context"
	"net/http"
	"net/netip"
	"slices"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/realm/realmstate"
)

// Hand-overs on request. A holder hands a key to the recognising holders
// that lack it by pushing (handOver), which needs it to dial them; a member
// behind a NAT, or one a firewall refuses, is never reached that way, and
// would never hold the keys of the realms adopted below its own (15
// transit/via-plus-transit: d2 adopted E, and d1, at home behind a NAT,
// never got K(E)). Such a member pulls instead, as it catches up (11
// §10.6): after each exchange with a member of its realm, or with a member
// of its parent on the parent's grant, it asks for what is sealed to it.
//
// The copies of a hand-over open for their recipient only (HPKE to its
// recipient key, bound to the record header), so the serving node seals
// only to the node the request names, and only as a member of the realm the
// account proves: the same recipients its own push would have sealed to.

// serveHandovers answers PathHandovers for a realm or grant account at its
// current epoch (handle checked both).
func (s *Service) serveHandovers(p realm.Principal, source netip.Prefix, body []byte) (int, any) {
	var request HandoversRequest
	if decodeStrict(body, &request) != nil || len(request.Taken) > MaxHandoversPerPush {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	if _, err := identity.ParseNodeID(string(request.Node)); err != nil || request.Node == s.Self() {
		return refuse(http.StatusBadRequest, CodeBadRequest)
	}
	as := p.Realm
	if p.Class == realm.ClassGrant {
		as = p.Grantee
	}
	// Sealing costs the serving node; the calls share the summary rate on
	// their own bucket.
	handle, _ := p.Handle()
	if ok, wait := s.allowSummary(streamKey{handle: handle + "/handovers", source: source}); !ok {
		return http.StatusTooManyRequests, errorBody{Error: CodeRateLimited, RetryAfter: retrySeconds(wait)}
	}
	for _, taken := range request.Taken {
		_ = s.store.RecordCollected(taken.Record, request.Node, as, taken.Realms)
	}
	response := HandoversResponse{Handovers: []realmstate.HandoverRecord{}}
	view := s.stateView(p.Tree)
	want := realmstate.HandoverRecipient{Node: request.Node, As: as}
	var realms []realm.RealmID
	for id, recipients := range s.store.Missing(p.Tree, view) {
		if slices.Contains(recipients, want) {
			realms = append(realms, id)
		}
	}
	if len(realms) == 0 {
		return http.StatusOK, response
	}
	slices.Sort(realms)
	record, err := s.store.Handover(realms, []realmstate.HandoverRecipient{want}, view)
	if err != nil {
		return http.StatusOK, response
	}
	response.Handovers = append(response.Handovers, record)
	return http.StatusOK, response
}

// collectHandovers asks the peer of sess, a member of this node's realm or
// of its parent, for the keys sealed to this node, takes them, and confirms
// what it took. It reports whether it took a key.
func (s *Service) collectHandovers(ctx context.Context, tree realm.TreeID, sess *session) bool {
	var response HandoversResponse
	if sess.call(ctx, PathHandovers, HandoversRequest{Node: s.Self()}, &response) != nil {
		return false
	}
	var taken []HandoverTaken
	installed := false
	for _, record := range response.Handovers[:min(len(response.Handovers), MaxHandoversPerPush)] {
		result, err := s.store.ApplyHandover(tree, record, s.stateView(tree))
		if err != nil {
			continue
		}
		for _, key := range record.Header.Keys {
			s.noteSuspects(key.Realm, result.Suspects)
		}
		if len(result.Installed) > 0 {
			installed = true
		}
		if len(result.Held) > 0 {
			taken = append(taken, HandoverTaken{Record: record, Realms: result.Held})
		}
	}
	if len(taken) > 0 {
		var ack HandoversResponse
		_ = sess.call(ctx, PathHandovers, HandoversRequest{Node: s.Self(), Taken: taken}, &ack)
	}
	if installed {
		s.keysChanged()
		s.scheduleReconcile(tree)
	}
	return installed
}
