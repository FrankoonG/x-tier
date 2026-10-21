package daemon

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/traversal"
	"github.com/FrankoonG/x-tier/internal/traversalquic"
)

func TestManualAcceptanceCommitmentBindsBothOffersAndCertificate(t *testing.T) {
	until := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	offer := traversalquic.ManualSignal{Version: 1, Phase: "offer", ID: "operator-ticket", BookID: strings.Repeat("a", 64), Initiator: "initiator", Target: "target", InboundID: "forward-resource", Action: "forward", ExpiresAt: until, Peer: traversal.Peer{NodeID: "initiator", Credentials: traversal.Credentials{UsernameFragment: "private-fragment-a", Password: "private-password-a"}}}
	accept := traversalquic.ManualSignal{Version: 1, Phase: "accept", ID: offer.ID, BookID: offer.BookID, Initiator: offer.Initiator, Target: offer.Target, InboundID: offer.InboundID, Action: offer.Action, ExpiresAt: until, Peer: traversal.Peer{NodeID: "target", Credentials: traversal.Credentials{UsernameFragment: "private-fragment-b", Password: "private-password-b"}}, Certificate: []byte("public-peer-certificate"), OfferDigest: traversalHash([]byte("signed-original-offer")), OfferWire: []byte("signed-original-offer")}
	first := buildManualTicket(offer, accept.OfferWire, accept)
	accept.Ticket = &first
	second := buildManualTicket(offer, accept.OfferWire, accept)
	if traversal.TicketDigest(first) != traversal.TicketDigest(second) {
		t.Fatal("acceptance commitment recursively depended on itself")
	}
	changed := accept
	changed.Certificate = []byte("other-public-certificate")
	if buildManualTicket(offer, accept.OfferWire, changed).TargetAcceptDigest == first.TargetAcceptDigest {
		t.Fatal("target certificate escaped signed acceptance")
	}
	changed = accept
	changed.Peer.Credentials.Password = "substituted-private-password"
	if buildManualTicket(offer, accept.OfferWire, changed).CredentialDigest == first.CredentialDigest {
		t.Fatal("peer credentials escaped ticket commitment")
	}
	if first.OrderedHops[0] != offer.Initiator || first.OrderedHops[1] != offer.Target || len(first.OrderedHops) != 2 {
		t.Fatal("manual local edge silently created other data hops")
	}
}

func TestManualPublicStatusNeverExportsCredentialsOrOfferWire(t *testing.T) {
	job := &traversalJob{view: traversalquic.ManualView{ID: "visible-id", State: "prepared"}, offerWire: []byte("private-signed-offer"), offer: traversalquic.ManualSignal{Peer: traversal.Peer{Credentials: traversal.Credentials{Password: "private-stun-password"}}}}
	raw, err := json.Marshal(job.snapshot())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"private-signed-offer", "private-stun-password", "credentials", "certificate"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("public traversal status leaked private rendezvous payload")
		}
	}
}
