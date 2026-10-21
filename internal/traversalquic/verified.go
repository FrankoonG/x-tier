package traversalquic

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/identity"
)

// PeerIdentity can only be created from bookstore's opaque verified signature.
// It supplies certificate-bound identity metadata, not service authorization.
type PeerIdentity struct {
	node          identity.NodeID
	book, inbound string
	certificate   [32]byte
	expires       time.Time
	valid         bool
}

func (PeerIdentity) MarshalJSON() ([]byte, error) { return nil, ErrIdentity }
func PeerFromRendezvous(proof bookstore.VerifiedRendezvous) (PeerIdentity, error) {
	signal, err := DecodeManual(proof.Payload())
	if err != nil || signal.BookID != proof.BookID() || signal.Peer.NodeID != proof.Signer() || !signal.ExpiresAt.Equal(proof.ExpiresAt()) || signal.InboundID == "" || len(signal.Certificate) == 0 {
		return PeerIdentity{}, ErrIdentity
	}
	if signal.Phase == "offer" && signal.Initiator != proof.Signer() || signal.Phase == "accept" && signal.Target != proof.Signer() || signal.Phase != "offer" && signal.Phase != "accept" {
		return PeerIdentity{}, ErrIdentity
	}
	return PeerIdentity{node: proof.Signer(), book: proof.BookID(), inbound: signal.InboundID, certificate: sha256.Sum256(signal.Certificate), expires: proof.ExpiresAt(), valid: true}, nil
}

// VerifiedCarrier cannot be minted by setting a public bool or metadata token.
// The endpoint's mTLS peer must match the independently node-signed certificate,
// and every stream has confirmed the same immutable ticket before publication.
type VerifiedCarrier struct {
	*Carrier
	peer PeerIdentity
}

func (VerifiedCarrier) MarshalJSON() ([]byte, error)   { return nil, ErrIdentity }
func (v *VerifiedCarrier) PeerNodeID() identity.NodeID { return v.peer.node }
func (v *VerifiedCarrier) BookID() string              { return v.peer.book }
func (v *VerifiedCarrier) InboundID() string           { return v.peer.inbound }
func (v *VerifiedCarrier) TicketBinding() [32]byte {
	if v == nil || v.Carrier == nil {
		return [32]byte{}
	}
	return v.endpoint.config.TicketDigest
}
func (v *VerifiedCarrier) AuthorityContext() context.Context {
	if v == nil || v.Carrier == nil {
		return context.TODO()
	}
	return v.endpoint.ctx
}
func (v *VerifiedCarrier) Current() error {
	if v == nil || v.Carrier == nil || !v.peer.valid || v.endpoint.config.Peer != v.peer {
		return ErrIdentity
	}
	return v.Carrier.Current()
}
