package forwarding

import (
	"context"
	"errors"
	"net/netip"

	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
)

// The target rule of transit (13 §5.4), shared by port mapping and protocol
// nesting: a transit node sends bytes only to an address that its own
// directory names as a node inbound of the requester's tree and that it has
// proved, with its own credential and the server pin the target signed, to
// be that inbound. Loopback, link-local, multicast and unspecified addresses,
// the transit node's own addresses and its lease ports are always refused.
// The rule lives behind TargetVerifier, so the mapping service calls the
// same implementation as the nesting dial (internal/transit).

var (
	// ErrTargetUnknown reports a target the requester's tree does not name:
	// no such node, inbound or published address, or the transit node
	// itself.
	ErrTargetUnknown = errors.New("forwarding: transit target is not a node inbound in the directory")
	// ErrTargetUnverified reports a target address that is refused by its
	// class, or that the transit node could not prove to be the named
	// inbound: it holds no credential for it, the pin or the account did
	// not match, or the address did not answer.
	ErrTargetUnverified = errors.New("forwarding: transit target could not be verified")
)

// TargetRef names a mapping target as a requester gave it.
type TargetRef struct {
	// Principal is the requester's inbound principal. The directory of its
	// tree (Principal.Tree) must name the target.
	Principal realm.Principal
	Node      identity.NodeID
	InboundID string
	// Address is one address of the inbound's published locator list,
	// host:port.
	Address  string
	Protocol Protocol
}

// VerifiedTarget is a target the transit node proved.
type VerifiedTarget struct {
	Node      identity.NodeID
	InboundID string
	// Locator is the published address that was proved, in the verifier's
	// canonical form; Address is the exact address bytes go to (for a
	// published host name, the resolved address that was probed).
	Locator  string
	Address  netip.AddrPort
	Protocol Protocol
	// Version identifies the directory record the proof is bound to: a
	// changed record is a new target, and the proof no longer holds.
	Version string
}

// TargetVerifier proves transit targets.
type TargetVerifier interface {
	// VerifyTarget proves ref, dialling the target unless a recent proof
	// holds. Errors wrap ErrTargetUnknown or ErrTargetUnverified, or
	// ErrDenied for a principal that may not use transit.
	VerifyTarget(ctx context.Context, ref TargetRef) (VerifiedTarget, error)
	// StillVerified reports, without dialling, whether a proof still holds
	// in the current realm state: the principal's tree lists the same
	// record with the address and this node may still reach the target.
	StillVerified(principal realm.Principal, target VerifiedTarget) bool
}
