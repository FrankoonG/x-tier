package realmsync

import (
	"bufio"
	"context"
	"errors"
	"time"

	"github.com/FrankoonG/x-tier/internal/forwarding"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/realm"
	"github.com/FrankoonG/x-tier/internal/xraybridge"
)

// The requesting side of port mapping (13 §5.2): this node asks a transit
// node R, over its ordinary realm-channel connection to R with the
// credential its tier over R gives, to map a port to one published inbound
// address of a target T in the same tree. The route planner (14 WP4.3)
// decides when; this only makes the call.

// ErrNoTransitRelay reports a relay this node may not use as transit in the
// tree: not in view, not full control or direct forward, behind, or with no
// stream inbound this node holds a credential for.
var ErrNoTransitRelay = errors.New("realmsync: the relay is not usable as transit")

// TransitCallTimeout bounds one map call, dial included.
const TransitCallTimeout = 20 * time.Second

// RequestMapping asks relay for a mapping (13 §5.2). tree is this node's
// tree in which both relay and the target are; the relay's mapping only
// reaches targets its own directory of that tree names. A refusal is a
// *TransitError with the relay's code.
func (s *Service) RequestMapping(ctx context.Context, tree realm.TreeID, relay identity.NodeID, request MapRequest) (MapResponse, error) {
	if s.dialer == nil {
		return MapResponse{}, ErrDial
	}
	if relay == s.Self() || request.TargetNode == relay {
		return MapResponse{}, ErrNoTransitRelay
	}
	view, err := s.View(tree)
	if err != nil {
		return MapResponse{}, err
	}
	var targets []Target
	for _, rv := range view.Realms {
		decision := realm.Evaluate(view.Self, rv.ID, view.Tree)
		if !usable(decision) {
			continue
		}
		for _, m := range rv.Members {
			if m.Node != relay || m.Behind {
				continue
			}
			for _, inbound := range m.Inbounds {
				if !inbound.Network.Stream {
					continue
				}
				inbound.NodeID = m.Node
				credential, ok := s.targetCredential(view, rv.ID, decision, m.Node, inbound)
				if !ok {
					continue
				}
				for _, address := range orderedAddresses(inbound) {
					targets = append(targets, Target{Node: m.Node, Locator: inbound, Address: address, Credential: credential})
				}
			}
		}
	}
	if len(targets) == 0 {
		return MapResponse{}, ErrNoTransitRelay
	}
	call, cancel := context.WithTimeout(ctx, TransitCallTimeout)
	defer cancel()
	var last error = ErrDial
	for _, target := range targets {
		response, err := s.mapThrough(call, target, request)
		if err == nil {
			return response, nil
		}
		var refusal *TransitError
		if errors.As(err, &refusal) {
			// The relay answered: another of its addresses would answer
			// the same.
			return MapResponse{}, err
		}
		last = err
		if call.Err() != nil {
			return MapResponse{}, call.Err()
		}
	}
	return MapResponse{}, last
}

// mapThrough makes one map call through one relay address.
func (s *Service) mapThrough(ctx context.Context, target Target, request MapRequest) (MapResponse, error) {
	conn, err := s.dialer.DialService(ctx, target, xraybridge.ServiceTransit)
	if err != nil {
		return MapResponse{}, err
	}
	defer conn.Close()
	deadline := time.Now().Add(TransitCallTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = conn.SetDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	writer := bufio.NewWriterSize(conn, 4<<10)
	if err := writeTransitRequest(writer, PathTransitMap, request); err != nil {
		return MapResponse{}, err
	}
	var response MapResponse
	if err := readTransitResponse(bufio.NewReaderSize(conn, 4<<10), &response); err != nil {
		return MapResponse{}, err
	}
	if response.LeaseID == "" || response.Listen == "" || response.IdleTimeoutS < int(forwarding.MinIdleTimeout/time.Second) {
		return MapResponse{}, errWire
	}
	return response, nil
}
