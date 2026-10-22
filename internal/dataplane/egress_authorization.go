package dataplane

import (
	"crypto/sha256"
	"errors"

	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/egresspolicy"
)

var ErrEgressAuthorizationInvalid = errors.New("dataplane: egress authorization is invalid")

// egressAuthorizationSnapshot is the authority for egress requested by a
// remote node over an inbound carrier, published with one route table.
// Per-source egress grants are removed: a node that holds forwarding rights
// uses this node's normal egress, and egresspolicy's address checks apply to
// every caller. Until realm principals exist (M2) no node carrier is
// authenticated, so every snapshot denies.
type egressAuthorizationSnapshot struct {
	sourceRevision int64
	digest         [sha256.Size]byte
	policies       map[string]egresspolicy.Policy
	udpPolicies    map[string]egresspolicy.Policy
}

var noRemoteEgressDigest = sha256.Sum256([]byte("xtier:egress-authorization:no-node-principals:v1"))

func compileEgressAuthorization(cfg configstore.Config) (*egressAuthorizationSnapshot, error) {
	return &egressAuthorizationSnapshot{
		sourceRevision: cfg.Revision,
		digest:         noRemoteEgressDigest,
		policies:       map[string]egresspolicy.Policy{},
		udpPolicies:    map[string]egresspolicy.Policy{},
	}, nil
}

func newDenyEgressAuthorization(sourceRevision int64) *egressAuthorizationSnapshot {
	return &egressAuthorizationSnapshot{
		sourceRevision: sourceRevision,
		digest:         sha256.Sum256([]byte("xtier:egress-authorization:fail-stop:v1")),
		policies:       map[string]egresspolicy.Policy{},
	}
}

func sameEgressAuthorization(left, right *egressAuthorizationSnapshot) bool {
	return left != nil && right != nil && left.digest == right.digest
}
