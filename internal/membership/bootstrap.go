package membership

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/nodekeys"
)

// CheckpointCandidate commits the complete currently accepted control map. It
// does not sign it or claim external freshness, visibility, or release approval.
func CheckpointCandidate(state State) (Checkpoint, error) {
	policy, ok := state.policy()
	if !state.initialized || !ok {
		return Checkpoint{}, reject(DependencyMissing)
	}
	if state.HasQuarantine() {
		return Checkpoint{}, reject(Quarantined)
	}
	heads := state.ControlHeads()
	root, err := ControlRoot(heads)
	if err != nil {
		return Checkpoint{}, err
	}
	sequence := uint64(1)
	if previous, ok := state.checkpoint(); ok {
		sequence = previous.Sequence + 1
	}
	if sequence > maxInteger {
		return Checkpoint{}, reject(LimitExceeded)
	}
	frontier := make([]Frontier, 0)
	for _, head := range heads {
		if head.Kind == addressbook.Revocation {
			frontier = append(frontier, Frontier{Issuer: identity.NodeID(head.Owner), Head: head})
		}
	}
	slices.SortFunc(frontier, func(a, b Frontier) int {
		if string(a.Issuer)+"/"+a.Head.ResourceID < string(b.Issuer)+"/"+b.Head.ResourceID {
			return -1
		}
		if string(a.Issuer)+"/"+a.Head.ResourceID > string(b.Issuer)+"/"+b.Head.ResourceID {
			return 1
		}
		return 0
	})
	return Checkpoint{Version: Version, BookID: state.anchor.BookID, Sequence: sequence, Previous: state.checkpointDigest, PolicyEpoch: policy.Epoch, PolicyDigest: state.policyDigest, ControlRoot: root, Heads: heads, RevocationFrontier: frontier}, nil
}

// Bootstrap is an explicit trusted-head entry, never a fallback from failed
// incremental Apply. Every accepted high epoch/sequence must match the caller's
// previously authenticated checkpoint commitment and its complete leaf set.
func Bootstrap(ctx context.Context, anchor BootstrapAnchor, parameters Parameters, wires [][]byte, now time.Time) (State, error) {
	if ctx == nil || !validStamp(now) || !parameters.valid() || len(wires) < 2 || len(wires) > parameters.MaxDependencies {
		return State{}, reject(Invalid)
	}
	state, err := New(anchor.Genesis, parameters)
	if err != nil {
		return State{}, err
	}
	book := anchor.Genesis.BookID
	if !validHead(book, anchor.PolicyHead) || anchor.PolicyHead.Kind != addressbook.BookPolicy || anchor.PolicyHead.Owner != string(book) || !validAuthority(anchor.PolicySigner) || !validAuthority(anchor.CurrentAdmin) || !validHead(book, anchor.CheckpointHead) || anchor.CheckpointHead.Kind != addressbook.BookCheckpoint || anchor.CheckpointHead.Owner != string(book) || !validDigest(anchor.ControlRoot) || len(anchor.PolicyAuthorities)+len(anchor.OperationalKeys) > parameters.MaxDependencies {
		return State{}, reject(UntrustedGenesis)
	}
	mode := &snapshotAdmission{policySigner: anchor.PolicySigner, policyHead: anchor.PolicyHead, checkpointHead: anchor.CheckpointHead, currentAdmin: anchor.CurrentAdmin, heads: map[addressbook.Digest]Head{}, authorities: map[uint64]Authority{}, keys: append([]nodekeys.VerifiedKeySet(nil), anchor.OperationalKeys...), bootstrap: true}
	byGeneration := map[uint64]Authority{anchor.Genesis.Admin.Generation: anchor.Genesis.Admin}
	for _, dependency := range anchor.PolicyAuthorities {
		if dependency.Epoch == 0 || dependency.Epoch > maxInteger || !validAuthority(dependency.Authority) {
			return State{}, reject(UntrustedGenesis)
		}
		if _, duplicate := mode.authorities[dependency.Epoch]; duplicate {
			return State{}, reject(UntrustedGenesis)
		}
		if dependency.Epoch == 1 && dependency.Authority != anchor.Genesis.Admin {
			return State{}, reject(UntrustedGenesis)
		}
		if old, exists := byGeneration[dependency.Authority.Generation]; exists && !sameAuthorityKey(old, dependency.Authority) {
			return State{}, reject(UntrustedGenesis)
		}
		byGeneration[dependency.Authority.Generation] = dependency.Authority
		mode.authorities[dependency.Epoch] = dependency.Authority
		state.authorities[dependency.Epoch] = dependency.Authority
		state.roots[dependency.Authority.Identity.NodeID] = dependency.Authority.Identity
	}
	type keyEpoch struct {
		node  identity.NodeID
		epoch uint64
	}
	keyDigests := map[keyEpoch]string{}
	for _, key := range anchor.OperationalKeys {
		if len(key.Bytes()) == 0 || key.Public().BookID != string(book) || key.Root().Validate() != nil || key.Root().NodeID != key.Public().NodeID {
			return State{}, reject(UntrustedGenesis)
		}
		id := keyEpoch{key.Public().NodeID, key.Public().Epoch}
		if previous, exists := keyDigests[id]; exists && previous != key.Digest() {
			return State{}, reject(UntrustedGenesis)
		}
		keyDigests[id] = key.Digest()
		state.roots[key.Public().NodeID] = key.Root()
	}
	var policyWire, checkpointWire []byte
	remaining := make([][]byte, 0, len(wires))
	for _, wire := range wires {
		if len(wire) > parameters.Records.MaxEnvelopeBytes {
			return State{}, reject(LimitExceeded)
		}
		var preview previewEnvelope
		if json.Unmarshal(wire, &preview) != nil {
			return State{}, reject(Invalid)
		}
		switch preview.Kind {
		case addressbook.BookPolicy:
			if policyWire != nil {
				return State{}, reject(Invalid)
			}
			policyWire = wire
		case addressbook.BookCheckpoint:
			if checkpointWire != nil {
				return State{}, reject(Invalid)
			}
			checkpointWire = wire
		default:
			remaining = append(remaining, wire)
		}
	}
	if policyWire == nil || checkpointWire == nil {
		return State{}, reject(InsufficientProof)
	}
	state, _, err = apply(ctx, state, policyWire, now, mode)
	if err != nil {
		return State{}, err
	}
	policy, _ := state.policy()
	if known, exists := mode.authorities[policy.Epoch]; exists && known != anchor.CurrentAdmin {
		return State{}, reject(UntrustedGenesis)
	}
	mode.authorities[policy.Epoch] = anchor.CurrentAdmin
	state.authorities[policy.Epoch] = anchor.CurrentAdmin
	state, _, err = apply(ctx, state, checkpointWire, now, mode)
	if err != nil {
		return State{}, err
	}
	cp, _ := state.checkpoint()
	if cp.ControlRoot != anchor.ControlRoot {
		return State{}, reject(InsufficientProof)
	}
	for _, head := range cp.Heads {
		mode.heads[head.StreamID] = head
	}
	if len(remaining) != len(cp.Heads)-1 {
		return State{}, reject(InsufficientProof)
	}
	seen := map[addressbook.Digest]bool{}
	for len(remaining) > 0 {
		progress := false
		pending := make([][]byte, 0, len(remaining))
		for _, wire := range remaining {
			if err := ctx.Err(); err != nil {
				return State{}, err
			}
			var preview previewEnvelope
			if json.Unmarshal(wire, &preview) != nil {
				return State{}, reject(Invalid)
			}
			if seen[preview.StreamID] {
				return State{}, reject(Invalid)
			}
			next, _, err := apply(ctx, state, wire, now, mode)
			if errors.Is(err, &Error{Reason: DependencyMissing}) {
				pending = append(pending, wire)
				continue
			}
			if err != nil {
				return State{}, err
			}
			seen[preview.StreamID] = true
			state = next
			progress = true
		}
		if !progress {
			return State{}, reject(InsufficientProof)
		}
		remaining = pending
	}
	if reason := state.proofReady(now); reason != Allowed {
		return State{}, reject(reason)
	}
	state.pruneDependencies()
	return state, nil
}
