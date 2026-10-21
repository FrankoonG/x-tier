package bookstore

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/FrankoonG/x-tier/internal/membership"
)

func initialGovernancePolicy(entry bookEntry) membership.Policy {
	g := entry.Governance
	return membership.Policy{Version: membership.Version, BookID: g.Anchor.BookID, Epoch: 1, Admin: g.Anchor.Admin, Rules: g.Options.Rules}
}

func attachGovernanceTrust(manager *Manager, entry *bookEntry, now time.Time) error {
	if entry.Governance == nil {
		return ErrGovernanceMissing
	}
	g := *entry.Governance
	binding, err := NewGovernanceTrust(manager.root, entry.Genesis, initialGovernancePolicy(*entry), g.Parameters, g.Options, now, time.Unix(int64(g.Anchor.Admin.ExpiresAt), 0))
	if err != nil {
		return err
	}
	g.TrustBinding = binding.Bytes()
	entry.Governance = &g
	return nil
}

func validateStoredGovernanceTrust(entry bookEntry) error {
	if entry.Governance == nil || len(entry.Governance.TrustBinding) == 0 {
		return nil
	}
	g := entry.Governance
	binding, err := DecodeGovernanceTrust(entry.Genesis.Genesis.BookID, entry.Genesis, g.TrustBinding)
	if err != nil {
		return ErrIntegrity
	}
	statement := binding.Statement()
	// A historical binding remains readable, but may never substitute another
	// initial policy or locally chosen limits in this protected inventory.
	expected := initialGovernancePolicy(entry)
	commit, err := membership.PolicyCommitment(expected)
	if err != nil || commit != g.Anchor.PolicyCommitment {
		return ErrIntegrity
	}
	for _, pair := range [][2]any{{statement.InitialPolicy, expected}, {statement.Parameters, g.Parameters}, {statement.Options, g.Options}} {
		a, _ := json.Marshal(pair[0])
		b, _ := json.Marshal(pair[1])
		if !bytes.Equal(a, b) {
			return ErrIntegrity
		}
	}
	return nil
}

// PublishGovernanceTrust upgrades only public proof for an existing protected
// original anchor. It does not initialize a new policy, renew authority, change
// a checkpoint, or assert that the original admin still holds present control.
func (manager *Manager) PublishGovernanceTrust(ctx context.Context, expected int64, id string, now time.Time, dryRun bool) (GovernanceResult, error) {
	if !validTime(now) || !validDigest(id) {
		return GovernanceResult{}, ErrInvalid
	}
	var result GovernanceResult
	err := manager.locked(ctx, func() error {
		current, err := manager.loadLocked(!dryRun)
		if err != nil {
			return err
		}
		if err = checkRevision(current, expected); err != nil {
			return err
		}
		entry, found := current.Books[id]
		if !found {
			return ErrUnknownBook
		}
		state, err := restoreGovernance(entry)
		if err != nil {
			return err
		}
		result = GovernanceResult{Action: "governance-trust-publish", BookID: id, RevisionScope: RevisionScope, BeforeRevision: current.Revision, AfterRevision: current.Revision, DryRun: dryRun, StateRevision: state.Revision()}
		if len(entry.Governance.TrustBinding) != 0 {
			return nil
		}
		if state.HasQuarantine() {
			return ErrIntegrity
		}
		if err = attachGovernanceTrust(manager, &entry, now); err != nil {
			return err
		}
		result.Changed = true
		result.AfterRevision++
		next := advancedInventory(current)
		next.Books[id] = entry
		if err = manager.validateInventory(next); err != nil {
			return err
		}
		if dryRun {
			return nil
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		return manager.commitLocked(current, next)
	})
	if err != nil {
		return GovernanceResult{}, err
	}
	return result, nil
}
