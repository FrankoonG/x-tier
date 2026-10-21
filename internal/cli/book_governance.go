package cli

import (
	"encoding/base64"
	"errors"
	"flag"
	"io"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/bookstore"
	"github.com/FrankoonG/x-tier/internal/configstore"
	"github.com/FrankoonG/x-tier/internal/membership"
)

func localBookGovernance(g globals, manager *bookstore.Manager, args []string, now time.Time, out io.Writer) error {
	invalid := func() error {
		return commandError{"book.governance_arguments", errors.New("use local book governance <show|init|publish|checkpoint|apply|evaluate|export|trust-publish|verify-trust|proof-export|proof-check> <book-id> with the required options")}
	}
	if len(args) < 2 {
		return invalid()
	}
	action, id := args[0], args[1]
	if action == "proof-export" {
		if len(args) != 2 {
			return invalid()
		}
		proof, err := manager.ExportInitialCheckpointProof(g.ctx, id, now)
		if err != nil {
			return governanceCommandError(err)
		}
		wire, err := proof.Bytes()
		if err != nil {
			return governanceCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "scope": "first-contact-epoch1-checkpoint", "proof_wire_base64url": base64.RawURLEncoding.EncodeToString(wire)})
	}
	if action == "show" || action == "export" {
		if len(args) != 2 {
			return invalid()
		}
		var value any
		var err error
		if action == "show" {
			value, err = manager.Governance(g.ctx, id)
		} else {
			value, err = manager.ExportGovernance(g.ctx, id)
		}
		if err != nil {
			return governanceCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "governance": value})
	}
	flags := flag.NewFlagSet("book governance "+action, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var file, kind, lifetime, genesisFile string
	switch action {
	case "init", "apply", "evaluate", "proof-check":
		flags.StringVar(&file, "file", "", "")
	case "publish":
		flags.StringVar(&file, "file", "", "")
		flags.StringVar(&kind, "kind", "", "")
		flags.StringVar(&lifetime, "lifetime", "", "")
	case "checkpoint":
		flags.StringVar(&lifetime, "lifetime", "", "")
	case "trust-publish":
	case "verify-trust":
		flags.StringVar(&file, "binding-file", "", "")
		flags.StringVar(&genesisFile, "genesis-file", "", "")
	default:
		return invalid()
	}
	if flags.Parse(args[2:]) != nil || flags.NArg() != 0 {
		return invalid()
	}
	if action != "checkpoint" && action != "trust-publish" && file == "" {
		return invalid()
	}
	if (action == "publish" || action == "checkpoint") && lifetime == "" {
		return invalid()
	}
	var raw []byte
	if file != "" {
		var err error
		limit := int64(128 << 10)
		if action == "proof-check" {
			limit = 2 << 20
		}
		raw, err = configstore.ReadProtectedFile(file, limit)
		if err != nil {
			return commandError{"book.governance_file", errors.New("cannot read the protected governance input file")}
		}
		defer clear(raw)
	}
	if action == "proof-check" {
		proof, err := bookstore.VerifyInitialCheckpointProof(g.ctx, id, raw, now)
		if err != nil {
			return governanceCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "scope": "first-contact-epoch1-checkpoint", "book_id": proof.BookID(), "checkpoint": proof.CheckpointHead(), "installs_membership": false})
	}
	if action == "verify-trust" {
		if genesisFile == "" {
			return invalid()
		}
		genesisRaw, err := configstore.ReadProtectedFile(genesisFile, 16<<10)
		if err != nil {
			return commandError{"book.governance_file", errors.New("cannot read the protected genesis input file")}
		}
		var genesis bookstore.SignedGenesis
		if bookstore.DecodeGovernanceJSON(genesisRaw, &genesis) != nil {
			return invalid()
		}
		verified, err := bookstore.VerifyGovernanceTrust(id, genesis, raw, now)
		if err != nil {
			return governanceCommandError(err)
		}
		anchor := verified.Anchor()
		return writeOutput(g, out, map[string]any{"ok": true, "trust": map[string]any{"scope": "original-governance-only", "book_id": anchor.BookID, "initial_admin": anchor.Admin.Identity.NodeID, "initial_policy_commitment": anchor.PolicyCommitment, "binding_digest": verified.BindingDigest(), "valid_until": verified.ValidUntil(), "membership_authorized": false}})
	}
	if action == "evaluate" {
		var request membership.Request
		if bookstore.DecodeGovernanceJSON(raw, &request) != nil {
			return invalid()
		}
		// This command diagnoses a request using local operator input. Its JSON
		// result is not an admission token and cannot be used by remote callers.
		decision, err := manager.EvaluateGovernance(g.ctx, id, request, now)
		if err != nil {
			return governanceCommandError(err)
		}
		return writeOutput(g, out, map[string]any{"ok": true, "decision": decision})
	}
	if g.revision < 0 {
		return commandError{"book.revision_required", errors.New("use --revision with the books revision reported by local book list")}
	}
	var result bookstore.GovernanceResult
	var err error
	switch action {
	case "trust-publish":
		result, err = manager.PublishGovernanceTrust(g.ctx, g.revision, id, now, g.dryRun)
	case "init":
		var options bookstore.GovernanceOptions
		if bookstore.DecodeGovernanceJSON(raw, &options) != nil {
			return invalid()
		}
		result, err = manager.InitGovernance(g.ctx, g.revision, id, options, now, g.dryRun)
	case "apply":
		result, err = manager.ApplyGovernance(g.ctx, g.revision, id, raw, now, g.dryRun)
	case "publish", "checkpoint":
		seconds, parseErr := bookDuration(lifetime)
		if parseErr != nil {
			return parseErr
		}
		var recordKind addressbook.Kind
		if action == "checkpoint" {
			recordKind = addressbook.BookCheckpoint
		} else {
			switch kind {
			case "policy":
				recordKind = addressbook.BookPolicy
			case "membership":
				recordKind = addressbook.MembershipGrant
			case "capability":
				recordKind = addressbook.CapabilityGrant
			case "revocation":
				recordKind = addressbook.Revocation
			default:
				return invalid()
			}
		}
		result, err = manager.PublishGovernance(g.ctx, g.revision, id, recordKind, raw, seconds, now, g.dryRun)
	}
	if err != nil {
		return governanceCommandError(err)
	}
	if err = writeOutput(g, out, map[string]any{"ok": true, "revision_scope": bookstore.RevisionScope, "result": result}); err != nil {
		if !g.dryRun {
			return appliedCommandError{err: err}
		}
		return err
	}
	return nil
}

func governanceCommandError(err error) error {
	if errors.Is(err, bookstore.ErrInitialCheckpointUnsupported) {
		return commandError{"book.proof_authority_unsupported", bookstore.ErrInitialCheckpointUnsupported}
	}
	if errors.Is(err, bookstore.ErrInitialCheckpointIncomplete) {
		return commandError{"book.proof_incomplete", bookstore.ErrInitialCheckpointIncomplete}
	}
	if errors.Is(err, bookstore.ErrGovernanceTrustExpired) {
		return commandError{"book.governance_trust_expired", err}
	}
	if errors.Is(err, bookstore.ErrGovernanceTrust) {
		return commandError{"book.governance_trust_invalid", err}
	}
	var rejected *membership.Error
	if errors.As(err, &rejected) {
		return commandError{"book.governance_" + string(rejected.Reason), rejected}
	}
	if errors.Is(err, bookstore.ErrInitialCheckpointProof) {
		return commandError{"book.proof_invalid", bookstore.ErrInitialCheckpointProof}
	}
	if errors.Is(err, bookstore.ErrGovernanceMissing) {
		return commandError{"book.governance_missing", err}
	}
	if errors.Is(err, bookstore.ErrGovernanceExists) {
		return commandError{"book.governance_exists", err}
	}
	return bookCommandError(err)
}
