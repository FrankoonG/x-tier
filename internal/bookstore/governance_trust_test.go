package bookstore

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

type governanceTrustFixture struct {
	root          *identity.Identity
	genesis       SignedGenesis
	policy        membership.Policy
	parameters    membership.Parameters
	options       GovernanceOptions
	issued, until time.Time
	binding       GovernanceGenesisBinding
}

func newGovernanceTrustFixture(t *testing.T) governanceTrustFixture {
	t.Helper()
	root := bookTestRoot(t)
	m := &Manager{root: root}
	genesis, err := m.createGenesis(bookTestOptions(), bookTestNow)
	if err != nil {
		t.Fatal(err)
	}
	options := governanceTestOptions()
	parameters, err := governanceParameters(genesis.Genesis.Policy, options)
	if err != nil {
		t.Fatal(err)
	}
	issued := bookTestNow.Add(5 * time.Minute)
	admin := membership.Authority{Identity: root.Public(), KeyID: "governance-root", Generation: 1, NotBefore: genesis.Genesis.CreatedAt, ExpiresAt: uint64(issued.Add(time.Hour).Unix())}
	policy := membership.Policy{Version: membership.Version, BookID: addressbook.BookID(genesis.Genesis.BookID), Epoch: 1, Admin: admin, Rules: options.Rules}
	until := issued.Add(30 * time.Minute)
	binding, err := NewGovernanceTrust(root, genesis, policy, parameters, options, issued, until)
	if err != nil {
		t.Fatal(err)
	}
	return governanceTrustFixture{root, genesis, policy, parameters, options, issued, until, binding}
}
func resignTrust(t *testing.T, f governanceTrustFixture, body GovernanceTrustStatement) []byte {
	t.Helper()
	raw, err := canonicalPublic(body)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := f.root.Sign(governanceTrustPurpose, raw)
	if err != nil {
		t.Fatal(err)
	}
	wire, err := canonicalPublic(governanceTrustWire{Binding: body, Signature: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestGovernanceTrustUsesKnownBookIDWithoutSharingLocalIdentity(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{73}, 32))
	joiningNode, _ := identity.FromSeed(seed)
	if joiningNode.NodeID() == f.root.NodeID() {
		t.Fatal("fixture identities are not independent")
	}
	view, err := VerifyGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, f.binding.Bytes(), f.issued)
	if err != nil {
		t.Fatal(err)
	}
	commit, _ := membership.PolicyCommitment(f.policy)
	if view.Anchor().Admin.Identity != f.root.Public() || view.Anchor().PolicyCommitment != commit || view.Anchor().BookID != addressbook.BookID(f.genesis.Genesis.BookID) || view.BindingDigest() == "" || !view.ValidUntil().Equal(f.until) {
		t.Fatal("verified anchor mismatch")
	}
	if _, err := membership.New(view.Anchor(), view.Parameters()); err != nil {
		t.Fatal("verified original anchor rejected", err)
	}
	if _, err := VerifyGovernanceTrust(strings.Repeat("a", 64), f.genesis, f.binding.Bytes(), f.issued); !errors.Is(err, ErrGovernanceTrust) {
		t.Fatal("bundle self-selected expected BookID", err)
	}
	before := f.genesis.Genesis.BookID
	after, err := genesisID(f.genesis.Genesis)
	if err != nil || before != after {
		t.Fatal("binding changed the established BookID algorithm")
	}
	if _, err := NewGovernanceTrust(joiningNode, f.genesis, f.policy, f.parameters, f.options, f.issued, f.until); !errors.Is(err, ErrGovernanceTrust) {
		t.Fatal("joining root signed genesis-admin assertion", err)
	}
}

func TestGovernanceTrustRejectsTamperedSignedFields(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	for _, field := range []string{"purpose", "version", "book", "genesis", "policy", "params", "options", "issued", "until", "signature"} {
		t.Run(field, func(t *testing.T) {
			var wire governanceTrustWire
			if json.Unmarshal(f.binding.Bytes(), &wire) != nil {
				t.Fatal("fixture")
			}
			switch field {
			case "purpose":
				wire.Binding.Purpose = "identity-proof"
			case "version":
				wire.Binding.Version++
			case "book":
				wire.Binding.BookID = addressbook.BookID(strings.Repeat("b", 64))
			case "genesis":
				wire.Binding.GenesisCommitment = addressbook.Digest(strings.Repeat("c", 64))
			case "policy":
				wire.Binding.InitialPolicy.Rules.CommonSettings = []string{"log_level"}
			case "params":
				wire.Binding.Parameters.MaxSessionLifetime += time.Second
			case "options":
				wire.Binding.Options.SessionLifetimeSeconds++
			case "issued":
				wire.Binding.IssuedAt--
			case "until":
				wire.Binding.ValidUntil++
			case "signature":
				sig, _ := base64.RawURLEncoding.DecodeString(wire.Signature)
				sig[0] ^= 1
				wire.Signature = base64.RawURLEncoding.EncodeToString(sig)
			}
			raw, _ := canonicalPublic(wire)
			if _, err := VerifyGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, raw, f.issued); !errors.Is(err, ErrGovernanceTrust) {
				t.Fatal("signed-field tampering accepted", err)
			}
		})
	}
}

func TestGovernanceTrustAuthenticRootCannotBypassBindingSchema(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	for _, variant := range []string{"derived-params", "rules", "policy-epoch", "policy-predecessor", "authority-generation", "authority-root", "authority-key", "authority-start", "authority-lease", "window", "empty-sla", "future-genesis", "wrong-commit"} {
		t.Run(variant, func(t *testing.T) {
			body := f.binding.Statement()
			switch variant {
			case "derived-params":
				body.Parameters.MaxControlHeads++
			case "rules":
				body.InitialPolicy.Rules.CommonSettings = []string{"data_dir"}
				body.Options.Rules = body.InitialPolicy.Rules
			case "policy-epoch":
				body.InitialPolicy.Epoch = 2
			case "policy-predecessor":
				body.InitialPolicy.Previous = addressbook.Digest(strings.Repeat("a", 64))
			case "authority-generation":
				body.InitialPolicy.Admin.Generation = 2
			case "authority-root":
				seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{9}, 32))
				root, _ := identity.FromSeed(seed)
				body.InitialPolicy.Admin.Identity = root.Public()
			case "authority-key":
				body.InitialPolicy.Admin.KeyID = "record-signing"
			case "authority-start":
				body.InitialPolicy.Admin.NotBefore++
			case "authority-lease":
				body.InitialPolicy.Admin.ExpiresAt = body.IssuedAt + uint64(f.options.AuthorityLifetimeSeconds) + 1
			case "window":
				body.ValidUntil = body.InitialPolicy.Admin.ExpiresAt + 1
			case "empty-sla":
				body.Options.RevocationSLA = nil
				body.Parameters.RevocationSLA = nil
			case "future-genesis":
				body.IssuedAt = f.genesis.Genesis.CreatedAt - 1
			case "wrong-commit":
				body.PolicyCommitment = addressbook.Digest(strings.Repeat("d", 64))
			}
			if variant != "wrong-commit" {
				body.PolicyCommitment, _ = membership.PolicyCommitment(body.InitialPolicy)
			}
			body.ParametersCommitment, _ = governanceTrustCommitment("xtier/governance/parameters/v1", body.Parameters)
			body.OptionsCommitment, _ = governanceTrustCommitment("xtier/governance/options/v1", body.Options)
			raw := resignTrust(t, f, body)
			if _, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, raw); !errors.Is(err, ErrGovernanceTrust) {
				t.Fatal("root signature bypassed static schema/derivation", err)
			}
		})
	}
}

func TestGovernanceTrustGenesisRequiresExpectedCommitmentAndSignature(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	for _, variant := range []string{"signature", "nonce", "root", "base-policy", "suite", "empty-book"} {
		t.Run(variant, func(t *testing.T) {
			g := f.genesis
			switch variant {
			case "signature":
				g.RootSignature = strings.Repeat("A", 86)
			case "nonce":
				g.Genesis.Nonce = strings.Repeat("a", 32)
			case "root":
				seed, _ := identity.NewNodeSeed(bytes.Repeat([]byte{90}, 32))
				other, _ := identity.FromSeed(seed)
				g.Genesis.AdminRoot = other.Public()
				raw, _ := canonicalPublic(g.Genesis)
				sig, _ := other.Sign(genesisPurpose, raw)
				g.RootSignature = base64.RawURLEncoding.EncodeToString(sig)
			case "base-policy":
				g.Genesis.Policy.CheckpointMaxAgeSeconds++
			case "suite":
				g.Genesis.Suite = "other-suite"
			case "empty-book":
				g.Genesis.BookID = ""
			}
			if _, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, g, f.binding.Bytes()); !errors.Is(err, ErrGovernanceTrust) {
				t.Fatal("different genesis accepted under pinned BookID", err)
			}
		})
	}
}

func TestGovernanceTrustHistoricalDecodeNeverRenewsFreshness(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	for _, now := range []time.Time{f.issued.Add(-time.Nanosecond), f.until, f.until.Add(365 * 24 * time.Hour)} {
		if _, err := VerifyGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, f.binding.Bytes(), now); !errors.Is(err, ErrGovernanceTrustExpired) {
			t.Fatalf("out-of-window verification accepted at %s: %v", now, err)
		}
	}
	archived, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, f.binding.Bytes())
	if err != nil || !bytes.Equal(archived.Bytes(), f.binding.Bytes()) {
		t.Fatal("historical integrity restore changed original signed bytes", err)
	}
	if archived.Statement().IssuedAt != uint64(f.issued.Unix()) || archived.Statement().ValidUntil != uint64(f.until.Unix()) {
		t.Fatal("historical decode refreshed lifetime")
	}
	late := time.Unix(int64(f.policy.Admin.ExpiresAt)+1, 0)
	if _, err := NewGovernanceTrust(f.root, f.genesis, f.policy, f.parameters, f.options, late, late.Add(time.Minute)); err == nil {
		t.Fatal("expired initial authority extended through republication")
	}
	var forged VerifiedGovernanceTrust
	if err := json.Unmarshal(f.binding.Bytes(), &forged); err == nil {
		t.Fatal("wire JSON created verified trust")
	}
	if forged.Anchor() != (membership.GenesisAnchor{}) || !forged.ValidUntil().IsZero() || forged.BindingDigest() != "" {
		t.Fatal("zero handle provided authority")
	}
}

func TestGovernanceTrustViewsAreDetachedAndStrictlyBounded(t *testing.T) {
	f := newGovernanceTrustFixture(t)
	view, err := VerifyGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, f.binding.Bytes(), f.issued)
	if err != nil {
		t.Fatal(err)
	}
	statement := f.binding.Statement()
	statement.Options.RevocationSLA[membership.Admin] = GovernanceSLA{DrainSeconds: 99}
	statement.Parameters.ExpirySLA[membership.Admin] = membership.SLA{Drain: time.Hour}
	statement.InitialPolicy.Rules.CommonSettings = append(statement.InitialPolicy.Rules.CommonSettings, "data_dir")
	p := view.Parameters()
	p.RevocationSLA[membership.Admin] = membership.SLA{Drain: time.Hour}
	o := view.Options()
	o.ExpirySLA[membership.Admin] = GovernanceSLA{DrainSeconds: 99}
	policy := view.InitialPolicy()
	policy.Rules.CommonSettings = append(policy.Rules.CommonSettings, "data_dir")
	raw := f.binding.Bytes()
	clear(raw)
	if !view.Parameters().RevocationSLA[membership.Admin].Immediate || !view.Options().ExpirySLA[membership.Admin].Immediate || !f.binding.Statement().Options.RevocationSLA[membership.Admin].Immediate || len(f.binding.Statement().InitialPolicy.Rules.CommonSettings) != 0 {
		t.Fatal("caller mutated captured trust")
	}
	if _, err := VerifyGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, f.binding.Bytes(), f.issued); err != nil {
		t.Fatal("caller corrupted signed artifact", err)
	}
	for _, bad := range [][]byte{nil, bytes.Repeat([]byte("x"), MaxGovernanceTrustBytes+1), append(f.binding.Bytes(), '\n'), append([]byte(`{"binding":null,"root_signature":""}`), []byte{}...)} {
		if _, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, bad); err == nil {
			t.Fatal("invalid/big/noncanonical artifact accepted")
		}
	}
	var fields map[string]any
	_ = json.Unmarshal(f.binding.Bytes(), &fields)
	fields["unknown"] = true
	unknown, _ := canonicalPublic(fields)
	if _, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, unknown); err == nil {
		t.Fatal("unknown schema field accepted")
	}
	duplicate := append([]byte(`{"binding":null,`), f.binding.Bytes()[1:]...)
	if _, err := DecodeGovernanceTrust(f.genesis.Genesis.BookID, f.genesis, duplicate); err == nil {
		t.Fatal("duplicate field accepted")
	}
}
