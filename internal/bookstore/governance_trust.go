package bookstore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/FrankoonG/x-tier/internal/addressbook"
	"github.com/FrankoonG/x-tier/internal/identity"
	"github.com/FrankoonG/x-tier/internal/membership"
)

const GovernanceTrustVersion = 1
const MaxGovernanceTrustBytes = 32 << 10
const governanceTrustPurpose identity.SignaturePurpose = "governance-genesis-binding/v1"

var (
	ErrGovernanceTrust        = errors.New("bookstore: governance genesis binding was not verified")
	ErrGovernanceTrustExpired = errors.New("bookstore: governance genesis binding is outside its validity window")
)

// GovernanceTrustStatement binds an original governance policy to an independently
// known BookID. It is not a checkpoint or an assertion of the current admin.
// In particular, the original root cannot use this artifact to override a
// later accepted policy/authority transition or a locally known revocation.
type GovernanceTrustStatement struct {
	Version              uint32                    `json:"version"`
	Purpose              identity.SignaturePurpose `json:"purpose"`
	BookID               addressbook.BookID        `json:"book_id"`
	GenesisCommitment    addressbook.Digest        `json:"signed_genesis_commitment"`
	InitialPolicy        membership.Policy         `json:"initial_policy"`
	PolicyCommitment     addressbook.Digest        `json:"initial_policy_commitment"`
	Parameters           membership.Parameters     `json:"parameters"`
	ParametersCommitment addressbook.Digest        `json:"parameters_commitment"`
	Options              GovernanceOptions         `json:"governance_policy"`
	OptionsCommitment    addressbook.Digest        `json:"options_commitment"`
	IssuedAt             uint64                    `json:"issued_at"`
	ValidUntil           uint64                    `json:"valid_until"`
}
type governanceTrustWire struct {
	Binding   GovernanceTrustStatement `json:"binding"`
	Signature string                   `json:"root_signature"`
}

// GovernanceGenesisBinding is a signed public artifact. Its ordinary decoder
// is intentionally unavailable: use DecodeGovernanceTrust for historical
// integrity or VerifyGovernanceTrust for a currently valid initial trust view.
type GovernanceGenesisBinding struct {
	wire      []byte
	statement GovernanceTrustStatement
}

func (b GovernanceGenesisBinding) Statement() GovernanceTrustStatement {
	return cloneGovernanceTrustValue(b.statement)
}
func (b GovernanceGenesisBinding) Bytes() []byte { return append([]byte(nil), b.wire...) }
func (b GovernanceGenesisBinding) MarshalJSON() ([]byte, error) {
	if len(b.wire) == 0 {
		return nil, ErrGovernanceTrust
	}
	return b.Bytes(), nil
}
func (*GovernanceGenesisBinding) UnmarshalJSON([]byte) error { return ErrGovernanceTrust }

// VerifiedGovernanceTrust is a detached initial-authority view verified from
// the caller's known BookID. It grants no membership, capability, freshness of
// a checkpoint, or "current admin" status. Before network use, verify a fresh
// checkpoint/closure and all accepted transitions against current local state.
// No method can deserialize this type directly from a peer-supplied object.
type VerifiedGovernanceTrust struct {
	anchor      membership.GenesisAnchor
	parameters  membership.Parameters
	policy      membership.Policy
	options     GovernanceOptions
	validUntil  time.Time
	digest      addressbook.Digest
	initialized bool
}

func (v VerifiedGovernanceTrust) Anchor() membership.GenesisAnchor {
	if !v.initialized {
		return membership.GenesisAnchor{}
	}
	return v.anchor
}
func (v VerifiedGovernanceTrust) Parameters() membership.Parameters {
	if !v.initialized {
		return membership.Parameters{}
	}
	return cloneGovernanceTrustValue(v.parameters)
}
func (v VerifiedGovernanceTrust) InitialPolicy() membership.Policy {
	if !v.initialized {
		return membership.Policy{}
	}
	return cloneGovernanceTrustValue(v.policy)
}
func (v VerifiedGovernanceTrust) Options() GovernanceOptions {
	if !v.initialized {
		return GovernanceOptions{}
	}
	return cloneGovernanceTrustValue(v.options)
}
func (v VerifiedGovernanceTrust) ValidUntil() time.Time             { return v.validUntil }
func (v VerifiedGovernanceTrust) BindingDigest() addressbook.Digest { return v.digest }
func (VerifiedGovernanceTrust) MarshalJSON() ([]byte, error)        { return nil, ErrGovernanceTrust }
func (*VerifiedGovernanceTrust) UnmarshalJSON([]byte) error         { return ErrGovernanceTrust }

func cloneGovernanceTrustValue[T any](value T) T {
	raw, _ := json.Marshal(value)
	var copy T
	_ = json.Unmarshal(raw, &copy)
	return copy
}
func governanceTrustCommitment(domain string, value any) (addressbook.Digest, error) {
	raw, err := canonicalPublic(value)
	if err != nil {
		return "", ErrGovernanceTrust
	}
	sum := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
	return addressbook.Digest(hex.EncodeToString(sum[:])), nil
}
func governanceTrustSignature(raw string) ([]byte, error) {
	if len(raw) != base64.RawURLEncoding.EncodedLen(ed25519.SignatureSize) {
		return nil, ErrGovernanceTrust
	}
	sig, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != raw {
		return nil, ErrGovernanceTrust
	}
	return sig, nil
}

// verifyPublicGenesis uses the existing BookID algorithm and signature purpose.
// It deliberately has no Manager/local-root equality check: the joining node
// retains its own identity, independently of the book's genesis administrator.
func verifyPublicGenesis(expectedBookID string, signed SignedGenesis) error {
	g := signed.Genesis
	if !validDigest(expectedBookID) || g.BookID != expectedBookID || g.Version != GenesisVersion || g.Suite != GenesisSuite || !validName(g.Name) || g.CreatedAt == 0 || g.CreatedAt >= 253402300799 || g.AdminRoot.Validate() != nil || !validPolicy(g.Policy) || len(g.Nonce) != 32 || strings.ToLower(g.Nonce) != g.Nonce {
		return ErrGovernanceTrust
	}
	if _, err := hex.DecodeString(g.Nonce); err != nil {
		return ErrGovernanceTrust
	}
	book, err := genesisID(g)
	if err != nil || book != expectedBookID {
		return ErrGovernanceTrust
	}
	// The root carried in Genesis is usable only after the caller's BookID
	// commitment matched. A self-signature alone does not establish trust.
	body, err := canonicalPublic(g)
	if err != nil {
		return ErrGovernanceTrust
	}
	sig, err := governanceTrustSignature(signed.RootSignature)
	if err != nil || !g.AdminRoot.Verify(genesisPurpose, body, sig) {
		return ErrGovernanceTrust
	}
	return nil
}

func validateGovernanceTrustStatement(body GovernanceTrustStatement, genesis SignedGenesis) error {
	g := genesis.Genesis
	p := body.InitialPolicy
	admin := p.Admin
	if body.Version != GovernanceTrustVersion || body.Purpose != governanceTrustPurpose || body.BookID != addressbook.BookID(g.BookID) || p.Version != membership.Version || p.BookID != body.BookID || p.Epoch != 1 || p.Previous != "" || admin.Identity != g.AdminRoot || admin.Generation != 1 || admin.KeyID != "governance-root" || admin.NotBefore != g.CreatedAt {
		return ErrGovernanceTrust
	}
	if body.IssuedAt < g.CreatedAt || body.IssuedAt >= 253402300799 || body.ValidUntil <= body.IssuedAt || body.ValidUntil > admin.ExpiresAt || admin.ExpiresAt >= 253402300799 {
		return ErrGovernanceTrust
	}
	derived, err := governanceParameters(g.Policy, body.Options)
	if err != nil {
		return ErrGovernanceTrust
	}
	actual, err := canonicalPublic(body.Parameters)
	if err != nil {
		return ErrGovernanceTrust
	}
	expected, err := canonicalPublic(derived)
	if err != nil || !bytes.Equal(actual, expected) {
		return ErrGovernanceTrust
	}
	rules, err := canonicalPublic(p.Rules)
	if err != nil {
		return ErrGovernanceTrust
	}
	optionRules, err := canonicalPublic(body.Options.Rules)
	if err != nil || !bytes.Equal(rules, optionRules) {
		return ErrGovernanceTrust
	}
	if p.Rules.Governance != membership.Governance || p.Rules.GrantCompatibility != membership.InvalidatePrevious || p.Rules.ControlVisibility != membership.FullBook || p.Rules.CommonSettings == nil {
		return ErrGovernanceTrust
	}
	allowed := []string{"log_level", "max_cache_entries", "max_fetch_fan_out", "max_nested_depth", "max_response_bytes", "max_response_nodes"}
	for i, key := range p.Rules.CommonSettings {
		if !slices.Contains(allowed, key) || i > 0 && p.Rules.CommonSettings[i-1] >= key {
			return ErrGovernanceTrust
		}
	}
	// Reissuing a binding does not create or extend a governance authority.
	// Delayed initialization may have NotBefore at Genesis.CreatedAt, so the
	// expiry is bounded relative to signed issuance rather than that old date.
	if body.ValidUntil-body.IssuedAt > uint64(body.Options.AuthorityLifetimeSeconds) || admin.ExpiresAt-body.IssuedAt > uint64(body.Options.AuthorityLifetimeSeconds) {
		return ErrGovernanceTrust
	}
	genesisCommitment, err := governanceTrustCommitment("xtier/governance/signed-genesis/v1", genesis)
	if err != nil || genesisCommitment != body.GenesisCommitment {
		return ErrGovernanceTrust
	}
	policyCommitment, err := membership.PolicyCommitment(p)
	if err != nil || policyCommitment != body.PolicyCommitment {
		return ErrGovernanceTrust
	}
	paramsCommitment, err := governanceTrustCommitment("xtier/governance/parameters/v1", body.Parameters)
	if err != nil || paramsCommitment != body.ParametersCommitment {
		return ErrGovernanceTrust
	}
	optionsCommitment, err := governanceTrustCommitment("xtier/governance/options/v1", body.Options)
	if err != nil || optionsCommitment != body.OptionsCommitment {
		return ErrGovernanceTrust
	}
	anchor := membership.GenesisAnchor{BookID: body.BookID, Admin: admin, PolicyCommitment: body.PolicyCommitment}
	if _, err := membership.New(anchor, body.Parameters); err != nil {
		return ErrGovernanceTrust
	}
	return nil
}

// NewGovernanceTrust signs only the supplied original policy and operator
// choices. The caller must obtain these from its protected original governance
// entry; passing a later policy to this constructor is rejected. It does not
// update any local book or make this root the current administrator.
func NewGovernanceTrust(root *identity.Identity, genesis SignedGenesis, initial membership.Policy, parameters membership.Parameters, options GovernanceOptions, issuedAt, validUntil time.Time) (GovernanceGenesisBinding, error) {
	if root == nil || root.Public() != genesis.Genesis.AdminRoot || !validTime(issuedAt) || !validTime(validUntil) || !validUntil.After(issuedAt) {
		return GovernanceGenesisBinding{}, ErrGovernanceTrust
	}
	if err := verifyPublicGenesis(genesis.Genesis.BookID, genesis); err != nil {
		return GovernanceGenesisBinding{}, err
	}
	body := GovernanceTrustStatement{Version: GovernanceTrustVersion, Purpose: governanceTrustPurpose, BookID: addressbook.BookID(genesis.Genesis.BookID), InitialPolicy: cloneGovernanceTrustValue(initial), Parameters: cloneGovernanceTrustValue(parameters), Options: cloneGovernanceTrustValue(options), IssuedAt: uint64(issuedAt.Unix()), ValidUntil: uint64(validUntil.Unix())}
	body.GenesisCommitment, _ = governanceTrustCommitment("xtier/governance/signed-genesis/v1", genesis)
	body.PolicyCommitment, _ = membership.PolicyCommitment(body.InitialPolicy)
	body.ParametersCommitment, _ = governanceTrustCommitment("xtier/governance/parameters/v1", body.Parameters)
	body.OptionsCommitment, _ = governanceTrustCommitment("xtier/governance/options/v1", body.Options)
	if err := validateGovernanceTrustStatement(body, genesis); err != nil {
		return GovernanceGenesisBinding{}, err
	}
	raw, err := canonicalPublic(body)
	if err != nil {
		return GovernanceGenesisBinding{}, ErrGovernanceTrust
	}
	signature, err := root.Sign(governanceTrustPurpose, raw)
	if err != nil {
		return GovernanceGenesisBinding{}, ErrGovernanceTrust
	}
	wire, err := canonicalPublic(governanceTrustWire{Binding: body, Signature: base64.RawURLEncoding.EncodeToString(signature)})
	if err != nil || len(wire) > MaxGovernanceTrustBytes {
		return GovernanceGenesisBinding{}, ErrGovernanceTrust
	}
	return GovernanceGenesisBinding{wire: wire, statement: cloneGovernanceTrustValue(body)}, nil
}

func decodeGovernanceTrust(expectedBookID string, genesis SignedGenesis, raw []byte) (governanceTrustWire, error) {
	var wire governanceTrustWire
	if len(raw) == 0 || len(raw) > MaxGovernanceTrustBytes {
		return wire, ErrGovernanceTrust
	}
	if err := verifyPublicGenesis(expectedBookID, genesis); err != nil {
		return wire, err
	}
	canon, err := addressbook.CanonicalPayload(raw)
	if err != nil || !bytes.Equal(canon, raw) {
		return wire, ErrGovernanceTrust
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&wire) != nil || d.Decode(new(any)) != io.EOF {
		return governanceTrustWire{}, ErrGovernanceTrust
	}
	round, err := canonicalPublic(wire)
	if err != nil || !bytes.Equal(round, raw) {
		return governanceTrustWire{}, ErrGovernanceTrust
	}
	if wire.Binding.BookID != addressbook.BookID(expectedBookID) || wire.Binding.Version != GovernanceTrustVersion || wire.Binding.Purpose != governanceTrustPurpose {
		return governanceTrustWire{}, ErrGovernanceTrust
	}
	// Verify the authoritative root signature before treating signed policy,
	// parameters, epoch or key identifiers as a basis for any trust decision.
	body, err := canonicalPublic(wire.Binding)
	if err != nil {
		return governanceTrustWire{}, ErrGovernanceTrust
	}
	sig, err := governanceTrustSignature(wire.Signature)
	if err != nil || !genesis.Genesis.AdminRoot.Verify(governanceTrustPurpose, body, sig) {
		return governanceTrustWire{}, ErrGovernanceTrust
	}
	if err := validateGovernanceTrustStatement(wire.Binding, genesis); err != nil {
		return governanceTrustWire{}, err
	}
	return wire, nil
}

// DecodeGovernanceTrust verifies a public artifact's signatures and static
// bindings for archival/restoration. It intentionally has no trusted-anchor
// accessor: an expired artifact cannot be upgraded to a live Verified view.
func DecodeGovernanceTrust(expectedBookID string, genesis SignedGenesis, raw []byte) (GovernanceGenesisBinding, error) {
	wire, err := decodeGovernanceTrust(expectedBookID, genesis, raw)
	if err != nil {
		return GovernanceGenesisBinding{}, err
	}
	return GovernanceGenesisBinding{wire: append([]byte(nil), raw...), statement: cloneGovernanceTrustValue(wire.Binding)}, nil
}

// VerifyGovernanceTrust starts only from the caller's known BookID. It does
// not use a bundle-supplied root, clock, expected ID or authority as an anchor.
// No clock-skew allowance makes a future-issued trust binding usable early.
func VerifyGovernanceTrust(expectedBookID string, genesis SignedGenesis, raw []byte, now time.Time) (VerifiedGovernanceTrust, error) {
	if !validTime(now) {
		return VerifiedGovernanceTrust{}, ErrGovernanceTrustExpired
	}
	wire, err := decodeGovernanceTrust(expectedBookID, genesis, raw)
	if err != nil {
		return VerifiedGovernanceTrust{}, err
	}
	body := wire.Binding
	if now.Unix() < int64(body.IssuedAt) || now.Unix() >= int64(body.ValidUntil) || now.Unix() < int64(body.InitialPolicy.Admin.NotBefore) || now.Unix() >= int64(body.InitialPolicy.Admin.ExpiresAt) {
		return VerifiedGovernanceTrust{}, ErrGovernanceTrustExpired
	}
	sum := sha256.Sum256(append([]byte("xtier/governance/genesis-binding-artifact/v1\x00"), raw...))
	return VerifiedGovernanceTrust{anchor: membership.GenesisAnchor{BookID: body.BookID, Admin: body.InitialPolicy.Admin, PolicyCommitment: body.PolicyCommitment}, parameters: cloneGovernanceTrustValue(body.Parameters), policy: cloneGovernanceTrustValue(body.InitialPolicy), options: cloneGovernanceTrustValue(body.Options), validUntil: time.Unix(int64(body.ValidUntil), 0).UTC(), digest: addressbook.Digest(hex.EncodeToString(sum[:])), initialized: true}, nil
}
