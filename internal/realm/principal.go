package realm

import "errors"

// ErrInvalidPrincipal reports a principal that breaks the invariants listed
// on Principal.Validate.
var ErrInvalidPrincipal = errors.New("realm: invalid principal")

// PrincipalClass is the kind of account an inbound connection authenticated
// with (12 §9.3). It, not the source node, decides what the connection may do.
type PrincipalClass string

const (
	// ClassRealm is the realm account: members of the realm and of every
	// ancestor that recognises it (full_control).
	ClassRealm PrincipalClass = "realm"
	// ClassGrant is a forward-grant account of one recognised descendant
	// realm (direct_forward).
	ClassGrant PrincipalClass = "grant"
	// ClassStale is a realm or grant account of a previous epoch kept for the
	// catch-up window; it may only call catchup (11 §10.6).
	ClassStale PrincipalClass = "stale"
	// ClassUser is a managed user account (configstore.User).
	ClassUser PrincipalClass = "user"
)

// Principal is what an authenticated inbound account resolves to: which tree
// and realm the account belongs to, the grantee for grant accounts, the
// epochs it was derived at and the tier it carries. Compiled.NodePrincipals
// maps account keys to it; the data plane authorises by it alone, and checks
// Class rather than Tier when deciding which service a request may reach.
type Principal struct {
	Class PrincipalClass `json:"class"`
	// Tree is the tree the account was compiled for, keyed as the node that
	// owns the account keys it: TreeOf(Realm). Empty for ClassUser.
	Tree TreeID `json:"tree,omitempty"`
	// Realm is the realm owning the account: the serving node's realm in Tree.
	Realm RealmID `json:"realm,omitempty"`
	// Grantee is the descendant realm of a grant account, and of a stale
	// account that was a grant; empty otherwise.
	Grantee RealmID `json:"grantee,omitempty"`
	// Epoch is Realm's epoch the account was derived at.
	Epoch Epoch `json:"epoch,omitempty"`
	// GranteeEpoch is Grantee's epoch the grant was derived at.
	GranteeEpoch Epoch `json:"grantee_epoch,omitempty"`
	// Tier is full_control for ClassRealm, direct_forward for ClassGrant and
	// empty for ClassStale and ClassUser.
	Tier Tier `json:"tier,omitempty"`
}

// Validate checks the invariants every compiled principal holds. The compiler
// refuses to emit, and the data plane refuses to act on, a principal that
// fails it; the zero Principal fails. Errors wrap ErrInvalidPrincipal.
//
//   - realm: canonical Realm, Tree == TreeOf(Realm), Epoch >= FirstEpoch,
//     Tier full_control, no Grantee or GranteeEpoch.
//   - grant: as realm, plus canonical Grantee != Realm, GranteeEpoch >=
//     FirstEpoch, and Tier direct_forward.
//   - stale: as realm or grant (Grantee and GranteeEpoch both set, or both
//     empty), with no Tier.
//   - user: Class only; every realm field empty.
func (p Principal) Validate() error { return errors.ErrUnsupported }

// CatchupScope returns what this principal may fetch through the catchup
// call (11 §10.6, 12 §10.2): the realm whose rotation chain is served and
// the epoch the chain starts from. realm accounts and former realm accounts
// get Realm from Epoch; grant accounts and former grant accounts get Grantee
// from GranteeEpoch (plus the current grant record from Realm to Grantee),
// never Realm's chain, so a node kicked out of the grantee learns nothing
// about the granting realm's roster. ok is false for ClassUser and for any
// principal that fails Validate.
func (p Principal) CatchupScope() (chain RealmID, from Epoch, ok bool) {
	return "", 0, false
}

// Handle returns the irreversible, fixed-format account handle placed in the
// Xray email field (12 §9.3):
//
//	realm account  r:<rid>:m:<epoch>
//	grant account  r:<rid>:f:<epoch>:<zid>:<zepoch>
//
// rid and zid are the full 26-character base32 bodies of Realm and Grantee
// (the RealmID without its "realm-" prefix); epochs are decimal. It carries
// no secret and no NodeID. A stale account keeps the handle it had while
// current, so a handle never says whether the account is still current:
// authorisation must look the handle up in the current NodePrincipals table
// and must never parse a handle back into a Principal. User principals have
// no handle here; they keep the existing user handle form.
func (p Principal) Handle() (string, error) { return "", errors.ErrUnsupported }
