package realm

import "errors"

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
// maps account keys to it; the data plane authorises by it alone.
type Principal struct {
	Class PrincipalClass `json:"class"`
	// Tree is the tree the account was compiled for; empty for ClassUser.
	Tree TreeID `json:"tree,omitempty"`
	// Realm is the realm owning the account: this node's realm in Tree.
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

// Handle returns the irreversible, fixed-format account handle placed in the
// Xray email field: "r:<rid>:m:<epoch>" for realm accounts and
// "r:<rid>:f:<epoch>:<zid>:<zepoch>" for grant accounts (12 §9.3). It carries
// no secret and no NodeID; a stale account keeps its original handle.
func (p Principal) Handle() (string, error) { return "", errors.ErrUnsupported }
