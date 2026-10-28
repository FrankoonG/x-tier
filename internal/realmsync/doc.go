// Package realmsync is the realm channel (14 WP2.6): members of a realm keep
// their directories in step, deliver rotations, tell kicked nodes they were
// kicked and let offline members catch up, all over ordinary Xray
// connections made with credentials derived from the realm key.
//
// There is no listener of its own. A peer dials a member's node inbound with
// a derived account and names the reserved target sync.xtier.invalid:1; the
// data plane authenticates the account, resolves it to a realm.Principal and
// hands the stream to Engine.ServeConn. The stream carries HTTP/1.1 with JSON
// bodies (12 §5.1), many requests per connection, and the principal is read
// again for every request (12 §10.3): a node kicked while its connection is
// open learns nothing more on it.
//
// Calls (12 §5.2, §10.2):
//
//	summary  realm, grant   heads of the served view
//	fetch    realm, grant   records of the requested streams
//	push     realm, grant   records (and, for realm, rotation records) to apply
//	leave    realm          a member's signed leave request to execute
//	catchup  realm, grant,  the rotation chain CatchupScope allows, nothing
//	         stale          else
//
// The client side is the Service: it pulls from one member every minute,
// pushes local changes to up to three members after a short debounce, pushes
// a new rotation at once to every reachable key holder with the credential
// the holder still accepts, and catches up through stale accounts when this
// node is behind (11 §10.6): those its realm's members keep and, when they
// are all as far behind, the grant its parent issued. Directory changes
// never trigger an inbound recompile; only a change of the keyring does
// (12 §6.1, §12.2), reported through Config.OnKeysChanged.
//
// Nothing secret leaves this package except through the reviewed exits of
// realmstate (token) and the derived account inside the Xray outbound the
// dialer builds in memory. Errors and logs carry realm IDs, epochs, NodeIDs
// and fixed codes only.
package realmsync
