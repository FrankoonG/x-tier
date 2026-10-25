/* Which words a realm change's effect codes stand for (configops
 * RealmChange). Pure, so the choice is unit-tested; RealmChangeSummary puts
 * the words on. */
import type { RealmChange } from '../../api/realms.ts';
import type { MessageKey } from '../../i18n/en.ts';

const EFFECTS: Record<string, MessageKey> = {
  rotation: 'realm.effect.rotation',
  removed_connections_close: 'realm.effect.removedConnectionsClose',
  members_reconnect: 'realm.effect.membersReconnect',
  removed_keep_old_view: 'realm.effect.removedKeepOldView',
  token_grants_membership: 'realm.effect.tokenGrantsMembership',
  trust_every_member: 'realm.effect.trustEveryMember',
  keys_deleted: 'realm.effect.keysDeleted',
  others_must_kick: 'realm.effect.othersMustKick',
  parent_controls_child: 'realm.effect.parentControlsChild',
  child_forwards_up: 'realm.effect.childForwardsUp',
  child_rotates: 'realm.effect.childRotates',
  ancestors_cut: 'realm.effect.ancestorsCut',
  forward_grants_end: 'realm.effect.forwardGrantsEnd',
  descendants_unrecognised: 'realm.effect.descendantsUnrecognised',
  descendants_rotate: 'realm.effect.descendantsRotate',
  descendants_via_forward: 'realm.effect.descendantsViaForward',
  policy_line_only: 'realm.effect.policyLineOnly',
  descendants_recognised: 'realm.effect.descendantsRecognised',
};

/** Tree operations: `realm_id` names the parent, and their facts are the realms they touch. */
export const TREE_ACTIONS: ReadonlySet<string> = new Set(['realm-adopt', 'realm-release', 'realm-detach', 'realm-mark-last-layer', 'realm-unmark-last-layer']);

/**
 * The effect a code stands for in this change. A mark with nothing below the
 * child yet speaks of realms the child adopts later; a release names the
 * realms whose keys this node deletes rather than "the realm". A rotation
 * names the epoch step only when the daemon gives both ends: a leave is
 * rotated by another member, so its target epoch is not known before apply
 * and the sentence names only the key being replaced.
 */
export function effectKey(change: RealmChange, code: string): MessageKey | undefined {
  if (code === 'descendants_via_forward' && !(change.deletes?.length)) return 'realm.effect.descendantsViaForwardLater';
  if (code === 'keys_deleted' && TREE_ACTIONS.has(change.action) && change.deletes?.length) return 'realm.effect.keysDeletedOf';
  if (code === 'rotation' && change.to_epoch == null) {
    return change.from_epoch == null ? 'realm.effect.rotationUnstepped' : 'realm.effect.rotationReplaces';
  }
  return EFFECTS[code];
}
