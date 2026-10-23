/* What a realm operation will do, from the daemon's dry run (configops
 * RealmChange). The facts come first (which realm, which nodes, the epoch
 * step, which realms a tree change touches), then every consequence the
 * daemon names as an effect code, in fixed words: the rotation, that removed
 * nodes are cut off at once, and the honest limits (what a removed node
 * already knows cannot be taken back, 10 §2.7; a last layer is a policy line,
 * not isolation, 10 §6). The words only fill in the names the daemon's change
 * carries; which realms are touched is the daemon's answer, never worked out
 * here. */
import { DescriptionList } from '@stratum/ui';
import type { DescriptionItem } from '@stratum/ui';
import type { RealmChange } from '../../api/realms';
import type { MessageKey } from '../../i18n';
import { useT } from '../../i18n';
import { shortNodeId, shortRealmId } from './realmView';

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

const LEAVE: Record<string, MessageKey> = {
  remove_local_record: 'realm.leave.removeRecord',
  dissolve: 'realm.leave.dissolve',
  local_only: 'realm.leave.localOnly',
  request_rotation: 'realm.leave.requestRotation',
};

/** Tree operations: `realm_id` names the parent, and their facts are the realms they touch. */
const TREE_ACTIONS: ReadonlySet<string> = new Set(['realm-adopt', 'realm-release', 'realm-detach', 'realm-mark-last-layer', 'realm-unmark-last-layer']);

/** The daemon's change, from a dry-run or applied response. */
export function realmChangeOf(payload: unknown): RealmChange | null {
  const result = (payload as { result?: unknown } | null)?.result;
  return result && typeof result === 'object' && !Array.isArray(result) ? result as RealmChange : null;
}

/**
 * The effect a code stands for in this change. A mark with nothing below the
 * child yet speaks of realms the child adopts later; a release names the
 * realms whose keys this node deletes rather than "the realm".
 */
export function effectKey(change: RealmChange, code: string): MessageKey | undefined {
  if (code === 'descendants_via_forward' && !(change.deletes?.length)) return 'realm.effect.descendantsViaForwardLater';
  if (code === 'keys_deleted' && TREE_ACTIONS.has(change.action) && change.deletes?.length) return 'realm.effect.keysDeletedOf';
  return EFFECTS[code];
}

interface Props {
  payload: unknown;
  nameOf?: (nodeId: string) => string | undefined;
  /** Names realms the change mentions; a short ID otherwise. */
  realmNameOf?: (realmId: string) => string | undefined;
}

export function RealmChangeSummary({ payload, nameOf, realmNameOf }: Props) {
  const { t } = useT();
  const change = realmChangeOf(payload);
  if (!change) return null;
  const node = (id: string) => nameOf?.(id) || shortNodeId(id);
  const realm = (id: string) => realmNameOf?.(id) || shortRealmId(id);
  const realms = (ids: readonly string[] | undefined) => (ids ?? []).map(realm).join(t('bulk.separator'));
  const tree = TREE_ACTIONS.has(change.action);
  const dimensions: DescriptionItem[] = [];
  const name = change.name || change.join?.name;
  if (name) dimensions.push({ key: 'name', label: t(tree && change.action !== 'realm-adopt' && change.action !== 'realm-detach' ? 'realm.field.parent' : 'realm.field.name'), value: name });
  const id = change.realm_id || change.join?.realm_id;
  if (id) dimensions.push({ key: 'id', label: t('realm.field.id'), value: shortRealmId(id) });
  if (change.join) {
    dimensions.push({ key: 'members', label: t('realm.col.members'), value: String(change.join.members) });
    dimensions.push({ key: 'top', label: t('realm.field.topLevel'), value: t(change.join.parent ? 'realm.no' : 'realm.yes') });
    if (change.join.rejoin) dimensions.push({ key: 'rejoin', label: t('realm.field.rejoin'), value: t('realm.yes') });
  }
  if (change.adopt) {
    dimensions.push({ key: 'members', label: t('realm.col.members'), value: String(change.adopt.members) });
    if (change.adopt.descendants > 0) dimensions.push({ key: 'below', label: t('realm.field.descendants'), value: String(change.adopt.descendants) });
  }
  if (change.parent && (change.action === 'realm-adopt' || change.action === 'realm-detach')) {
    dimensions.push({ key: 'parent', label: t('realm.field.parent'), value: realm(change.parent) });
  }
  if (change.children?.length) dimensions.push({ key: 'children', label: t('realm.field.children'), value: realms(change.children) });
  if (change.unchanged?.length) dimensions.push({ key: 'unchanged', label: t('realm.field.unchanged'), value: realms(change.unchanged) });
  if (change.cut?.length) dimensions.push({ key: 'cut', label: t('realm.field.cut'), value: realms(change.cut) });
  if (change.deletes?.length) dimensions.push({ key: 'deletes', label: t('realm.field.deletes'), value: realms(change.deletes) });
  if (change.nodes?.length) {
    dimensions.push({ key: 'nodes', label: t('realm.field.kicked'), value: change.nodes.map(node).join(t('bulk.separator')) });
  }
  if (change.from_epoch !== undefined && change.to_epoch !== undefined && change.from_epoch !== change.to_epoch) {
    dimensions.push({ key: 'epoch', label: t('realm.col.epoch'), value: `${change.from_epoch} → ${change.to_epoch}` });
  } else if (change.to_epoch !== undefined && !change.from_epoch) {
    dimensions.push({ key: 'epoch', label: t('realm.col.epoch'), value: String(change.to_epoch) });
  }
  if (change.rotates && change.rotates.length > 1) {
    dimensions.push({ key: 'rotates', label: t('realm.field.rotates'), value: tree ? realms(change.rotates) : t('realm.rotatesCount', { count: change.rotates.length }) });
  }
  if (change.delivered !== undefined) {
    dimensions.push({ key: 'delivered', label: t('realm.field.delivered'), value: t('realm.deliveredCount', { delivered: change.delivered, pending: change.pending ?? 0 }) });
  }
  const leave = change.leave ? LEAVE[change.leave] : undefined;
  // The names an effect sentence fills in, all from the change itself.
  const parentId = change.action === 'realm-adopt' || change.action === 'realm-detach' ? change.parent : change.realm_id;
  const vars = {
    from: change.from_epoch ?? '', to: change.to_epoch ?? '',
    parent: parentId ? realm(parentId) : '',
    child: change.action === 'realm-adopt' ? (change.name || (change.realm_id ? realm(change.realm_id) : ''))
      : change.action === 'realm-detach' ? (change.name || '') : realms(change.children),
    children: realms(change.children),
    below: realms(change.deletes),
    cut: realms(change.cut),
  };
  const effects = (change.effects ?? []).map((code) => ({ code, key: effectKey(change, code) }));
  const unchangedOnly = tree && change.action.endsWith('last-layer') && !(change.children?.length);

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
      {dimensions.length > 0 && <DescriptionList layout="inline" labelWidth="8rem" items={dimensions} />}
      {(leave || effects.length > 0 || unchangedOnly) && (
        // Bulleted: the indent is the list's, and without its markers the
        // consequences sat on an edge of their own, past the facts above.
        <ul style={{ margin: 0, paddingInlineStart: '1.25em', listStyle: 'disc', display: 'grid', gap: 'var(--stratum-space-3)', fontSize: 'var(--stratum-text-sm)' }}>
          {leave && <li><strong>{t(leave)}</strong></li>}
          {unchangedOnly && <li><strong>{t('realm.effect.nothingChanges')}</strong></li>}
          {effects.map(({ code, key }) => (
            <li key={code}>{key ? t(key, vars) : code}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
