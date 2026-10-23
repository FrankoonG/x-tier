/* What a realm operation will do, from the daemon's dry run (configops
 * RealmChange). The facts come first (which realm, which nodes, the epoch
 * step), then every consequence the daemon names as an effect code, in fixed
 * words: the rotation, that removed nodes are cut off at once, and the honest
 * limits (what a removed node already knows cannot be taken back, 10 §2.7). */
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
};

const LEAVE: Record<string, MessageKey> = {
  remove_local_record: 'realm.leave.removeRecord',
  dissolve: 'realm.leave.dissolve',
  local_only: 'realm.leave.localOnly',
  request_rotation: 'realm.leave.requestRotation',
};

/** The daemon's change, from a dry-run or applied response. */
export function realmChangeOf(payload: unknown): RealmChange | null {
  const result = (payload as { result?: unknown } | null)?.result;
  return result && typeof result === 'object' && !Array.isArray(result) ? result as RealmChange : null;
}

export function RealmChangeSummary({ payload, nameOf }: { payload: unknown; nameOf?: (nodeId: string) => string | undefined }) {
  const { t } = useT();
  const change = realmChangeOf(payload);
  if (!change) return null;
  const node = (id: string) => nameOf?.(id) || shortNodeId(id);
  const dimensions: DescriptionItem[] = [];
  const name = change.name || change.join?.name;
  if (name) dimensions.push({ key: 'name', label: t('realm.field.name'), value: name });
  const id = change.realm_id || change.join?.realm_id;
  if (id) dimensions.push({ key: 'id', label: t('realm.field.id'), value: shortRealmId(id) });
  if (change.join) {
    dimensions.push({ key: 'members', label: t('realm.col.members'), value: String(change.join.members) });
    dimensions.push({ key: 'top', label: t('realm.field.topLevel'), value: t(change.join.parent ? 'realm.no' : 'realm.yes') });
    if (change.join.rejoin) dimensions.push({ key: 'rejoin', label: t('realm.field.rejoin'), value: t('realm.yes') });
  }
  if (change.nodes?.length) {
    dimensions.push({ key: 'nodes', label: t('realm.field.kicked'), value: change.nodes.map(node).join(t('bulk.separator')) });
  }
  if (change.from_epoch !== undefined && change.to_epoch !== undefined && change.from_epoch !== change.to_epoch) {
    dimensions.push({ key: 'epoch', label: t('realm.col.epoch'), value: `${change.from_epoch} → ${change.to_epoch}` });
  } else if (change.to_epoch !== undefined && !change.from_epoch) {
    dimensions.push({ key: 'epoch', label: t('realm.col.epoch'), value: String(change.to_epoch) });
  }
  if (change.rotates && change.rotates.length > 1) {
    dimensions.push({ key: 'rotates', label: t('realm.field.rotates'), value: t('realm.rotatesCount', { count: change.rotates.length }) });
  }
  if (change.delivered !== undefined) {
    dimensions.push({ key: 'delivered', label: t('realm.field.delivered'), value: t('realm.deliveredCount', { delivered: change.delivered, pending: change.pending ?? 0 }) });
  }
  const leave = change.leave ? LEAVE[change.leave] : undefined;
  const effects = (change.effects ?? []).map((code) => ({ code, key: EFFECTS[code] }));

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
      {dimensions.length > 0 && <DescriptionList layout="inline" labelWidth="8rem" items={dimensions} />}
      {(leave || effects.length > 0) && (
        // Bulleted: the indent is the list's, and without its markers the
        // consequences sat on an edge of their own, past the facts above.
        <ul style={{ margin: 0, paddingInlineStart: '1.25em', listStyle: 'disc', display: 'grid', gap: 'var(--stratum-space-3)', fontSize: 'var(--stratum-text-sm)' }}>
          {leave && <li><strong>{t(leave)}</strong></li>}
          {effects.map(({ code, key }) => (
            <li key={code}>{key ? t(key, { from: change.from_epoch ?? '', to: change.to_epoch ?? '' }) : code}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
