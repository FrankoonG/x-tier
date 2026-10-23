/* One tree at a glance (16 §3.1, §6.1): its top realm's name and this
 * node's tier there, a static miniature of the map, and one line of health:
 * nodes online, epoch state, the latest event. The whole tile is one link
 * to the tree's map (navigation, R6); nothing on it is a control. */
import { Badge, Card, HealthBar, Row, Timestamp } from '@stratum/ui';
import type { TreeView } from '../api/realms';
import { useT } from '../i18n';
import { RealmMap } from './RealmMap';
import { TierBadge } from './TierBadge';
import { topRealm, treeCounts } from './realmMapView';
import { counted, eventKindKey, shortRealmId } from '../screens/realms/realmView';

export function RealmTreeTile({ view, mapHeight = 168 }: { view: TreeView; mapHeight?: number }) {
  const { t } = useT();
  const top = topRealm(view);
  const self = view.realms.find((realm) => realm.realm_id === view.self_realm);
  const counts = treeCounts(view);
  const behind = view.realms.reduce((sum, realm) => sum + realm.members_behind, 0);
  const latest = view.realms.map((realm) => realm.latest_event).filter(Boolean)
    .sort((a, b) => (Date.parse(b!.at) || 0) - (Date.parse(a!.at) || 0))[0];
  const name = top?.name || (top ? shortRealmId(top.realm_id) : '');
  const kind = latest ? eventKindKey(latest.kind) : null;

  return (
    <Card variant="outlined" padding="sm" href={`#/map?tree=${encodeURIComponent(view.tree)}`} aria-label={t('realm.tile.open', { name })}>
      <Card.Header divider={false} headingLevel={2}
        title={<Row gap="var(--stratum-space-4)" wrap={false}>
          <span style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{name}</span>
          {self?.tier && <TierBadge fields={self} compact size="xs" />}
        </Row>}
        description={t('realm.tile.counts', { realms: counted(t, 'realms', counts.realms), nodes: counted(t, 'nodes', counts.nodes) })} />
      <div style={{ blockSize: mapHeight, paddingInline: 'var(--stratum-space-6)' }}>
        <RealmMap view={view} interactive={false} label={t('map.label', { name })} />
      </div>
      <Card.Body>
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', columnGap: 'var(--stratum-space-6)', rowGap: 'var(--stratum-space-3)', fontSize: 'var(--stratum-text-sm)', color: 'var(--stratum-text-secondary)' }}>
          <span style={{ fontVariantNumeric: 'tabular-nums', whiteSpace: 'nowrap' }}>{t('map.online', { online: counts.online, total: counts.nodes })}</span>
          {counts.nodes > 0 && (
            <span style={{ inlineSize: 64, flex: 'none' }}>
              <HealthBar size="sm" showLegend={false} total={counts.nodes} label={t('realm.membersOnline', { online: counts.online, total: counts.nodes })}
                segments={[{ id: 'online', label: t('realm.online'), count: counts.online, status: 'ok' },
                  { id: 'offline', label: t('realm.offline'), count: counts.nodes - counts.online, status: 'inactive' }]} />
            </span>
          )}
          {behind > 0
            ? <Badge size="xs" variant="warning">{t('realm.epoch.behind', { count: behind })}</Badge>
            : <span style={{ whiteSpace: 'nowrap' }}>{t('realm.tile.consistent')}</span>}
          {latest && (
            <span style={{ marginInlineStart: 'auto', display: 'inline-flex', alignItems: 'baseline', gap: 'var(--stratum-space-3)', whiteSpace: 'nowrap' }}>
              {kind ? t(kind) : latest.kind}
              <Timestamp value={latest.at} display="relative" size="sm" muted />
            </span>
          )}
        </div>
      </Card.Body>
    </Card>
  );
}
