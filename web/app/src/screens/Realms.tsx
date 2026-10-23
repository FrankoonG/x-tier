/* ===========================================================================
 * REALMS (#/realms)
 *
 * One table answers three questions (16 §3.1): which trees is this node in,
 * what state is each realm in, and where does something need attention. Each
 * tree is a root of the TreeTable; a row opens the realm's page. There is no
 * selection here: every write on a realm lives on its own page, and the two
 * actions in the header act on this node and its trees, not on one realm.
 * ======================================================================== */
import { useMemo, useState } from 'react';
import {
  Badge, Button, Code, EmptyState, HealthBar, IconPlus, PageHeader, Row, Screen, Tag, Timestamp, TreeTable,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { getRealms, getRealmTrees, type RealmList, type TreeList } from '../api/realms';
import { RealmTreeTile } from '../components/RealmTreeTile';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { FailureNotice } from '../components/FailureNotice';
import { Absent } from '../components/Absent';
import { TierBadge } from '../components/TierBadge';
import { useNavigate } from '../shell/view';
import { useT } from '../i18n';
import { counted, epochState, eventKindKey, realmTrees, shortRealmId, type RealmTreeRow } from './realms/realmView';
import { CreateRealmDialog } from './realms/CreateRealmDialog';
import { ImportTokenDialog } from './realms/ImportTokenDialog';

export function Realms() {
  const { revision, epoch } = useControl();
  const read = useDomainRead<RealmList>('realms', getRealms, [revision, epoch]);
  // One tile per tree this node is in: the shape of each tree at a glance.
  const treeViews = useDomainRead<TreeList>('realm-trees', () => getRealmTrees(), [revision, epoch]);
  const navigate = useNavigate();
  const { t } = useT();
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const realms = read.data?.realms ?? null;
  const rows = useMemo(() => realmTrees(realms ?? []), [realms]);
  const [expanded, setExpanded] = useState<Set<string> | null>(null);
  const allIds = useMemo(() => new Set((realms ?? []).map((realm) => realm.realm_id)), [realms]);
  const names = useMemo(() => new Map((realms ?? []).map((realm) => [realm.realm_id, realm.name])), [realms]);
  const open = (id: string) => navigate('realm', null, `id=${encodeURIComponent(id)}`);

  const columns: TableColumn<RealmTreeRow>[] = [
    { key: 'realm', header: t('realm.col.realm'), cell: ({ realm }) => (
      <Row gap="var(--stratum-space-4)" wrap={false}>
        <strong style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{realm.name || shortRealmId(realm.realm_id)}</strong>
        <Code variant="plain" style={{ color: 'var(--stratum-text-muted)' }}>{shortRealmId(realm.realm_id)}</Code>
      </Row>
    ) },
    { key: 'tier', header: t('realm.col.tier'), width: 190, cell: ({ realm }) => realm.status === 'kicked'
      ? <Badge size="sm" variant="danger">{t('realm.status.kicked')}</Badge>
      : realm.status === 'left'
        ? <Badge size="sm" variant="neutral">{t('realm.status.left')}</Badge>
        : realm.tier
          ? <TierBadge fields={realm} firstHopName={realm.first_hop_realm ? names.get(realm.first_hop_realm) : undefined} compact />
          : <Absent /> },
    { key: 'members', header: t('realm.col.members'), width: 200, cell: ({ realm }) => {
      if (realm.status === 'kicked' || realm.status === 'left') return <Absent />;
      const online = realm.members_online;
      return (
        <Row gap="var(--stratum-space-5)" wrap={false}>
          <span style={{ fontVariantNumeric: 'tabular-nums', minInlineSize: '3.2em' }}>
            {online === null ? <Absent /> : online}<span style={{ color: 'var(--stratum-text-muted)' }}> / {realm.members}</span>
          </span>
          {online !== null && realm.members > 0 && (
            <div style={{ inlineSize: 72 }}>
              <HealthBar size="sm" showLegend={false} total={realm.members} label={t('realm.membersOnline', { online, total: realm.members })}
                segments={[{ id: 'online', label: t('realm.online'), count: online, status: 'ok' },
                  { id: 'offline', label: t('realm.offline'), count: realm.members - online, status: 'inactive' }]} />
            </div>
          )}
        </Row>
      );
    } },
    { key: 'epoch', header: t('realm.col.epoch'), width: 190, cell: ({ realm }) => {
      if (realm.status === 'kicked' || realm.status === 'left') {
        const rotation = realm.last_rotation;
        return rotation ? <span style={{ fontVariantNumeric: 'tabular-nums' }}>{rotation.from_epoch} → {rotation.to_epoch}</span> : <Absent />;
      }
      const state = epochState(realm);
      if (!state) return <Absent />;
      return (
        <Row gap="var(--stratum-space-3)" wrap={false}>
          <span style={{ fontVariantNumeric: 'tabular-nums' }}>{realm.epoch}</span>
          {realm.members_behind > 0
            ? <Badge size="xs" variant="warning">{t(state.key, state.vars)}</Badge>
            : <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{t(state.key, state.vars)}</span>}
        </Row>
      );
    } },
    { key: 'lastLayer', header: t('realm.col.lastLayer'), width: 110, cell: ({ realm }) => realm.last_layer
      ? <Tag size="sm" variant="warning">{t('realm.lastLayer')}</Tag> : <Absent /> },
    { key: 'event', header: t('realm.col.latestEvent'), width: 220, cell: ({ realm }) => {
      const event = realm.latest_event;
      if (!event) return <Absent />;
      const kind = eventKindKey(event.kind);
      return (
        <Row gap="var(--stratum-space-3)" wrap={false}>
          <span>{kind ? t(kind) : event.kind}</span>
          <Timestamp value={event.at} display="relative" size="sm" muted />
        </Row>
      );
    } },
  ];

  const count = realms?.length ?? 0;
  const trees = read.data?.trees ?? 0;

  return (
    <Screen header={<PageHeader title={t('nav.realms')} description={t('realm.overview.description')}
      meta={realms
        ? <Badge size="sm">{t('realm.overview.count', { realms: counted(t, 'realms', count), trees: counted(t, 'trees', trees) })}</Badge>
        : <Badge size="sm" variant="unknown">{t('realm.notRead')}</Badge>}
      actions={<>
        <Button size="sm" disabled={!realms} onClick={() => setImporting(true)}>{t('realm.import')}</Button>
        <Button size="sm" variant="primary" icon={<IconPlus />} disabled={!realms} onClick={() => setCreating(true)}>{t('realm.create')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button size="sm" variant="default" onClick={() => void read.reload()}>{t('realm.tryAgain')}</Button>} />}
      {(treeViews.data?.trees.length ?? 0) > 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(min(100%, 22rem), 1fr))', gap: 'var(--stratum-space-8)' }}>
          {treeViews.data!.trees.map((view) => <RealmTreeTile key={view.tree} view={view} />)}
        </div>
      )}
      <TreeTable framed stackBelow={720} data={rows} columns={columns} rowKey={(row) => row.realm.realm_id} getChildren={(row) => row.children}
        expanded={expanded ?? allIds} onExpandedChange={setExpanded}
        onRowClick={(row) => open(row.realm.realm_id)} loading={read.pristine && read.loading}
        labelExpand={t('realm.tree.expand')} labelCollapse={t('realm.tree.collapse')} aria-label={t('realm.overview.caption')}
        emptyState={<EmptyState headingLevel={2} size="sm"
          title={realms === null ? t('realm.notRead') : t('realm.overview.emptyTitle')}
          description={realms === null ? t('realm.overview.notReadHelp') : t('realm.overview.empty')} />} />
      <CreateRealmDialog open={creating} onClose={() => setCreating(false)} onCreated={(id) => { setCreating(false); open(id); }} />
      <ImportTokenDialog open={importing} onClose={() => setImporting(false)} onJoined={(id) => { setImporting(false); if (id) open(id); }} />
    </Screen>
  );
}
