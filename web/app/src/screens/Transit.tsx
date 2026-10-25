/* ===========================================================================
 * INSIGHTS › TRANSIT (#/transit)
 *
 * What this node uses as transit and what it provides (16 §6.6, 13 §12.3),
 * read-only: transit is automatic. Layout follows A-021: the header with the
 * count, this node's offer and Live; the table straight below, with search
 * and facets in its toolbar; a row opens a drawer with that row's details.
 *
 * There is no revoke and no button here. A requester that may map asks again
 * at once, so an operator who stops offering transit turns it off in the
 * transit settings instead; the description says where.
 *
 * Unlike the realm pages this is the managed node's view: the route may be
 * read through remote control. Names come from this node's directory and
 * fall back to short IDs for a node or realm it does not see.
 * ======================================================================== */
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Badge, Button, ByteSize, Code, DataTable, DescriptionList, Drawer, EmptyState, FacetMenu, PageHeader, Screen, SearchInput, Switch, Tag,
  Timestamp,
} from '@stratum/ui';
import type { DataTableColumn, DescriptionItem } from '@stratum/ui';
import { getTransit, type TransitView } from '../api/transit';
import { getRealmTrees, getRealms, type RealmList, type TreeList } from '../api/realms';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTablePrefs } from '../state/useTablePrefs';
import { FailureNotice } from '../components/FailureNotice';
import { Absent } from '../components/Absent';
import { TierBadge } from '../components/TierBadge';
import type { Tier } from '../api/realms';
import { useT, type MessageKey } from '../i18n';
import { shortNodeId, shortRealmId } from './realms/realmView';
import { transitOffer, transitRows, type TransitRow } from './transit/transitView';

const LIVE_INTERVAL_MS = 5000;

/** The forwarding backends (13 §5.1); an unknown one shows as the daemon names it. */
const BACKEND: Record<string, MessageKey> = {
  kernel_nftables: 'transit.backend.kernel',
  userspace_stream: 'transit.backend.stream',
  userspace_packet: 'transit.backend.packet',
};

/** Why a backend was not used (forwarding attempt reasons); an unknown code is shown as given. */
const REASON: Record<string, MessageKey> = {
  kernel_driver_or_reserved_resources: 'transit.reason.kernelUnset',
  kernel_driver_unavailable: 'transit.reason.kernelDriver',
  kernel_resources_not_reserved: 'transit.reason.kernelNotReserved',
  kernel_udp_unsupported: 'transit.reason.kernelUdp',
  kernel_egress_ports_ephemeral: 'transit.reason.egressEphemeral',
  kernel_local_ports_unreadable: 'transit.reason.localPorts',
  kernel_egress_port_in_use: 'transit.reason.egressInUse',
  listen_port_in_use: 'transit.reason.listenInUse',
  port_reservation_failed: 'transit.reason.reservation',
  stream_split_or_wire_packet_rate: 'transit.reason.streamUnfit',
  udp_datagrams_not_wire_fragments: 'transit.reason.packetUnfit',
  capacity: 'transit.reason.capacity',
  denied: 'transit.reason.denied',
  ownership_mismatch: 'transit.reason.ownership',
  outcome_uncertain: 'transit.reason.uncertain',
  backend_failed: 'transit.reason.failed',
  kernel_reservation_held: 'transit.reason.reservationHeld',
  kernel_ip_forwarding_disabled: 'transit.reason.ipForwarding',
  kernel_interface_unavailable: 'transit.reason.interfaceDown',
  kernel_interface_source_mismatch: 'transit.reason.interfaceMismatch',
  kernel_snat_port_capacity: 'transit.reason.snatCapacity',
  kernel_install_failed_cleaned: 'transit.reason.installFailed',
  kernel_nftables_requires_linux: 'transit.reason.notLinux',
};

const NOT_OBSERVED: Record<string, MessageKey> = {
  'transit.runtime_required': 'transit.why.required',
  'transit.runtime_unavailable': 'transit.why.unavailable',
  'control.unreachable': 'transit.why.unreachable',
};

export function Transit() {
  const { revision, epoch, daemonError } = useControl();
  const { t, tx, stateWord } = useT();
  const [live, setLive] = useState(false);
  const read = useDomainRead<TransitView>('transit', getTransit, [revision, epoch]);
  // Names only: the realm routes always answer for this node.
  const realms = useDomainRead<RealmList>('transit-realms', getRealms, [revision, epoch]);
  const trees = useDomainRead<TreeList>('transit-trees', () => getRealmTrees(), [revision, epoch]);
  const prefs = useTablePrefs('transit');
  const [search, setSearch] = useState('');
  const [directions, setDirections] = useState<Set<string>>(new Set());
  const [methods, setMethods] = useState<Set<string>>(new Set());
  const [scopes, setScopes] = useState<Set<string>>(new Set());
  const [open, setOpen] = useState<string | null>(null);
  const view = read.failure ? null : read.data ?? null;
  const notObserved = read.failure && NOT_OBSERVED[read.failure.code] ? t(NOT_OBSERVED[read.failure.code]!) : null;

  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void read.reload(), LIVE_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [live, read.reload]);
  useEffect(() => { if (daemonError || notObserved) setLive(false); }, [daemonError, notObserved]);
  const wasAbsent = useRef(!!daemonError);
  useEffect(() => {
    if (wasAbsent.current !== !!daemonError) void read.reload();
    wasAbsent.current = !!daemonError;
  }, [daemonError, read.reload]);

  const nodeNames = useMemo(() => new Map((trees.data?.trees ?? []).flatMap((tree) => tree.nodes)
    .filter((node) => node.display_name).map((node) => [node.node_id, node.display_name!])), [trees.data]);
  const realmNames = useMemo(() => new Map((realms.data?.realms ?? []).map((realm) => [realm.realm_id, realm.name])), [realms.data]);
  const nodeLabel = (id: string) => nodeNames.get(id) || shortNodeId(id);
  const realmLabel = (id: string) => realmNames.get(id) || shortRealmId(id);
  const backendWord = (backend: string) => BACKEND[backend] ? t(BACKEND[backend]!) : stateWord(backend);

  const rows = useMemo(() => view ? transitRows(view) : null, [view]);
  const shown = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (rows ?? []).filter((row) => {
      if (directions.size && !directions.has(row.direction)) return false;
      if (methods.size && !methods.has(row.method)) return false;
      if (scopes.size && !scopes.has(row.scope)) return false;
      return !needle || [row.target, row.target && nodeNames.get(row.target), row.peer.node, row.peer.node && nodeNames.get(row.peer.node),
        row.peer.realm, row.peer.realm && realmNames.get(row.peer.realm), row.port].some((value) => value?.toLowerCase().includes(needle));
    });
  }, [rows, search, directions, methods, scopes, nodeNames, realmNames]);
  const count = (pick: (row: TransitRow) => boolean) => rows ? rows.filter(pick).length : null;
  const chosen = (rows ?? []).find((row) => row.key === open) ?? null;

  const peerCell = (row: TransitRow) => (
    <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
      <span style={{ display: 'inline-flex', gap: 'var(--stratum-space-3)', alignItems: 'center', minInlineSize: 0 }}>
        <strong style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {row.peer.node ? nodeLabel(row.peer.node) : row.peer.realm ? realmLabel(row.peer.realm) : t('transit.unknownPeer')}
        </strong>
        {row.peer.tier && <TierBadge fields={{ tier: row.peer.tier as Tier }} compact size="xs" />}
      </span>
      <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)', whiteSpace: 'nowrap' }}>
        {row.peer.node
          ? (row.peer.realm ? t('transit.peer.relayOf', { realm: realmLabel(row.peer.realm) }) : t('transit.peer.relay'))
          : t(row.peer.class === 'grant' ? 'transit.peer.grant' : row.peer.class === 'stale' ? 'transit.peer.stale' : 'transit.peer.realm')}
      </span>
    </div>
  );

  const columns: DataTableColumn<TransitRow>[] = [
    { key: 'direction', header: t('transit.col.direction'), width: 110, value: (row) => row.direction, cell: (row) =>
      <Badge size="sm" variant={row.direction === 'using' ? 'info' : 'neutral'} outline>{t(row.direction === 'using' ? 'transit.using' : 'transit.providing')}</Badge> },
    { key: 'peer', header: t('transit.col.peer'), hideable: false, value: (row) => row.peer.node ?? row.peer.realm ?? '', cell: peerCell },
    { key: 'target', header: t('transit.col.target'), width: 170, value: (row) => row.target ?? '', cell: (row) => row.target
      ? <span style={{ whiteSpace: 'nowrap' }}>{nodeLabel(row.target)}</span> : <Absent>{t('transit.noTarget')}</Absent> },
    { key: 'method', header: t('transit.col.method'), width: 100, value: (row) => row.method, cell: (row) =>
      <Tag size="sm">{t(row.method === 'mapping' ? 'transit.method.mapping' : 'transit.method.nesting')}</Tag> },
    { key: 'port', header: t('transit.col.port'), width: 190, cell: (row) => row.port
      ? <Code variant="plain" style={{ whiteSpace: 'nowrap' }}>{row.port}</Code> : <Absent /> },
    { key: 'established', header: t('transit.col.established'), width: 120, value: (row) => Date.parse(row.established ?? '') || 0, cell: (row) => row.established
      ? <Timestamp value={row.established} display="relative" size="sm" /> : <Absent /> },
    { key: 'expires', header: t('transit.col.expires'), width: 120, value: (row) => Date.parse(row.expires ?? '') || 0, cell: (row) => row.expires
      ? <Timestamp value={row.expires} display="relative" size="sm" /> : <Absent /> },
    { key: 'bytes', header: t('transit.col.bytes'), width: 100, align: 'end', value: (row) => row.bytes ?? -1, cell: (row) => typeof row.bytes === 'number'
      ? <ByteSize bytes={row.bytes} size="sm" /> : <Absent /> },
  ];

  const offer = view ? transitOffer(view) : null;
  const total = rows?.length ?? null;
  const detail = (row: TransitRow): DescriptionItem[] => {
    const items: DescriptionItem[] = [
      { key: 'direction', label: t('transit.col.direction'), value: t(row.direction === 'using' ? 'transit.using' : 'transit.providing') },
      { key: 'method', label: t('transit.col.method'), value: t(row.method === 'mapping' ? 'transit.method.mapping' : 'transit.method.nesting') },
    ];
    if (row.peer.node) items.push({ key: 'relay', label: t('transit.field.relay'), value: nodeLabel(row.peer.node) });
    if (row.peer.realm) items.push({ key: 'realm', label: t('transit.field.realm'), value: realmLabel(row.peer.realm) });
    if (row.peer.tier) items.push({ key: 'tier', label: t('realm.col.tier'), value: <TierBadge fields={{ tier: row.peer.tier as Tier }} /> });
    // A grant is what makes the row tree transit; the scope line below says so once.
    if (row.peer.class && row.scope !== 'tree') items.push({ key: 'class', label: t('transit.field.account'), value: t(row.peer.class === 'grant' ? 'transit.peer.grant' : row.peer.class === 'stale' ? 'transit.peer.stale' : 'transit.peer.realm') });
    // Tree transit (14 WP5.2): a realm below on its forward grant, through a
    // node above it. Said once here; the facet lists every such row.
    if (row.scope === 'tree') items.push({ key: 'scope', label: t('transit.col.scope'), value: (
      <div style={{ display: 'grid', gap: 2 }}>
        <span>{t('transit.scope.tree')}</span>
        <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
          {t(row.direction === 'providing' ? 'transit.scope.treeProvided' : 'transit.scope.treeUsing')}
        </span>
      </div>
    ) });
    if (row.target) items.push({ key: 'target', label: t('transit.col.target'), value: nodeLabel(row.target) });
    if (row.inbound) items.push({ key: 'inbound', label: t('transit.field.inbound'), value: <Code variant="plain">{row.inbound}</Code> });
    if (row.address) items.push({ key: 'address', label: t('transit.field.address'), value: <Code variant="plain">{row.address}</Code> });
    if (row.port) items.push({ key: 'port', label: t(row.direction === 'providing' ? 'transit.field.listen' : row.method === 'mapping' ? 'transit.field.mapped' : 'transit.field.relayAddress'), value: <Code variant="plain">{row.port}</Code> });
    if (row.backend) items.push({ key: 'backend', label: t('transit.field.backend'), value: backendWord(row.backend) });
    // Why the mapping is not on a backend tried before it, in the daemon's
    // words: a kernel mapping that fell back to userspace says why here.
    if (row.passedOver) items.push({ key: 'fallback', label: t('transit.field.fallback'), value: (
      <ul style={{ margin: 0, padding: 0, listStyle: 'none', display: 'grid', gap: 'var(--stratum-space-2)' }}>
        {row.passedOver.map((attempt, index) => (
          <li key={index}>{tx('transit.fallback.line', { backend: backendWord(attempt.backend),
            reason: REASON[attempt.reason] ? t(REASON[attempt.reason]!) : <Code variant="plain">{attempt.reason}</Code> })}</li>
        ))}
      </ul>
    ) });
    if (row.state) items.push({ key: 'state', label: t('realm.col.state'), value: stateWord(row.state) });
    if (row.failure) items.push({ key: 'failure', label: t('transit.field.failure'), value: <Code variant="plain">{row.failure}</Code> });
    if (row.open !== undefined) items.push({ key: 'open', label: t(row.method === 'nesting' ? 'transit.field.activeDials' : row.direction === 'using' ? 'transit.field.carriers' : 'transit.field.flows'), value: String(row.open) });
    if (row.dials) items.push({ key: 'dials', label: t('transit.field.dials'), value: t('transit.dials', { made: row.dials.made, refused: row.dials.refused, failed: row.dials.failed }) });
    if (row.established) items.push({ key: 'established', label: t('transit.col.established'), value: <Timestamp value={row.established} display="absolute" size="sm" /> });
    if (row.expires) items.push({ key: 'expires', label: t('transit.col.expires'), value: <Timestamp value={row.expires} display="absolute" size="sm" /> });
    if (row.bytes !== undefined) items.push({ key: 'bytes', label: t('transit.col.bytes'), value: row.bytes === null ? t('transit.bytesNotCounted') : <ByteSize bytes={row.bytes} size="sm" /> });
    return items;
  };

  return (
    <Screen header={<PageHeader title={t('nav.transit')}
      description={t('transit.description')}
      meta={<>
        {total !== null ? <Badge size="sm">{t('transit.count', { count: total })}</Badge> : <Badge size="sm" variant="unknown">{t('transit.notObserved')}</Badge>}
        {offer && <Badge size="sm" variant={offer.serve ? 'success' : 'neutral'}>{t(offer.serve ? (offer.portMapping ? 'transit.offer.mapping' : 'transit.offer.nestingOnly') : 'transit.offer.off')}</Badge>}
      </>}
      actions={<Switch size="sm" checked={live} onCheckedChange={setLive} disabled={!!daemonError || notObserved !== null}>{t('transit.live')}</Switch>} />}>
      {read.failure && !notObserved && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('transit.tryAgain')}</Button>} />}
      <DataTable data={shown} columns={columns} rowKey={(row) => row.key} {...prefs} stackBelow={760}
        toolbar={<>
          <SearchInput size="sm" value={search} onChange={(event) => setSearch(event.currentTarget.value)} onSearch={setSearch}
            placeholder={t('transit.filterPlaceholder')} aria-label={t('transit.filter')} />
          <FacetMenu label={t('transit.col.direction')} value={[...directions]} onChange={(next) => setDirections(new Set(next))} options={[
            { value: 'using', label: t('transit.using'), count: count((row) => row.direction === 'using') },
            { value: 'providing', label: t('transit.providing'), count: count((row) => row.direction === 'providing') },
          ]} />
          <FacetMenu label={t('transit.col.method')} value={[...methods]} onChange={(next) => setMethods(new Set(next))} options={[
            { value: 'mapping', label: t('transit.method.mapping'), count: count((row) => row.method === 'mapping') },
            { value: 'nesting', label: t('transit.method.nesting'), count: count((row) => row.method === 'nesting') },
          ]} />
          <FacetMenu label={t('transit.col.scope')} value={[...scopes]} onChange={(next) => setScopes(new Set(next))} options={[
            { value: 'realm', label: t('transit.scope.realm'), count: count((row) => row.scope === 'realm') },
            { value: 'tree', label: t('transit.scope.tree'), count: count((row) => row.scope === 'tree') },
          ]} />
        </>}
        resetPageKey={`${search}|${[...directions].join()}|${[...methods].join()}|${[...scopes].join()}`}
        onRowClick={(row) => setOpen(row.key)} activeRowKey={open}
        loading={read.pristine && read.loading} aria-label={t('transit.caption')}
        emptyState={<EmptyState headingLevel={2} size="sm"
          title={t(rows === null ? 'transit.notObserved' : rows.length ? 'transit.empty.noMatch' : 'transit.empty.none')}
          // A failure the notice above already names is not said again here.
          description={rows === null ? notObserved ?? (daemonError ? t('transit.why.unreachable') : read.failure ? undefined : t('transit.empty.notReadYet'))
            : rows.length ? t('transit.empty.tryOther') : t('transit.empty.help')} />} />
      <Drawer open={chosen !== null} onOpenChange={(next) => !next && setOpen(null)} side="right" size="md"
        title={chosen ? (chosen.target ? t('transit.drawerTitle', { target: nodeLabel(chosen.target) }) : t('transit.drawerNesting')) : ''}
        description={chosen ? t(chosen.direction === 'using' ? 'transit.drawerUsing' : 'transit.drawerProviding') : undefined}>
        {chosen && <DescriptionList layout="inline" labelWidth="9rem" items={detail(chosen)} />}
      </Drawer>
    </Screen>
  );
}
