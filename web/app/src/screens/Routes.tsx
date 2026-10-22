import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Code, CopyButton, DataTable, Drawer, EmptyState, FacetMenu, FormActions, IconMore, IconPlus,
  InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, PathChain, Row, Screen, SearchInput, Select, SelectionActions, Spinner,
  StateMatrix, Switch, Tag, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn, PathHop } from '@stratum/ui';
import { getPeers } from '../api/control';
import type { PeersResponse } from '../api/types';
import { explainRoute, getRoutes, routeMutations, type RouteExplainResponse, type RouteIntentView, type RoutesResponse, type RouteUserInbound } from '../api/routes';
import { describeFailure, type FailureView } from '../api/errors';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { RouteEditor } from './routes/RouteEditor';
import { buildRouteIntent, newRouteDraft, STRATEGY_LABEL, type RouteDraft } from './routes/routeDraft';
import { useShows } from '../shell/view';
import { useTablePrefs } from '../state/useTablePrefs';
import { useT } from '../i18n';

interface Editing {
  existing: RouteIntentView | null;
  revision: number;
  draft: RouteDraft;
}

interface Explaining {
  intent: RouteIntentView;
  data: RouteExplainResponse | null;
  failure: FailureView | null;
}

export function Routes() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const shows = useShows();
  const read = useDomainRead<RoutesResponse>('routes', getRoutes, [revision, epoch]);
  const peers = useDomainRead<PeersResponse>('peers', getPeers, [revision, epoch]);
  const mutation = useMutationDialog();
  const { t, tx } = useT();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [explaining, setExplaining] = useState<Explaining | null>(null);
  const [query, setQuery] = useState('');
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('routes');
  const exitPrefs = useTablePrefs('route-exits');
  const routes = read.data?.route_intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || routes?.some((route) => route.id === editing.existing!.id));

  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (routes ?? []).filter((route) => {
      if (statusFacets.size && !statusFacets.has(route.enabled ? 'enabled' : 'disabled')) return false;
      return !search || [route.id, route.name].some((value) => value.toLowerCase().includes(search));
    });
  }, [routes, query, statusFacets]);

  const peerLabel = (nodeId: string) => {
    if (nodeId === read.data?.local_node_id) return t('routes.thisNode');
    const peer = read.data?.peers.find((item) => item.node_id === nodeId);
    return peer ? peer.display_name || peer.name : nodeId.replace('xtier-v2-ed25519-', '').slice(0, 10) + '…';
  };
  const chain = (nodeIds: string[]): PathHop[] => nodeIds.map((id, at) => ({ id: `${at}:${id}`, label: peerLabel(id), detail: id }));
  const routeChains = (route: RouteIntentView): PathHop[][] => route.version === 1
    ? [chain([route.terminal_node_id])]
    : (route.paths ?? []).map((path) => chain(path.hops.map((hop) => hop.node_id)));

  const openEditor = (existing: RouteIntentView | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newRouteDraft(existing) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: Parameters<typeof mutation.open>[0]) => { if (current) mutation.open(spec); };

  const reviewState = (route: RouteIntentView, enabled: boolean) => review({
    operation: routeMutations.state(route.id, enabled), expectedRevision: read.data!.revision,
    title: t(enabled ? 'routes.enableNamed' : 'routes.disableNamed', { name: route.name }), confirmLabel: t(enabled ? 'routes.enable' : 'routes.disable'),
    description: enabled
      ? t('routes.enableHelp')
      : route.bound_inbounds.length ? t('routes.disableHelp', { inbounds: route.bound_inbounds.join(', ') }) : t('routes.disableUnused'),
  });
  const reviewRemove = (route: RouteIntentView) => review({
    operation: routeMutations.remove(route.id), expectedRevision: read.data!.revision, destructive: true,
    title: t('routes.deleteNamed', { name: route.name }), confirmLabel: t('routes.delete'),
    description: t(route.bound_inbounds.length ? 'routes.deleteInUse' : 'routes.deleteHelp'),
  });
  const reviewBinding = (inbound: RouteUserInbound, routeId: string) => review({
    operation: routeId ? routeMutations.bind(inbound.id, routeId) : routeMutations.unbind(inbound.id),
    expectedRevision: read.data!.revision,
    title: routeId
      ? t('routes.bindNamed', { inbound: inbound.name || inbound.id, route: read.data!.route_intents.find((r) => r.id === routeId)?.name ?? routeId })
      : t('routes.unbindNamed', { inbound: inbound.name || inbound.id }),
    confirmLabel: t(routeId ? 'routes.bind' : 'routes.unbind'),
    destructive: !routeId,
    description: routeId
      ? (inbound.exit_peer ? t('routes.bindReplaces', { peer: inbound.exit_peer }) : t('routes.bindHelp'))
      : t('routes.unbindHelp'),
  });

  type Bulk = 'enable' | 'disable' | 'delete';
  const checkedRoutes = (routes ?? []).filter((route) => checked.has(route.id));
  const bulkTargets = (kind: Bulk) => kind === 'enable' ? checkedRoutes.filter((route) => !route.enabled)
    : kind === 'disable' ? checkedRoutes.filter((route) => route.enabled) : checkedRoutes;
  const bulk = (kind: Bulk) => {
    const targets = bulkTargets(kind);
    // What the single reviews say about bound inbounds, for all the targets at once.
    const bound = [...new Set(targets.flatMap((route) => route.bound_inbounds))];
    reviewBulk({
      targets, label: (route) => route.name, expectedRevision: read.data?.revision, destructive: kind === 'delete',
      operation: (route) => kind === 'delete' ? routeMutations.remove(route.id) : routeMutations.state(route.id, kind === 'enable'),
      single: (route) => kind === 'delete' ? reviewRemove(route) : reviewState(route, kind === 'enable'),
      title: (count) => t(`routes.bulk.${kind}`, { count }),
      confirmLabel: t(kind === 'enable' ? 'routes.enable' : kind === 'disable' ? 'routes.disable' : 'routes.delete'),
      help: kind === 'enable' ? t('routes.enableHelp')
        : kind === 'disable' ? (bound.length ? t('routes.disableHelp', { inbounds: bound.join(', ') }) : t('routes.disableUnused'))
        : t(bound.length ? 'routes.deleteInUse' : 'routes.deleteHelp'),
    }, review, t);
  };

  const openExplain = async (route: RouteIntentView) => {
    setExplaining({ intent: route, data: null, failure: null });
    try {
      const data = await explainRoute(route.id);
      setExplaining((now) => now?.intent.id === route.id ? { ...now, data } : now);
    } catch (error) {
      setExplaining((now) => now?.intent.id === route.id ? { ...now, failure: describeFailure(error) } : now);
    }
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const intent = buildRouteIntent(editing.draft, editing.existing, read.data, t);
      if (!editing.existing && routes?.some((route) => route.id === intent.id)) throw new Error(t('routes.err.idExists'));
      mutation.open({
        operation: routeMutations.put(intent, !editing.existing), expectedRevision: editing.revision,
        title: t(editing.existing ? 'routes.updateNamed' : 'routes.addNamed', { name: intent.name }),
        confirmLabel: t(editing.existing ? 'routes.applyChanges' : 'routes.add'),
        description: editing.existing && editing.existing.bound_inbounds.length
          ? t('routes.updateHelp', { inbounds: editing.existing.bound_inbounds.join(', ') })
          : t('routes.addHelp'),
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('routes.checkFields'));
    }
  };

  const columns: DataTableColumn<RouteIntentView>[] = [
    { key: 'route', header: t('routes.col.route'), value: (route) => route.name, hideable: false, cell: (route) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{route.name}</strong>
      <Code variant="plain">{route.id}</Code>
    </div> },
    { key: 'kind', header: t('routes.col.kind'), width: 140, value: (route) => route.version === 1 ? t('routes.direct') : t(STRATEGY_LABEL[route.strategy]), cell: (route) => route.version === 1
      ? <Tag size="sm">{t('routes.direct')}</Tag>
      : <Row gap="var(--stratum-space-3)" wrap={false}><Tag size="sm">{t(STRATEGY_LABEL[route.strategy])}</Tag><span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{(route.paths?.length ?? 0) === 1 ? t('routes.paths.one') : t('routes.paths.other', { count: route.paths?.length ?? 0 })}</span></Row> },
    { key: 'path', header: t('routes.col.path'), cell: (route) => {
      const [first, ...rest] = routeChains(route);
      return first ? <PathChain hops={first} alternates={rest} separator="→" maxInlineHops={4} size="sm"
        overflowLabel={(count) => count === 1 ? t('routes.morePaths.one') : t('routes.morePaths.other', { count })} /> : null;
    } },
    { key: 'networks', header: t('routes.col.carries'), width: 110, cell: (route) => <Row gap="var(--stratum-space-3)">{route.networks.map((network) => <Badge key={network} size="xs" variant="neutral">{network.toUpperCase()}</Badge>)}</Row> },
    { key: 'auth', header: t('routes.col.exitCheck'), width: 130, cell: (route) => route.binding_assurance === 'node_session_required'
      ? <Tooltip trigger={<Badge size="sm" variant="success">{t('routes.nodeSession')}</Badge>}>{t('routes.nodeSessionHelp')}</Tooltip>
      : <Tooltip trigger={<Badge size="sm" variant="warning">{t('routes.credential')}</Badge>}>{t('routes.credentialHelp')}</Tooltip> },
    { key: 'used', header: t('routes.col.usedBy'), value: (route) => route.bound_inbounds.length, cell: (route) => route.bound_inbounds.length
      ? <Row gap="var(--stratum-space-3)">{route.bound_inbounds.map((id) => <Tag key={id} size="sm">{read.data?.user_inbounds.find((item) => item.id === id)?.name || id}</Tag>)}</Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('routes.noInbound')}</span> },
    { key: 'enabled', header: t('routes.col.enabled'), width: 90, hideable: false, cell: (route) => <Switch checked={route.enabled} aria-label={t('routes.enableNamed', { name: route.name })} disabled={!current}
      onCheckedChange={(enabled) => reviewState(route, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('routes.col.actions'), width: 58, align: 'end', hideable: false, cell: (route) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('routes.actionsFor', { name: route.name })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(route)}>{t('routes.edit')}</MenuItem>
        <MenuItem onSelect={() => void openExplain(route)}>{t('routes.checkStatus')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(route)}>{t('routes.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const routeOptions = [
    { value: '@none', label: t('routes.noRoute'), description: t('routes.noRouteHelp') },
    ...(routes ?? []).map((route) => ({ value: route.id, label: route.name, description: route.enabled ? route.id : t('routes.idDisabled', { id: route.id }) })),
  ];
  const inboundColumns: DataTableColumn<RouteUserInbound>[] = [
    { key: 'inbound', header: t('routes.col.inbound'), value: (inbound) => inbound.name || inbound.id, hideable: false, cell: (inbound) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{inbound.name || inbound.id}</strong>
      {inbound.protocol && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{inbound.protocol}</span>}
    </div> },
    { key: 'exit', header: t('routes.col.currentExit'), cell: (inbound) => inbound.route_intent_id
      ? <span>{tx('routes.exitRoute', { name: <strong>{routes?.find((route) => route.id === inbound.route_intent_id)?.name ?? inbound.route_intent_id}</strong> })}</span>
      : inbound.exit_peer ? <span>{tx('routes.exitPeer', { name: <strong>{inbound.exit_peer}</strong> })}</span> : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('routes.direct')}</span> },
    { key: 'state', header: t('routes.col.state'), width: 200, value: (inbound) => inbound.enabled, cell: (inbound) => inbound.enabled
      ? <Badge size="sm" variant="success">{t('routes.enabled')}</Badge>
      : <Tooltip trigger={<Badge size="sm" variant="neutral">{t('routes.disabled')}</Badge>}>{inbound.disabled_cause || t('routes.disabled')}</Tooltip> },
    { key: 'route', header: t('routes.col.route'), width: 260, hideable: false, cell: (inbound) => <Select size="sm" options={routeOptions} value={inbound.route_intent_id || '@none'}
      aria-label={t('routes.routeFor', { name: inbound.name || inbound.id })} disabled={!current || !routes?.length}
      onChange={(value) => {
        const next = !value || value === '@none' ? '' : value;
        if (next !== (inbound.route_intent_id ?? '')) reviewBinding(inbound, next);
      }} /> },
  ];

  const total = routes?.length ?? 0;
  const enabledCount = (routes ?? []).filter((route) => route.enabled).length;
  const filtering = statusFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('routes.filterPlaceholder')} aria-label={t('routes.filter')} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('routes.enabled'), count: routes ? enabledCount : null },
        { value: 'disabled', label: t('routes.disabled'), count: routes ? total - enabledCount : null },
      ]} />
      {filtering && <Button size="sm" variant="ghost" onClick={() => { setStatusFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>}
    </>
  );
  const exits = read.data?.user_inbounds ?? null;

  return (
    // The exits view shows only the inbound list; the route actions belong to the route list.
    <Screen header={shows('list')
      ? <PageHeader title={t('nav.routes')} description={t('routes.description')}
          meta={routes ? <Badge size="sm">{total === 1 ? t('routes.count.one') : t('routes.count.other', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('routes.notRead')}</Badge>}
          actions={<>
            <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
              <Button size="sm" disabled={!current || !bulkTargets('enable').length} onClick={() => bulk('enable')}>{t('routes.enable')}</Button>
              <Button size="sm" disabled={!current || !bulkTargets('disable').length} onClick={() => bulk('disable')}>{t('routes.disable')}</Button>
              <Button size="sm" variant="danger-subtle" disabled={!current} onClick={() => bulk('delete')}>{t('routes.delete')}</Button>
            </SelectionActions>
            <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>{t('routes.add')}</Button>
          </>} />
      : <PageHeader title={t('routes.exits')} description={t('routes.exitsHelp')}
          meta={exits ? <Badge size="sm">{exits.length}</Badge> : <Badge variant="unknown" size="sm">{t('routes.notRead')}</Badge>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('routes.tryAgain')}</Button>} />}

      {shows('list') && (
        <DataTable data={visible} columns={columns} rowKey={(route) => route.id} {...prefs} stackBelow={720} toolbar={toolbar}
          selected={checked} onSelectedChange={setChecked} labelSelectRow={(route) => t('routes.selectNamed', { name: route.name })}
          resetPageKey={`${query}|${[...statusFacets].join()}`}
          onRowClick={(route) => openEditor(route)} activeRowKey={editing?.existing?.id ?? null}
          loading={read.pristine && read.loading} aria-label={t('routes.caption')}
          emptyState={<EmptyState headingLevel={3}
            title={t(routes === null ? 'routes.empty.notRead' : routes.length ? 'routes.empty.noMatch' : 'routes.empty.none')}
            description={t(routes === null ? 'routes.empty.unknown' : routes.length ? 'routes.empty.tryOther'
              : read.data?.peers.some((peer) => peer.can_dial_outbound) ? 'routes.empty.add' : 'routes.empty.needPeer')}
            actions={routes !== null && !routes.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('routes.add')}</Button> : undefined} />} />
      )}

      {/* Beneath the routes, the inbound list names itself; on its own it has the page header. */}
      {shows('list') && shows('bindings') && <PageHeader level={2} size="sm" title={t('routes.exits')} description={t('routes.exitsHelp')} />}
      {shows('bindings') && (
        <DataTable data={exits ?? []} columns={inboundColumns} rowKey={(inbound) => inbound.id} {...exitPrefs} stackBelow={720}
          loading={read.pristine && read.loading} aria-label={t('routes.exitsCaption')}
          emptyState={<EmptyState headingLevel={3} size="sm" title={t('routes.exits.none')} description={t('routes.exits.noneHelp')} />} />
      )}

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('routes.editNamed', { name: editing.existing.name }) : t('routes.add')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('routes.cancel')}</Button>
          <Button type="submit" form="route-editor" variant="primary" disabled={!editorCurrent}>{t('routes.review')}</Button></FormActions>
        </div>}>
        {editing && read.data && <form id="route-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            {t('routes.stale')}
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? routes?.find((route) => route.id === editing.existing!.id) ?? null : null)}>{t('routes.reload')}</Button>
          </InlineMessage>}
          <RouteEditor existing={editing.existing} draft={editing.draft} catalog={read.data} peerAddresses={peers.data?.peers ?? null}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={explaining !== null} onOpenChange={(open) => !open && setExplaining(null)} side="right" size="md"
        title={explaining ? t('routes.statusNamed', { name: explaining.intent.name }) : t('routes.status')}>
        {explaining && <RouteStatus explaining={explaining} peerLabel={peerLabel} onRetry={() => void openExplain(explaining.intent)} />}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); }} />
    </Screen>
  );
}

function RouteStatus({ explaining, peerLabel, onRetry }: { explaining: Explaining; peerLabel: (id: string) => string; onRetry: () => void }) {
  const { t } = useT();
  const { data, failure } = explaining;
  if (failure) return <FailureNotice failure={failure} actions={<Button size="sm" variant="default" onClick={onRetry}>{t('routes.tryAgain')}</Button>} />;
  if (!data) return <Row gap="var(--stratum-space-4)"><Spinner size="sm" /> {t('routes.checking')}</Row>;
  const runtime = data.runtime;
  const published = (runtime?.published_bindings ?? []).filter((binding) => binding.id === data.route_intent.id);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <StateMatrix layout="stack" label={t('routes.status')} dimensions={[
        { key: 'config', label: t('routes.st.config'), value: data.configured_candidate_available
          ? <Badge size="sm" variant="success">{t('routes.st.usable')}</Badge>
          : <Tooltip trigger={<Badge size="sm" variant="danger">{t('routes.st.notUsable')}</Badge>}><Code variant="plain">{data.configured_error ?? 'unknown'}</Code></Tooltip> },
        { key: 'runtime', label: t('routes.st.daemon'), value: runtime
          ? <span>{t('routes.st.daemonValue', { state: runtime.state, revision: runtime.applied_revision })}</span>
          : <Badge size="sm" variant="unknown">{data.runtime_error ? t('routes.st.notObserved') : t('routes.st.notRunning')}</Badge> },
        { key: 'published', label: t('routes.st.inUse'), value: runtime
          ? (published.length ? <Badge size="sm" variant="success">{t('routes.st.published')}</Badge> : <Badge size="sm" variant="neutral">{t('routes.st.notPublished')}</Badge>)
          : null },
        { key: 'sessions', label: t('routes.st.sessions'), value: runtime ? String(runtime.active_sessions) : null },
        { key: 'inbounds', label: t('routes.col.usedBy'), value: data.bound_inbounds.length ? data.bound_inbounds.join(', ') : t('routes.noInbound') },
      ]} />
      {published.map((binding) => (
        <div key={binding.outbound_tag} style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
          <Row gap="var(--stratum-space-4)" wrap={false}>
            <strong>{t('routes.st.outbound')}</strong><Code variant="plain">{binding.outbound_tag}</Code>
            <CopyButton value={binding.descriptor_digest} size="xs" variant="ghost" aria-label={t('routes.st.copyDigest')} />
          </Row>
          {(binding.lanes ?? []).map((lane) => (
            <Row key={lane.id} gap="var(--stratum-space-4)" wrap={false}>
              <Tag size="sm">{lane.id}</Tag>
              <span>{t('routes.st.entersAt', { node: peerLabel(lane.entry_node_id) })}</span>
              <Code variant="plain">{lane.path}</Code>
            </Row>
          ))}
        </div>
      ))}
    </div>
  );
}
