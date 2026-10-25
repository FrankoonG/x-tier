/* ===========================================================================
 * ROUTES
 *
 * A route is where user traffic leaves: an exit node from the realm
 * directory, and only if wanted the nodes to pass on the way (16 §6.2). The
 * list follows A-021: header with the count and Add, the selection's actions
 * before it, the table below. A row opens ONE drawer with two tabs, the
 * settings and the derived status; enabling is the row's switch only, and
 * which inbound uses a route is chosen in the inbound editor (UD5, UD6, UD7).
 * ======================================================================== */
import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Code, DataTable, Drawer, EmptyState, FacetMenu, FormActions, IconPlus, InlineMessage, PageHeader,
  PathChain, Row, Screen, SearchInput, SelectionActions, Spinner, StateMatrix, Switch, Tab, TabList, TabPanel, Tabs, Tag,
  Table,
} from '@stratum/ui';
import type { DataTableColumn, PathHop } from '@stratum/ui';
import { explainRoute, getRoutes, routeMutations, type PathSegment, type RouteExplainResponse, type RouteIntentView, type RoutesResponse } from '../api/routes';
import { getRealmTrees, type TreeList } from '../api/realms';
import { describeFailure, type FailureView } from '../api/errors';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { Absent } from '../components/Absent';
import { Word } from '../components/Word';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { RouteEditor } from './routes/RouteEditor';
import { buildRouteIntent, newRouteDraft, routeNodes, STRATEGY_LABEL, type RouteDraft } from './routes/routeDraft';
import { derivedChains, explainChain, handoffOf, routeBinding, routeFailure, sharedFate } from './routes/routeChain';
import { useScreenQuery } from '../shell/view';
import { useTablePrefs } from '../state/useTablePrefs';
import { useT, type MessageKey } from '../i18n';
import { shortNodeId } from './realms/realmView';

interface Editing {
  existing: RouteIntentView | null;
  revision: number;
  draft: RouteDraft;
  tab: 'settings' | 'status';
}

interface Explaining {
  id: string;
  data: RouteExplainResponse | null;
  failure: FailureView | null;
}

export function Routes() {
  const { revision, revisionRead, epoch, refresh } = useControl();
  const read = useDomainRead<RoutesResponse>('routes', getRoutes, [revision, epoch]);
  const trees = useDomainRead<TreeList>('routes-trees', () => getRealmTrees(), [revision, epoch]);
  const mutation = useMutationDialog();
  const { t } = useT();
  const initialQuery = useScreenQuery().get('q') ?? '';
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [explaining, setExplaining] = useState<Explaining | null>(null);
  const [query, setQuery] = useState(initialQuery);
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('routes');
  const routes = read.data?.route_intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || routes?.some((route) => route.id === editing.existing!.id));
  const nodes = useMemo(() => trees.data ? routeNodes(trees.data.trees) : trees.failure ? [] : null, [trees.data, trees.failure]);
  // The daemon's derivation of every route (13 §7.2): the list shows each
  // path as derived, and the editor where one failed. One read per route,
  // a handful at a time; a route that cannot be explained shows as configured.
  const routeIds = (routes ?? []).map((route) => route.id).join(',');
  const explains = useDomainRead<Map<string, RouteExplainResponse>>(`routes-explain:${routeIds}`, async () => {
    const out = new Map<string, RouteExplainResponse>();
    const ids = routeIds ? routeIds.split(',').slice(0, 64) : [];
    for (let at = 0; at < ids.length; at += 4) {
      const batch = await Promise.all(ids.slice(at, at + 4).map((id) => explainRoute(id).catch(() => null)));
      batch.forEach((explain, index) => { if (explain) out.set(ids[at + index]!, explain); });
    }
    return out;
  }, [routeIds, revision, epoch]);

  const nodeLabel = (nodeId: string) => {
    if (nodeId === read.data?.local_node_id) return t('routes.thisNode');
    return nodes?.find((node) => node.nodeId === nodeId)?.name || shortNodeId(nodeId);
  };
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (routes ?? []).filter((route) => {
      if (statusFacets.size && !statusFacets.has(route.enabled ? 'enabled' : 'disabled')) return false;
      return !search || [route.id, route.name, route.terminal_node_id, ...route.paths.flatMap((path) => path.hops.map((hop) => hop.node_id))]
        .some((value) => value.toLowerCase().includes(search));
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [routes, query, statusFacets]);

  const chain = (nodeIds: string[]): PathHop[] => nodeIds.map((id, at) => ({ id: `${at}:${id}`, label: nodeLabel(id), detail: id }));
  const routeChains = (route: RouteIntentView): PathHop[][] => derivedChains(explains.data?.get(route.id), nodeLabel, t)
    ?? route.paths.map((path) => chain(path.hops.map((hop) => hop.node_id)));

  const loadExplain = async (id: string) => {
    setExplaining({ id, data: null, failure: null });
    try {
      const data = await explainRoute(id);
      setExplaining((now) => now?.id === id ? { ...now, data } : now);
    } catch (error) {
      setExplaining((now) => now?.id === id ? { ...now, failure: describeFailure(error) } : now);
    }
  };
  const openEditor = (existing: RouteIntentView | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newRouteDraft(existing), tab: 'settings' });
    setExplaining(null);
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setExplaining(null); setFormError(null); };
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
  // Deleting is the selection's only action: enabling is the row's switch (R3, R4).
  const checkedRoutes = (routes ?? []).filter((route) => checked.has(route.id));
  const bulkDelete = () => {
    const bound = [...new Set(checkedRoutes.flatMap((route) => route.bound_inbounds))];
    reviewBulk({
      targets: checkedRoutes, label: (route) => route.name, expectedRevision: read.data?.revision, destructive: true,
      operation: (route) => routeMutations.remove(route.id), single: reviewRemove,
      title: (count) => t('routes.bulk.delete', { count }), confirmLabel: t('routes.delete'),
      help: t(bound.length ? 'routes.deleteInUse' : 'routes.deleteHelp'),
    }, review, t);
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
    { key: 'path', header: t('routes.col.path'), cell: (route) => {
      const [first, ...rest] = routeChains(route);
      return first ? <PathChain hops={first} alternates={rest} separator="→" maxInlineHops={4} size="sm"
        overflowLabel={(count) => count === 1 ? t('routes.morePaths.one') : t('routes.morePaths.other', { count })} /> : null;
    } },
    { key: 'strategy', header: t('routes.col.kind'), width: 130, value: (route) => route.paths.length, cell: (route) => route.paths.length > 1
      ? <Row gap="var(--stratum-space-3)" wrap={false}><Tag size="sm">{t(STRATEGY_LABEL[route.strategy])}</Tag>
        <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{t('routes.paths.other', { count: route.paths.length })}</span></Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{route.paths[0] && route.paths[0].hops.length > 1 ? t('routes.handWritten') : t('routes.automatic')}</span> },
    { key: 'networks', header: t('routes.col.carries'), width: 110, cell: (route) => <Row gap="var(--stratum-space-3)">{route.networks.map((network) => <Badge key={network} size="xs" variant="neutral">{network.toUpperCase()}</Badge>)}</Row> },
    { key: 'used', header: t('routes.col.usedBy'), value: (route) => route.bound_inbounds.length, cell: (route) => route.bound_inbounds.length
      ? <Row gap="var(--stratum-space-3)">{route.bound_inbounds.map((id) => <Tag key={id} size="sm">{read.data?.user_inbounds.find((item) => item.id === id)?.name || id}</Tag>)}</Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('routes.noInbound')}</span> },
    { key: 'enabled', header: t('routes.col.enabled'), width: 90, hideable: false, cell: (route) => <Switch checked={route.enabled} aria-label={t('routes.enableNamed', { name: route.name })} disabled={!current}
      onCheckedChange={(enabled) => reviewState(route, enabled)} /> },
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
  const settingsTab = editing?.tab !== 'status';

  return (
    <Screen header={<PageHeader title={t('nav.routes')} description={t('routes.description')}
      meta={routes ? <Badge size="sm">{total === 1 ? t('routes.count.one') : t('routes.count.other', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('routes.notRead')}</Badge>}
      actions={<>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" variant="danger-subtle" disabled={!current} onClick={bulkDelete}>{t('routes.delete')}</Button>
        </SelectionActions>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>{t('routes.add')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('routes.tryAgain')}</Button>} />}

      <DataTable data={visible} columns={columns} rowKey={(route) => route.id} {...prefs} stackBelow={720} toolbar={toolbar}
        selected={checked} onSelectedChange={setChecked} labelSelectRow={(route) => t('routes.selectNamed', { name: route.name })}
        resetPageKey={`${query}|${[...statusFacets].join()}`}
        onRowClick={(route) => openEditor(route)} activeRowKey={editing?.existing?.id ?? null}
        loading={read.pristine && read.loading} aria-label={t('routes.caption')}
        emptyState={<EmptyState headingLevel={2}
          title={t(routes === null ? 'routes.empty.notRead' : routes.length ? 'routes.empty.noMatch' : 'routes.empty.none')}
          description={t(routes === null ? 'routes.empty.unknown' : routes.length ? 'routes.empty.tryOther'
            : nodes && nodes.length ? 'routes.empty.add' : 'routes.empty.needRealm')} />} />

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('routes.editNamed', { name: editing.existing.name }) : t('routes.add')}
        footer={settingsTab ? <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('routes.cancel')}</Button>
          <Button type="submit" form="route-editor" variant="primary" disabled={!editorCurrent}>{t('routes.review')}</Button></FormActions>
        </div> : undefined}>
        {editing && read.data && (
          <Tabs value={editing.tab} onValueChange={(tab) => {
            setEditing({ ...editing, tab: tab as Editing['tab'] });
            if (tab === 'status' && editing.existing && explaining?.id !== editing.existing.id) void loadExplain(editing.existing.id);
          }}>
            {editing.existing && (
              <TabList aria-label={t('routes.drawerTabs')}>
                <Tab value="settings">{t('routes.tab.settings')}</Tab>
                <Tab value="status">{t('routes.tab.status')}</Tab>
              </TabList>
            )}
            <TabPanel value="settings">
              <form id="route-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
                {!editorCurrent && <InlineMessage variant="warning">
                  {t('routes.stale')}
                  <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? routes?.find((route) => route.id === editing.existing!.id) ?? null : null)}>{t('routes.reload')}</Button>
                </InlineMessage>}
                {trees.failure && <FailureNotice failure={trees.failure} variant="inline" />}
                <RouteEditor existing={editing.existing} draft={editing.draft} catalog={read.data} nodes={nodes}
                  explain={editing.existing ? explains.data?.get(editing.existing.id) ?? null : null}
                  onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
              </form>
            </TabPanel>
            {editing.existing && (
              <TabPanel value="status">
                {explaining?.id === editing.existing.id
                  ? <RouteStatus explaining={explaining} nodeLabel={nodeLabel} localId={read.data?.local_node_id ?? ''} onRetry={() => void loadExplain(editing.existing!.id)} />
                  : <Row gap="var(--stratum-space-4)"><Spinner size="sm" /> {t('routes.checking')}</Row>}
              </TabPanel>
            )}
          </Tabs>
        )}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); }} />
    </Screen>
  );
}

/** How a derived segment carries the bytes, in the operator's words (13 §12.3). */
const SEGMENT_WORD: Record<string, MessageKey> = {
  direct: 'routes.seg.direct', mapping: 'routes.seg.mapping', nesting: 'routes.seg.nesting', handoff: 'routes.seg.handoff', onward: 'routes.seg.onward',
};

/** The derived route (13 §7.2, §12.3): per path, every segment, the inbound and address it uses, and how it is carried. */
function RouteStatus({ explaining, nodeLabel, localId, onRetry }: { explaining: Explaining; nodeLabel: (id: string) => string; localId: string; onRetry: () => void }) {
  const { t, stateWord } = useT();
  const { data, failure } = explaining;
  if (failure) return <FailureNotice failure={failure} actions={<Button size="sm" variant="default" onClick={onRetry}>{t('routes.tryAgain')}</Button>} />;
  if (!data) return <Row gap="var(--stratum-space-4)"><Spinner size="sm" /> {t('routes.checking')}</Row>;
  const runtime = data.runtime;
  const bindings = (runtime?.published_bindings ?? []).filter((binding) => binding.id === data.route_intent.id);
  const fates = sharedFate(data);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <StateMatrix layout="stack" label={t('routes.status')} dimensions={[
        { key: 'config', label: t('routes.st.config'), value: data.configured_candidate_available
          ? <Badge size="sm" variant="success">{t('routes.st.usable')}</Badge>
          : <Badge size="sm" variant="danger">{t('routes.st.notUsable')}</Badge>,
          note: data.configured_error },
        { key: 'runtime', label: t('routes.st.daemon'), value: runtime
          ? <Word>{t('routes.st.daemonValue', { state: stateWord(runtime.state), revision: runtime.applied_revision })}</Word>
          : <Badge size="sm" variant="unknown">{data.runtime_error ? t('routes.st.notObserved') : t('routes.st.notRunning')}</Badge> },
        { key: 'published', label: t('routes.st.inUse'), value: runtime
          ? (bindings.some((binding) => !binding.error) ? <Badge size="sm" variant="success">{t('routes.st.published')}</Badge> : <Badge size="sm" variant="neutral">{t('routes.st.notPublished')}</Badge>)
          : null },
        { key: 'sessions', label: t('routes.st.sessions'), value: runtime ? String(runtime.active_sessions) : null },
        { key: 'inbounds', label: t('routes.col.usedBy'), value: data.bound_inbounds.length ? data.bound_inbounds.join(', ') : <Word>{t('routes.noInbound')}</Word> },
      ]} />
      {bindings.map((binding) => (
        <div key={binding.descriptor_digest} style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {binding.error && (
            <InlineMessage variant="danger">
              {t('routes.st.failedAt', { path: binding.error.path_id ?? '—', node: binding.error.node_id ? nodeLabel(binding.error.node_id) : '—' })} <Code>{binding.error.code}</Code>
            </InlineMessage>
          )}
          {(binding.plan?.paths ?? []).map((path) => {
            const shared = fates.find((ids) => ids.includes(path.id))?.filter((id) => id !== path.id) ?? [];
            const segments = path.segments?.length ? path.segments
              : path.hops.map((hop, index) => ({ from: index ? path.hops[index - 1]!.node_id : '', to: hop.node_id, method: index ? 'nesting' : 'direct',
                inbound_id: hop.inbound_id, protocol: hop.protocol, address: hop.address }));
            const online = new Map(path.hops.map((hop) => [hop.node_id, hop.online]));
            const handoff = handoffOf(path);
            return (
              <div key={path.id} style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
                <PageHeader level={3} size="sm" title={path.automatic ? t('routes.ed.autoPath') : t('routes.st.pathNamed', { path: path.id })}
                  description={shared.length ? t('routes.st.sharedFate', { paths: shared.join(t('bulk.separator')) }) : undefined} />
                {/* The path as one line from this node, D → C1 ⇒ P1 (13 §7.1);
                  * the table below says how each segment of it is carried. */}
                <PathChain hops={explainChain(path, localId, nodeLabel, t)} separator="→" maxInlineHops={8} size="sm" />
                {/* One row per segment, as derived: who sends to whom and how (13 §12.3).
                  * Sized to content, not fixed: the way names a mapped port
                  * ("mapping :44181") and must never be cut to an ellipsis, in
                  * any language; a long node name is the one thing that wraps. */}
                <Table<PathSegment> data={segments} rowKey={(segment, index) => `${index}:${segment.to}`} density="compact" aria-label={t('routes.st.hops')}
                  columns={[
                    { key: 'segment', header: t('routes.st.segment'), cell: (segment) => (
                      // The segment by the node it reaches: where it starts is the
                      // row above, and the chain above reads the whole path.
                      <span style={{ display: 'inline-flex', gap: 'var(--stratum-space-3)', alignItems: 'center' }}
                        title={`${segment.from ? nodeLabel(segment.from) : t('routes.thisNode')} ${segment.method === 'handoff' ? '⇒' : '→'} ${nodeLabel(segment.to)}`}>
                        <span aria-hidden="true" style={{ color: 'var(--stratum-text-muted)' }}>{segment.method === 'handoff' ? '⇒' : '→'}</span>
                        <span style={{ overflowWrap: 'anywhere' }}>{nodeLabel(segment.to)}</span>
                        {online.get(segment.to) === false && <Badge size="xs">{t('realm.offline')}</Badge>}
                      </span>
                    ) },
                    { key: 'method', header: t('routes.st.method'), cell: (segment) => <Tag size="sm">{segment.method === 'mapping' && segment.listen
                      ? t('routes.seg.mappingPort', { port: segment.listen.slice(segment.listen.lastIndexOf(':') + 1) })
                      : t(SEGMENT_WORD[segment.method] ?? 'routes.seg.direct')}</Tag> },
                    { key: 'inbound', header: t('routes.st.inbound'), width: 100, cell: (segment) => segment.inbound_id ? <Code variant="plain" style={{ whiteSpace: 'nowrap' }}>{segment.inbound_id}</Code> : <Absent /> },
                    { key: 'address', header: t('routes.st.address'), width: 176, cell: (segment) => segment.address
                      ? <Code variant="plain" style={{ whiteSpace: 'nowrap' }}>{segment.address}</Code> : <Absent /> },
                  ]} />
                {handoff && (
                  <span style={{ color: 'var(--stratum-text-secondary)', fontSize: 'var(--stratum-text-sm)' }}>
                    {t('routes.st.handoffNote', { node: nodeLabel(handoff.node), next: nodeLabel(handoff.next) })}
                  </span>
                )}
              </div>
            );
          })}
        </div>
      ))}
    </div>
  );
}
