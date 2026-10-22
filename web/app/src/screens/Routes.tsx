import { useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, CopyButton, Drawer, EmptyState, FormActions, IconMore, IconPlus,
  IconRefresh, InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, PathChain, Row, Screen, Select, Spinner,
  StateMatrix, Switch, Table, Tag, Tooltip,
} from '@stratum/ui';
import type { PathHop, TableColumn } from '@stratum/ui';
import { getPeers } from '../api/control';
import type { PeersResponse } from '../api/types';
import { explainRoute, getRoutes, routeMutations, type RouteExplainResponse, type RouteIntentView, type RoutesResponse, type RouteUserInbound } from '../api/routes';
import { describeFailure, type FailureView } from '../api/errors';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { RouteEditor } from './routes/RouteEditor';
import { buildRouteIntent, newRouteDraft, STRATEGY_LABEL, type RouteDraft } from './routes/routeDraft';
import { useShows } from '../shell/view';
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
  const routes = read.data?.route_intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || routes?.some((route) => route.id === editing.existing!.id));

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

  const columns: TableColumn<RouteIntentView>[] = [
    { key: 'route', header: t('routes.col.route'), cell: (route) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{route.name}</strong>
      <Code variant="plain">{route.id}</Code>
    </div> },
    { key: 'kind', header: t('routes.col.kind'), width: 140, cell: (route) => route.version === 1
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
    { key: 'used', header: t('routes.col.usedBy'), cell: (route) => route.bound_inbounds.length
      ? <Row gap="var(--stratum-space-3)">{route.bound_inbounds.map((id) => <Tag key={id} size="sm">{read.data?.user_inbounds.find((item) => item.id === id)?.name || id}</Tag>)}</Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('routes.noInbound')}</span> },
    { key: 'enabled', header: t('routes.col.enabled'), width: 90, cell: (route) => <Switch checked={route.enabled} aria-label={t('routes.enableNamed', { name: route.name })} disabled={!current}
      onCheckedChange={(enabled) => reviewState(route, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('routes.col.actions'), width: 58, align: 'end', cell: (route) => (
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
  const inboundColumns: TableColumn<RouteUserInbound>[] = [
    { key: 'inbound', header: t('routes.col.inbound'), cell: (inbound) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{inbound.name || inbound.id}</strong>
      {inbound.protocol && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{inbound.protocol}</span>}
    </div> },
    { key: 'exit', header: t('routes.col.currentExit'), cell: (inbound) => inbound.route_intent_id
      ? <span>{tx('routes.exitRoute', { name: <strong>{routes?.find((route) => route.id === inbound.route_intent_id)?.name ?? inbound.route_intent_id}</strong> })}</span>
      : inbound.exit_peer ? <span>{tx('routes.exitPeer', { name: <strong>{inbound.exit_peer}</strong> })}</span> : <span style={{ color: 'var(--stratum-text-muted)' }}>{t('routes.direct')}</span> },
    { key: 'state', header: t('routes.col.state'), width: 200, cell: (inbound) => inbound.enabled
      ? <Badge size="sm" variant="success">{t('routes.enabled')}</Badge>
      : <Tooltip trigger={<Badge size="sm" variant="neutral">{t('routes.disabled')}</Badge>}>{inbound.disabled_cause || t('routes.disabled')}</Tooltip> },
    { key: 'route', header: t('routes.col.route'), width: 260, cell: (inbound) => <Select size="sm" options={routeOptions} value={inbound.route_intent_id || '@none'}
      aria-label={t('routes.routeFor', { name: inbound.name || inbound.id })} disabled={!current || !routes?.length}
      onChange={(value) => {
        const next = !value || value === '@none' ? '' : value;
        if (next !== (inbound.route_intent_id ?? '')) reviewBinding(inbound, next);
      }} /> },
  ];

  const total = routes?.length ?? 0;
  return (
    <Screen header={<PageHeader title={t('nav.routes')} description={t('routes.description')}
      meta={routes ? <Badge size="sm">{total === 1 ? t('routes.count.one') : t('routes.count.other', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('routes.notRead')}</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>{t('routes.add')}</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('routes.tryAgain')}</Button>} />}

      {shows('list') && <Card variant="outlined" padding="none">
        <CardHeader title={t('nav.routes')} headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading} onClick={() => { void read.reload(); void refresh(); }}>{t('routes.refresh')}</Button>} />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={routes ?? []} columns={columns} rowKey={(route) => route.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption={t('routes.caption')}
            emptyState={<EmptyState headingLevel={3} title={routes === null ? t('routes.empty.notRead') : t('routes.empty.none')}
              description={t(routes === null ? 'routes.empty.unknown' : read.data?.peers.some((peer) => peer.can_dial_outbound) ? 'routes.empty.add' : 'routes.empty.needPeer')}
              actions={routes !== null && !routes.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('routes.add')}</Button> : undefined} />} />
        </CardBody>
      </Card>}

      {shows('bindings') && <Card variant="outlined" padding="none">
        <CardHeader title={t('routes.exits')} headingLevel={2} padding="sm" description={t('routes.exitsHelp')} />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={read.data?.user_inbounds ?? []} columns={inboundColumns} rowKey={(inbound) => inbound.id} density="default"
            loading={read.pristine && read.loading} captionHidden caption={t('routes.exitsCaption')}
            emptyState={<EmptyState headingLevel={3} size="sm" title={t('routes.exits.none')} description={t('routes.exits.noneHelp')} />} />
        </CardBody>
      </Card>}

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
      }} onApplied={() => { closeEditor(); void refresh(); }} />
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
