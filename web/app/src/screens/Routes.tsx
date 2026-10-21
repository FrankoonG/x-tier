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
  const read = useDomainRead<RoutesResponse>('routes', getRoutes, [revision, epoch]);
  const peers = useDomainRead<PeersResponse>('peers', getPeers, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [explaining, setExplaining] = useState<Explaining | null>(null);
  const routes = read.data?.route_intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || routes?.some((route) => route.id === editing.existing!.id));

  const peerLabel = (nodeId: string) => {
    if (nodeId === read.data?.local_node_id) return 'this node';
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
    title: `${enabled ? 'Enable' : 'Disable'} ${route.name}`, confirmLabel: enabled ? 'Enable' : 'Disable',
    description: enabled
      ? 'Inbounds this route disabled are enabled again.'
      : route.bound_inbounds.length ? `Inbounds using it are disabled too: ${route.bound_inbounds.join(', ')}.` : 'No inbound uses this route.',
  });
  const reviewRemove = (route: RouteIntentView) => review({
    operation: routeMutations.remove(route.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${route.name}`, confirmLabel: 'Delete route',
    description: route.bound_inbounds.length ? 'Unbind its inbounds first; the daemon refuses to delete a route in use.' : 'The route is removed. Users and rules that name it must be changed first.',
  });
  const reviewBinding = (inbound: RouteUserInbound, routeId: string) => review({
    operation: routeId ? routeMutations.bind(inbound.id, routeId) : routeMutations.unbind(inbound.id),
    expectedRevision: read.data!.revision,
    title: routeId ? `Send ${inbound.name || inbound.id} through ${read.data!.route_intents.find((r) => r.id === routeId)?.name ?? routeId}` : `Unbind ${inbound.name || inbound.id}`,
    confirmLabel: routeId ? 'Bind route' : 'Unbind',
    destructive: !routeId,
    description: routeId
      ? (inbound.exit_peer ? `Replaces its peer exit (${inbound.exit_peer}).` : 'New connections use this route.')
      : 'The inbound is disabled until an exit is chosen again. It never falls back to direct.',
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
      const intent = buildRouteIntent(editing.draft, editing.existing, read.data);
      if (!editing.existing && routes?.some((route) => route.id === intent.id)) throw new Error('That route ID already exists.');
      mutation.open({
        operation: routeMutations.put(intent, !editing.existing), expectedRevision: editing.revision,
        title: editing.existing ? `Update ${intent.name}` : `Add ${intent.name}`,
        confirmLabel: editing.existing ? 'Apply changes' : 'Add route',
        description: editing.existing && editing.existing.bound_inbounds.length
          ? `New connections on ${editing.existing.bound_inbounds.join(', ')} use the changed route.`
          : 'Bind it to an inbound, a user or a rule to use it.',
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the route fields.');
    }
  };

  const columns: TableColumn<RouteIntentView>[] = [
    { key: 'route', header: 'Route', cell: (route) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{route.name}</strong>
      <Code variant="plain">{route.id}</Code>
    </div> },
    { key: 'kind', header: 'Kind', width: 140, cell: (route) => route.version === 1
      ? <Tag size="sm">Direct</Tag>
      : <Row gap="var(--stratum-space-3)" wrap={false}><Tag size="sm">{STRATEGY_LABEL[route.strategy]}</Tag><span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{route.paths?.length ?? 0} paths</span></Row> },
    { key: 'path', header: 'Path', cell: (route) => {
      const [first, ...rest] = routeChains(route);
      return first ? <PathChain hops={first} alternates={rest} separator="→" maxInlineHops={4} size="sm"
        overflowLabel={(count) => `${count} more ${count === 1 ? 'path' : 'paths'}`} /> : null;
    } },
    { key: 'networks', header: 'Carries', width: 110, cell: (route) => <Row gap="var(--stratum-space-3)">{route.networks.map((network) => <Badge key={network} size="xs" variant="neutral">{network.toUpperCase()}</Badge>)}</Row> },
    { key: 'auth', header: 'Exit check', width: 130, cell: (route) => route.binding_assurance === 'node_session_required'
      ? <Tooltip trigger={<Badge size="sm" variant="success">Node session</Badge>}>The exit node proves its identity before traffic flows.</Tooltip>
      : <Tooltip trigger={<Badge size="sm" variant="warning">Credential</Badge>}>The exit is reached with a shared credential; its node identity is not proven.</Tooltip> },
    { key: 'used', header: 'Used by', cell: (route) => route.bound_inbounds.length
      ? <Row gap="var(--stratum-space-3)">{route.bound_inbounds.map((id) => <Tag key={id} size="sm">{read.data?.user_inbounds.find((item) => item.id === id)?.name || id}</Tag>)}</Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>No inbound</span> },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (route) => <Switch checked={route.enabled} aria-label={`Enable ${route.name}`} disabled={!current}
      onCheckedChange={(enabled) => reviewState(route, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'Route actions', width: 58, align: 'end', cell: (route) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${route.name}`} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(route)}>Edit route</MenuItem>
        <MenuItem onSelect={() => void openExplain(route)}>Check status</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(route)}>Delete route</MenuItem>
      </Menu>
    ) },
  ];

  const routeOptions = [
    { value: '@none', label: 'No route', description: 'Use the peer exit or direct, as configured on the inbound' },
    ...(routes ?? []).map((route) => ({ value: route.id, label: route.name, description: route.enabled ? route.id : `${route.id} · disabled` })),
  ];
  const inboundColumns: TableColumn<RouteUserInbound>[] = [
    { key: 'inbound', header: 'Inbound', cell: (inbound) => <div style={{ display: 'grid', gap: 2 }}>
      <strong>{inbound.name || inbound.id}</strong>
      {inbound.protocol && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{inbound.protocol}</span>}
    </div> },
    { key: 'exit', header: 'Current exit', cell: (inbound) => inbound.route_intent_id
      ? <span>Route <strong>{routes?.find((route) => route.id === inbound.route_intent_id)?.name ?? inbound.route_intent_id}</strong></span>
      : inbound.exit_peer ? <span>Peer <strong>{inbound.exit_peer}</strong></span> : <span style={{ color: 'var(--stratum-text-muted)' }}>Direct</span> },
    { key: 'state', header: 'State', width: 200, cell: (inbound) => inbound.enabled
      ? <Badge size="sm" variant="success">Enabled</Badge>
      : <Tooltip trigger={<Badge size="sm" variant="neutral">Disabled</Badge>}>{inbound.disabled_cause || 'Disabled'}</Tooltip> },
    { key: 'route', header: 'Route', width: 260, cell: (inbound) => <Select size="sm" options={routeOptions} value={inbound.route_intent_id || '@none'}
      aria-label={`Route for ${inbound.name || inbound.id}`} disabled={!current || !routes?.length}
      onChange={(value) => {
        const next = !value || value === '@none' ? '' : value;
        if (next !== (inbound.route_intent_id ?? '')) reviewBinding(inbound, next);
      }} /> },
  ];

  const total = routes?.length ?? 0;
  return (
    <Screen header={<PageHeader title="Routes" description="Where traffic leaves the mesh, and through which relays."
      meta={routes ? <Badge size="sm">{total} {total === 1 ? 'route' : 'routes'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>Add route</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Routes" headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading} onClick={() => { void read.reload(); void refresh(); }}>Refresh</Button>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={routes ?? []} columns={columns} rowKey={(route) => route.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Configured routes"
            emptyState={<EmptyState headingLevel={3} title={routes === null ? 'Routes not read' : 'No routes yet'}
              description={routes === null ? 'The route list is unknown.' : read.data?.peers.some((peer) => peer.can_dial_outbound) ? 'Add a route to send traffic out through a peer.' : 'Add an outbound peer first; a route ends at a peer.'}
              actions={routes !== null && !routes.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>Add route</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title="Inbound exits" headingLevel={2} padding="sm" description="Which route each client inbound sends its traffic through." />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={read.data?.user_inbounds ?? []} columns={inboundColumns} rowKey={(inbound) => inbound.id} density="default"
            loading={read.pristine && read.loading} captionHidden caption="Client inbound exits"
            emptyState={<EmptyState headingLevel={3} size="sm" title="No client inbounds" description="Add an inbound for client traffic first." />} />
        </CardBody>
      </Card>

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? `Edit ${editing.existing.name}` : 'Add route'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="route-editor" variant="primary" disabled={!editorCurrent}>Review change</Button></FormActions>
        </div>}>
        {editing && read.data && <form id="route-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The routes changed. Reopen the editor to start from the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? routes?.find((route) => route.id === editing.existing!.id) ?? null : null)}>Reload editor</Button>
          </InlineMessage>}
          <RouteEditor existing={editing.existing} draft={editing.draft} catalog={read.data} peerAddresses={peers.data?.peers ?? null}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <Drawer open={explaining !== null} onOpenChange={(open) => !open && setExplaining(null)} side="right" size="md"
        title={explaining ? `${explaining.intent.name} status` : 'Route status'}>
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
  const { data, failure } = explaining;
  if (failure) return <FailureNotice failure={failure} actions={<Button size="sm" variant="default" onClick={onRetry}>Try again</Button>} />;
  if (!data) return <Row gap="var(--stratum-space-4)"><Spinner size="sm" /> Checking…</Row>;
  const runtime = data.runtime;
  const published = (runtime?.published_bindings ?? []).filter((binding) => binding.id === data.route_intent.id);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      <StateMatrix layout="stack" label="Route status" dimensions={[
        { key: 'config', label: 'Configuration', value: data.configured_candidate_available
          ? <Badge size="sm" variant="success">Usable</Badge>
          : <Tooltip trigger={<Badge size="sm" variant="danger">Not usable</Badge>}><Code variant="plain">{data.configured_error ?? 'unknown'}</Code></Tooltip> },
        { key: 'runtime', label: 'Daemon', value: runtime
          ? <span>{runtime.state} · revision {runtime.applied_revision}</span>
          : <Badge size="sm" variant="unknown">{data.runtime_error ? 'Not observed' : 'Daemon not running'}</Badge> },
        { key: 'published', label: 'In use', value: runtime
          ? (published.length ? <Badge size="sm" variant="success">Published</Badge> : <Badge size="sm" variant="neutral">Not published</Badge>)
          : null },
        { key: 'sessions', label: 'Active sessions', value: runtime ? String(runtime.active_sessions) : null },
        { key: 'inbounds', label: 'Used by', value: data.bound_inbounds.length ? data.bound_inbounds.join(', ') : 'No inbound' },
      ]} />
      {published.map((binding) => (
        <div key={binding.outbound_tag} style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
          <Row gap="var(--stratum-space-4)" wrap={false}>
            <strong>Outbound</strong><Code variant="plain">{binding.outbound_tag}</Code>
            <CopyButton value={binding.descriptor_digest} size="xs" variant="ghost" aria-label="Copy descriptor digest" />
          </Row>
          {(binding.lanes ?? []).map((lane) => (
            <Row key={lane.id} gap="var(--stratum-space-4)" wrap={false}>
              <Tag size="sm">{lane.id}</Tag>
              <span>enters at {peerLabel(lane.entry_node_id)}</span>
              <Code variant="plain">{lane.path}</Code>
            </Row>
          ))}
        </div>
      ))}
    </div>
  );
}
