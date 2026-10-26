import { useEffect, useRef, useState } from 'react';
import {
  Badge, Button, ByteSize, Code, CopyButton, DataTable, DescriptionList, Drawer, EmptyState, Latency, PageHeader, Pagination, Row, Screen,
  Switch, Timestamp, Tooltip, VisuallyHidden,
} from '@stratum/ui';
import type { DataTableColumn, DescriptionItem } from '@stratum/ui';
import { getRealmTrees, type TreeList } from '../api/realms';
import { useNavigate } from '../shell/view';
import { shortNodeId } from './realms/realmView';
import { FLOW_PAGE_LIMIT, getFlows, type FlowsResponse, type ObservedFlow, type ObservedPath } from '../api/flows';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTablePrefs } from '../state/useTablePrefs';
import { FailureNotice } from '../components/FailureNotice';
import { Muted } from './rules/Facts';
import {
  clampCursor, cursorOfPage, flowKey, hasQuality, lossPercent, nsToMs, observedTime, orderedPaths, pageCount, pageOfCursor, shortHex, stateLabel, stateTone,
} from './flows/flowView';
import { useT, type MessageKey } from '../i18n';

const LIVE_INTERVAL_MS = 5000;
const NOT_OBSERVED: Record<string, MessageKey> = {
  'flow.runtime_required': 'flows.why.required',
  'flow.runtime_unavailable': 'flows.why.unavailable',
  'control.unreachable': 'flows.why.unreachable',
};

const DIRECTION: Record<string, MessageKey> = { client: 'flows.outgoing', accepted: 'flows.incoming' };

function PathLine({ path }: { path: ObservedPath }) {
  const { t } = useT();
  const loss = lossPercent(path.loss_per_thousand);
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: '2px var(--stratum-space-4)', fontSize: 'var(--stratum-text-xs)' }}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-3)', minInlineSize: '7rem' }}>
        <span aria-hidden="true" style={{
          inlineSize: 6, blockSize: 6, borderRadius: '50%', flex: 'none',
          background: path.effective ? 'var(--stratum-accent, currentColor)' : 'transparent',
          border: path.effective ? 'none' : '1px solid var(--stratum-border-strong, var(--stratum-border))',
        }} />
        <span title={t('flows.pathId', { id: path.id })}>{path.name || `#${path.id}`}</span>
        {path.effective && <VisuallyHidden>{t('flows.effective')}</VisuallyHidden>}
      </span>
      <Badge size="xs" variant={stateTone(path.state)}>{stateLabel(path.state)}</Badge>
      {hasQuality(path) ? (
        <span style={{ display: 'inline-flex', gap: 'var(--stratum-space-3)', alignItems: 'baseline' }}>
          <Latency ms={nsToMs(path.rtt_ns)} size="sm" />
          {path.jitter_ns !== undefined && <Muted>± {nsToMs(path.jitter_ns)!.toFixed(1)} ms</Muted>}
          {loss !== null && <span style={{ color: loss > 0 ? 'var(--stratum-warning-text)' : 'var(--stratum-text-muted)' }}>{t('flows.loss', { value: loss.toFixed(1) })}</span>}
        </span>
      ) : <Muted>{t('flows.notMeasured')}</Muted>}
    </div>
  );
}

/** The tree whose map shows node, and its name there; null when no tree this node is in lists it. */
function terminalOf(trees: TreeList | null | undefined, node: string): { tree: string; name: string } | null {
  for (const view of trees?.trees ?? []) {
    const found = view.nodes.find((n) => n.node_id === node);
    if (found) return { tree: view.tree, name: found.display_name || shortNodeId(found.node_id) };
  }
  return null;
}

export function Flows() {
  const { daemon, daemonError } = useControl();
  const { t } = useT();
  const [cursor, setCursor] = useState(0);
  const [live, setLive] = useState(false);
  // Runtime only: not tied to the shell's status refresh, so the table moves
  // on its own only while Live is on (A-015).
  const read = useDomainRead<FlowsResponse>('flows', () => getFlows(cursor), [cursor]);
  const prefs = useTablePrefs('flows');
  // The trees this node is in: they name the node a flow ends at and say
  // which tree's map shows it (16 §4.6).
  const trees = useDomainRead<TreeList>('realm-trees', () => getRealmTrees(), []);
  const navigate = useNavigate();
  const [open, setOpen] = useState<string | null>(null);
  const page = read.failure ? null : read.data?.flows ?? null;
  const notObserved = read.failure && NOT_OBSERVED[read.failure.code] ? t(NOT_OBSERVED[read.failure.code]!) : null;

  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void read.reload(), LIVE_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [live, read.reload]);

  // A page that emptied under us falls back to the last page that exists.
  useEffect(() => {
    if (page && !page.items.length && cursor > 0) setCursor(clampCursor(cursor, page.total, FLOW_PAGE_LIMIT));
  }, [page, cursor]);
  useEffect(() => {
    if (read.failure?.code === 'flow.runtime_unavailable' && cursor > 0) setCursor(0);
  }, [read.failure, cursor]);
  useEffect(() => {
    if (daemonError || notObserved) setLive(false);
  }, [daemonError, notObserved]);
  // Look again when the daemon stops or starts answering, so the table never
  // outlives the daemon that reported it.
  const wasAbsent = useRef(!!daemonError);
  useEffect(() => {
    if (wasAbsent.current !== !!daemonError) void read.reload();
    wasAbsent.current = !!daemonError;
  }, [daemonError, read.reload]);

  const columns: DataTableColumn<ObservedFlow>[] = [
    { key: 'flow', header: t('flows.col.flow'), width: 170, hideable: false, cell: (flow) => (
      <Row gap="var(--stratum-space-2)" wrap={false} align="center">
        <Code variant="plain" title={flow.id} style={{ whiteSpace: 'nowrap' }}>{shortHex(flow.id)}</Code>
        <CopyButton value={flow.id} size="xs" variant="ghost" label={t('flows.copyId')} />
      </Row>
    ) },
    { key: 'direction', header: t('flows.col.direction'), width: 104, cell: (flow) => <Badge size="sm" variant="neutral" outline>{DIRECTION[flow.direction] ? t(DIRECTION[flow.direction]!) : flow.direction}</Badge> },
    { key: 'state', header: t('flows.col.state'), width: 120, cell: (flow) => <Badge size="sm" variant={stateTone(flow.state)} dot>{stateLabel(flow.state)}</Badge> },
    { key: 'peer', header: t('flows.col.peer'), width: 150, cell: (flow) => flow.peer_runtime
      ? <Code variant="plain" title={flow.peer_runtime} style={{ whiteSpace: 'nowrap' }}>{shortHex(flow.peer_runtime)}</Code>
      : <Muted>{t('flows.notReported')}</Muted> },
    { key: 'created', header: t('flows.col.created'), width: 120, cell: (flow) => {
      const created = observedTime(flow.created_at);
      return <span style={{ whiteSpace: 'nowrap' }}>{created ? <Timestamp value={created} display="relative" size="sm" /> : <Muted>{t('flows.notReported')}</Muted>}</span>;
    } },
    { key: 'paths', header: t('flows.col.paths'), cell: (flow) => flow.paths.length
      ? <div style={{ display: 'grid', gap: 'var(--stratum-space-2)', minInlineSize: '22rem' }}>{orderedPaths(flow.paths).map((path) => <PathLine key={path.id} path={path} />)}</div>
      : <Muted>{t('flows.noPaths')}</Muted> },
    { key: 'acked', header: t('flows.col.delivered'), width: 110, align: 'end', cell: (flow) => flow.root_acked_application_bytes !== undefined
      ? <ByteSize bytes={flow.root_acked_application_bytes} size="sm" />
      : <Tooltip trigger={<span tabIndex={0}><Muted>—</Muted></span>}>{t(flow.stats_available ? 'flows.notAttributable' : 'flows.statsNotObserved')}</Tooltip> },
  ];

  const chosen = page?.items.find((flow) => flowKey(flow) === open) ?? null;
  const terminal = chosen?.terminal_node ? terminalOf(trees.data, chosen.terminal_node) : null;
  const detail = (flow: ObservedFlow): DescriptionItem[] => {
    const created = observedTime(flow.created_at);
    const items: DescriptionItem[] = [
      { key: 'id', label: t('flows.field.id'), value: (
        <Row gap="var(--stratum-space-2)" wrap={false} align="center">
          <Code variant="plain" title={flow.id}>{shortHex(flow.id)}</Code>
          <CopyButton value={flow.id} size="xs" variant="ghost" label={t('flows.copyId')} />
        </Row>
      ) },
      { key: 'direction', label: t('flows.col.direction'), value: DIRECTION[flow.direction] ? t(DIRECTION[flow.direction]!) : flow.direction },
      { key: 'state', label: t('flows.col.state'), value: <Badge size="sm" variant={stateTone(flow.state)} dot>{stateLabel(flow.state)}</Badge> },
    ];
    if (flow.route) items.push({ key: 'route', label: t('flows.field.route'), value: <Code variant="plain">{flow.route}</Code> });
    if (flow.terminal_node) items.push({ key: 'terminal', label: t('flows.field.terminal'), value: terminal
      ? <Row gap="var(--stratum-space-3)" wrap={false}><span>{terminal.name}</span><Code variant="plain" style={{ color: 'var(--stratum-text-muted)' }}>{shortNodeId(flow.terminal_node)}</Code></Row>
      : <Code variant="plain">{shortNodeId(flow.terminal_node)}</Code> });
    items.push({ key: 'peer', label: t('flows.col.peer'), value: flow.peer_runtime
      ? <Code variant="plain" title={flow.peer_runtime}>{shortHex(flow.peer_runtime)}</Code> : <Muted>{t('flows.notReported')}</Muted> });
    items.push({ key: 'created', label: t('flows.col.created'), value: created ? <Timestamp value={created} display="absolute" size="sm" /> : <Muted>{t('flows.notReported')}</Muted> });
    if (flow.root_acked_application_bytes !== undefined) items.push({ key: 'delivered', label: t('flows.col.delivered'), value: <ByteSize bytes={flow.root_acked_application_bytes} size="sm" /> });
    if (flow.migration_count !== undefined) items.push({ key: 'migrations', label: t('flows.field.migrations'), value: String(flow.migration_count) });
    items.push({ key: 'paths', label: t('flows.col.paths'), value: flow.paths.length
      ? <div style={{ display: 'grid', gap: 'var(--stratum-space-3)' }}>{orderedPaths(flow.paths).map((path) => <PathLine key={path.id} path={path} />)}</div>
      : <Muted>{t('flows.noPaths')}</Muted> });
    return items;
  };

  const total = page?.total ?? null;
  const pages = total === null ? 1 : pageCount(total, FLOW_PAGE_LIMIT);
  const daemonAbsent = !!daemonError || notObserved !== null;

  return (
    <Screen header={<PageHeader title={t('nav.flows')}
      description={page ? <>{t('flows.description')} {t('flows.observed')} <Timestamp value={page.observed_at} display="relative" size="sm" /></> : t('flows.description')}
      meta={total !== null ? <Badge size="sm">{total === 1 ? t('flows.countOne') : t('flows.countMany', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('flows.notObserved')}</Badge>}
      actions={<Switch size="sm" checked={live} onCheckedChange={setLive} disabled={!daemon || daemonAbsent}>{t('flows.live')}</Switch>} />}>
      {read.failure && !notObserved && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('flows.tryAgain')}</Button>} />}

      {/* The daemon pages flows, so the table shows one page as read and the
        * page controls below move the read, not a slice of it. */}
      <DataTable data={page?.items ?? []} columns={columns} rowKey={flowKey} {...prefs} stackBelow={720}
        onRowClick={(flow) => setOpen(flowKey(flow))} activeRowKey={open}
        pagination={false} loading={read.pristine && read.loading} aria-label={t('flows.table')}
        emptyState={<EmptyState headingLevel={2} size="sm"
          title={t(page ? 'flows.empty.none' : 'flows.notObserved')}
          description={page ? t('flows.empty.nothing')
            : notObserved ?? (daemonError ? t('flows.why.unreachable') : read.failure?.title ?? t('flows.empty.notReadYet'))} />} />
      {page && pages > 1 && (
        <Pagination pageCount={pages} page={pageOfCursor(cursor, FLOW_PAGE_LIMIT)} size="sm" totalItems={page.total}
          onPageChange={(next) => setCursor(cursorOfPage(next, FLOW_PAGE_LIMIT))}
          renderSummary={({ totalItems }) => t('flows.range', { from: cursor + 1, to: cursor + page.items.length, total: totalItems ?? page.total })}
          label={t('flows.pages')} />
      )}
      {/* Read-only: a flow has no writes. Its one action is navigation to
        * the map at the node it ends at, with the way drawn (R6, 16 §4.6). */}
      <Drawer open={chosen !== null} onOpenChange={(next) => !next && setOpen(null)} side="right" size="md"
        title={chosen ? t('flows.drawerTitle', { id: shortHex(chosen.id) }) : ''}
        description={chosen ? t(chosen.direction === 'accepted' ? 'flows.drawerAccepted' : 'flows.drawerClient') : undefined}
        actions={terminal && chosen?.terminal_node ? (
          <Button size="sm" variant="default"
            onClick={() => navigate('map', null, `tree=${encodeURIComponent(terminal.tree)}&node=${encodeURIComponent(chosen.terminal_node!)}`)}>
            {t('flows.showOnMap')}
          </Button>
        ) : undefined}>
        {chosen && <DescriptionList layout="inline" labelWidth="8rem" items={detail(chosen)} />}
      </Drawer>
    </Screen>
  );
}
