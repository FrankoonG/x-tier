import { useEffect, useRef, useState } from 'react';
import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Code, CopyButton, EmptyState, IconRefresh, Latency, PageHeader, Pagination, Row, Screen,
  Switch, Table, Timestamp, Tooltip, VisuallyHidden,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { FLOW_PAGE_LIMIT, getFlows, type FlowsResponse, type ObservedFlow, type ObservedPath } from '../api/flows';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { FailureNotice } from '../components/FailureNotice';
import { Muted } from './rules/Facts';
import {
  clampCursor, cursorOfPage, hasQuality, lossPercent, nsToMs, observedTime, orderedPaths, pageCount, pageOfCursor, shortHex, stateLabel, stateTone,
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

export function Flows() {
  const { daemon, daemonError } = useControl();
  const { t } = useT();
  const [cursor, setCursor] = useState(0);
  const [live, setLive] = useState(false);
  // Runtime only: not tied to the shell's status refresh, so the table moves
  // on its own only while Live is on (A-015).
  const read = useDomainRead<FlowsResponse>('flows', () => getFlows(cursor), [cursor]);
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

  const columns: TableColumn<ObservedFlow>[] = [
    { key: 'flow', header: t('flows.col.flow'), width: 170, cell: (flow) => (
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

  const total = page?.total ?? null;
  const pages = total === null ? 1 : pageCount(total, FLOW_PAGE_LIMIT);
  const daemonAbsent = !!daemonError || notObserved !== null;

  return (
    <Screen header={<PageHeader title={t('nav.flows')} description={t('flows.description')}
      meta={total !== null ? <Badge size="sm">{total === 1 ? t('flows.countOne') : t('flows.countMany', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('flows.notObserved')}</Badge>} />}>
      {read.failure && !notObserved && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('flows.tryAgain')}</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title={t('flows.cardTitle')} headingLevel={2} padding="sm"
          description={page ? <>{t('flows.observed')} <Timestamp value={page.observed_at} display="relative" size="sm" /></> : t('flows.fromDaemon')}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)', fontSize: 'var(--stratum-text-sm)' }}>
              <Switch checked={live} onCheckedChange={setLive} aria-label={t('flows.liveLabel')} disabled={!daemon || daemonAbsent} /> {t('flows.live')}
            </label>
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading} onClick={() => void read.reload()}>{t('flows.refresh')}</Button>
          </Row>} />
        {page?.items.length || (read.pristine && read.loading)
          ? <CardBody padding="none" scroll scrollOrientation="both">
              <Table data={page?.items ?? []} columns={columns} rowKey={(flow) => `${flow.direction}:${flow.id}`} density="compact" stickyHeader
                loading={read.pristine && read.loading} aria-label={t('flows.table')} />
            </CardBody>
          : <CardBody padding="sm">
              <EmptyState headingLevel={3} size="sm"
                title={t(page ? 'flows.empty.none' : 'flows.notObserved')}
                description={page ? t('flows.empty.nothing')
                  : notObserved ?? (daemonError ? t('flows.why.unreachable') : read.failure?.title ?? t('flows.empty.notReadYet'))} />
            </CardBody>}
        {page && pages > 1 && (
          <div style={{ padding: 'var(--stratum-space-4) var(--stratum-space-6)', borderBlockStart: '1px solid var(--stratum-border-subtle)' }}>
            <Pagination pageCount={pages} page={pageOfCursor(cursor, FLOW_PAGE_LIMIT)} size="sm" totalItems={page.total}
              onPageChange={(next) => setCursor(cursorOfPage(next, FLOW_PAGE_LIMIT))}
              renderSummary={({ totalItems }) => t('flows.range', { from: cursor + 1, to: cursor + page.items.length, total: totalItems ?? page.total })}
              label={t('flows.pages')} />
          </div>
        )}
      </Card>
    </Screen>
  );
}
