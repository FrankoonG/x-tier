import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, ByteSize, Code, DataTable, Drawer, EmptyState, FacetMenu, Field, FormActions, IconMore, IconPlus,
  InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, SearchInput, SelectionActions, StateMatrix, Switch, Textarea,
  Timestamp, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import {
  forwardingMutations, getForwarding, getForwardingStatus, type ForwardIntent, type ForwardLease, type ForwardingResponse,
  type ForwardingStatusResponse,
} from '../api/forwarding';
import { useT } from '../i18n';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { useTablePrefs } from '../state/useTablePrefs';
import { parseIntent, specSummary, type ParsedIntent } from './forwarding/forwardingDraft';
import { LiveSwitch, Muted, NotObserved, Observed, PreviewRows, Small, StateBadge, Stack, field, shortNode, useLive } from './network/common';

interface Editing { revision: number; text: string }

function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  return now;
}

export function Forwarding() {
  const { t } = useT();
  const { revision, revisionRead, epoch, refresh, local, daemon, daemonError } = useControl();
  const read = useDomainRead<ForwardingResponse>('forwarding', getForwarding, [revision, epoch]);
  const status = useDomainRead<ForwardingStatusResponse>('forwarding-status', getForwardingStatus, [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  const [query, setQuery] = useState('');
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('forwarding');
  useLive(live, status.reload);
  const now = useNow(editing !== null);
  const intents = read.data?.intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision;
  const localNodeId = local?.node?.node_id ?? null;

  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (intents ?? []).filter((intent) => {
      if (statusFacets.size && !statusFacets.has(intent.enabled ? 'enabled' : 'disabled')) return false;
      return !search || [intent.spec.id, specSummary(intent.spec)].some((value) => value.toLowerCase().includes(search));
    });
  }, [intents, query, statusFacets]);

  const leases = useMemo(() => new Map((status.data?.forwarding.leases ?? []).map((lease) => [lease.handle.id, lease])), [status.data]);
  const failures = status.data?.forwarding.failures ?? {};
  const runtimeObserved = status.data !== null && status.failure === null;
  const ownerUnavailable = status.data?.forwarding.state === 'unavailable';

  const parsed = useMemo((): { value: ParsedIntent | null; error: string | null } => {
    if (!editing?.text.trim()) return { value: null, error: null };
    try { return { value: parseIntent(editing.text, localNodeId, now), error: null }; } catch (error) { return { value: null, error: error instanceof Error ? error.message : String(error) }; }
  }, [editing?.text, localNodeId, now]);

  const openEditor = () => {
    if (!current || !read.data) return;
    setEditing({ revision: read.data.revision, text: '' });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: MutationSpec) => { if (current) mutation.open(spec); };
  const yesNo = (value: unknown) => (typeof value === 'boolean' ? t(value ? 'net.yes' : 'net.no') : undefined);
  const text = (value: unknown) => (typeof value === 'string' ? value : undefined);

  const reviewState = (intent: ForwardIntent, enabled: boolean) => review({
    operation: forwardingMutations.state(intent.spec.id, enabled), expectedRevision: read.data!.revision,
    title: t(enabled ? 'net.enableTitle' : 'net.disableTitle', { name: intent.spec.id }), confirmLabel: t(enabled ? 'net.enable' : 'net.disable'),
    description: t(enabled ? 'forwarding.enableDesc' : 'forwarding.disableDesc'),
    summarise: (payload) => <PreviewRows rows={[[t('net.id'), text(field(payload, 'result', 'id'))], [t('net.enabled'), yesNo(field(payload, 'result', 'enabled'))]]} />,
  });
  const reviewRemove = (intent: ForwardIntent) => review({
    operation: forwardingMutations.remove(intent.spec.id), expectedRevision: read.data!.revision, destructive: true,
    title: t('net.deleteTitle', { name: intent.spec.id }), confirmLabel: t('forwarding.delete'), description: t('forwarding.deleteDesc'),
    summarise: (payload) => <PreviewRows rows={[[t('net.removes'), text(field(payload, 'result', 'id'))]]} />,
  });

  type Bulk = 'enable' | 'disable' | 'delete';
  const checkedIntents = (intents ?? []).filter((intent) => checked.has(intent.spec.id));
  const bulkTargets = (kind: Bulk) => kind === 'enable' ? checkedIntents.filter((intent) => !intent.enabled)
    : kind === 'disable' ? checkedIntents.filter((intent) => intent.enabled) : checkedIntents;
  const bulk = (kind: Bulk) => reviewBulk({
    targets: bulkTargets(kind), label: (intent) => intent.spec.id, expectedRevision: read.data?.revision, destructive: kind === 'delete',
    operation: (intent) => kind === 'delete' ? forwardingMutations.remove(intent.spec.id) : forwardingMutations.state(intent.spec.id, kind === 'enable'),
    single: (intent) => kind === 'delete' ? reviewRemove(intent) : reviewState(intent, kind === 'enable'),
    title: (count) => t(`forwarding.bulk.${kind}`, { count }),
    confirmLabel: t(kind === 'enable' ? 'net.enable' : kind === 'disable' ? 'net.disable' : 'forwarding.delete'),
    help: t(kind === 'enable' ? 'forwarding.enableDesc' : kind === 'disable' ? 'forwarding.disableDesc' : 'forwarding.deleteDesc'),
  }, review, t);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent) return;
    try {
      const value = parseIntent(editing.text, localNodeId);
      const exists = intents?.some((intent) => intent.spec.id === value.id) ?? false;
      mutation.open({
        operation: forwardingMutations.put(value.id, value.intent, !exists), expectedRevision: editing.revision,
        title: exists ? t('forwarding.replaceTitle', { id: value.id }) : t('net.addTitle', { name: value.id }),
        confirmLabel: t(exists ? 'forwarding.replaceConfirm' : 'forwarding.addConfirm'),
        description: t('forwarding.reviewDesc', { summary: specSummary(value.spec), origin: shortNode(String(value.spec.origin ?? '')) }),
        summarise: (payload) => <PreviewRows rows={[
          [t('net.id'), text(field(payload, 'result', 'id'))],
          [t('forwarding.col.forwards'), specSummary(value.spec)],
          [t('forwarding.col.intent'), field(payload, 'result', 'created') === true ? t('forwarding.created') : field(payload, 'result', 'created') === false ? t('forwarding.replaced') : undefined],
          [t('net.enabled'), yesNo(field(payload, 'result', 'enabled'))],
          [t('forwarding.signature'), field(payload, 'result', 'signature_checked') === false ? t('forwarding.signatureLater') : undefined],
        ]} />,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('forwarding.checkIntent'));
    }
  };

  const leaseCell = (intent: ForwardIntent) => {
    if (!runtimeObserved) return <NotObserved failure={status.failure} />;
    if (ownerUnavailable) return <NotObserved label={t('forwarding.ownerUnavailable')} />;
    const lease: ForwardLease | undefined = leases.get(intent.spec.id);
    const failure = failures?.[intent.spec.id];
    if (lease) {
      return <Stack main={<StateBadge state={lease.state} />}
        detail={lease.counters_available ? <>{t('forwarding.flows', { count: lease.active_flows })} · <ByteSize bytes={lease.bytes} base="decimal" size="sm" /></> : t('forwarding.flows', { count: lease.active_flows })} />;
    }
    if (failure) return <StateBadge state="failed" note={failure.replaceAll('_', ' ')} />;
    return <Muted>{t(intent.enabled ? 'forwarding.noLease' : 'forwarding.off')}</Muted>;
  };

  const expiresAt = (intent: ForwardIntent) => Date.parse(String(intent.spec.expires_at ?? ''));
  const columns: DataTableColumn<ForwardIntent>[] = [
    { key: 'intent', header: t('forwarding.col.intent'), value: (intent) => intent.spec.id, hideable: false, cell: (intent) => <Stack main={<strong>{intent.spec.id}</strong>}
      detail={<Tooltip trigger={<span tabIndex={0}>{t('forwarding.from', { node: shortNode(String(intent.spec.origin ?? '')) })}</span>}>{String(intent.spec.origin ?? '')}</Tooltip>} /> },
    { key: 'spec', header: t('forwarding.col.forwards'), value: (intent) => specSummary(intent.spec), cell: (intent) => <Stack main={<Code variant="plain">{specSummary(intent.spec)}</Code>}
      detail={intent.spec.target_node ? t('forwarding.to', { node: shortNode(String(intent.spec.target_node)) }) : undefined} /> },
    { key: 'expires', header: t('net.expires'), width: 150, value: expiresAt, cell: (intent) => {
      const at = expiresAt(intent);
      if (!Number.isFinite(at)) return <Muted>{t('net.unknown')}</Muted>;
      return at <= Date.now()
        ? <Tooltip trigger={<Badge size="sm" variant="danger" tabIndex={0}>{t('net.expired')}</Badge>}><Timestamp value={at} size="sm" /></Tooltip>
        : <Timestamp value={at} display="relative" size="sm" />;
    } },
    { key: 'lease', header: t('forwarding.col.lease'), width: 170, cell: leaseCell },
    { key: 'enabled', header: t('net.enabled'), width: 90, hideable: false, cell: (intent) => <Switch checked={intent.enabled} aria-label={t('net.enableAria', { name: intent.spec.id })}
      disabled={!current} onCheckedChange={(enabled) => reviewState(intent, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('forwarding.actions'), width: 58, align: 'end', hideable: false, cell: (intent) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: intent.spec.id })} />}>
        <MenuItem disabled={!current} onSelect={openEditor}>{t('forwarding.replace')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(intent)}>{t('forwarding.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = intents?.length ?? 0;
  const enabledCount = (intents ?? []).filter((intent) => intent.enabled).length;
  const value = parsed.value;
  const replaces = value ? intents?.some((intent) => intent.spec.id === value.id) : false;
  const filtering = statusFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('forwarding.filterPlaceholder')} aria-label={t('forwarding.filter')} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('net.enabled'), count: intents ? enabledCount : null },
        { value: 'disabled', label: t('net.disabled'), count: intents ? total - enabledCount : null },
      ]} />
      {filtering && <Button size="sm" variant="ghost" onClick={() => { setStatusFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>}
      <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what={t('forwarding.liveWhat')} />
      <Muted><Observed at={status.data?.observed_at} fallback={t('forwarding.leasesFallback')} /></Muted>
    </>
  );

  return (
    <Screen header={<PageHeader title={t('nav.forwarding')} description={t('forwarding.description')}
      meta={intents ? <Badge size="sm">{total === 1 ? t('forwarding.countOne') : t('forwarding.count', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>}
      actions={<>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" disabled={!current || !bulkTargets('enable').length} onClick={() => bulk('enable')}>{t('net.enable')}</Button>
          <Button size="sm" disabled={!current || !bulkTargets('disable').length} onClick={() => bulk('disable')}>{t('net.disable')}</Button>
          <Button size="sm" variant="danger-subtle" disabled={!current} onClick={() => bulk('delete')}>{t('forwarding.delete')}</Button>
        </SelectionActions>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={openEditor}>{t('forwarding.add')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}

      <DataTable data={visible} columns={columns} rowKey={(intent) => intent.spec.id} {...prefs} stackBelow={720} toolbar={toolbar}
        selected={checked} onSelectedChange={setChecked} labelSelectRow={(intent) => t('forwarding.selectNamed', { name: intent.spec.id })}
        resetPageKey={`${query}|${[...statusFacets].join()}`}
        loading={read.pristine && read.loading} aria-label={t('forwarding.caption')}
        emptyState={<EmptyState headingLevel={3}
          title={t(intents === null ? 'forwarding.notReadTitle' : intents.length ? 'forwarding.noMatchTitle' : 'forwarding.emptyTitle')}
          description={t(intents === null ? 'net.listUnknown' : intents.length ? 'forwarding.noMatchBody' : 'forwarding.emptyBody')}
          actions={intents !== null && !intents.length ? <Button variant="primary" disabled={!current} onClick={openEditor}>{t('forwarding.add')}</Button> : undefined} />} />

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={t('forwarding.drawerTitle')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('net.cancel')}</Button>
          <Button type="submit" form="forward-editor" variant="primary" disabled={!editorCurrent || !value}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {editing && <form id="forward-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">{t('forwarding.changed')}</InlineMessage>}
          <InlineMessage variant="info">{t('forwarding.hint')}</InlineMessage>
          <Field label={t('forwarding.field')} required description={t('forwarding.fieldDesc')} error={parsed.error ?? undefined}>
            <Textarea value={editing.text} monospace rows={12} fullWidth spellCheck={false} aria-label={t('forwarding.field')}
              placeholder={'{"enabled": true, "spec": {…}, "manifest": {…}}'}
              onChange={(event) => { setEditing({ ...editing, text: event.currentTarget.value }); setFormError(null); }} />
          </Field>
          {value && (
            <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
              <StateMatrix layout="stack" size="sm" label={t('forwarding.contents')} dimensions={[
                { key: 'id', label: t('net.id'), value: <Row gap="var(--stratum-space-3)" wrap={false}><Code variant="plain">{value.id}</Code>{replaces && <Badge size="xs" variant="warning">{t('forwarding.replacesSaved')}</Badge>}</Row> },
                { key: 'forward', label: t('forwarding.col.forwards'), value: specSummary(value.spec) },
                { key: 'origin', label: t('forwarding.origin'), value: <Code variant="plain">{String(value.spec.origin ?? '')}</Code> },
                { key: 'target', label: t('forwarding.targetNode'), value: value.spec.target_node ? <Code variant="plain">{String(value.spec.target_node)}</Code> : null },
                { key: 'enabled', label: t('net.enabled'), value: t(value.enabled ? 'net.yes' : 'net.no') },
                { key: 'expires', label: t('net.expires'), status: value.expiresIn !== null && value.expiresIn <= 10 ? 'failed' : undefined,
                  value: value.expiresIn === null ? null : value.expiresIn > 0 ? t('net.inSeconds', { count: value.expiresIn }) : t('net.expired') },
              ]} />
              {value.problems.map((problem) => <InlineMessage key={problem} variant="warning">{problem}</InlineMessage>)}
              <Small>{t('forwarding.signatureNote')}</Small>
            </div>
          )}
        </form>}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); void status.reload(); }} />
    </Screen>
  );
}
