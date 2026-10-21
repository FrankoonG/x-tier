import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Code, Drawer, EmptyState, Field, FormActions, IconMore, IconPlus, IconRefresh,
  InlineMessage, Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, StateMatrix, Switch, Table, Textarea, Timestamp, Tooltip,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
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
  useLive(live, status.reload);
  const now = useNow(editing !== null);
  const intents = read.data?.intents ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision;
  const localNodeId = local?.node?.node_id ?? null;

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

  const columns: TableColumn<ForwardIntent>[] = [
    { key: 'intent', header: t('forwarding.col.intent'), cell: (intent) => <Stack main={<strong>{intent.spec.id}</strong>}
      detail={<Tooltip trigger={<span tabIndex={0}>{t('forwarding.from', { node: shortNode(String(intent.spec.origin ?? '')) })}</span>}>{String(intent.spec.origin ?? '')}</Tooltip>} /> },
    { key: 'spec', header: t('forwarding.col.forwards'), cell: (intent) => <Stack main={<Code variant="plain">{specSummary(intent.spec)}</Code>}
      detail={intent.spec.target_node ? t('forwarding.to', { node: shortNode(String(intent.spec.target_node)) }) : undefined} /> },
    { key: 'expires', header: t('net.expires'), width: 150, cell: (intent) => {
      const at = Date.parse(String(intent.spec.expires_at ?? ''));
      if (!Number.isFinite(at)) return <Muted>{t('net.unknown')}</Muted>;
      return at <= Date.now()
        ? <Tooltip trigger={<Badge size="sm" variant="danger" tabIndex={0}>{t('net.expired')}</Badge>}><Timestamp value={at} size="sm" /></Tooltip>
        : <Timestamp value={at} display="relative" size="sm" />;
    } },
    { key: 'lease', header: t('forwarding.col.lease'), width: 170, cell: leaseCell },
    { key: 'enabled', header: t('net.enabled'), width: 90, cell: (intent) => <Switch checked={intent.enabled} aria-label={t('net.enableAria', { name: intent.spec.id })}
      disabled={!current} onCheckedChange={(enabled) => reviewState(intent, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('forwarding.actions'), width: 58, align: 'end', cell: (intent) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: intent.spec.id })} />}>
        <MenuItem disabled={!current} onSelect={openEditor}>{t('forwarding.replace')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(intent)}>{t('forwarding.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = intents?.length ?? 0;
  const value = parsed.value;
  const replaces = value ? intents?.some((intent) => intent.spec.id === value.id) : false;

  return (
    <Screen header={<PageHeader title={t('nav.forwarding')} description={t('forwarding.description')}
      meta={intents ? <Badge size="sm">{total === 1 ? t('forwarding.countOne') : t('forwarding.count', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={openEditor}>{t('forwarding.add')}</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title={t('forwarding.intents')} headingLevel={2} padding="sm" description={<Observed at={status.data?.observed_at} fallback={t('forwarding.leasesFallback')} />}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what={t('forwarding.liveWhat')} />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading || status.loading}
              onClick={() => { void read.reload(); void status.reload(); void refresh(); }}>{t('shell.refresh')}</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={intents ?? []} columns={columns} rowKey={(intent) => intent.spec.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption={t('forwarding.caption')}
            emptyState={<EmptyState headingLevel={3} title={t(intents === null ? 'forwarding.notReadTitle' : 'forwarding.emptyTitle')}
              description={t(intents === null ? 'net.listUnknown' : 'forwarding.emptyBody')}
              actions={intents !== null && !intents.length ? <Button variant="primary" disabled={!current} onClick={openEditor}>{t('forwarding.add')}</Button> : undefined} />} />
        </CardBody>
      </Card>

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
      }} onApplied={() => { closeEditor(); void refresh(); void status.reload(); }} />
    </Screen>
  );
}
