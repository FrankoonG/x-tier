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
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { parseIntent, specSummary, type ParsedIntent } from './forwarding/forwardingDraft';
import { LiveSwitch, Muted, NotObserved, Observed, Small, StateBadge, Stack, shortNode, useLive } from './network/common';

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

  const reviewState = (intent: ForwardIntent, enabled: boolean) => review({
    operation: forwardingMutations.state(intent.spec.id, enabled), expectedRevision: read.data!.revision,
    title: `${enabled ? 'Enable' : 'Disable'} ${intent.spec.id}`, confirmLabel: enabled ? 'Enable' : 'Disable',
    description: enabled ? 'The daemon verifies the signature before it opens the listener.' : 'The listener closes and its flows end.',
  });
  const reviewRemove = (intent: ForwardIntent) => review({
    operation: forwardingMutations.remove(intent.spec.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${intent.spec.id}`, confirmLabel: 'Delete intent', description: 'The listener closes. The origin node must sign a new intent to restore it.',
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent) return;
    try {
      const value = parseIntent(editing.text, localNodeId);
      const exists = intents?.some((intent) => intent.spec.id === value.id) ?? false;
      mutation.open({
        operation: forwardingMutations.put(value.id, value.intent, !exists), expectedRevision: editing.revision,
        title: exists ? `Replace ${value.id}` : `Add ${value.id}`, confirmLabel: exists ? 'Replace intent' : 'Add intent',
        description: `${specSummary(value.spec)}. Signed by ${shortNode(String(value.spec.origin ?? ''))}; the daemon checks the signature when it installs it.`,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the intent.');
    }
  };

  const leaseCell = (intent: ForwardIntent) => {
    if (!runtimeObserved) return <NotObserved failure={status.failure} />;
    if (ownerUnavailable) return <NotObserved label="Owner unavailable" />;
    const lease: ForwardLease | undefined = leases.get(intent.spec.id);
    const failure = failures?.[intent.spec.id];
    if (lease) {
      return <Stack main={<StateBadge state={lease.state} />}
        detail={lease.counters_available ? <>{lease.active_flows} flows · <ByteSize bytes={lease.bytes} base="decimal" size="sm" /></> : `${lease.active_flows} flows`} />;
    }
    if (failure) return <StateBadge state="failed" note={failure.replaceAll('_', ' ')} />;
    return <Muted>{intent.enabled ? 'No lease' : 'Off'}</Muted>;
  };

  const columns: TableColumn<ForwardIntent>[] = [
    { key: 'intent', header: 'Intent', cell: (intent) => <Stack main={<strong>{intent.spec.id}</strong>}
      detail={<Tooltip trigger={<span tabIndex={0}>from {shortNode(String(intent.spec.origin ?? ''))}</span>}>{String(intent.spec.origin ?? '')}</Tooltip>} /> },
    { key: 'spec', header: 'Forwards', cell: (intent) => <Stack main={<Code variant="plain">{specSummary(intent.spec)}</Code>}
      detail={intent.spec.target_node ? `to ${shortNode(String(intent.spec.target_node))}` : undefined} /> },
    { key: 'expires', header: 'Expires', width: 150, cell: (intent) => {
      const at = Date.parse(String(intent.spec.expires_at ?? ''));
      if (!Number.isFinite(at)) return <Muted>Unknown</Muted>;
      return at <= Date.now()
        ? <Tooltip trigger={<Badge size="sm" variant="danger" tabIndex={0}>Expired</Badge>}><Timestamp value={at} size="sm" /></Tooltip>
        : <Timestamp value={at} display="relative" size="sm" />;
    } },
    { key: 'lease', header: 'Lease', width: 170, cell: leaseCell },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (intent) => <Switch checked={intent.enabled} aria-label={`Enable ${intent.spec.id}`}
      disabled={!current} onCheckedChange={(enabled) => reviewState(intent, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'Intent actions', width: 58, align: 'end', cell: (intent) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${intent.spec.id}`} />}>
        <MenuItem disabled={!current} onSelect={openEditor}>Replace with a new signed intent</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(intent)}>Delete intent</MenuItem>
      </Menu>
    ) },
  ];

  const total = intents?.length ?? 0;
  const value = parsed.value;
  const replaces = value ? intents?.some((intent) => intent.spec.id === value.id) : false;

  return (
    <Screen header={<PageHeader title="Forwarding" description="Ports this node forwards on behalf of other nodes."
      meta={intents ? <Badge size="sm">{total} {total === 1 ? 'intent' : 'intents'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={openEditor}>Add intent</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Intents" headingLevel={2} padding="sm" description={<Observed at={status.data?.observed_at} fallback="Leases are read from the running daemon." />}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what="leases" />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading || status.loading}
              onClick={() => { void read.reload(); void status.reload(); void refresh(); }}>Refresh</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={intents ?? []} columns={columns} rowKey={(intent) => intent.spec.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Forwarding intents"
            emptyState={<EmptyState headingLevel={3} title={intents === null ? 'Intents not read' : 'No forwarding intents'}
              description={intents === null ? 'The intent list is unknown.' : 'An origin node signs an intent; paste it here to forward for it.'}
              actions={intents !== null && !intents.length ? <Button variant="primary" disabled={!current} onClick={openEditor}>Add intent</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title="Add signed intent"
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="forward-editor" variant="primary" disabled={!editorCurrent || !value}>Review change</Button></FormActions>
        </div>}>
        {editing && <form id="forward-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">The intents changed. Close and reopen the editor.</InlineMessage>}
          <InlineMessage variant="info">Intents are signed by the origin node and expire within a minute. Paste and apply right away.</InlineMessage>
          <Field label="Signed intent" required description="The JSON document from the origin node, unchanged." error={parsed.error ?? undefined}>
            <Textarea value={editing.text} monospace rows={12} fullWidth spellCheck={false} aria-label="Signed intent"
              placeholder={'{"enabled": true, "spec": {…}, "manifest": {…}}'}
              onChange={(event) => { setEditing({ ...editing, text: event.currentTarget.value }); setFormError(null); }} />
          </Field>
          {value && (
            <div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
              <StateMatrix layout="stack" size="sm" label="Intent contents" dimensions={[
                { key: 'id', label: 'ID', value: <Row gap="var(--stratum-space-3)" wrap={false}><Code variant="plain">{value.id}</Code>{replaces && <Badge size="xs" variant="warning">Replaces saved</Badge>}</Row> },
                { key: 'forward', label: 'Forwards', value: specSummary(value.spec) },
                { key: 'origin', label: 'Origin', value: <Code variant="plain">{String(value.spec.origin ?? '')}</Code> },
                { key: 'target', label: 'Target node', value: value.spec.target_node ? <Code variant="plain">{String(value.spec.target_node)}</Code> : null },
                { key: 'enabled', label: 'Enabled', value: value.enabled ? 'Yes' : 'No' },
                { key: 'expires', label: 'Expires', status: value.expiresIn !== null && value.expiresIn <= 10 ? 'failed' : undefined,
                  value: value.expiresIn === null ? null : value.expiresIn > 0 ? `in ${value.expiresIn} s` : 'Expired' },
              ]} />
              {value.problems.map((problem) => <InlineMessage key={problem} variant="warning">{problem}</InlineMessage>)}
              <Small>The signature is checked by the daemon, not by the panel.</Small>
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
