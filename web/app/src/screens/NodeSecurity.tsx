import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Card, CardBody, CardHeader, Code, Drawer, EmptyState, Field, Fieldset, FormActions, FormGrid, IconMore, IconPlus,
  IconRefresh, InlineMessage, Input, Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, SegmentedControl, Select, Switch, Table,
  Tag, Tooltip,
} from '@stratum/ui';
import type { SelectOption, TableColumn } from '@stratum/ui';
import {
  getNodeSecurity, getNodeSecurityStatus, nodeSecurityMutations, type CredentialMode, type NodeSecurityEntry,
  type NodeSecurityResponse, type NodeSecurityStatusResponse,
} from '../api/nodeSecurity';
import { getInbounds, getPeers } from '../api/control';
import type { InboundConfig, InboundsResponse, PeersResponse } from '../api/types';
import { getBooks, type BooksResponse } from '../api/books';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import {
  CREDENTIAL_MODE_LABEL, acceptsInbound, buildBinding, carrierId, dialsOutbound, newBindingDraft, nodeCarriers, type BindingDraft,
} from './nodeSecurity/nodeSecurityDraft';
import { LiveSwitch, Muted, NotObserved, Observed, Small, StateBadge, Stack, shortHex, useLive } from './network/common';

interface Editing { existing: NodeSecurityEntry | null; revision: number; draft: BindingDraft }

const RELAY_NOTE = 'Lets other nodes relay traffic through this node.';

export function NodeSecurity() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const read = useDomainRead<NodeSecurityResponse>('node-security', getNodeSecurity, [revision, epoch]);
  const peers = useDomainRead<PeersResponse>('ns-peers', getPeers, [revision, epoch]);
  const inbounds = useDomainRead<InboundsResponse>('ns-inbounds', getInbounds, [revision, epoch]);
  const books = useDomainRead<BooksResponse>('ns-books', getBooks, [epoch]);
  const status = useDomainRead<NodeSecurityStatusResponse>('ns-status', () => getNodeSecurityStatus(''), [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  useLive(live, status.reload);
  const bindings = read.data?.bindings ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || bindings?.some((entry) => entry.id === editing.existing!.id));
  const peerList = peers.data?.peers ?? [];
  const inboundList = inbounds.data?.inbounds ?? [];
  const statusById = useMemo(() => new Map((status.data?.node_security.bindings ?? []).map((row) => [row.id, row])), [status.data]);
  const bookName = (id: string) => books.data?.books.find((book) => book.book_id === id)?.profile.display_name || books.data?.books.find((book) => book.book_id === id)?.name;

  const openEditor = (existing: NodeSecurityEntry | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newBindingDraft(existing) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: MutationSpec) => { if (current) mutation.open(spec); };
  const catalog = { peers: peerList, inbounds: inboundList, bindings: bindings ?? [] };

  const describe = (binding: { allow_relay?: boolean; enabled: boolean }) => [
    binding.enabled ? 'Connections to this peer require book verification.' : 'The binding is saved but not enforced.',
    binding.allow_relay ? RELAY_NOTE : 'No relaying through this node.',
  ].join(' ');

  const reviewEnabled = (entry: NodeSecurityEntry, enabled: boolean) => {
    try {
      const built = buildBinding({ ...newBindingDraft(entry), enabled }, entry, catalog);
      review({ operation: nodeSecurityMutations.put(built.id, built.binding, false), expectedRevision: read.data!.revision,
        title: `${enabled ? 'Enable' : 'Disable'} ${entry.id}`, confirmLabel: enabled ? 'Enable' : 'Disable', description: describe(built.binding) });
    } catch (error) {
      setFormError(null);
      openEditor(entry);
      setFormError(error instanceof Error ? error.message : String(error));
    }
  };
  const reviewRemove = (entry: NodeSecurityEntry) => review({
    operation: nodeSecurityMutations.remove(entry.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${entry.id}`, confirmLabel: 'Delete binding',
    description: `${entry.binding.peer_name} is no longer verified against an address book.`,
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent) return;
    try {
      const built = buildBinding(editing.draft, editing.existing, catalog);
      if (!editing.existing && bindings?.some((entry) => entry.id === built.id)) throw new Error('That binding ID already exists.');
      mutation.open({
        operation: nodeSecurityMutations.put(built.id, built.binding, !editing.existing), expectedRevision: editing.revision,
        title: editing.existing ? `Update ${built.id}` : `Add ${built.id}`, confirmLabel: editing.existing ? 'Apply changes' : 'Add binding',
        description: describe(built.binding),
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the binding fields.');
    }
  };

  const columns: TableColumn<NodeSecurityEntry>[] = [
    { key: 'binding', header: 'Binding', cell: (entry) => <Stack main={<strong>{entry.id}</strong>} detail={CREDENTIAL_MODE_LABEL[entry.binding.credential_mode ?? '']} /> },
    { key: 'peer', header: 'Peer', cell: (entry) => {
      const peer = peerList.find((item) => item.name === entry.binding.peer_name);
      return <Stack main={entry.binding.peer_name} detail={peer ? peer.direction : 'not configured'} />;
    } },
    { key: 'book', header: 'Book', cell: (entry) => <Tooltip trigger={<span tabIndex={0}><Stack main={bookName(entry.binding.book_id) ?? <Code variant="plain">{shortHex(entry.binding.book_id, 12)}</Code>}
      detail={bookName(entry.binding.book_id) ? shortHex(entry.binding.book_id, 12) : books.data ? 'not on this node' : undefined} /></span>}>{entry.binding.book_id}</Tooltip> },
    { key: 'carrier', header: 'Inbounds', cell: (entry) => <Stack
      main={<Row gap="var(--stratum-space-3)">
        {entry.binding.local_inbound_id && <Tag size="sm">in {entry.binding.local_inbound_id}</Tag>}
        {entry.binding.remote_inbound_id && <Tag size="sm">out {entry.binding.remote_inbound_id}</Tag>}
      </Row>}
      detail={entry.binding.expected_runtime_instance_id ? `runtime ${shortHex(entry.binding.expected_runtime_instance_id)}` : undefined} /> },
    { key: 'relay', header: 'Relay', width: 120, cell: (entry) => entry.binding.allow_relay
      ? <Tooltip trigger={<Badge size="sm" variant="warning" tabIndex={0}>Allowed</Badge>}>{RELAY_NOTE}</Tooltip>
      : <Muted>Not allowed</Muted> },
    { key: 'status', header: 'Status', width: 170, cell: (entry) => {
      if (!status.data) return <NotObserved failure={status.failure} />;
      const row = statusById.get(entry.id);
      if (!row) return <NotObserved label={entry.binding.enabled ? 'Not applied' : 'Not applied (off)'} />;
      return <Stack main={<StateBadge state={row.state} note={row.reason} />} detail={`dial ${row.dial_state} · accept ${row.accept_state}`} />;
    } },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (entry) => <Switch checked={entry.binding.enabled} aria-label={`Enable ${entry.id}`}
      disabled={!current} onCheckedChange={(enabled) => reviewEnabled(entry, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'Binding actions', width: 58, align: 'end', cell: (entry) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${entry.id}`} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(entry)}>Edit binding</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(entry)}>Delete binding</MenuItem>
      </Menu>
    ) },
  ];

  const total = bindings?.length ?? 0;
  return (
    <Screen header={<PageHeader title="Node security" description="Which address book vouches for each directly managed peer."
      meta={bindings ? <Badge size="sm">{total} {total === 1 ? 'binding' : 'bindings'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>Add binding</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Bindings" headingLevel={2} padding="sm" description={<Observed at={status.data?.observed_at} fallback="Status is read from the running daemon." />}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what="binding status" />
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading || status.loading}
              onClick={() => { void read.reload(); void status.reload(); void refresh(); }}>Refresh</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={bindings ?? []} columns={columns} rowKey={(entry) => entry.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Node security bindings"
            emptyState={<EmptyState headingLevel={3} title={bindings === null ? 'Bindings not read' : 'No bindings'}
              description={bindings === null ? 'The binding list is unknown.' : peerList.length ? 'Bind a peer to an address book to verify it.' : 'Add a peer first; a binding secures one peer.'}
              actions={bindings !== null && !bindings.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>Add binding</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? `Edit ${editing.existing.id}` : 'Add binding'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="ns-editor" variant="primary" disabled={!editorCurrent}>Review change</Button></FormActions>
        </div>}>
        {editing && <form id="ns-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The bindings changed. Reopen the editor to start from the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? bindings?.find((entry) => entry.id === editing.existing!.id) ?? null : null)}>Reload editor</Button>
          </InlineMessage>}
          <BindingEditor existing={editing.existing} draft={editing.draft} peers={peerList} inbounds={inboundList}
            books={books.data?.books.map((book) => ({ value: book.book_id, label: book.profile.display_name || book.name || shortHex(book.book_id, 12), description: shortHex(book.book_id, 16) })) ?? null}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); void refresh(); void status.reload(); }} />
    </Screen>
  );
}

function BindingEditor({ existing, draft, onChange, peers, inbounds, books }: {
  existing: NodeSecurityEntry | null; draft: BindingDraft; onChange: (draft: BindingDraft) => void;
  peers: PeersResponse['peers']; inbounds: readonly InboundConfig[];
  books: SelectOption[] | null;
}) {
  const set = <K extends keyof BindingDraft>(key: K, value: BindingDraft[K]) => onChange({ ...draft, [key]: value });
  const peerList = peers ?? [];
  const peer = peerList.find((item) => item.name === draft.peerName);
  const carriers = nodeCarriers(inbounds);
  const bookKnown = books?.some((book) => book.value === draft.bookId);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend="Binding">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <FormGrid columns={2}>
            <Field label="ID" required={!existing} description={existing ? 'Fixed after creation.' : undefined}>
              <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth onChange={(event) => set('id', event.currentTarget.value)} />
            </Field>
            <Field label="Peer" required>
              <Select options={peerList.map((item) => ({ value: item.name, label: item.display_name || item.name, description: `${item.name} · ${item.direction}` }))}
                value={draft.peerName || null} placeholder="Choose a peer…" aria-label="Peer" fullWidth emptyLabel="No peers"
                onChange={(value) => set('peerName', value ?? '')} />
            </Field>
          </FormGrid>
          <Field label="Address book" required description={books === null ? 'Books were not read; enter the 64-character book ID.' : 'The book whose records vouch for this peer.'}>
            {books !== null && (books.length > 0 || bookKnown)
              ? <Select options={books} value={draft.bookId || null} placeholder="Choose a book…" aria-label="Address book" fullWidth
                  onChange={(value) => set('bookId', value ?? '')} />
              : <Input value={draft.bookId} spellCheck={false} fullWidth placeholder="64 hex characters" aria-label="Book ID"
                  onChange={(event) => set('bookId', event.currentTarget.value)} />}
          </Field>
          <Field label="Credential mode">
            <SegmentedControl label="Credential mode" size="sm" value={draft.credentialMode || 'default'}
              onValueChange={(value) => set('credentialMode', (value === 'default' ? '' : value) as CredentialMode)}
              items={[{ value: 'default', children: 'Default' }, { value: 'static', children: 'Static' }, { value: 'pairwise', children: 'Pairwise' }]} />
          </Field>
        </div>
      </Fieldset>

      {peer && (
        <Fieldset legend="Carriers">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
            {acceptsInbound(peer.direction) && (
              <Field label="Local inbound" required description={`Where ${peer.name} arrives on this node.`}>
                {carriers.length
                  ? <Select options={carriers.map((inbound) => ({ value: carrierId(inbound), label: inbound.name || carrierId(inbound), description: inbound.listen }))}
                      value={draft.localInboundId || null} placeholder="Choose an inbound…" aria-label="Local inbound" fullWidth
                      onChange={(value) => set('localInboundId', value ?? '')} />
                  : <InlineMessage variant="info">No node VLESS inbound exists. Add one on the Inbounds page.</InlineMessage>}
              </Field>
            )}
            {dialsOutbound(peer.direction) && (
              <FormGrid columns={2}>
                <Field label="Remote inbound" required description={`The inbound ID on ${peer.name}.`}>
                  <Input value={draft.remoteInboundId} spellCheck={false} fullWidth onChange={(event) => set('remoteInboundId', event.currentTarget.value)} />
                </Field>
                <Field label="Expected runtime" required description="The peer’s runtime instance ID.">
                  <Input value={draft.expectedRuntime} spellCheck={false} fullWidth placeholder="32 hex characters"
                    onChange={(event) => set('expectedRuntime', event.currentTarget.value)} />
                </Field>
              </FormGrid>
            )}
          </div>
        </Fieldset>
      )}

      <Fieldset legend="Consent">
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <Field label="Allow relay through this node" orientation="horizontal" description={draft.allowRelay ? RELAY_NOTE : 'Off. Other nodes cannot relay through this one.'}>
            <Switch checked={draft.allowRelay} aria-label="Allow relay through this node" onCheckedChange={(value) => set('allowRelay', value)} />
          </Field>
          {existing?.binding.allow_relay && !draft.allowRelay && <Small>Saving withdraws the relay consent.</Small>}
          <Field label="Enabled" orientation="horizontal">
            <Switch checked={draft.enabled} aria-label="Binding enabled" onCheckedChange={(value) => set('enabled', value)} />
          </Field>
        </div>
      </Fieldset>
    </div>
  );
}
