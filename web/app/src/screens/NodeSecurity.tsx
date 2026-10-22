import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, Code, DataTable, Drawer, EmptyState, FacetMenu, Field, Fieldset, FormActions, FormGrid, IconMore, IconPlus,
  InlineMessage, Input, Menu, MenuItem, MenuSeparator, PageHeader, Row, Screen, SearchInput, SegmentedControl, Select, SelectionActions,
  Switch, Tag, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn, SelectOption } from '@stratum/ui';
import {
  getNodeSecurity, getNodeSecurityStatus, nodeSecurityMutations, type CredentialMode, type NodeSecurityEntry,
  type NodeSecurityResponse, type NodeSecurityStatusResponse,
} from '../api/nodeSecurity';
import { getInbounds, getPeers } from '../api/control';
import type { InboundConfig, InboundsResponse, PeersResponse } from '../api/types';
import { getBooks, type BooksResponse } from '../api/books';
import { useT } from '../i18n';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import { reviewBulk } from '../components/bulkReview';
import { useTablePrefs } from '../state/useTablePrefs';
import {
  acceptsInbound, buildBinding, carrierId, dialsOutbound, newBindingDraft, nodeCarriers, type BindingDraft,
} from './nodeSecurity/nodeSecurityDraft';
import { LiveSwitch, Muted, NotObserved, Observed, PreviewRows, Small, StateBadge, Stack, field, shortHex, useLive } from './network/common';

interface Editing { existing: NodeSecurityEntry | null; revision: number; draft: BindingDraft }

const MODE_KEY = { '': 'nodeSecurity.mode.default', static: 'nodeSecurity.mode.static', pairwise: 'nodeSecurity.mode.pairwise' } as const;

export function NodeSecurity() {
  const { t } = useT();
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
  const [query, setQuery] = useState('');
  const [statusFacets, setStatusFacets] = useState<Set<'enabled' | 'disabled'>>(new Set());
  // Rows checked for an action on several at once.
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const prefs = useTablePrefs('node-security');
  useLive(live, status.reload);
  const bindings = read.data?.bindings ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || bindings?.some((entry) => entry.id === editing.existing!.id));
  const peerList = peers.data?.peers ?? [];
  const inboundList = inbounds.data?.inbounds ?? [];
  const statusById = useMemo(() => new Map((status.data?.node_security.bindings ?? []).map((row) => [row.id, row])), [status.data]);
  const bookName = (id: string) => books.data?.books.find((book) => book.book_id === id)?.profile.display_name || books.data?.books.find((book) => book.book_id === id)?.name;
  const search = query.trim().toLowerCase();
  const visible = (bindings ?? []).filter((entry) => {
    if (statusFacets.size && !statusFacets.has(entry.binding.enabled ? 'enabled' : 'disabled')) return false;
    return !search || [entry.id, entry.binding.peer_name, bookName(entry.binding.book_id) ?? '', entry.binding.book_id]
      .some((value) => value.toLowerCase().includes(search));
  });

  const openEditor = (existing: NodeSecurityEntry | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newBindingDraft(existing) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };
  const review = (spec: MutationSpec) => { if (current) mutation.open(spec); };
  const catalog = { peers: peerList, inbounds: inboundList, bindings: bindings ?? [] };

  const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined);
  /** The binding the daemon would save, read back from the dry run. */
  const bindingSummary = (payload: unknown) => {
    const binding = field(payload, 'result', 'binding', 'binding');
    const mode = (text(field(binding, 'credential_mode')) ?? '') as keyof typeof MODE_KEY;
    return <PreviewRows rows={[
      [t('nodeSecurity.col.binding'), text(field(payload, 'result', 'id'))],
      [t('nodeSecurity.col.peer'), text(field(binding, 'peer_name'))],
      [t('nodeSecurity.col.book'), text(field(binding, 'book_id')) ? shortHex(text(field(binding, 'book_id'))!, 16) : undefined],
      [t('nodeSecurity.f.credentialMode'), binding ? t(MODE_KEY[mode] ?? 'nodeSecurity.mode.default') : undefined],
      [t('nodeSecurity.f.localInbound'), text(field(binding, 'local_inbound_id'))],
      [t('nodeSecurity.f.remoteInbound'), text(field(binding, 'remote_inbound_id'))],
      [t('nodeSecurity.f.runtime'), text(field(binding, 'expected_runtime_instance_id'))],
      [t('nodeSecurity.col.relay'), binding ? t(field(binding, 'allow_relay') === true ? 'nodeSecurity.relayAllowed' : 'nodeSecurity.relayNotAllowed') : undefined],
      [t('net.enabled'), binding ? t(field(binding, 'enabled') === true ? 'net.yes' : 'net.no') : undefined],
    ]} note={field(binding, 'allow_relay') === true ? t('nodeSecurity.relayNote') : undefined} />;
  };
  const describe = (binding: { allow_relay?: boolean; enabled: boolean }) => [
    t(binding.enabled ? 'nodeSecurity.enforced' : 'nodeSecurity.notEnforced'),
    t(binding.allow_relay ? 'nodeSecurity.relayNote' : 'nodeSecurity.noRelay'),
  ].join(' ');

  const reviewEnabled = (entry: NodeSecurityEntry, enabled: boolean) => {
    try {
      const built = buildBinding({ ...newBindingDraft(entry), enabled }, entry, catalog);
      review({ operation: nodeSecurityMutations.put(built.id, built.binding, false), expectedRevision: read.data!.revision,
        title: t(enabled ? 'net.enableTitle' : 'net.disableTitle', { name: entry.id }), confirmLabel: t(enabled ? 'net.enable' : 'net.disable'),
        description: describe(built.binding), summarise: bindingSummary });
    } catch (error) {
      setFormError(null);
      openEditor(entry);
      setFormError(error instanceof Error ? error.message : String(error));
    }
  };
  const reviewRemove = (entry: NodeSecurityEntry) => review({
    operation: nodeSecurityMutations.remove(entry.id), expectedRevision: read.data!.revision, destructive: true,
    title: t('net.deleteTitle', { name: entry.id }), confirmLabel: t('nodeSecurity.deleteConfirm'),
    description: t('nodeSecurity.deleteDesc', { peer: entry.binding.peer_name }),
    summarise: (payload) => <PreviewRows rows={[[t('net.removes'), text(field(payload, 'result', 'id'))]]} />,
  });

  const bulkRemove = () => reviewBulk({
    targets: (bindings ?? []).filter((entry) => checked.has(entry.id)), label: (entry) => entry.id,
    expectedRevision: read.data?.revision, destructive: true,
    operation: (entry) => nodeSecurityMutations.remove(entry.id), single: reviewRemove,
    title: (count) => t('nodeSecurity.bulk.delete', { count }), confirmLabel: t('nodeSecurity.deleteConfirm'),
    help: t('nodeSecurity.bulk.deleteHelp'),
  }, review, t);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent) return;
    try {
      const built = buildBinding(editing.draft, editing.existing, catalog);
      if (!editing.existing && bindings?.some((entry) => entry.id === built.id)) throw new Error(t('nodeSecurity.idExists'));
      mutation.open({
        operation: nodeSecurityMutations.put(built.id, built.binding, !editing.existing), expectedRevision: editing.revision,
        title: t(editing.existing ? 'net.updateTitle' : 'net.addTitle', { name: built.id }),
        confirmLabel: t(editing.existing ? 'net.applyChanges' : 'nodeSecurity.addConfirm'),
        description: describe(built.binding),
        summarise: bindingSummary,
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : t('nodeSecurity.checkFields'));
    }
  };

  const columns: DataTableColumn<NodeSecurityEntry>[] = [
    { key: 'binding', header: t('nodeSecurity.col.binding'), value: (entry) => entry.id, hideable: false, cell: (entry) => <Stack main={<strong>{entry.id}</strong>} detail={t(MODE_KEY[entry.binding.credential_mode ?? ''])} /> },
    { key: 'peer', header: t('nodeSecurity.col.peer'), value: (entry) => entry.binding.peer_name, cell: (entry) => {
      const peer = peerList.find((item) => item.name === entry.binding.peer_name);
      return <Stack main={entry.binding.peer_name} detail={peer ? peer.direction : t('nodeSecurity.peerMissing')} />;
    } },
    { key: 'book', header: t('nodeSecurity.col.book'), value: (entry) => bookName(entry.binding.book_id) ?? entry.binding.book_id, cell: (entry) => <Tooltip trigger={<span tabIndex={0}><Stack main={bookName(entry.binding.book_id) ?? <Code variant="plain">{shortHex(entry.binding.book_id, 12)}</Code>}
      detail={bookName(entry.binding.book_id) ? shortHex(entry.binding.book_id, 12) : books.data ? t('nodeSecurity.bookMissing') : undefined} /></span>}>{entry.binding.book_id}</Tooltip> },
    { key: 'carrier', header: t('nodeSecurity.col.inbounds'), cell: (entry) => <Stack
      main={<Row gap="var(--stratum-space-3)">
        {entry.binding.local_inbound_id && <Tag size="sm">{t('nodeSecurity.inTag', { id: entry.binding.local_inbound_id })}</Tag>}
        {entry.binding.remote_inbound_id && <Tag size="sm">{t('nodeSecurity.outTag', { id: entry.binding.remote_inbound_id })}</Tag>}
      </Row>}
      detail={entry.binding.expected_runtime_instance_id ? t('nodeSecurity.runtimeLine', { id: shortHex(entry.binding.expected_runtime_instance_id) }) : undefined} /> },
    { key: 'relay', header: t('nodeSecurity.col.relay'), width: 120, cell: (entry) => entry.binding.allow_relay
      ? <Tooltip trigger={<Badge size="sm" variant="warning" tabIndex={0}>{t('nodeSecurity.relayAllowed')}</Badge>}>{t('nodeSecurity.relayNote')}</Tooltip>
      : <Muted>{t('nodeSecurity.relayNotAllowed')}</Muted> },
    { key: 'status', header: t('nodeSecurity.col.status'), width: 170, value: (entry) => statusById.get(entry.id)?.state, cell: (entry) => {
      if (!status.data) return <NotObserved failure={status.failure} />;
      const row = statusById.get(entry.id);
      if (!row) return <NotObserved label={t(entry.binding.enabled ? 'nodeSecurity.notApplied' : 'nodeSecurity.notAppliedOff')} />;
      return <Stack main={<StateBadge state={row.state} note={row.reason} />} detail={t('nodeSecurity.dialAccept', { dial: row.dial_state.replaceAll('_', ' '), accept: row.accept_state.replaceAll('_', ' ') })} />;
    } },
    { key: 'enabled', header: t('net.enabled'), width: 90, hideable: false, cell: (entry) => <Switch checked={entry.binding.enabled} aria-label={t('net.enableAria', { name: entry.id })}
      disabled={!current} onCheckedChange={(enabled) => reviewEnabled(entry, enabled)} /> },
    { key: 'actions', header: '', headerLabel: t('nodeSecurity.actions'), width: 58, align: 'end', hideable: false, cell: (entry) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: entry.id })} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(entry)}>{t('nodeSecurity.edit')}</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(entry)}>{t('nodeSecurity.delete')}</MenuItem>
      </Menu>
    ) },
  ];

  const total = bindings?.length ?? 0;
  const enabledCount = (bindings ?? []).filter((entry) => entry.binding.enabled).length;
  const filtering = statusFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('nodeSecurity.filterPlaceholder')} aria-label={t('nodeSecurity.filter')} />
      <FacetMenu label={t('console.facet.status')} value={[...statusFacets]} onChange={(next) => setStatusFacets(new Set(next))} options={[
        { value: 'enabled', label: t('net.enabled'), count: bindings ? enabledCount : null },
        { value: 'disabled', label: t('net.disabled'), count: bindings ? total - enabledCount : null },
      ]} />
      {filtering && <Button size="sm" variant="ghost" onClick={() => { setStatusFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>}
      <LiveSwitch live={live} onChange={setLive} disabled={!daemon || !!daemonError} what={t('nodeSecurity.liveWhat')} />
      <Muted><Observed at={status.data?.observed_at} fallback={t('nodeSecurity.statusFallback')} /></Muted>
    </>
  );

  return (
    <Screen header={<PageHeader title={t('nav.nodeSecurity')} description={t('nodeSecurity.description')}
      meta={bindings ? <Badge size="sm">{total === 1 ? t('nodeSecurity.countOne') : t('nodeSecurity.count', { count: total })}</Badge> : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>}
      actions={<>
        <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
          <Button size="sm" variant="danger-subtle" disabled={!current} onClick={bulkRemove}>{t('nodeSecurity.delete')}</Button>
        </SelectionActions>
        <Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>{t('nodeSecurity.add')}</Button>
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}

      <DataTable data={visible} columns={columns} rowKey={(entry) => entry.id} {...prefs} stackBelow={720} toolbar={toolbar}
        selected={checked} onSelectedChange={setChecked} labelSelectRow={(entry) => t('nodeSecurity.selectNamed', { name: entry.id })}
        resetPageKey={`${query}|${[...statusFacets].join()}`}
        onRowClick={(entry) => openEditor(entry)} activeRowKey={editing?.existing?.id ?? null}
        loading={read.pristine && read.loading} aria-label={t('nodeSecurity.caption')}
        emptyState={<EmptyState headingLevel={3}
          title={t(bindings === null ? 'nodeSecurity.notReadTitle' : bindings.length ? 'nodeSecurity.noMatchTitle' : 'nodeSecurity.emptyTitle')}
          description={t(bindings === null ? 'net.listUnknown' : bindings.length ? 'nodeSecurity.noMatchBody' : peerList.length ? 'nodeSecurity.emptyBody' : 'nodeSecurity.emptyNoPeers')}
          actions={bindings !== null && !bindings.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>{t('nodeSecurity.add')}</Button> : undefined} />} />

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? t('net.editTitle', { name: editing.existing.id }) : t('nodeSecurity.addTitle')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>{t('net.cancel')}</Button>
          <Button type="submit" form="ns-editor" variant="primary" disabled={!editorCurrent}>{t('net.reviewChange')}</Button></FormActions>
        </div>}>
        {editing && <form id="ns-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            {t('nodeSecurity.changed')}
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? bindings?.find((entry) => entry.id === editing.existing!.id) ?? null : null)}>{t('net.reloadEditor')}</Button>
          </InlineMessage>}
          <BindingEditor existing={editing.existing} draft={editing.draft} peers={peerList} inbounds={inboundList}
            books={books.data?.books.map((book) => ({ value: book.book_id, label: book.profile.display_name || book.name || shortHex(book.book_id, 12), description: shortHex(book.book_id, 16) })) ?? null}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); setChecked(new Set()); void refresh(); void status.reload(); }} />
    </Screen>
  );
}

function BindingEditor({ existing, draft, onChange, peers, inbounds, books }: {
  existing: NodeSecurityEntry | null; draft: BindingDraft; onChange: (draft: BindingDraft) => void;
  peers: PeersResponse['peers']; inbounds: readonly InboundConfig[];
  books: SelectOption[] | null;
}) {
  const { t } = useT();
  const set = <K extends keyof BindingDraft>(key: K, value: BindingDraft[K]) => onChange({ ...draft, [key]: value });
  const peerList = peers ?? [];
  const peer = peerList.find((item) => item.name === draft.peerName);
  const carriers = nodeCarriers(inbounds);
  const bookKnown = books?.some((book) => book.value === draft.bookId);
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-10)' }}>
      <Fieldset legend={t('nodeSecurity.f.binding')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
          <FormGrid columns={2}>
            <Field label={t('net.id')} required={!existing} description={existing ? t('net.fixedAfterCreate') : undefined}>
              <Input value={draft.id} disabled={!!existing} autoComplete="off" spellCheck={false} fullWidth onChange={(event) => set('id', event.currentTarget.value)} />
            </Field>
            <Field label={t('nodeSecurity.f.peer')} required>
              <Select options={peerList.map((item) => ({ value: item.name, label: item.display_name || item.name, description: `${item.name} · ${item.direction}` }))}
                value={draft.peerName || null} placeholder={t('nodeSecurity.f.choosePeer')} aria-label={t('nodeSecurity.f.peer')} fullWidth emptyLabel={t('nodeSecurity.f.noPeers')}
                onChange={(value) => set('peerName', value ?? '')} />
            </Field>
          </FormGrid>
          <Field label={t('nodeSecurity.f.book')} required description={t(books === null ? 'nodeSecurity.f.bookUnread' : 'nodeSecurity.f.bookDesc')}>
            {books !== null && (books.length > 0 || bookKnown)
              ? <Select options={books} value={draft.bookId || null} placeholder={t('nodeSecurity.f.chooseBook')} aria-label={t('nodeSecurity.f.book')} fullWidth
                  onChange={(value) => set('bookId', value ?? '')} />
              : <Input value={draft.bookId} spellCheck={false} fullWidth placeholder={t('nodeSecurity.f.hex64')} aria-label={t('nodeSecurity.f.bookId')}
                  onChange={(event) => set('bookId', event.currentTarget.value)} />}
          </Field>
          <Field label={t('nodeSecurity.f.credentialMode')}>
            <SegmentedControl label={t('nodeSecurity.f.credentialMode')} size="sm" value={draft.credentialMode || 'default'}
              onValueChange={(value) => set('credentialMode', (value === 'default' ? '' : value) as CredentialMode)}
              items={[{ value: 'default', children: t('nodeSecurity.mode.default') }, { value: 'static', children: t('nodeSecurity.mode.static') }, { value: 'pairwise', children: t('nodeSecurity.mode.pairwise') }]} />
          </Field>
        </div>
      </Fieldset>

      {peer && (
        <Fieldset legend={t('nodeSecurity.f.carriers')}>
          <div style={{ display: 'grid', gap: 'var(--stratum-space-7)' }}>
            {acceptsInbound(peer.direction) && (
              <Field label={t('nodeSecurity.f.localInbound')} required description={t('nodeSecurity.f.localInboundDesc', { peer: peer.name })}>
                {carriers.length
                  ? <Select options={carriers.map((inbound) => ({ value: carrierId(inbound), label: inbound.name || carrierId(inbound), description: inbound.listen }))}
                      value={draft.localInboundId || null} placeholder={t('net.chooseInbound')} aria-label={t('nodeSecurity.f.localInbound')} fullWidth
                      onChange={(value) => set('localInboundId', value ?? '')} />
                  : <InlineMessage variant="info">{t('nodeSecurity.f.noCarrier')}</InlineMessage>}
              </Field>
            )}
            {dialsOutbound(peer.direction) && (
              <FormGrid columns={2}>
                <Field label={t('nodeSecurity.f.remoteInbound')} required description={t('nodeSecurity.f.remoteInboundDesc', { peer: peer.name })}>
                  <Input value={draft.remoteInboundId} spellCheck={false} fullWidth onChange={(event) => set('remoteInboundId', event.currentTarget.value)} />
                </Field>
                <Field label={t('nodeSecurity.f.runtime')} required description={t('nodeSecurity.f.runtimeDesc')}>
                  <Input value={draft.expectedRuntime} spellCheck={false} fullWidth placeholder={t('nodeSecurity.f.hex32')}
                    onChange={(event) => set('expectedRuntime', event.currentTarget.value)} />
                </Field>
              </FormGrid>
            )}
          </div>
        </Fieldset>
      )}

      <Fieldset legend={t('nodeSecurity.f.consent')}>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
          <Field label={t('nodeSecurity.f.allowRelay')} orientation="horizontal" description={t(draft.allowRelay ? 'nodeSecurity.relayNote' : 'nodeSecurity.f.relayOff')}>
            <Switch checked={draft.allowRelay} aria-label={t('nodeSecurity.f.allowRelay')} onCheckedChange={(value) => set('allowRelay', value)} />
          </Field>
          {existing?.binding.allow_relay && !draft.allowRelay && <Small>{t('nodeSecurity.f.withdraw')}</Small>}
          <Field label={t('net.enabled')} orientation="horizontal">
            <Switch checked={draft.enabled} aria-label={t('net.enabled')} onCheckedChange={(value) => set('enabled', value)} />
          </Field>
        </div>
      </Fieldset>
    </div>
  );
}
