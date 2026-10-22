import { useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Banner, Button, Card, CardBody, CardHeader, Code, CopyButton, DataTable, Drawer, EmptyState, FacetMenu, Field, FormActions, IconMore,
  IconRefresh, InlineMessage, Input, Menu, MenuItem, MenuSeparator, NumberInput, PageHeader, Row, Screen, SearchInput, Select, Spinner, StateMatrix,
  Tab, TabList, TabPanel, Table, Tabs, Tag, Timestamp, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn, TableColumn } from '@stratum/ui';
import {
  bookMutations, getBooks, getDirectory, getEnrollments, getGovernance, getInvites, getSyncStatus, type BookView, type BooksResponse,
  type DirectoryRecordView, type EnrollmentsResponse, type GovernanceHead, type HeadView, type InviteView, type JoinRequestView,
  type SyncStatusResponse,
} from '../api/books';
import { getPeers } from '../api/control';
import type { PeersResponse } from '../api/types';
import type { FailureView } from '../api/errors';
import { useT, type MessageKey } from '../i18n';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTablePrefs } from '../state/useTablePrefs';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import {
  PRESENCE_MAX, PRESENCE_MIN, bookHealth, buildSyncPull, enrollmentCancellable, headFlags, inviteRevocable, presenceLifetimeProblem,
  type BookHealth, type SyncPullDraft,
} from './books/booksView';
import { canonicalAddrPort } from './network/address';
import { Muted, NotObserved, Observed, PreviewRows, Small, StateBadge, Stack, field, shortHex, shortNode, unixMs } from './network/common';

type Action =
  | { kind: 'pull'; book: BookView; draft: SyncPullDraft }
  | { kind: 'presence'; book: BookView; lifetime: number | null };

const HEALTH: BookHealth[] = ['ok', 'stale', 'quarantined', 'fork'];
const HEALTH_LABEL: Record<BookHealth, MessageKey> = {
  ok: 'book.health.ok', stale: 'book.health.stale', quarantined: 'book.health.quarantined', fork: 'book.health.fork',
};

const bookLabel = (book: BookView) => book.profile.display_name || book.name || shortHex(book.book_id, 12);

/** The book read failing because this node is not ready is a state, not an error. */
function unreadableReason(failure: FailureView | null): MessageKey | null {
  if (!failure) return null;
  if (failure.code === 'book.identity_required') return 'book.identityRequired';
  if (failure.code === 'book.store_required') return 'book.storeRequired';
  return null;
}

export function AddressBook() {
  const { t } = useT();
  const { epoch, daemon, daemonError } = useControl();
  const read = useDomainRead<BooksResponse>('books', getBooks, [epoch]);
  const enrollments = useDomainRead<EnrollmentsResponse>('books-enrollments', getEnrollments, [epoch]);
  const sync = useDomainRead<SyncStatusResponse>('books-sync', getSyncStatus, [epoch]);
  const peers = useDomainRead<PeersResponse>('books-peers', getPeers, [epoch]);
  const mutation = useMutationDialog();
  const [openBook, setOpenBook] = useState<string | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [detailKey, setDetailKey] = useState(0);
  const [query, setQuery] = useState('');
  const [healthFacets, setHealthFacets] = useState<Set<BookHealth>>(new Set());
  const prefs = useTablePrefs('books');
  const books = read.data?.books ?? null;
  const booksRevision = read.data?.revision;
  const notReady = unreadableReason(read.failure);
  const reread = () => getBooks().then((fresh) => fresh.revision);

  const reloadAll = () => { void read.reload(); void enrollments.reload(); void sync.reload(); setDetailKey((key) => key + 1); };
  const review = (spec: MutationSpec) => mutation.open({ ...spec, revisionScope: 'books', rereadRevision: reread });
  const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined);
  const changeRow = (payload: unknown): [string, string | undefined] => [t('book.change'),
    field(payload, 'changed') === true ? t('book.willChange') : field(payload, 'changed') === false ? t('book.noChange') : undefined];

  const reviewCancel = (request: JoinRequestView) => {
    if (enrollments.data === null) return;
    review({
      operation: bookMutations.cancelEnrollment(request.request_id), expectedRevision: enrollments.data.revision, destructive: true,
      title: t('book.cancelTitle'), confirmLabel: t('book.cancelConfirm'),
      description: t('book.cancelDesc', { book: bookName(request.book_id) }),
      summarise: (payload) => <PreviewRows rows={[
        [t('book.col.request'), shortHex(request.request_id, 12)],
        [t('book.col.book'), bookName(request.book_id)],
        [t('net.state'), text(field(payload, 'result', 'request', 'state'))],
        changeRow(payload),
      ]} />,
    });
  };
  const reviewRevoke = (book: BookView, invite: InviteView, revision: number) => review({
    operation: bookMutations.revokeInvite(book.book_id, invite.invite_id), expectedRevision: revision, destructive: true,
    title: t('book.revokeTitle'), confirmLabel: t('book.revokeConfirm'),
    description: t('book.revokeDesc', { node: shortNode(invite.intended_node_id) }),
    summarise: (payload) => <PreviewRows rows={[
      [t('book.col.invite'), invite.invite_id],
      [t('net.state'), text(field(payload, 'result', 'view', 'state'))],
      changeRow(payload),
    ]} />,
  });
  const bookName = (id: string) => {
    const book = books?.find((item) => item.book_id === id);
    return book ? bookLabel(book) : shortHex(id, 12);
  };

  const openPull = (book: BookView) => { setAction({ kind: 'pull', book, draft: { peerNodeId: '', target: '', inboundId: '' } }); setActionError(null); };
  const openPresence = (book: BookView) => { setAction({ kind: 'presence', book, lifetime: 60 }); setActionError(null); };
  const submitAction = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!action || booksRevision === undefined) return;
    try {
      if (action.kind === 'pull') {
        const input = buildSyncPull(action.book.book_id, action.draft);
        review({
          operation: bookMutations.syncPull(input), expectedRevision: booksRevision, preview: 'none',
          title: t('book.pullTitle', { book: bookLabel(action.book) }), confirmLabel: t('book.pullConfirm'),
          description: t('book.pullDesc', { peer: shortNode(input.peerNodeId), target: input.target, inbound: input.inboundId }),
          unpreviewedNotice: t('book.pullNotice'),
          summarise: () => <PreviewRows rows={[
            [t('book.col.book'), bookLabel(action.book)],
            [t('book.peerNodeId'), input.peerNodeId],
            [t('book.target'), input.target],
            [t('book.inboundId'), input.inboundId],
          ]} />,
        });
      } else {
        const problem = presenceLifetimeProblem(action.lifetime);
        if (problem) throw new Error(problem);
        review({
          operation: bookMutations.publishPresence(action.book.book_id, action.lifetime!), expectedRevision: booksRevision,
          title: t('book.presenceTitle', { book: bookLabel(action.book) }), confirmLabel: t('book.presenceConfirm'),
          description: t('book.presenceDesc', { seconds: action.lifetime! }),
          summarise: (payload) => {
            const outcomes = field(payload, 'result', 'outcomes');
            return <PreviewRows rows={[
              [t('book.col.book'), bookLabel(action.book)],
              [t('book.lifetime'), t('net.seconds', { count: action.lifetime! })],
              [t('book.outcome'), Array.isArray(outcomes) && outcomes.length ? outcomes.join(', ') : undefined],
              changeRow(payload),
            ]} />;
          },
        });
      }
      setActionError(null);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error));
    }
  };

  const columns: DataTableColumn<BookView>[] = [
    { key: 'book', header: t('book.col.book'), value: bookLabel, hideable: false, cell: (book) => <Stack main={<strong>{bookLabel(book)}</strong>}
      detail={<Tooltip trigger={<span tabIndex={0}>{shortHex(book.book_id, 16)}</span>}>{book.book_id}</Tooltip>} /> },
    { key: 'health', header: t('book.col.heads'), width: 260, value: (book) => HEALTH.indexOf(bookHealth(book)), cell: (book) => <HeadSummary heads={book.heads} keysetStale={book.keyset_stale} /> },
    { key: 'epoch', header: t('book.col.epoch'), width: 100, align: 'end', value: (book) => book.key_epoch, cell: (book) => book.key_epoch },
    { key: 'keyset', header: t('book.col.keyset'), width: 150, value: (book) => book.keyset_expires_at, cell: (book) => <Stack main={<Timestamp value={unixMs(book.keyset_expires_at)} display="relative" size="sm" />}
      detail={book.keyset_stale ? t('book.stale') : undefined} /> },
    { key: 'records', header: t('book.col.records'), width: 90, align: 'end', value: (book) => book.record_revision, cell: (book) => book.record_revision },
    { key: 'actions', header: '', headerLabel: t('book.actions'), width: 58, align: 'end', hideable: false, cell: (book) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={t('net.actionsFor', { name: bookLabel(book) })} />}>
        <MenuItem onSelect={() => setOpenBook(book.book_id)}>{t('book.open')}</MenuItem>
        <MenuSeparator />
        <MenuItem onSelect={() => openPresence(book)}>{t('book.publishPresence')}</MenuItem>
        <MenuItem onSelect={() => openPull(book)}>{t('book.pull')}</MenuItem>
      </Menu>
    ) },
  ];

  const requests = enrollments.data?.requests ?? null;
  const requestColumns: TableColumn<JoinRequestView>[] = [
    { key: 'request', header: t('book.col.request'), cell: (request) => <Stack main={<Code variant="plain">{shortHex(request.request_id, 12)}</Code>} detail={request.group || undefined} /> },
    { key: 'book', header: t('book.col.book'), cell: (request) => bookName(request.book_id) },
    { key: 'state', header: t('net.state'), width: 120, cell: (request) => <StateBadge state={request.state} /> },
    { key: 'expires', header: t('net.expires'), width: 140, cell: (request) => <Timestamp value={unixMs(request.expires_at)} display="relative" size="sm" /> },
    { key: 'cancel', header: '', headerLabel: t('book.requestActions'), width: 100, align: 'end', cell: (request) => enrollmentCancellable(request)
      ? <Button size="xs" variant="ghost" onClick={() => reviewCancel(request)}>{t('book.cancel')}</Button> : null },
  ];

  const total = books?.length ?? 0;
  const opened = books?.find((book) => book.book_id === openBook) ?? null;
  const syncView = sync.data?.sync;
  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (books ?? []).filter((book) => {
      if (healthFacets.size && !healthFacets.has(bookHealth(book))) return false;
      return !search || [bookLabel(book), book.name, book.book_id].some((value) => value.toLowerCase().includes(search));
    });
  }, [books, query, healthFacets]);
  const filtering = healthFacets.size > 0 || query.trim() !== '';
  const toolbar = (
    <>
      <SearchInput size="sm" value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
        placeholder={t('book.filterPlaceholder')} aria-label={t('book.filter')} />
      <FacetMenu label={t('book.facet.health')} value={[...healthFacets]} onChange={(next) => setHealthFacets(new Set(next))}
        options={HEALTH.map((health) => ({
          value: health, label: t(HEALTH_LABEL[health]),
          count: books ? books.filter((book) => bookHealth(book) === health).length : null,
        }))} />
      {filtering && <Button size="sm" variant="ghost" onClick={() => { setHealthFacets(new Set()); setQuery(''); }}>{t('console.clearFilters')}</Button>}
    </>
  );

  return (
    <Screen header={<PageHeader title={t('nav.addressBook')} description={t('book.description')}
      meta={books ? <Row gap="var(--stratum-space-3)"><Badge size="sm">{total === 1 ? t('book.countOne') : t('book.count', { count: total })}</Badge><Badge size="sm" variant="neutral">{t('book.revision', { revision: booksRevision ?? '' })}</Badge></Row>
        : <Badge variant="unknown" size="sm">{t('net.notRead')}</Badge>} />}>
      {read.failure && !notReady && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>{t('net.tryAgain')}</Button>} />}
      <InlineMessage variant="info">{t('book.cliNote')}</InlineMessage>

      <DataTable data={visible} columns={columns} rowKey={(book) => book.book_id} {...prefs} stackBelow={720} toolbar={toolbar}
        resetPageKey={`${query}|${[...healthFacets].join()}`}
        onRowClick={(book) => setOpenBook(book.book_id)} activeRowKey={openBook}
        loading={read.pristine && read.loading} aria-label={t('book.caption')}
        emptyState={<EmptyState headingLevel={3}
          title={t(books === null ? (notReady ? 'book.notAvailable' : 'book.notReadTitle') : books.length ? 'book.empty.noMatch' : 'book.emptyTitle')}
          description={t(books === null ? (notReady ?? 'net.listUnknown') : books.length ? 'book.empty.tryOther' : 'book.emptyBody')} />} />

      <Card variant="outlined" padding="none">
        <CardHeader title={t('book.requests')} headingLevel={2} padding="sm" description={t('book.requestsDesc')} />
        <CardBody padding="none" scroll scrollOrientation="both">
          <Table data={requests ?? []} columns={requestColumns} rowKey={(request) => request.request_id} density="compact"
            loading={enrollments.pristine && enrollments.loading} captionHidden caption={t('book.requests')}
            emptyState={<EmptyState headingLevel={3} size="sm" title={t(requests === null ? 'book.requestsNotRead' : 'book.noRequests')}
              description={requests === null ? (unreadableReason(enrollments.failure) ? t(unreadableReason(enrollments.failure)!) : enrollments.failure?.title ?? t('net.unknown')) : t('book.noRequestsBody')} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title={t('book.sync')} headingLevel={2} padding="sm" description={<Observed at={sync.data?.observed_at} />}
          actions={<Button variant="ghost" size="sm" icon={<IconRefresh />} loading={sync.loading} onClick={() => void sync.reload()}>{t('shell.refresh')}</Button>} />
        <CardBody padding="sm">
          {syncView ? (
            <StateMatrix layout="grid" size="sm" label={t('book.syncCaption')} dimensions={[
              { key: 'listen', label: t('book.listening'), value: syncView.addr ? <Code variant="plain">{syncView.addr}</Code> : <Muted>{t('book.notListening')}</Muted> },
              { key: 'book', label: t('book.col.book'), value: syncView.book_id ? bookName(syncView.book_id) : <Muted>{t('net.none')}</Muted> },
              { key: 'inbound', label: t('net.inbound'), value: syncView.inbound_id || <Muted>{t('net.none')}</Muted> },
              { key: 'state', label: t('net.state'), value: <StateBadge state={syncView.closed ? 'closed' : syncView.paused ? 'paused' : 'ready'} /> },
              { key: 'sessions', label: t('book.sessions'), value: t('book.sessionLine', { inbound: syncView.server_in_use, outbound: syncView.client_in_use, max: syncView.max_sessions }) },
              ...(syncView.last_error ? [{ key: 'error', label: t('book.lastError'), value: <Code variant="plain">{syncView.last_error}</Code>, status: 'failed' as const }] : []),
            ]} />
          ) : sync.loading ? <Spinner size="sm" /> : <Row gap="var(--stratum-space-4)"><NotObserved failure={sync.failure} />{daemonError || !daemon ? <Small>{t('book.noAnswer')}</Small> : null}</Row>}
        </CardBody>
      </Card>

      <Drawer open={opened !== null && mutation.spec === null && action === null} onOpenChange={(open) => !open && setOpenBook(null)} side="right" size="xl"
        title={opened ? bookLabel(opened) : ''}>
        {opened && <BookDetail key={`${opened.book_id}:${detailKey}`} book={opened} onRevoke={reviewRevoke}
          onPresence={() => openPresence(opened)} onPull={() => openPull(opened)} />}
      </Drawer>

      <Drawer open={action !== null && mutation.spec === null} onOpenChange={(open) => !open && setAction(null)} side="right" size="md"
        title={t(action?.kind === 'pull' ? 'book.pull' : 'book.publishPresence')}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {actionError && <InlineMessage variant="danger" role="alert">{actionError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setAction(null)}>{t('net.cancel')}</Button>
          <Button type="submit" form="book-action" variant="primary" disabled={booksRevision === undefined}>{t('net.review')}</Button></FormActions>
        </div>}>
        {action && <form id="book-action" onSubmit={submitAction} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Small>{t('book.forBook', { book: bookLabel(action.book) })} · {shortHex(action.book.book_id, 16)}</Small>
          {action.kind === 'pull' ? (
            <>
              {(peers.data?.peers ?? []).length > 0 && (
                <Field label={t('book.knownPeer')} optional description={t('book.knownPeerDesc')}>
                  <Select options={(peers.data?.peers ?? []).map((peer) => ({ value: peer.name, label: peer.display_name || peer.name, description: peer.addr }))}
                    placeholder={t('book.choosePeer')} aria-label={t('book.knownPeer')} fullWidth
                    onChange={(value) => {
                      const peer = peers.data?.peers?.find((item) => item.name === value);
                      if (peer) setAction({ ...action, draft: { ...action.draft, peerNodeId: peer.node_id, target: peer.addr && canonicalAddrPort(peer.addr) ? peer.addr : action.draft.target } });
                    }} />
                </Field>
              )}
              <Field label={t('book.peerNodeId')} required>
                <Input value={action.draft.peerNodeId} spellCheck={false} fullWidth placeholder="xtier-v2-ed25519-…"
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, peerNodeId: event.currentTarget.value } })} />
              </Field>
              <Field label={t('book.target')} required description={t('book.targetDesc')}>
                <Input value={action.draft.target} spellCheck={false} fullWidth placeholder="203.0.113.5:7443"
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, target: event.currentTarget.value } })} />
              </Field>
              <Field label={t('book.inboundId')} required description={t('book.inboundIdDesc')}>
                <Input value={action.draft.inboundId} spellCheck={false} fullWidth
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, inboundId: event.currentTarget.value } })} />
              </Field>
            </>
          ) : (
            <Field label={t('book.lifetime')} required description={t('book.lifetimeDesc', { min: PRESENCE_MIN, max: PRESENCE_MAX })}>
              <NumberInput value={action.lifetime} min={PRESENCE_MIN} max={PRESENCE_MAX} step={10} allowEmpty fullWidth aria-label={t('book.lifetimeAria')}
                onValueChange={(value) => setAction({ ...action, lifetime: value })} />
            </Field>
          )}
        </form>}
      </Drawer>

      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') setAction(null);
      }} onApplied={() => { setAction(null); reloadAll(); }} />
    </Screen>
  );
}

function HeadSummary({ heads, keysetStale }: { heads: readonly HeadView[]; keysetStale: boolean }) {
  const { t } = useT();
  const flags = headFlags(heads);
  const health = bookHealth({ heads: [...heads], keyset_stale: keysetStale });
  return (
    <Row gap="var(--stratum-space-3)">
      {flags.fork > 0 && <Badge size="sm" variant="danger">{t('book.forked', { count: flags.fork })}</Badge>}
      {flags.quarantined > 0 && <Badge size="sm" variant="danger">{t('book.quarantined', { count: flags.quarantined })}</Badge>}
      {flags.stale > 0 && <Badge size="sm" variant="warning">{t('book.staleCount', { count: flags.stale })}</Badge>}
      {keysetStale && <Badge size="sm" variant="warning">{t('book.keysStale')}</Badge>}
      {health === 'ok' && <Badge size="sm" variant="success">{t('book.current', { count: flags.total })}</Badge>}
      {health !== 'ok' && flags.total - flags.stale - flags.fork - flags.quarantined > 0 && <Small>{t('book.total', { count: flags.total })}</Small>}
    </Row>
  );
}

function HeadFlagsCell({ head }: { head: HeadView }) {
  const { t } = useT();
  if (!head.fork && !head.quarantined && !head.stale) return <Badge size="xs" variant="success">{t('book.head.current')}</Badge>;
  return <Row gap="var(--stratum-space-2)">
    {head.fork && <Tooltip trigger={<Badge size="xs" variant="danger" tabIndex={0}>{t('book.head.fork')}</Badge>}>{(head.fork_evidence_sha256 ?? []).join(', ') || t('book.forkEvidence')}</Tooltip>}
    {head.quarantined && <Badge size="xs" variant="danger">{t('book.head.quarantined')}</Badge>}
    {head.stale && <Badge size="xs" variant="warning">{t('book.head.stale')}</Badge>}
  </Row>;
}

function BookDetail({ book, onRevoke, onPresence, onPull }: {
  book: BookView; onRevoke: (book: BookView, invite: InviteView, revision: number) => void; onPresence: () => void; onPull: () => void;
}) {
  const { t } = useT();
  const [tab, setTab] = useState('overview');
  const directory = useDomainRead(`dir:${book.book_id}`, () => getDirectory(book.book_id), [book.book_id]);
  const governance = useDomainRead(`gov:${book.book_id}`, () => getGovernance(book.book_id), [book.book_id]);
  const invites = useDomainRead(`inv:${book.book_id}`, () => getInvites(book.book_id), [book.book_id]);
  const health = bookHealth(book);
  const records = directory.data?.directory.records ?? null;
  const inviteList = invites.data?.invitations.invites ?? null;
  const gov = governance.data?.governance;

  const headColumns: TableColumn<HeadView>[] = [
    { key: 'kind', header: t('book.col.stream'), cell: (head) => <Stack main={head.kind} detail={shortHex(head.stream_id, 12)} /> },
    { key: 'seq', header: t('book.col.seq'), width: 110, cell: (head) => `${head.key_epoch} · ${head.per_epoch_sequence}` },
    { key: 'valid', header: t('book.col.validUntil'), width: 140, cell: (head) => <Timestamp value={unixMs(head.valid_until)} display="relative" size="sm" /> },
    { key: 'flags', header: t('net.state'), width: 190, cell: (head) => <HeadFlagsCell head={head} /> },
  ];
  const recordColumns: TableColumn<DirectoryRecordView>[] = [
    { key: 'node', header: t('book.col.node'), cell: (record) => <Stack main={record.profile?.display_name || shortNode(record.node_id)} detail={record.head.kind} /> },
    { key: 'state', header: t('net.state'), width: 120, cell: (record) => <Row gap="var(--stratum-space-2)"><StateBadge state={record.tombstone ? 'removed' : record.state} /></Row> },
    { key: 'presence', header: t('book.col.presence'), cell: (record) => record.presence
      ? <Stack main={t('book.inboundsCount', { count: (record.presence.inbounds ?? []).length })} detail={t('book.runtimeLine', { id: shortHex(record.presence.runtime_instance_id) })} />
      : <Muted>{t('net.none')}</Muted> },
    { key: 'advert', header: t('book.col.advert'), cell: (record) => record.inbound_advertisement
      ? <Stack main={<Code variant="plain">{record.inbound_advertisement.inbound.locator}</Code>}
          detail={`${record.inbound_advertisement.resource_id} · ${record.inbound_advertisement.inbound.protocol}${record.inbound_advertisement.enabled ? '' : ` · ${t('book.off')}`}`} />
      : <Muted>{t('net.none')}</Muted> },
    { key: 'head', header: t('book.col.record'), width: 170, cell: (record) => <HeadFlagsCell head={record.head} /> },
  ];
  const inviteColumns: TableColumn<InviteView>[] = [
    { key: 'invite', header: t('book.col.invite'), cell: (invite) => <Stack main={<Code variant="plain">{invite.invite_id}</Code>} detail={invite.group || undefined} /> },
    { key: 'node', header: t('book.col.forNode'), cell: (invite) => <Tooltip trigger={<span tabIndex={0}>{shortNode(invite.intended_node_id)}</span>}>{invite.intended_node_id}</Tooltip> },
    { key: 'state', header: t('net.state'), width: 150, cell: (invite) => <Row gap="var(--stratum-space-2)"><StateBadge state={invite.state} />{invite.expired && <Badge size="xs" variant="warning">{t('state.expired')}</Badge>}</Row> },
    { key: 'expires', header: t('net.expires'), width: 130, cell: (invite) => <Timestamp value={unixMs(invite.expires_at)} display="relative" size="sm" /> },
    { key: 'revoke', header: '', headerLabel: t('book.inviteActions'), width: 100, align: 'end', cell: (invite) => inviteRevocable(invite) && invites.data
      ? <Button size="xs" variant="ghost" onClick={() => onRevoke(book, invite, invites.data!.revision)}>{t('book.revoke')}</Button> : null },
  ];
  const govHeadColumns: TableColumn<GovernanceHead>[] = [
    { key: 'kind', header: t('book.col.kind'), cell: (head) => <Stack main={head.kind} detail={head.resource_id || undefined} /> },
    { key: 'owner', header: t('book.col.owner'), cell: (head) => head.logical_owner ? <Tooltip trigger={<span tabIndex={0}>{shortNode(head.logical_owner)}</span>}>{head.logical_owner}</Tooltip> : <Muted>—</Muted> },
    { key: 'seq', header: t('book.col.seq'), width: 110, cell: (head) => `${head.key_epoch} · ${head.sequence}` },
  ];

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      {health === 'fork' && <Banner variant="danger" title={t('book.banner.fork')}>{t('book.banner.forkBody')}</Banner>}
      {health === 'quarantined' && <Banner variant="danger" title={t('book.banner.quarantined')}>{t('book.banner.quarantinedBody')}</Banner>}
      {health === 'stale' && <Banner variant="warning" title={t('book.banner.stale')}>{t('book.banner.staleBody')}</Banner>}
      <Row gap="var(--stratum-space-4)">
        <Button size="sm" variant="default" onClick={onPresence}>{t('book.publishPresence')}</Button>
        <Button size="sm" variant="default" onClick={onPull}>{t('book.pull')}</Button>
      </Row>
      <Tabs value={tab} onValueChange={setTab} size="sm">
        <TabList aria-label={t('book.sections')}>
          <Tab value="overview">{t('book.tab.overview')}</Tab>
          <Tab value="directory">{t('book.tab.directory')}{records ? ` ${records.length}` : ''}</Tab>
          <Tab value="governance">{t('book.tab.governance')}</Tab>
          <Tab value="invites">{t('book.tab.invites')}{inviteList ? ` ${inviteList.length}` : ''}</Tab>
        </TabList>
        <TabPanel value="overview">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', paddingBlockStart: 'var(--stratum-space-6)' }}>
            <StateMatrix layout="stack" size="sm" label={t('book.col.book')} dimensions={[
              { key: 'id', label: t('book.bookId'), value: <Row gap="var(--stratum-space-3)" wrap={false}><Code variant="plain">{shortHex(book.book_id, 24)}</Code><CopyButton value={book.book_id} size="xs" variant="ghost" aria-label={t('book.copyId')} /></Row> },
              { key: 'name', label: t('book.name'), value: book.name || null },
              { key: 'profile', label: t('book.displayName'), value: book.profile.display_name || null },
              { key: 'epoch', label: t('book.col.epoch'), value: String(book.key_epoch) },
              { key: 'keyset', label: t('book.col.keyset'), status: book.keyset_stale ? 'degraded' : undefined,
                value: <Row gap="var(--stratum-space-3)" wrap={false}><Timestamp value={unixMs(book.keyset_expires_at)} size="sm" />{book.keyset_stale && <Badge size="xs" variant="warning">{t('book.stale')}</Badge>}</Row> },
              { key: 'records', label: t('book.recordRevision'), value: String(book.record_revision) },
            ]} />
            <Table data={book.heads} columns={headColumns} rowKey={(head) => head.stream_id} density="compact" captionHidden caption={t('book.headsCaption')}
              emptyState={<EmptyState headingLevel={3} size="sm" title={t('book.noHeads')} description={t('book.noHeadsBody')} />} />
          </div>
        </TabPanel>
        <TabPanel value="directory">
          <div style={{ paddingBlockStart: 'var(--stratum-space-6)' }}>
            {directory.failure ? (directory.failure.code === 'book.governance_missing'
              ? <InlineMessage variant="info">{t('book.governanceMissing')}</InlineMessage>
              : <FailureNotice failure={directory.failure} variant="inline" />) : (
              <Table data={records ?? []} columns={recordColumns} rowKey={(record) => `${record.node_id}:${record.head.kind}:${record.head.stream_id}`} density="compact"
                loading={directory.loading && !records} captionHidden caption={t('book.recordsCaption')}
                emptyState={<EmptyState headingLevel={3} size="sm" title={t('book.noRecords')} description={t('book.noRecordsBody')} />} />
            )}
          </div>
        </TabPanel>
        <TabPanel value="governance">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-6)', paddingBlockStart: 'var(--stratum-space-6)' }}>
            {governance.failure ? <FailureNotice failure={governance.failure} variant="inline" /> : !gov ? <Spinner size="sm" /> : (
              <>
                <StateMatrix layout="stack" size="sm" label={t('book.tab.governance')} dimensions={[
                  { key: 'init', label: t('book.initialized'), value: t(gov.initialized ? 'net.yes' : 'net.no') },
                  { key: 'rev', label: t('book.stateRevision'), value: String(gov.state_revision) },
                  { key: 'checkpoint', label: t('book.checkpoint'), value: gov.checkpoint ? `${gov.checkpoint.key_epoch} · ${gov.checkpoint.sequence}` : t('net.none') },
                  ...(gov.governance_policy ? [
                    { key: 'grant', label: t('book.grantLifetime'), value: t('net.seconds', { count: gov.governance_policy.grant_lifetime_seconds }) },
                    { key: 'session', label: t('book.sessionLifetime'), value: t('net.seconds', { count: gov.governance_policy.session_lifetime_seconds }) },
                    { key: 'policy', label: t('book.policyLifetime'), value: t('net.seconds', { count: gov.governance_policy.policy_lifetime_seconds }) },
                  ] : []),
                ]} />
                <Table data={gov.heads ?? []} columns={govHeadColumns} rowKey={(head) => head.stream_id} density="compact" captionHidden caption={t('book.govCaption')}
                  emptyState={<EmptyState headingLevel={3} size="sm" title={t('book.noGov')} description={t(gov.initialized ? 'book.noGovSigned' : 'book.noGovSetup')} />} />
              </>
            )}
          </div>
        </TabPanel>
        <TabPanel value="invites">
          <div style={{ paddingBlockStart: 'var(--stratum-space-6)' }}>
            {invites.failure ? <FailureNotice failure={invites.failure} variant="inline" /> : (
              <Table data={inviteList ?? []} columns={inviteColumns} rowKey={(invite) => invite.invite_id} density="compact"
                loading={invites.loading && !inviteList} captionHidden caption={t('book.invitesCaption')}
                emptyState={<EmptyState headingLevel={3} size="sm" title={t('book.noInvites')} description={t('book.noInvitesBody')} />} />
            )}
          </div>
        </TabPanel>
      </Tabs>
    </div>
  );
}
