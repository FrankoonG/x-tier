import { useState, type FormEvent } from 'react';
import {
  Badge, Banner, Button, Card, CardBody, CardHeader, Code, CopyButton, Drawer, EmptyState, Field, FormActions, IconMore, IconRefresh,
  InlineMessage, Input, Menu, MenuItem, MenuSeparator, NumberInput, PageHeader, Row, Screen, Select, Spinner, StateMatrix, Tab, TabList,
  TabPanel, Table, Tabs, Tag, Timestamp, Tooltip,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import {
  bookMutations, getBooks, getDirectory, getEnrollments, getGovernance, getInvites, getSyncStatus, type BookView, type BooksResponse,
  type DirectoryRecordView, type EnrollmentsResponse, type GovernanceHead, type HeadView, type InviteView, type JoinRequestView,
  type SyncStatusResponse,
} from '../api/books';
import { getPeers } from '../api/control';
import type { PeersResponse } from '../api/types';
import type { FailureView } from '../api/errors';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog, type MutationSpec } from '../components/MutationDialog';
import {
  PRESENCE_MAX, PRESENCE_MIN, bookHealth, buildSyncPull, enrollmentCancellable, headFlags, inviteRevocable, presenceLifetimeProblem,
  type SyncPullDraft,
} from './books/booksView';
import { canonicalAddrPort } from './network/address';
import { Muted, NotObserved, Observed, Small, StateBadge, Stack, shortHex, shortNode, unixMs } from './network/common';

type Action =
  | { kind: 'pull'; book: BookView; draft: SyncPullDraft }
  | { kind: 'presence'; book: BookView; lifetime: number | null };

const bookLabel = (book: BookView) => book.profile.display_name || book.name || shortHex(book.book_id, 12);

/** The book read failing because this node is not ready is a state, not an error. */
function unreadableReason(failure: FailureView | null): string | null {
  if (!failure) return null;
  if (failure.code === 'book.identity_required') return 'Generate the node identity first. Books are bound to it.';
  if (failure.code === 'book.store_required') return 'This daemon has no protected state store, so it holds no books.';
  return null;
}

export function AddressBook() {
  const { epoch, refresh, daemon, daemonError } = useControl();
  const read = useDomainRead<BooksResponse>('books', getBooks, [epoch]);
  const enrollments = useDomainRead<EnrollmentsResponse>('books-enrollments', getEnrollments, [epoch]);
  const sync = useDomainRead<SyncStatusResponse>('books-sync', getSyncStatus, [epoch]);
  const peers = useDomainRead<PeersResponse>('books-peers', getPeers, [epoch]);
  const mutation = useMutationDialog();
  const [openBook, setOpenBook] = useState<string | null>(null);
  const [action, setAction] = useState<Action | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [detailKey, setDetailKey] = useState(0);
  const books = read.data?.books ?? null;
  const booksRevision = read.data?.revision;
  const notReady = unreadableReason(read.failure);
  const reread = () => getBooks().then((fresh) => fresh.revision);

  const reloadAll = () => { void read.reload(); void enrollments.reload(); void sync.reload(); setDetailKey((key) => key + 1); };
  const review = (spec: MutationSpec) => mutation.open({ ...spec, revisionScope: 'books', rereadRevision: reread });

  const reviewCancel = (request: JoinRequestView) => {
    if (enrollments.data === null) return;
    review({
      operation: bookMutations.cancelEnrollment(request.request_id), expectedRevision: enrollments.data.revision, destructive: true,
      title: 'Cancel enrollment request', confirmLabel: 'Cancel request',
      description: `Drops this node’s pending request to join ${bookName(request.book_id)}. Its private material is deleted.`,
    });
  };
  const reviewRevoke = (book: BookView, invite: InviteView, revision: number) => review({
    operation: bookMutations.revokeInvite(book.book_id, invite.invite_id), expectedRevision: revision, destructive: true,
    title: 'Revoke invite', confirmLabel: 'Revoke invite',
    description: `The invite for ${shortNode(invite.intended_node_id)} can no longer be used.`,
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
          title: `Pull ${bookLabel(action.book)} from a peer`, confirmLabel: 'Contact peer and pull',
          description: `Peer ${shortNode(input.peerNodeId)} at ${input.target}, inbound ${input.inboundId}.`,
          unpreviewedNotice: 'A pull cannot be checked in advance. Applying contacts the peer and commits the records it returns.',
        });
      } else {
        const problem = presenceLifetimeProblem(action.lifetime);
        if (problem) throw new Error(problem);
        review({
          operation: bookMutations.publishPresence(action.book.book_id, action.lifetime!), expectedRevision: booksRevision,
          title: `Publish presence in ${bookLabel(action.book)}`, confirmLabel: 'Publish',
          description: `Signs where this node can be reached right now, valid for ${action.lifetime} s.`,
        });
      }
      setActionError(null);
    } catch (error) {
      setActionError(error instanceof Error ? error.message : String(error));
    }
  };

  const columns: TableColumn<BookView>[] = [
    { key: 'book', header: 'Book', cell: (book) => <Stack main={<strong>{bookLabel(book)}</strong>}
      detail={<Tooltip trigger={<span tabIndex={0}>{shortHex(book.book_id, 16)}</span>}>{book.book_id}</Tooltip>} /> },
    { key: 'health', header: 'Heads', width: 260, cell: (book) => <HeadSummary heads={book.heads} keysetStale={book.keyset_stale} /> },
    { key: 'epoch', header: 'Key epoch', width: 100, align: 'end', cell: (book) => book.key_epoch },
    { key: 'keyset', header: 'Keys expire', width: 150, cell: (book) => <Stack main={<Timestamp value={unixMs(book.keyset_expires_at)} display="relative" size="sm" />}
      detail={book.keyset_stale ? 'stale' : undefined} /> },
    { key: 'records', header: 'Records', width: 90, align: 'end', cell: (book) => book.record_revision },
    { key: 'actions', header: '', headerLabel: 'Book actions', width: 58, align: 'end', cell: (book) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${bookLabel(book)}`} />}>
        <MenuItem onSelect={() => setOpenBook(book.book_id)}>Open book</MenuItem>
        <MenuSeparator />
        <MenuItem onSelect={() => openPresence(book)}>Publish presence</MenuItem>
        <MenuItem onSelect={() => openPull(book)}>Pull from a peer</MenuItem>
      </Menu>
    ) },
  ];

  const requests = enrollments.data?.requests ?? null;
  const requestColumns: TableColumn<JoinRequestView>[] = [
    { key: 'request', header: 'Request', cell: (request) => <Stack main={<Code variant="plain">{shortHex(request.request_id, 12)}</Code>} detail={request.group || undefined} /> },
    { key: 'book', header: 'Book', cell: (request) => bookName(request.book_id) },
    { key: 'state', header: 'State', width: 120, cell: (request) => <StateBadge state={request.state} /> },
    { key: 'expires', header: 'Expires', width: 140, cell: (request) => <Timestamp value={unixMs(request.expires_at)} display="relative" size="sm" /> },
    { key: 'cancel', header: '', headerLabel: 'Request actions', width: 100, align: 'end', cell: (request) => enrollmentCancellable(request)
      ? <Button size="xs" variant="ghost" onClick={() => reviewCancel(request)}>Cancel</Button> : null },
  ];

  const total = books?.length ?? 0;
  const opened = books?.find((book) => book.book_id === openBook) ?? null;
  const syncView = sync.data?.sync;

  return (
    <Screen header={<PageHeader title="Address book" description="Signed membership and directory records this node holds."
      meta={books ? <Row gap="var(--stratum-space-3)"><Badge size="sm">{total} {total === 1 ? 'book' : 'books'}</Badge><Badge size="sm" variant="neutral">books rev {booksRevision}</Badge></Row>
        : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="ghost" size="sm" icon={<IconRefresh />} loading={read.loading || enrollments.loading}
        onClick={() => { reloadAll(); void refresh(); }}>Refresh</Button>} />}>
      {read.failure && !notReady && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}
      <InlineMessage variant="info">Issuing invites and accepting enrollments stay on the command line, because they move protected files.</InlineMessage>

      <Card variant="outlined" padding="none">
        <CardHeader title="Books" headingLevel={2} padding="sm" />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={books ?? []} columns={columns} rowKey={(book) => book.book_id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Address books" onRowClick={(book) => setOpenBook(book.book_id)}
            emptyState={<EmptyState headingLevel={3}
              title={books === null ? (notReady ? 'Books not available' : 'Books not read') : 'No books'}
              description={books === null ? (notReady ?? 'The book list is unknown.') : 'This node holds no address book. Create or join one from the command line.'} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title="Enrollment requests" headingLevel={2} padding="sm" description="Requests this node made to join a book." />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={requests ?? []} columns={requestColumns} rowKey={(request) => request.request_id} density="compact"
            loading={enrollments.pristine && enrollments.loading} captionHidden caption="Enrollment requests"
            emptyState={<EmptyState headingLevel={3} size="sm" title={requests === null ? 'Requests not read' : 'No requests'}
              description={requests === null ? (unreadableReason(enrollments.failure) ?? enrollments.failure?.title ?? 'Unknown.') : 'This node has not asked to join a book.'} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title="Address sync" headingLevel={2} padding="sm" description={<Observed at={sync.data?.observed_at} />}
          actions={<Button variant="ghost" size="sm" icon={<IconRefresh />} loading={sync.loading} onClick={() => void sync.reload()}>Refresh</Button>} />
        <CardBody padding="sm">
          {syncView ? (
            <StateMatrix layout="grid" size="sm" label="Address sync" dimensions={[
              { key: 'listen', label: 'Listening', value: syncView.addr ? <Code variant="plain">{syncView.addr}</Code> : <Muted>Not listening</Muted> },
              { key: 'book', label: 'Book', value: syncView.book_id ? bookName(syncView.book_id) : <Muted>None</Muted> },
              { key: 'inbound', label: 'Inbound', value: syncView.inbound_id || <Muted>None</Muted> },
              { key: 'state', label: 'State', value: <StateBadge state={syncView.closed ? 'closed' : syncView.paused ? 'paused' : 'ready'} /> },
              { key: 'sessions', label: 'Sessions', value: `${syncView.server_in_use} in · ${syncView.client_in_use} out of ${syncView.max_sessions}` },
              ...(syncView.last_error ? [{ key: 'error', label: 'Last error', value: <Code variant="plain">{syncView.last_error}</Code>, status: 'failed' as const }] : []),
            ]} />
          ) : sync.loading ? <Spinner size="sm" /> : <Row gap="var(--stratum-space-4)"><NotObserved failure={sync.failure} />{daemonError || !daemon ? <Small>The daemon did not answer.</Small> : null}</Row>}
        </CardBody>
      </Card>

      <Drawer open={opened !== null && mutation.spec === null && action === null} onOpenChange={(open) => !open && setOpenBook(null)} side="right" size="xl"
        title={opened ? bookLabel(opened) : 'Book'}>
        {opened && <BookDetail key={`${opened.book_id}:${detailKey}`} book={opened} onRevoke={reviewRevoke}
          onPresence={() => openPresence(opened)} onPull={() => openPull(opened)} />}
      </Drawer>

      <Drawer open={action !== null && mutation.spec === null} onOpenChange={(open) => !open && setAction(null)} side="right" size="md"
        title={action?.kind === 'pull' ? 'Pull from a peer' : 'Publish presence'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {actionError && <InlineMessage variant="danger" role="alert">{actionError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={() => setAction(null)}>Cancel</Button>
          <Button type="submit" form="book-action" variant="primary" disabled={booksRevision === undefined}>Review</Button></FormActions>
        </div>}>
        {action && <form id="book-action" onSubmit={submitAction} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          <Small>Book {bookLabel(action.book)} · {shortHex(action.book.book_id, 16)}</Small>
          {action.kind === 'pull' ? (
            <>
              {(peers.data?.peers ?? []).length > 0 && (
                <Field label="Known peer" optional description="Fills the node ID and address.">
                  <Select options={(peers.data?.peers ?? []).map((peer) => ({ value: peer.name, label: peer.display_name || peer.name, description: peer.addr }))}
                    placeholder="Choose a peer…" aria-label="Known peer" fullWidth
                    onChange={(value) => {
                      const peer = peers.data?.peers?.find((item) => item.name === value);
                      if (peer) setAction({ ...action, draft: { ...action.draft, peerNodeId: peer.node_id, target: peer.addr && canonicalAddrPort(peer.addr) ? peer.addr : action.draft.target } });
                    }} />
                </Field>
              )}
              <Field label="Peer node ID" required>
                <Input value={action.draft.peerNodeId} spellCheck={false} fullWidth placeholder="xtier-v2-ed25519-…"
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, peerNodeId: event.currentTarget.value } })} />
              </Field>
              <Field label="Target" required description="The peer’s address-sync IP and port.">
                <Input value={action.draft.target} spellCheck={false} fullWidth placeholder="203.0.113.5:7443"
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, target: event.currentTarget.value } })} />
              </Field>
              <Field label="Inbound ID" required description="The sync inbound on the peer.">
                <Input value={action.draft.inboundId} spellCheck={false} fullWidth
                  onChange={(event) => setAction({ ...action, draft: { ...action.draft, inboundId: event.currentTarget.value } })} />
              </Field>
            </>
          ) : (
            <Field label="Lifetime" required description={`${PRESENCE_MIN}–${PRESENCE_MAX} seconds. The daemon fills in what it observes.`}>
              <NumberInput value={action.lifetime} min={PRESENCE_MIN} max={PRESENCE_MAX} step={10} allowEmpty fullWidth aria-label="Lifetime in seconds"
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
  const flags = headFlags(heads);
  const health = bookHealth({ heads: [...heads], keyset_stale: keysetStale });
  return (
    <Row gap="var(--stratum-space-3)">
      {flags.fork > 0 && <Badge size="sm" variant="danger">{flags.fork} forked</Badge>}
      {flags.quarantined > 0 && <Badge size="sm" variant="danger">{flags.quarantined} quarantined</Badge>}
      {flags.stale > 0 && <Badge size="sm" variant="warning">{flags.stale} stale</Badge>}
      {keysetStale && <Badge size="sm" variant="warning">keys stale</Badge>}
      {health === 'ok' && <Badge size="sm" variant="success">{flags.total} current</Badge>}
      {health !== 'ok' && flags.total - flags.stale - flags.fork - flags.quarantined > 0 && <Small>{flags.total} total</Small>}
    </Row>
  );
}

function HeadFlagsCell({ head }: { head: HeadView }) {
  if (!head.fork && !head.quarantined && !head.stale) return <Badge size="xs" variant="success">current</Badge>;
  return <Row gap="var(--stratum-space-2)">
    {head.fork && <Tooltip trigger={<Badge size="xs" variant="danger" tabIndex={0}>fork</Badge>}>{(head.fork_evidence_sha256 ?? []).join(', ') || 'Conflicting records were seen.'}</Tooltip>}
    {head.quarantined && <Badge size="xs" variant="danger">quarantined</Badge>}
    {head.stale && <Badge size="xs" variant="warning">stale</Badge>}
  </Row>;
}

function BookDetail({ book, onRevoke, onPresence, onPull }: {
  book: BookView; onRevoke: (book: BookView, invite: InviteView, revision: number) => void; onPresence: () => void; onPull: () => void;
}) {
  const [tab, setTab] = useState('overview');
  const directory = useDomainRead(`dir:${book.book_id}`, () => getDirectory(book.book_id), [book.book_id]);
  const governance = useDomainRead(`gov:${book.book_id}`, () => getGovernance(book.book_id), [book.book_id]);
  const invites = useDomainRead(`inv:${book.book_id}`, () => getInvites(book.book_id), [book.book_id]);
  const health = bookHealth(book);
  const records = directory.data?.directory.records ?? null;
  const inviteList = invites.data?.invitations.invites ?? null;
  const gov = governance.data?.governance;

  const headColumns: TableColumn<HeadView>[] = [
    { key: 'kind', header: 'Stream', cell: (head) => <Stack main={head.kind} detail={shortHex(head.stream_id, 12)} /> },
    { key: 'seq', header: 'Epoch · seq', width: 110, cell: (head) => `${head.key_epoch} · ${head.per_epoch_sequence}` },
    { key: 'valid', header: 'Valid until', width: 140, cell: (head) => <Timestamp value={unixMs(head.valid_until)} display="relative" size="sm" /> },
    { key: 'flags', header: 'State', width: 190, cell: (head) => <HeadFlagsCell head={head} /> },
  ];
  const recordColumns: TableColumn<DirectoryRecordView>[] = [
    { key: 'node', header: 'Node', cell: (record) => <Stack main={record.profile?.display_name || shortNode(record.node_id)} detail={record.head.kind} /> },
    { key: 'state', header: 'State', width: 120, cell: (record) => <Row gap="var(--stratum-space-2)"><StateBadge state={record.tombstone ? 'removed' : record.state} /></Row> },
    { key: 'presence', header: 'Presence', cell: (record) => record.presence
      ? <Stack main={`${(record.presence.inbounds ?? []).length} inbounds`} detail={`runtime ${shortHex(record.presence.runtime_instance_id)}`} />
      : <Muted>None</Muted> },
    { key: 'advert', header: 'Inbound advertised', cell: (record) => record.inbound_advertisement
      ? <Stack main={<Code variant="plain">{record.inbound_advertisement.inbound.locator}</Code>}
          detail={`${record.inbound_advertisement.resource_id} · ${record.inbound_advertisement.inbound.protocol}${record.inbound_advertisement.enabled ? '' : ' · off'}`} />
      : <Muted>None</Muted> },
    { key: 'head', header: 'Record', width: 170, cell: (record) => <HeadFlagsCell head={record.head} /> },
  ];
  const inviteColumns: TableColumn<InviteView>[] = [
    { key: 'invite', header: 'Invite', cell: (invite) => <Stack main={<Code variant="plain">{invite.invite_id}</Code>} detail={invite.group || undefined} /> },
    { key: 'node', header: 'For node', cell: (invite) => <Tooltip trigger={<span tabIndex={0}>{shortNode(invite.intended_node_id)}</span>}>{invite.intended_node_id}</Tooltip> },
    { key: 'state', header: 'State', width: 150, cell: (invite) => <Row gap="var(--stratum-space-2)"><StateBadge state={invite.state} />{invite.expired && <Badge size="xs" variant="warning">expired</Badge>}</Row> },
    { key: 'expires', header: 'Expires', width: 130, cell: (invite) => <Timestamp value={unixMs(invite.expires_at)} display="relative" size="sm" /> },
    { key: 'revoke', header: '', headerLabel: 'Invite actions', width: 100, align: 'end', cell: (invite) => inviteRevocable(invite) && invites.data
      ? <Button size="xs" variant="ghost" onClick={() => onRevoke(book, invite, invites.data!.revision)}>Revoke</Button> : null },
  ];
  const govHeadColumns: TableColumn<GovernanceHead>[] = [
    { key: 'kind', header: 'Kind', cell: (head) => <Stack main={head.kind} detail={head.resource_id || undefined} /> },
    { key: 'owner', header: 'Owner', cell: (head) => head.logical_owner ? <Tooltip trigger={<span tabIndex={0}>{shortNode(head.logical_owner)}</span>}>{head.logical_owner}</Tooltip> : <Muted>—</Muted> },
    { key: 'seq', header: 'Epoch · seq', width: 110, cell: (head) => `${head.key_epoch} · ${head.sequence}` },
  ];

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      {health === 'fork' && <Banner variant="danger" title="Forked records">Two different records claim the same place. Sync stops trusting this stream until it is resolved.</Banner>}
      {health === 'quarantined' && <Banner variant="danger" title="Quarantined records">Some records were set aside and are not used.</Banner>}
      {health === 'stale' && <Banner variant="warning" title="Stale records">Some records or the key set are past their validity. Pull from a peer to refresh.</Banner>}
      <Row gap="var(--stratum-space-4)">
        <Button size="sm" variant="default" onClick={onPresence}>Publish presence</Button>
        <Button size="sm" variant="default" onClick={onPull}>Pull from a peer</Button>
      </Row>
      <Tabs value={tab} onValueChange={setTab} size="sm">
        <TabList aria-label="Book sections">
          <Tab value="overview">Overview</Tab>
          <Tab value="directory">Directory{records ? ` ${records.length}` : ''}</Tab>
          <Tab value="governance">Governance</Tab>
          <Tab value="invites">Invites{inviteList ? ` ${inviteList.length}` : ''}</Tab>
        </TabList>
        <TabPanel value="overview">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-8)', paddingBlockStart: 'var(--stratum-space-6)' }}>
            <StateMatrix layout="stack" size="sm" label="Book" dimensions={[
              { key: 'id', label: 'Book ID', value: <Row gap="var(--stratum-space-3)" wrap={false}><Code variant="plain">{shortHex(book.book_id, 24)}</Code><CopyButton value={book.book_id} size="xs" variant="ghost" aria-label="Copy book ID" /></Row> },
              { key: 'name', label: 'Name', value: book.name || null },
              { key: 'profile', label: 'Display name', value: book.profile.display_name || null },
              { key: 'epoch', label: 'Key epoch', value: String(book.key_epoch) },
              { key: 'keyset', label: 'Keys expire', status: book.keyset_stale ? 'degraded' : undefined,
                value: <Row gap="var(--stratum-space-3)" wrap={false}><Timestamp value={unixMs(book.keyset_expires_at)} size="sm" />{book.keyset_stale && <Badge size="xs" variant="warning">stale</Badge>}</Row> },
              { key: 'records', label: 'Record revision', value: String(book.record_revision) },
            ]} />
            <Table data={book.heads} columns={headColumns} rowKey={(head) => head.stream_id} density="compact" captionHidden caption="Heads"
              emptyState={<EmptyState headingLevel={3} size="sm" title="No heads" description="The book has no signed streams yet." />} />
          </div>
        </TabPanel>
        <TabPanel value="directory">
          <div style={{ paddingBlockStart: 'var(--stratum-space-6)' }}>
            {directory.failure ? <FailureNotice failure={directory.failure} variant="inline" /> : (
              <Table data={records ?? []} columns={recordColumns} rowKey={(record) => `${record.node_id}:${record.head.kind}:${record.head.stream_id}`} density="compact"
                loading={directory.loading && !records} captionHidden caption="Directory records"
                emptyState={<EmptyState headingLevel={3} size="sm" title="No records" description="No node has published to this book’s directory." />} />
            )}
          </div>
        </TabPanel>
        <TabPanel value="governance">
          <div style={{ display: 'grid', gap: 'var(--stratum-space-6)', paddingBlockStart: 'var(--stratum-space-6)' }}>
            {governance.failure ? <FailureNotice failure={governance.failure} variant="inline" /> : !gov ? <Spinner size="sm" /> : (
              <>
                <StateMatrix layout="stack" size="sm" label="Governance" dimensions={[
                  { key: 'init', label: 'Initialized', value: gov.initialized ? 'Yes' : 'No' },
                  { key: 'rev', label: 'State revision', value: String(gov.state_revision) },
                  { key: 'checkpoint', label: 'Checkpoint', value: gov.checkpoint ? `${gov.checkpoint.key_epoch} · ${gov.checkpoint.sequence}` : null },
                  ...(gov.governance_policy ? [
                    { key: 'grant', label: 'Grant lifetime', value: `${gov.governance_policy.grant_lifetime_seconds} s` },
                    { key: 'session', label: 'Session lifetime', value: `${gov.governance_policy.session_lifetime_seconds} s` },
                    { key: 'policy', label: 'Policy lifetime', value: `${gov.governance_policy.policy_lifetime_seconds} s` },
                  ] : []),
                ]} />
                <Table data={gov.heads ?? []} columns={govHeadColumns} rowKey={(head) => head.stream_id} density="compact" captionHidden caption="Governance heads"
                  emptyState={<EmptyState headingLevel={3} size="sm" title="No governance records" description={gov.initialized ? 'Nothing has been signed yet.' : 'Governance is not set up for this book.'} />} />
              </>
            )}
          </div>
        </TabPanel>
        <TabPanel value="invites">
          <div style={{ paddingBlockStart: 'var(--stratum-space-6)' }}>
            {invites.failure ? <FailureNotice failure={invites.failure} variant="inline" /> : (
              <Table data={inviteList ?? []} columns={inviteColumns} rowKey={(invite) => invite.invite_id} density="compact"
                loading={invites.loading && !inviteList} captionHidden caption="Invites"
                emptyState={<EmptyState headingLevel={3} size="sm" title="No invites" description="Invites are issued from the command line." />} />
            )}
          </div>
        </TabPanel>
      </Tabs>
    </div>
  );
}
