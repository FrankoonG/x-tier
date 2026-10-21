import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Code, Drawer, EmptyState, FormActions, IconMore, IconPlus,
  IconRefresh, InlineMessage, Menu, MenuItem, MenuSeparator, Meter, PageHeader, Rate, Row, Screen, SearchInput,
  SegmentedControl, Switch, Table, Tag, Timestamp, Tooltip,
} from '@stratum/ui';
import type { TableColumn } from '@stratum/ui';
import { getUserRuntime, getUsers, userMutations, type PublicUser, type UserRuntimeResponse, type UserSession, type UsersResponse } from '../api/users';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { isVersionedReadCurrent } from '../state/versionedRead';
import { FailureNotice } from '../components/FailureNotice';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { UserEditor } from './users/UserEditor';
import { UserShare } from './users/UserShare';
import { buildUserInput, isExpired, newUserDraft, quotaShare, type UserDraft } from './users/userDraft';

interface Editing {
  existing: PublicUser | null;
  revision: number;
  draft: UserDraft;
}

type Filter = 'all' | 'enabled' | 'disabled' | 'expired';

const LIVE_INTERVAL_MS = 5000;

export function Users() {
  const { revision, revisionRead, epoch, refresh, daemon, daemonError } = useControl();
  const read = useDomainRead<UsersResponse>('users', getUsers, [revision, epoch]);
  const runtime = useDomainRead<UserRuntimeResponse>('users-runtime', () => getUserRuntime(''), [revision, epoch]);
  const mutation = useMutationDialog();
  const [editing, setEditing] = useState<Editing | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [live, setLive] = useState(false);
  const [sharing, setSharing] = useState<PublicUser | null>(null);
  const users = read.data?.users ?? null;
  const current = isVersionedReadCurrent(revisionRead, revision, read);
  const editorCurrent = current && editing?.revision === read.data?.revision
    && (!editing?.existing || users?.some((user) => user.id === editing.existing!.id));
  const usage = useMemo(() => new Map((runtime.data?.usage ?? []).map((item) => [item.user_id, item])), [runtime.data]);
  const sessions = runtime.data?.sessions ?? null;
  const runtimeAvailable = runtime.data !== null && runtime.failure === null;

  // Live refresh is an explicit operator choice for runtime readings only.
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void runtime.reload(), LIVE_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [live, runtime.reload]);

  const visible = useMemo(() => {
    const search = query.trim().toLowerCase();
    return (users ?? []).filter((user) => {
      if (filter === 'enabled' && !user.enabled) return false;
      if (filter === 'disabled' && user.enabled) return false;
      if (filter === 'expired' && !isExpired(user)) return false;
      return !search || [user.id, user.username, user.comment ?? ''].some((value) => value.toLowerCase().includes(search));
    });
  }, [users, query, filter]);

  const label = (user: PublicUser) => user.username || user.id;
  const openEditor = (existing: PublicUser | null) => {
    if (!current || !read.data) return;
    setEditing({ existing, revision: read.data.revision, draft: newUserDraft(existing) });
    setFormError(null);
  };
  const closeEditor = () => { setEditing(null); setFormError(null); };

  const review = (spec: Parameters<typeof mutation.open>[0]) => { if (current) mutation.open(spec); };
  const reviewState = (user: PublicUser, enabled: boolean) => review({
    operation: userMutations.state(user.id, enabled), expectedRevision: read.data!.revision,
    title: `${enabled ? 'Enable' : 'Disable'} ${label(user)}`, confirmLabel: enabled ? 'Enable' : 'Disable',
    description: enabled ? 'The user can log in again on its inbounds.' : 'New logins are refused. Use Disconnect to end existing sessions.',
  });
  const reviewRemove = (user: PublicUser) => review({
    operation: userMutations.remove(user.id), expectedRevision: read.data!.revision, destructive: true,
    title: `Delete ${label(user)}`, confirmLabel: 'Delete user',
    description: 'The account and its credentials are removed. Its recorded traffic is kept and is not refunded if the ID is reused.',
  });
  const reviewReset = (user: PublicUser) => review({
    operation: userMutations.resetTraffic(user.id), expectedRevision: read.data!.revision,
    title: `Reset traffic for ${label(user)}`, confirmLabel: 'Reset traffic',
    description: 'Usage counted so far stops counting against the limit.',
  });
  const reviewKick = (user: PublicUser, session?: UserSession) => review({
    operation: userMutations.kick(user.id, session?.id ?? ''),
    title: session ? `Disconnect ${label(user)} session` : `Disconnect ${label(user)}`, confirmLabel: 'Disconnect', destructive: true,
    description: session ? `${session.network} ${session.source ?? ''} → ${session.target}` : 'Every active session of this user is closed. The account stays enabled.',
  });

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editing || !editorCurrent || !read.data) return;
    try {
      const input = buildUserInput(editing.draft, editing.existing, read.data);
      if (!editing.existing && users?.some((user) => user.id === input.id)) throw new Error('That user ID already exists.');
      const create = !editing.existing;
      mutation.open({
        operation: userMutations.put(input, create), expectedRevision: editing.revision,
        title: create ? `Add ${input.username}` : `Update ${input.username}`,
        confirmLabel: create ? 'Add user' : 'Apply changes',
        description: create ? 'Create the account on the selected inbounds.' : 'Saved secrets are kept unless replaced.',
      });
      setFormError(null);
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Check the user fields.');
    }
  };

  const columns: TableColumn<PublicUser>[] = [
    { key: 'user', header: 'User', cell: (user) => <div style={{ display: 'grid', gap: 2 }}>
      <Row gap="var(--stratum-space-4)" wrap={false}>
        <strong>{user.username}</strong>
        {user.username !== user.id && <Code variant="plain">{user.id}</Code>}
      </Row>
      {user.comment && <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{user.comment}</span>}
    </div> },
    { key: 'inbounds', header: 'Inbounds', cell: (user) => user.inbound_ids.length
      ? <Row gap="var(--stratum-space-3)">{user.inbound_ids.map((id) => <Tag key={id} size="sm">{read.data?.managed_inbounds.find((item) => item.id === id)?.name || id}</Tag>)}</Row>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>None</span> },
    { key: 'traffic', header: 'Traffic', width: 210, cell: (user) => {
      const reading = usage.get(user.id);
      if (!runtimeAvailable) return <Badge size="sm" variant="unknown">Not observed</Badge>;
      const charged = reading?.charged_bytes ?? 0;
      const share = quotaShare(user.traffic_limit_bytes, charged);
      return <div style={{ display: 'grid', gap: 4, minInlineSize: 150 }}>
        <span style={{ fontSize: 'var(--stratum-text-xs)' }}>
          <ByteSize bytes={charged} base="decimal" size="sm" />
          {user.traffic_limit_bytes ? <> / <ByteSize bytes={user.traffic_limit_bytes} base="decimal" size="sm" /></> : ' · no limit'}
        </span>
        {share !== null && <Meter value={share} min={0} max={1} high={0.9} size="sm" ariaLabel={`${label(user)} traffic used`} />}
      </div>;
    } },
    { key: 'rate', header: 'Rate limit', width: 150, cell: (user) => user.upload_bytes_per_second || user.download_bytes_per_second
      ? <div style={{ display: 'grid', gap: 2, fontSize: 'var(--stratum-text-xs)' }}>
          <Rate bytesPerSecond={user.upload_bytes_per_second ?? null} direction="out" size="sm" />
          <Rate bytesPerSecond={user.download_bytes_per_second ?? null} direction="in" size="sm" />
        </div>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>Unlimited</span> },
    { key: 'expires', header: 'Expires', width: 150, cell: (user) => user.expires_at
      ? <span style={{ color: isExpired(user) ? 'var(--stratum-danger-text)' : undefined }}>
          <Timestamp value={user.expires_at * 1000} precision="minute" size="sm" />
        </span>
      : <span style={{ color: 'var(--stratum-text-muted)' }}>Never</span> },
    { key: 'sessions', header: 'Sessions', width: 100, align: 'end', cell: (user) => {
      if (!runtimeAvailable) return <span style={{ color: 'var(--stratum-text-muted)' }}>—</span>;
      const active = usage.get(user.id)?.active_sessions ?? 0;
      return <span>{active}{user.max_sessions ? <span style={{ color: 'var(--stratum-text-muted)' }}> / {user.max_sessions}</span> : null}</span>;
    } },
    { key: 'enabled', header: 'Enabled', width: 90, cell: (user) => <Switch checked={user.enabled} aria-label={`Enable ${label(user)}`}
      disabled={!current} onCheckedChange={(enabled) => reviewState(user, enabled)} /> },
    { key: 'actions', header: '', headerLabel: 'User actions', width: 58, align: 'end', cell: (user) => (
      <Menu trigger={<Button iconOnly icon={<IconMore />} size="sm" variant="ghost" aria-label={`Actions for ${label(user)}`} />}>
        <MenuItem disabled={!current} onSelect={() => openEditor(user)}>Edit user</MenuItem>
        <MenuItem disabled={!user.enabled || !user.inbound_ids.length} onSelect={() => setSharing(user)}>Share link</MenuItem>
        <MenuItem disabled={!current} onSelect={() => reviewReset(user)}>Reset traffic</MenuItem>
        <MenuItem disabled={!runtimeAvailable || !(usage.get(user.id)?.active_sessions)} onSelect={() => reviewKick(user)}>Disconnect sessions</MenuItem>
        <MenuSeparator />
        <MenuItem disabled={!current} onSelect={() => reviewRemove(user)}>Delete user</MenuItem>
      </Menu>
    ) },
  ];

  const byId = new Map((users ?? []).map((user) => [user.id, user]));
  const sessionColumns: TableColumn<UserSession>[] = [
    { key: 'user', header: 'User', cell: (session) => <strong>{byId.get(session.user_id)?.username ?? session.user_id}</strong> },
    { key: 'inbound', header: 'Inbound', width: 160, cell: (session) => <Tag size="sm">{read.data?.managed_inbounds.find((item) => item.id === session.inbound_id)?.name || session.inbound_id}</Tag> },
    { key: 'flow', header: 'Connection', cell: (session) => <Row gap="var(--stratum-space-4)" wrap={false}>
      <Badge size="xs" variant="neutral">{session.network}</Badge>
      <Code variant="plain">{session.source ? `${session.source} → ` : ''}{session.target}</Code>
    </Row> },
    { key: 'traffic', header: 'Traffic', width: 170, cell: (session) => <span style={{ fontSize: 'var(--stratum-text-xs)' }}>
      ↑ <ByteSize bytes={session.metered_upload_bytes} base="decimal" size="sm" /> · ↓ <ByteSize bytes={session.metered_download_bytes} base="decimal" size="sm" />
      {!session.metering_healthy && <Tooltip trigger={<Badge size="xs" variant="warning">uncertain</Badge>}>Metering is degraded; counts may be incomplete.</Tooltip>}
    </span> },
    { key: 'started', header: 'Started', width: 120, cell: (session) => <Timestamp value={session.started_at} display="relative" size="sm" /> },
    { key: 'kick', header: '', headerLabel: 'Session actions', width: 110, align: 'end', cell: (session) => {
      const user = byId.get(session.user_id);
      return <Button size="xs" variant="ghost" disabled={!user} onClick={() => user && reviewKick(user, session)}>Disconnect</Button>;
    } },
  ];

  const total = users?.length ?? 0;
  const enabledCount = (users ?? []).filter((user) => user.enabled).length;
  const expiredCount = (users ?? []).filter((user) => isExpired(user)).length;

  return (
    <Screen header={<PageHeader title="Users" description="Accounts that log in on user inbounds and VPN services."
      meta={users ? <Badge size="sm">{total} {total === 1 ? 'user' : 'users'}</Badge> : <Badge variant="unknown" size="sm">Not read</Badge>}
      actions={<Button variant="primary" size="sm" icon={<IconPlus />} disabled={!current} onClick={() => openEditor(null)}>Add user</Button>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button variant="default" size="sm" onClick={() => void read.reload()}>Try again</Button>} />}

      <Card variant="outlined" padding="none">
        <CardHeader title="Accounts" headingLevel={2} padding="sm" actions={<Button variant="ghost" size="sm" icon={<IconRefresh />}
          loading={read.loading || runtime.loading} onClick={() => { void read.reload(); void runtime.reload(); void refresh(); }}>Refresh</Button>} />
        <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--stratum-space-6)', padding: 'var(--stratum-space-5) var(--stratum-space-6)', borderBlockEnd: '1px solid var(--stratum-border-subtle)' }}>
          <SearchInput value={query} onChange={(event) => setQuery(event.currentTarget.value)} onSearch={setQuery}
            aria-label="Filter users" placeholder="Username, ID or comment…" size="sm" style={{ inlineSize: 'min(100%, 22rem)' }} />
          <SegmentedControl label="Show" size="sm" value={filter} onValueChange={(value) => setFilter(value as Filter)} items={[
            { value: 'all', children: `All ${users ? total : ''}`.trim() },
            { value: 'enabled', children: `Enabled ${users ? enabledCount : ''}`.trim() },
            { value: 'disabled', children: `Disabled ${users ? total - enabledCount : ''}`.trim() },
            { value: 'expired', children: `Expired ${users ? expiredCount : ''}`.trim() },
          ]} />
        </div>
        {runtime.failure && !daemonError && <div style={{ padding: 'var(--stratum-space-4) var(--stratum-space-6) 0' }}>
          <InlineMessage variant="warning">Usage is not observed: {runtime.failure.title}.</InlineMessage>
        </div>}
        <CardBody padding="none" scrollOrientation="both">
          <Table data={visible} columns={columns} rowKey={(user) => user.id} density="default" stickyHeader zebra
            loading={read.pristine && read.loading} captionHidden caption="Managed users"
            emptyState={<EmptyState headingLevel={3}
              title={users === null ? 'Users not read' : users.length ? 'No matching users' : 'No users yet'}
              description={users === null ? 'The account list is unknown.' : users.length ? 'Try another name or filter.'
                : read.data?.managed_inbounds.length ? 'Add an account for an inbound that accepts users.' : 'First turn on “User accounts” for a client inbound.'}
              actions={users !== null && !users.length ? <Button variant="primary" disabled={!current} onClick={() => openEditor(null)}>Add user</Button> : undefined} />} />
        </CardBody>
      </Card>

      <Card variant="outlined" padding="none">
        <CardHeader title="Active sessions" headingLevel={2} padding="sm"
          description={runtime.data ? <>Observed <Timestamp value={runtime.data.observed_at} display="relative" size="sm" /></> : 'Read from the running daemon.'}
          actions={<Row gap="var(--stratum-space-6)" wrap={false}>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)', fontSize: 'var(--stratum-text-sm)' }}>
              <Switch checked={live} onCheckedChange={setLive} aria-label="Refresh sessions every 5 seconds" disabled={!daemon || !!daemonError} /> Live
            </label>
            <Button variant="ghost" size="sm" icon={<IconRefresh />} loading={runtime.loading} onClick={() => void runtime.reload()}>Refresh</Button>
          </Row>} />
        <CardBody padding="none" scrollOrientation="both">
          <Table data={sessions ?? []} columns={sessionColumns} rowKey={(session) => session.id} density="compact" stickyHeader
            loading={runtime.pristine && runtime.loading} captionHidden caption="Active user sessions"
            emptyState={<EmptyState headingLevel={3} size="sm"
              title={sessions === null ? 'Sessions not observed' : 'No active sessions'}
              description={sessions === null ? (runtime.failure?.title ?? 'The daemon has not reported its sessions.') : 'Nobody is connected right now.'} />} />
        </CardBody>
      </Card>

      <Drawer open={editing !== null && mutation.spec === null} onOpenChange={(open) => !open && closeEditor()} side="right" size="lg"
        title={editing?.existing ? `Edit ${label(editing.existing)}` : 'Add user'}
        footer={<div style={{ display: 'grid', gap: 'var(--stratum-space-5)' }}>
          {formError && <InlineMessage variant="danger" role="alert">{formError}</InlineMessage>}
          <FormActions><Button type="button" variant="subtle" onClick={closeEditor}>Cancel</Button>
          <Button type="submit" form="user-editor" variant="primary" disabled={!editorCurrent}>Review change</Button></FormActions>
        </div>}>
        {editing && read.data && <form id="user-editor" onSubmit={submit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
          {!editorCurrent && <InlineMessage variant="warning">
            The user list changed. Reopen the editor to start from the latest settings.
            <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={() => openEditor(editing.existing ? users?.find((user) => user.id === editing.existing!.id) ?? null : null)}>Reload editor</Button>
          </InlineMessage>}
          <UserEditor existing={editing.existing} draft={editing.draft} catalog={read.data}
            onChange={(draft) => { setEditing({ ...editing, draft }); setFormError(null); }} />
        </form>}
      </Drawer>
      <Drawer open={sharing !== null} onOpenChange={(open) => !open && setSharing(null)} side="right" size="md"
        title={sharing ? `Share ${label(sharing)}` : 'Share'}>
        {sharing && read.data && <UserShare key={sharing.id} user={sharing} inbounds={read.data.managed_inbounds} />}
      </Drawer>
      <MutationDialog spec={mutation.spec} onClose={(outcome) => {
        mutation.close();
        if (outcome === 'applied' || outcome === 'unknown') closeEditor();
      }} onApplied={() => { closeEditor(); void refresh(); void runtime.reload(); }} />
    </Screen>
  );
}
