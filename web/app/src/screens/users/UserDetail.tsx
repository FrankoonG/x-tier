/* One user's properties, shown in the page's Drawer: the common actions,
 * then tabs for the overview, live sessions, settings and the share link.
 * The Drawer carries the name, the state badges, close, and the form's
 * review buttons; UserStatus renders the badges for it. */
import type { FormEvent } from 'react';
import {
  Badge, Button, ByteSize, Code, DescriptionList, EmptyState, IconMore, InlineMessage, Menu, MenuItem,
  MenuSeparator, Meter, Rate, Row, Switch, Tab, TabList, TabPanel, Table, Tabs, Tag, Timestamp,
} from '@stratum/ui';
import type { DescriptionItem, TableColumn } from '@stratum/ui';
import type { PublicUser, UserSession, UserUsage, UsersResponse } from '../../api/users';
import { UserEditor } from './UserEditor';
import { UserShare } from './UserShare';
import { isExpired, quotaShare, type UserDraft } from './userDraft';
import { useT } from '../../i18n';

export type DetailTab = 'overview' | 'sessions' | 'settings' | 'share';

interface Props {
  /** null while adding a user: the panel shows only the settings form. */
  user: PublicUser | null;
  catalog: UsersResponse;
  usage: UserUsage | undefined;
  runtimeAvailable: boolean;
  sessions: UserSession[] | null;
  current: boolean;
  tab: DetailTab;
  onTab: (tab: DetailTab) => void;
  onClose: () => void;
  /** The settings form: present once the operator opens the Settings tab. */
  draft: UserDraft | null;
  editorCurrent: boolean;
  formError: string | null;
  onDraftChange: (draft: UserDraft) => void;
  onSubmit: (event: FormEvent<HTMLFormElement>) => void;
  onReloadDraft: () => void;
  onToggle: (enabled: boolean) => void;
  onReset: () => void;
  onKick: (session?: UserSession) => void;
  onRemove: () => void;
}

const muted = { color: 'var(--stratum-text-muted)' } as const;

export function UserDetail(props: Props) {
  const { user, catalog, usage, runtimeAvailable, sessions, current, tab, onTab } = props;
  const { t } = useT();
  const name = user ? user.username || user.id : t('users.add');
  const expired = user ? isExpired(user) : false;
  const inboundName = (id: string) => catalog.managed_inbounds.find((item) => item.id === id)?.name || id;
  const own = sessions?.filter((session) => session.user_id === user?.id) ?? null;

  const settings = props.draft && (
    <form id="user-detail-editor" onSubmit={props.onSubmit} noValidate style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
      {!props.editorCurrent && (
        <InlineMessage variant="warning">
          {t('users.stale')}
          <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={props.onReloadDraft}>{t('users.reload')}</Button>
        </InlineMessage>
      )}
      <UserEditor existing={user} draft={props.draft} catalog={catalog} onChange={props.onDraftChange} />
    </form>
  );
  if (!user) return settings;

  const charged = usage?.charged_bytes ?? 0;
  const share = quotaShare(user.traffic_limit_bytes, charged);
  const facts: DescriptionItem[] = [
    { key: 'traffic', label: t('users.col.traffic'), value: !runtimeAvailable ? <Badge size="sm" variant="unknown">{t('users.notObserved')}</Badge> : (
      <div style={{ display: 'grid', gap: 6 }}>
        <span>
          <ByteSize bytes={charged} base="decimal" size="sm" />
          {user.traffic_limit_bytes ? <> / <ByteSize bytes={user.traffic_limit_bytes} base="decimal" size="sm" /></> : <span style={muted}> · {t('users.noLimit')}</span>}
        </span>
        {share !== null && <Meter value={share} min={0} max={1} high={0.9} size="sm" ariaLabel={t('users.trafficUsed', { name })} />}
        {usage && <span style={{ ...muted, fontSize: 'var(--stratum-text-xs)' }}>
          ↑ <ByteSize bytes={usage.upload_bytes} base="decimal" size="sm" /> · ↓ <ByteSize bytes={usage.download_bytes} base="decimal" size="sm" />
        </span>}
      </div>
    ) },
    { key: 'rate', label: t('users.col.rate'), value: user.upload_bytes_per_second || user.download_bytes_per_second ? (
      <div style={{ display: 'grid', gap: 2 }}>
        <Rate bytesPerSecond={user.upload_bytes_per_second ?? null} direction="out" size="sm" />
        <Rate bytesPerSecond={user.download_bytes_per_second ?? null} direction="in" size="sm" />
      </div>
    ) : <span style={muted}>{t('users.unlimited')}</span> },
    { key: 'sessions', label: t('users.col.sessions'), value: runtimeAvailable
      ? <>{usage?.active_sessions ?? 0}{user.max_sessions ? <span style={muted}> / {user.max_sessions}</span> : null}</> : <span style={muted}>—</span> },
    { key: 'expires', label: t('users.col.expires'), value: user.expires_at
      ? <span style={{ color: expired ? 'var(--stratum-danger-text)' : undefined }}><Timestamp value={user.expires_at * 1000} precision="minute" size="sm" /></span>
      : <span style={muted}>{t('users.never')}</span> },
    { key: 'inbounds', label: t('users.col.inbounds'), value: user.inbound_ids.length
      ? <Row gap="var(--stratum-space-3)">{user.inbound_ids.map((id) => <Tag key={id} size="sm">{inboundName(id)}</Tag>)}</Row>
      : <span style={muted}>{t('users.none')}</span> },
    { key: 'route', label: t('users.detail.route'), value: user.route_intent_id ? <Code variant="plain">{user.route_intent_id}</Code> : <span style={muted}>{t('users.detail.inboundRoute')}</span> },
    ...(user.comment ? [{ key: 'comment', label: t('users.detail.comment'), value: user.comment }] : []),
  ];
  const sessionColumns: TableColumn<UserSession>[] = [
    { key: 'target', header: t('users.col.connection'), cell: (session) => <Row gap="var(--stratum-space-3)" wrap={false}>
      <Badge size="xs" variant="neutral">{session.network}</Badge><Code variant="plain">{session.target}</Code></Row> },
    { key: 'inbound', header: t('users.col.inbound'), cell: (session) => inboundName(session.inbound_id) },
    { key: 'started', header: t('users.col.started'), cell: (session) => <Timestamp value={session.started_at} display="relative" size="sm" /> },
    { key: 'kick', header: '', headerLabel: t('users.col.sessionActions'), align: 'end', cell: (session) =>
      <Button size="xs" variant="ghost" onClick={() => props.onKick(session)}>{t('users.kick')}</Button> },
  ];

  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-6)' }}>
      <Row gap="var(--stratum-space-6)" align="center" justify="space-between">
        <Switch checked={user.enabled} disabled={!current} onCheckedChange={props.onToggle}>{t('users.col.enabled')}</Switch>
        <Row gap="var(--stratum-space-3)">
          <Button size="sm" variant="default" disabled={!current} onClick={() => onTab('settings')}>{t('users.edit')}</Button>
          <Menu trigger={<Button size="sm" variant="ghost" iconOnly icon={<IconMore />} aria-label={t('users.actionsFor', { name })} />}>
            <MenuItem disabled={!current} onSelect={props.onReset}>{t('users.reset')}</MenuItem>
            <MenuItem disabled={!runtimeAvailable || !usage?.active_sessions} onSelect={() => props.onKick()}>{t('users.kickSessions')}</MenuItem>
            <MenuSeparator />
            <MenuItem disabled={!current} onSelect={props.onRemove}>{t('users.delete')}</MenuItem>
          </Menu>
        </Row>
      </Row>
      <Tabs value={tab} onValueChange={(value) => onTab(value as DetailTab)} size="sm">
        <TabList aria-label={t('users.detail.sections')}>
          <Tab value="overview">{t('users.detail.overview')}</Tab>
          <Tab value="sessions">{t('users.detail.sessions')}{own ? ` ${own.length}` : ''}</Tab>
          <Tab value="settings">{t('users.detail.settings')}</Tab>
          <Tab value="share" disabled={!user.enabled || !user.inbound_ids.length}>{t('users.detail.share')}</Tab>
        </TabList>
        <TabPanel value="overview"><div style={{ paddingBlockStart: 'var(--stratum-space-8)' }}><DescriptionList items={facts} /></div></TabPanel>
        <TabPanel value="sessions">
          <div style={{ paddingBlockStart: 'var(--stratum-space-6)' }}>
            <Table data={own ?? []} columns={sessionColumns} rowKey={(session) => session.id} density="compact" captionHidden caption={t('users.detail.sessions')}
              emptyState={<EmptyState headingLevel={3} size="sm" title={own === null ? t('users.sessions.notObserved') : t('users.sessions.none')}
                description={own === null ? t('users.sessions.notReported') : t('users.detail.noSessions')} />} />
          </div>
        </TabPanel>
        <TabPanel value="settings"><div style={{ paddingBlockStart: 'var(--stratum-space-8)' }}>{settings}</div></TabPanel>
        <TabPanel value="share">
          <div style={{ paddingBlockStart: 'var(--stratum-space-8)' }}>
            {user.enabled && user.inbound_ids.length > 0 && <UserShare key={user.id} user={user} inbounds={catalog.managed_inbounds} />}
          </div>
        </TabPanel>
      </Tabs>
    </div>
  );
}

export function UserStatus({ user, usage, runtimeAvailable }: { user: PublicUser; usage: UserUsage | undefined; runtimeAvailable: boolean }) {
  const { t } = useT();
  const expired = isExpired(user);
  return (
    // Inline only: the Drawer renders its description as a paragraph.
    <span style={{ display: 'inline-flex', flexWrap: 'wrap', alignItems: 'center', gap: 'var(--stratum-space-3)' }}>
      <Badge size="xs" variant={!user.enabled ? 'neutral' : expired ? 'warning' : 'success'}>
        {t(!user.enabled ? 'console.users.disabled' : expired ? 'console.users.expired' : 'console.users.enabled')}
      </Badge>
      {user.username !== user.id && <Code variant="plain">{user.id}</Code>}
      {runtimeAvailable && usage && usage.active_sessions > 0 && <Badge size="xs" variant="accent">{t('users.detail.online', { count: usage.active_sessions })}</Badge>}
    </span>
  );
}
