/* The docked properties panel for one user, in the manner of a console's
 * client detail: identity and state at the top, the common actions under it,
 * and tabs for the overview, live sessions, settings and the share link. */
import type { FormEvent, ReactNode } from 'react';
import {
  Avatar, Badge, Button, ByteSize, Code, EmptyState, FormActions, IconClose, IconMore, InlineMessage, Menu, MenuItem,
  MenuSeparator, Meter, Rate, Row, Switch, Tab, TabList, TabPanel, Tabs, Tag, Timestamp,
} from '@stratum/ui';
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

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="xtier-detail__fact">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function UserDetail(props: Props) {
  const { user, catalog, usage, runtimeAvailable, sessions, current, tab, onTab, onClose } = props;
  const { t } = useT();
  const name = user ? user.username || user.id : t('users.add');
  const expired = user ? isExpired(user) : false;
  const inboundName = (id: string) => catalog.managed_inbounds.find((item) => item.id === id)?.name || id;
  const own = sessions?.filter((session) => session.user_id === user?.id) ?? null;

  const settings = props.draft && (
    <form id="user-detail-editor" onSubmit={props.onSubmit} noValidate className="xtier-detail__form">
      {!props.editorCurrent && (
        <InlineMessage variant="warning">
          {t('users.stale')}
          <Button type="button" size="xs" variant="ghost" disabled={!current} onClick={props.onReloadDraft}>{t('users.reload')}</Button>
        </InlineMessage>
      )}
      <UserEditor existing={user} draft={props.draft} catalog={catalog} onChange={props.onDraftChange} />
      {props.formError && <InlineMessage variant="danger" role="alert">{props.formError}</InlineMessage>}
      <FormActions>
        {!user && <Button type="button" variant="subtle" onClick={onClose}>{t('users.cancel')}</Button>}
        <Button type="submit" variant="primary" disabled={!props.editorCurrent}>{t('users.review')}</Button>
      </FormActions>
    </form>
  );

  return (
    <aside className="xtier-detail" aria-label={name}>
      <header className="xtier-detail__head">
        <Avatar name={name} size="lg" />
        <div className="xtier-detail__title">
          <strong>{name}</strong>
          {user && user.username !== user.id && <Code variant="plain">{user.id}</Code>}
          {user && (
            <Row gap="var(--stratum-space-3)">
              <Badge size="xs" variant={!user.enabled ? 'neutral' : expired ? 'warning' : 'success'}>
                {t(!user.enabled ? 'console.users.disabled' : expired ? 'console.users.expired' : 'console.users.enabled')}
              </Badge>
              {runtimeAvailable && usage && usage.active_sessions > 0 && (
                <Badge size="xs" variant="accent">{t('users.detail.online', { count: usage.active_sessions })}</Badge>
              )}
            </Row>
          )}
        </div>
        <Button size="sm" variant="ghost" iconOnly icon={<IconClose />} aria-label={t('users.detail.close')} onClick={onClose} />
      </header>

      {user && (
        <div className="xtier-detail__actions">
          <label className="xtier-detail__switch">
            <Switch checked={user.enabled} disabled={!current} onCheckedChange={props.onToggle}
              aria-label={t('users.enableNamed', { name })} />
            {t('users.col.enabled')}
          </label>
          <Row gap="var(--stratum-space-3)">
            <Button size="sm" variant="default" disabled={!current} onClick={() => onTab('settings')}>{t('users.edit')}</Button>
            <Menu trigger={<Button size="sm" variant="ghost" iconOnly icon={<IconMore />} aria-label={t('users.actionsFor', { name })} />}>
              <MenuItem disabled={!current} onSelect={props.onReset}>{t('users.reset')}</MenuItem>
              <MenuItem disabled={!runtimeAvailable || !usage?.active_sessions} onSelect={() => props.onKick()}>{t('users.kickSessions')}</MenuItem>
              <MenuSeparator />
              <MenuItem disabled={!current} onSelect={props.onRemove}>{t('users.delete')}</MenuItem>
            </Menu>
          </Row>
        </div>
      )}

      {!user ? <div className="xtier-detail__body">{settings}</div> : (
        <Tabs value={tab} onValueChange={(value) => onTab(value as DetailTab)} size="sm" className="xtier-detail__tabs">
          <TabList aria-label={t('users.detail.sections')}>
            <Tab value="overview">{t('users.detail.overview')}</Tab>
            <Tab value="sessions">{t('users.detail.sessions')}{own ? ` ${own.length}` : ''}</Tab>
            <Tab value="settings">{t('users.detail.settings')}</Tab>
            <Tab value="share" disabled={!user.enabled || !user.inbound_ids.length}>{t('users.detail.share')}</Tab>
          </TabList>
          <div className="xtier-detail__body">
            <TabPanel value="overview">
              <dl className="xtier-detail__facts">
                <Fact label={t('users.col.traffic')}>
                  {!runtimeAvailable ? <Badge size="sm" variant="unknown">{t('users.notObserved')}</Badge> : (() => {
                    const charged = usage?.charged_bytes ?? 0;
                    const share = quotaShare(user.traffic_limit_bytes, charged);
                    return (
                      <div style={{ display: 'grid', gap: 6 }}>
                        <span>
                          <ByteSize bytes={charged} base="decimal" size="sm" />
                          {user.traffic_limit_bytes ? <> / <ByteSize bytes={user.traffic_limit_bytes} base="decimal" size="sm" /></> : <span style={muted}> · {t('users.noLimit')}</span>}
                        </span>
                        {share !== null && <Meter value={share} min={0} max={1} high={0.9} size="sm" ariaLabel={t('users.trafficUsed', { name })} />}
                        {usage && (
                          <span style={{ ...muted, fontSize: 'var(--stratum-text-xs)' }}>
                            ↑ <ByteSize bytes={usage.upload_bytes} base="decimal" size="sm" /> · ↓ <ByteSize bytes={usage.download_bytes} base="decimal" size="sm" />
                          </span>
                        )}
                      </div>
                    );
                  })()}
                </Fact>
                <Fact label={t('users.col.rate')}>
                  {user.upload_bytes_per_second || user.download_bytes_per_second ? (
                    <div style={{ display: 'grid', gap: 2 }}>
                      <Rate bytesPerSecond={user.upload_bytes_per_second ?? null} direction="out" size="sm" />
                      <Rate bytesPerSecond={user.download_bytes_per_second ?? null} direction="in" size="sm" />
                    </div>
                  ) : <span style={muted}>{t('users.unlimited')}</span>}
                </Fact>
                <Fact label={t('users.col.sessions')}>
                  {runtimeAvailable ? <>{usage?.active_sessions ?? 0}{user.max_sessions ? <span style={muted}> / {user.max_sessions}</span> : null}</> : <span style={muted}>—</span>}
                </Fact>
                <Fact label={t('users.col.expires')}>
                  {user.expires_at
                    ? <span style={{ color: expired ? 'var(--stratum-danger-text)' : undefined }}><Timestamp value={user.expires_at * 1000} precision="minute" size="sm" /></span>
                    : <span style={muted}>{t('users.never')}</span>}
                </Fact>
                <Fact label={t('users.col.inbounds')}>
                  {user.inbound_ids.length
                    ? <Row gap="var(--stratum-space-3)">{user.inbound_ids.map((id) => <Tag key={id} size="sm">{inboundName(id)}</Tag>)}</Row>
                    : <span style={muted}>{t('users.none')}</span>}
                </Fact>
                <Fact label={t('users.detail.route')}>
                  {user.route_intent_id ? <Code variant="plain">{user.route_intent_id}</Code> : <span style={muted}>{t('users.detail.inboundRoute')}</span>}
                </Fact>
                {user.comment && <Fact label={t('users.detail.comment')}>{user.comment}</Fact>}
              </dl>
            </TabPanel>
            <TabPanel value="sessions">
              {own && own.length ? (
                <ul className="xtier-detail__sessions">
                  {own.map((session) => (
                    <li key={session.id}>
                      <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
                        <Row gap="var(--stratum-space-3)" wrap={false}>
                          <Badge size="xs" variant="neutral">{session.network}</Badge>
                          <Code variant="plain">{session.target}</Code>
                        </Row>
                        <span style={{ ...muted, fontSize: 'var(--stratum-text-xs)' }}>
                          {inboundName(session.inbound_id)} · <Timestamp value={session.started_at} display="relative" size="sm" />
                          {' · '}↑ <ByteSize bytes={session.metered_upload_bytes} base="decimal" size="sm" /> ↓ <ByteSize bytes={session.metered_download_bytes} base="decimal" size="sm" />
                        </span>
                      </div>
                      <Button size="xs" variant="ghost" onClick={() => props.onKick(session)}>{t('users.kick')}</Button>
                    </li>
                  ))}
                </ul>
              ) : (
                <EmptyState headingLevel={3} size="sm" title={own === null ? t('users.sessions.notObserved') : t('users.sessions.none')}
                  description={own === null ? t('users.sessions.notReported') : t('users.detail.noSessions')} />
              )}
            </TabPanel>
            <TabPanel value="settings">{settings}</TabPanel>
            <TabPanel value="share">
              {user.enabled && user.inbound_ids.length > 0 && <UserShare key={user.id} user={user} inbounds={catalog.managed_inbounds} />}
            </TabPanel>
          </div>
        </Tabs>
      )}
    </aside>
  );
}
