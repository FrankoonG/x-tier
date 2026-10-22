/* ===========================================================================
 * OVERVIEW
 *
 * The first screen answers three questions in this order: how much is there,
 * is it running, and what needs the operator. Counts come from configuration
 * reads and are exact; runtime readings are marked "not observed" when the
 * daemon did not answer (A-004). Nothing here polls (A-003).
 * ======================================================================== */
import type { ReactNode } from 'react';
import {
  Badge, Button, ByteSize, Card, CardBody, CardHeader, Columns, IconAlert, IconCheck, PageHeader, Screen,
  Stat, StatGroup, StatusDot, Timestamp,
} from '@stratum/ui';
import type { IdentityState } from '../api/types';
import { runtimeStatus } from '../api/runtimeStatus';
import { adviseCode } from '../api/errors';
import { getUserRuntime, getUsers, type UserRuntimeResponse, type UsersResponse } from '../api/users';
import { getRoutes, type RoutesResponse } from '../api/routes';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { FailureNotice } from '../components/FailureNotice';
import { NodeId } from '../components/NodeId';
import { isExpired } from './users/userDraft';
import { useT } from '../i18n';
import { ConsolePanel, PanelGroup, PanelLinks } from '../shell/panelSlot';
import { PanelCard, PanelFacts, PanelHealth } from '../shell/panel';
import '../shell/overview.css';

function identityStatus(state: IdentityState | undefined) {
  if (!state) return undefined;
  if (state === 'backed') return 'ok' as const;
  if (state === 'uninitialized' || state === 'recoverable') return 'degraded' as const;
  return 'failed' as const;
}

const adviseFailure = (code: string) => ({ ...adviseCode(code), code, detail: '', applied: false });

function Titled({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)' }}>{icon}{children}</span>;
}

interface Attention {
  key: string;
  severity: 'danger' | 'warning';
  text: ReactNode;
  screen: string;
  action: string;
}

function goTo(screen: string) {
  window.location.hash = `#/${screen}`;
}

export function Overview() {
  const { local, daemon, localError, daemonError, revision, epoch } = useControl();
  const users = useDomainRead<UsersResponse>('overview-users', getUsers, [revision, epoch]);
  const routes = useDomainRead<RoutesResponse>('overview-routes', getRoutes, [revision, epoch]);
  const runtime = useDomainRead<UserRuntimeResponse>('overview-runtime', () => getUserRuntime(''), [revision, epoch]);

  const { t, tx, stateWord } = useT();
  const identity = local?.identity;
  const inbounds = local ? local.inbounds ?? [] : null;
  const peerCount = local?.peer_counts ? local.peer_counts.inbound + local.peer_counts.outbound + local.peer_counts.bidirectional : null;
  const userList = users.data?.users ?? null;
  const routeList = routes.data?.route_intents ?? null;
  const sessions = runtime.data && !runtime.failure ? (runtime.data.sessions ?? []).length : null;

  const attention: Attention[] = [];
  if (identity && identity.state !== 'backed') {
    attention.push({ key: 'identity', severity: identity.state === 'uninitialized' ? 'warning' : 'danger', screen: 'identity', action: t('overview.open', { screen: t('nav.identity') }),
      text: identity.state === 'uninitialized' ? t('overview.att.noIdentity') : t('overview.att.identityState', { state: identity.state.replaceAll('_', ' ') }) });
  }
  if (daemon && daemon.reconcile.state === 'failed') {
    attention.push({ key: 'reconcile', severity: 'danger', screen: 'runtime', action: t('overview.open', { screen: t('nav.daemon') }),
      text: tx('overview.att.applyFailed', { revision: daemon.reconcile.attempted_revision, code: daemon.reconcile.last_error_code ? <code>({daemon.reconcile.last_error_code})</code> : '' }) });
  }
  for (const inbound of inbounds ?? []) {
    const name = inbound.name || inbound.id || inbound.kind || 'inbound';
    if (!inbound.enabled && inbound.disabled_cause) {
      attention.push({ key: `in-${name}`, severity: 'warning', screen: 'inbounds', action: t('overview.open', { screen: t('nav.inbounds') }), text: tx('overview.att.inboundDisabled', { name: <strong>{name}</strong>, cause: inbound.disabled_cause.replace(/^disabled\s*/i, '') }) });
    }
    const observed = inbound.enabled && daemon && inbound.runtime_tag ? daemon.xray.inbounds.find((item) => item.tag === inbound.runtime_tag) : null;
    if (observed && observed.state !== 'bound') {
      attention.push({ key: `bind-${name}`, severity: 'danger', screen: 'inbounds', action: t('overview.open', { screen: t('nav.inbounds') }), text: tx('overview.att.listener', { name: <strong>{name}</strong>, state: observed.state }) });
    }
  }
  for (const route of routeList ?? []) {
    if (!route.enabled && route.bound_inbounds.length) {
      attention.push({ key: `route-${route.id}`, severity: 'warning', screen: 'routes', action: t('overview.open', { screen: t('nav.routes') }), text: tx('overview.att.routeDisabled', { name: <strong>{route.name}</strong>, inbounds: route.bound_inbounds.join(', ') }) });
    }
  }
  const expired = (userList ?? []).filter((user) => user.enabled && isExpired(user));
  if (expired.length) {
    attention.push({ key: 'expired', severity: 'warning', screen: 'users', action: t('overview.open', { screen: t('nav.users') }),
      text: t('overview.att.expired', { users: expired.slice(0, 4).map((user) => user.username).join(', ') + (expired.length > 4 ? '…' : '') }) });
  }
  const everythingRead = local && userList && routeList && (daemon || daemonError);

  const charged = new Map((runtime.data?.usage ?? []).map((item) => [item.user_id, item.charged_bytes]));
  const topUsers = runtime.data && !runtime.failure
    ? (userList ?? []).map((user) => ({ id: user.id, name: user.username || user.id, bytes: charged.get(user.id) ?? 0 }))
      .filter((item) => item.bytes > 0).sort((a, b) => b.bytes - a.bytes).slice(0, 6)
    : null;
  const bound = daemon && !daemonError ? daemon.xray.inbounds.filter((item) => item.state === 'bound').length : null;
  const health = (state: string | undefined) => state === 'running' ? 'ok' as const : state === 'failed' ? 'failed' as const : state ? 'degraded' as const : 'unknown' as const;

  const panel = (
    <ConsolePanel>
      <PanelGroup>
        <PanelCard>
          <strong style={{ fontSize: 'var(--stratum-text-md)' }}>{local?.display_name || t('shell.thisNode')}</strong>
          {identity?.node_id && <NodeId value={identity.node_id} />}
          {local && (
            <div style={{ display: 'flex', gap: 'var(--stratum-space-3)', flexWrap: 'wrap' }}>
              <Badge size="xs" variant={identity?.state === 'backed' ? 'success' : 'warning'}>{identity ? stateWord(identity.state) : '—'}</Badge>
              <Badge size="xs" variant="neutral">{t('console.revision', { revision: local.revision })}</Badge>
            </div>
          )}
        </PanelCard>
      </PanelGroup>
      <PanelGroup title={t('overview.runtime')}>
        <PanelHealth items={[
          { label: t('overview.daemon'), status: daemonError ? 'unknown' : health(daemon?.state), value: daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : '—' },
          { label: 'Xray', status: daemonError ? 'unknown' : health(daemon?.xray.state), value: daemon && !daemonError ? stateWord(daemon.xray.state) : '—' },
          { label: 'rendr', status: daemonError ? 'unknown' : health(daemon?.rendr.state), value: daemon && !daemonError ? stateWord(daemon.rendr.state) : '—' },
        ]} />
        <PanelFacts items={[
          { label: t('overview.started'), value: daemon && !daemonError ? <Timestamp value={daemon.started_at} display="relative" size="sm" /> : '—' },
          { label: t('overview.applied'), value: daemon && !daemonError ? t('overview.revisionN', { n: daemon.reconcile.applied_revision }) : '—' },
          { label: t('console.listeners'), value: bound !== null && inbounds ? `${bound} / ${inbounds.filter((item) => item.enabled).length}` : '—' },
          { label: t('nav.peers'), value: peerCount ?? '—' },
        ]} />
      </PanelGroup>
      <PanelGroup>
        <div style={{ display: 'grid', gap: 'var(--stratum-space-4)' }}>
          <Button variant="default" size="sm" onClick={() => goTo('paths')}>{t('nav.paths')}</Button>
          <Button variant="default" size="sm" onClick={() => goTo('diagnostics')}>{t('nav.diagnostics')}</Button>
        </div>
      </PanelGroup>
      <PanelGroup>
        <PanelLinks links={[
          { label: t('console.settingsOverviewLink'), onClick: () => goTo('config') },
          { label: t('console.daemonDetails'), onClick: () => goTo('runtime') },
        ]} />
      </PanelGroup>
    </ConsolePanel>
  );

  return (
    <Screen header={<PageHeader title={t('nav.overview')} description={t('overview.description')} />}>
      {panel}
      <Card variant="outlined">
        <CardBody>
          <StatGroup label={t('overview.stats')} separators>
            <Stat label={t('nav.users')} value={userList ? userList.filter((user) => user.enabled).length : null}
              hint={userList ? t('overview.configured', { count: userList.length }) : t('overview.notRead')} />
            <Stat label={t('overview.sessions')} value={sessions} hint={sessions === null ? t('overview.daemonNotObserved') : t('overview.connectedNow')} />
            <Stat label={t('nav.inbounds')} value={inbounds ? inbounds.filter((inbound) => inbound.enabled).length : null}
              hint={inbounds ? t('overview.configured', { count: inbounds.length }) : t('overview.notRead')} />
            <Stat label={t('nav.routes')} value={routeList ? routeList.filter((route) => route.enabled).length : null}
              hint={routeList ? t('overview.configured', { count: routeList.length }) : t('overview.notRead')} />
            <Stat label={t('nav.peers')} value={peerCount} hint={peerCount === null ? t('overview.notRead') : t('overview.inAddressBook')} />
          </StatGroup>
        </CardBody>
      </Card>

      <Card variant="outlined">
        <CardHeader headingLevel={2} title={<Titled icon={attention.length ? <IconAlert /> : <IconCheck />}>{t('overview.attention')}</Titled>}
          actions={attention.length ? <Badge size="sm" variant="warning">{attention.length}</Badge> : undefined} />
        <CardBody padding="none">
          {attention.length ? (
            <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
              {attention.map((item, index) => (
                <li key={item.key} style={{ display: 'flex', alignItems: 'center', gap: 'var(--stratum-space-6)', padding: 'var(--stratum-space-5) var(--stratum-space-8)',
                  borderBlockStart: index ? '1px solid var(--stratum-border-subtle)' : undefined }}>
                  <Badge size="xs" variant={item.severity}>{item.severity === 'danger' ? t('overview.problem') : t('overview.check')}</Badge>
                  <span style={{ flex: 1, minInlineSize: 0 }}>{item.text}</span>
                  <Button size="xs" variant="ghost" onClick={() => goTo(item.screen)}>{item.action}</Button>
                </li>
              ))}
            </ul>
          ) : (
            <p style={{ margin: 0, padding: 'var(--stratum-space-6) var(--stratum-space-8)', color: 'var(--stratum-text-muted)' }}>
              {everythingRead ? t('overview.attention.none') : t('overview.attention.incomplete')}
            </p>
          )}
        </CardBody>
      </Card>

      <Columns>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={t('overview.topTraffic')} description={t('overview.topTrafficHelp')} />
          <CardBody>
            {topUsers === null ? <p style={{ margin: 0, color: 'var(--stratum-text-muted)' }}>{t('overview.daemonNotObserved')}</p>
              : topUsers.length === 0 ? <p style={{ margin: 0, color: 'var(--stratum-text-muted)' }}>{t('overview.noTraffic')}</p>
              : <ul className="xtier-bars">
                  {topUsers.map((item) => (
                    <li key={item.id}>
                      <span className="xtier-bars__label">{item.name}</span>
                      <span className="xtier-bars__track"><span style={{ inlineSize: `${Math.max(2, (item.bytes / topUsers[0]!.bytes) * 100)}%` }} /></span>
                      <span className="xtier-bars__value"><ByteSize bytes={item.bytes} base="decimal" size="sm" /></span>
                    </li>
                  ))}
                </ul>}
          </CardBody>
        </Card>
        <Card variant="outlined">
          <CardHeader headingLevel={2} title={t('nav.routes')} description={t('overview.routesHelp')} />
          <CardBody padding="none">
            {routeList === null ? <p style={{ margin: 0, padding: 'var(--stratum-space-6) var(--stratum-space-8)', color: 'var(--stratum-text-muted)' }}>{t('overview.notRead')}</p> : (
              <ul className="xtier-routelist">
                {routeList.map((route) => (
                  <li key={route.id}>
                    <StatusDot status={route.enabled ? 'ok' : 'inactive'} label={route.enabled ? t('console.users.enabled') : t('console.users.disabled')} size="sm" />
                    <div style={{ display: 'grid', gap: 2, minInlineSize: 0, flex: 1 }}>
                      <strong>{route.name || route.id}</strong>
                      <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-muted)' }}>
                        {route.strategy} · {route.networks.join('/').toUpperCase()} · {route.bound_inbounds.length ? route.bound_inbounds.join(', ') : t('overview.routeUnused')}
                      </span>
                    </div>
                  </li>
                ))}
                {routeList.length === 0 && <li style={{ color: 'var(--stratum-text-muted)' }}>{t('console.empty.routes')}</li>}
              </ul>
            )}
          </CardBody>
        </Card>
      </Columns>
    </Screen>
  );
}
