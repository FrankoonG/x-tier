/* What the console rail and context panel offer. Each domain has a summary
 * (its state and figures, read for the active domain only), an optional
 * primary action, and its functional areas: a screen and, where the screen
 * is split, the view (second route segment) that shows one area. */
import type { ReactNode } from 'react';
import {
  Badge, Button, ByteSize, Code, CopyButton, IconGlobe, IconOverview, IconPeers, IconPlus, IconRelay, IconSettings, IconUsers,
  Timestamp,
} from '@stratum/ui';
import { getUserRuntime, getUsers } from '../api/users';
import { getRules } from '../api/rules';
import { getRoutes } from '../api/routes';
import { getDNS } from '../api/dns';
import { isExpired } from '../screens/users/userDraft';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useT } from '../i18n';
import type { ConsoleDomain, ConsoleEntry } from './ConsoleShell';
import { PanelCard, PanelHealth, PanelSplit, PanelStats, type HealthStatus } from './panel';

/** The domain a route belongs to, for deciding which figures to read. */
export function domainOf(screen: string): string {
  if (screen === 'overview') return 'dashboard';
  if (screen === 'users') return 'users';
  if (['rules', 'routes', 'dns', 'flows'].includes(screen)) return 'traffic';
  if (['peers', 'addressBook', 'nodeSecurity', 'profiles', 'paths'].includes(screen)) return 'mesh';
  if (['inbounds', 'vpn', 'forwarding', 'connectivity'].includes(screen)) return 'services';
  return 'settings';
}

const none = () => Promise.resolve(null);

function useDomainFigures(domain: string) {
  const { revision, epoch } = useControl();
  const deps = [domain, revision, epoch];
  const users = useDomainRead('console-users', () => (domain === 'users' || domain === 'dashboard' ? getUsers() : none()), deps);
  const runtime = useDomainRead('console-users-runtime', () => (domain === 'users' || domain === 'dashboard' ? getUserRuntime('') : none()), deps);
  const rules = useDomainRead('console-rules', () => (domain === 'traffic' ? getRules() : none()), deps);
  const routes = useDomainRead('console-routes', () => (domain === 'traffic' ? getRoutes() : none()), deps);
  const dns = useDomainRead('console-dns', () => (domain === 'traffic' ? getDNS() : none()), deps);
  return { users: users.data, runtime: runtime.data, rules: rules.data, routes: routes.data, dns: dns.data };
}

const runtimeHealth = (state: string | undefined): HealthStatus =>
  state === 'running' ? 'ok' : state === 'failed' ? 'failed' : state === 'starting' || state === 'degraded' ? 'degraded' : state ? 'inactive' : 'unknown';

export function useConsoleDomains(screen: string, navigate: (screen: string, view?: string | null) => void): ConsoleDomain[] {
  const { t, stateWord } = useT();
  const { local, daemon, daemonError } = useControl();
  const figures = useDomainFigures(domainOf(screen));

  const userList = figures.users?.users ?? null;
  const sessions = figures.runtime?.sessions ?? null;
  const charged = figures.runtime?.usage ? figures.runtime.usage.reduce((sum, item) => sum + item.charged_bytes, 0) : null;
  const counts = {
    users: userList?.length ?? null,
    enabled: userList ? userList.filter((user) => user.enabled).length : null,
    disabled: userList ? userList.filter((user) => !user.enabled).length : null,
    expired: userList ? userList.filter((user) => isExpired(user)).length : null,
    sessions: sessions ? sessions.length : null,
    rules: figures.rules?.rules.length ?? null,
    routes: figures.routes?.route_intents.length ?? null,
  };
  const peerCounts = local?.peer_counts ?? null;
  const peers = peerCounts ? peerCounts.inbound + peerCounts.outbound + peerCounts.bidirectional : null;
  const listeners = local ? (local.inbounds ?? []).filter((inbound) => inbound.enabled).length : null;
  const bound = daemon && !daemonError ? daemon.xray.inbounds.filter((inbound) => inbound.state === 'bound').length : null;
  const daemonState = daemonError ? undefined : daemon?.state;

  const e = (key: string, label: string, screenKey: string, view: string | null, extra?: Partial<ConsoleEntry>): ConsoleEntry =>
    ({ key, label, screen: screenKey, view, ...extra });

  const health = (
    <PanelHealth items={[
      { label: t('overview.daemon'), status: daemonError ? 'unknown' : runtimeHealth(daemon?.state), value: daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : '—' },
      { label: 'Xray', status: daemonError ? 'unknown' : runtimeHealth(daemon?.xray.state), value: daemon && !daemonError ? stateWord(daemon.xray.state) : '—' },
      { label: 'rendr', status: daemonError ? 'unknown' : runtimeHealth(daemon?.rendr.state), value: daemon && !daemonError ? stateWord(daemon.rendr.state) : '—' },
    ]} />
  );

  const nodeCard: ReactNode = (
    <PanelCard>
      <strong style={{ fontSize: 'var(--stratum-text-md)' }}>{local?.display_name || t('shell.thisNode')}</strong>
      {local?.identity.node_id && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--stratum-space-3)', minInlineSize: 0 }}>
          <Code variant="plain" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', minInlineSize: 0 }}>{local.identity.node_id}</Code>
          <CopyButton value={local.identity.node_id} size="xs" variant="ghost" />
        </div>
      )}
      {local && (
        <div style={{ display: 'flex', gap: 'var(--stratum-space-3)', flexWrap: 'wrap' }}>
          <Badge size="xs" variant={local.identity.state === 'backed' ? 'success' : 'warning'}>{stateWord(local.identity.state)}</Badge>
          <Badge size="xs" variant="neutral">{t('console.revision', { revision: local.revision })}</Badge>
        </div>
      )}
    </PanelCard>
  );

  return [
    { key: 'dashboard', title: t('console.domain.dashboard'), icon: <IconOverview />,
      summary: <>
        {nodeCard}
        {health}
        <PanelStats items={[
          { label: t('nav.users'), value: counts.enabled, hint: counts.users !== null ? t('console.ofTotal', { total: counts.users }) : undefined, onClick: () => navigate('users', 'all') },
          { label: t('console.online'), value: counts.sessions, hint: t('console.sessionsNow'), onClick: () => navigate('users', 'sessions') },
        ]} />
      </>,
      sections: [
        { key: 'main', entries: [
          e('overview', t('nav.overview'), 'overview', null),
        ] },
        { key: 'shortcuts', title: t('console.sec.shortcuts'), entries: [
          e('sc-add-user', t('console.sc.addUser'), 'users', 'new', { shortcut: true }),
          e('sc-sessions', t('console.users.sessions'), 'users', 'sessions', { count: counts.sessions, shortcut: true }),
          e('sc-routes', t('console.routes.list'), 'routes', 'list', { shortcut: true }),
          e('sc-paths', t('nav.paths'), 'paths', null, { shortcut: true }),
          e('sc-diagnostics', t('nav.diagnostics'), 'diagnostics', null, { shortcut: true }),
        ] },
      ] },
    { key: 'users', title: t('nav.users'), icon: <IconUsers />,
      action: <Button size="xs" variant="primary" icon={<IconPlus />} onClick={() => navigate('users', 'new')}>{t('console.add')}</Button>,
      summary: <>
        <PanelStats items={[
          { label: t('console.users.enabled'), value: counts.enabled, hint: counts.users !== null ? t('console.ofTotal', { total: counts.users }) : undefined, onClick: () => navigate('users', 'enabled') },
          { label: t('console.online'), value: counts.sessions, hint: t('console.sessionsNow'), onClick: () => navigate('users', 'sessions') },
        ]} />
        {charged !== null && (
          <PanelCard>
            <span style={{ fontSize: 'var(--stratum-text-2xs)', color: 'var(--stratum-text-muted)' }}>{t('console.chargedTotal')}</span>
            <strong style={{ fontSize: 'var(--stratum-text-lg)' }}><ByteSize bytes={charged} base="decimal" /></strong>
          </PanelCard>
        )}
        {figures.users && figures.users.managed_inbounds.length > 0 && (
          <PanelSplit label={t('console.usersByInbound')} parts={figures.users.managed_inbounds.slice(0, 5).map((inbound, index) => ({
            label: inbound.name || inbound.id,
            value: (userList ?? []).filter((user) => user.inbound_ids.includes(inbound.id)).length,
            tone: ['var(--stratum-accent)', '#0ea5e9', '#10b981', '#f59e0b', '#a855f7'][index]!,
          }))} />
        )}
      </>,
      sections: [
        { key: 'accounts', title: t('console.sec.accounts'), entries: [
          e('users-all', t('console.users.all'), 'users', 'all', { count: counts.users }),
          e('users-enabled', t('console.users.enabled'), 'users', 'enabled', { count: counts.enabled }),
          e('users-disabled', t('console.users.disabled'), 'users', 'disabled', { count: counts.disabled }),
          e('users-expired', t('console.users.expired'), 'users', 'expired', { count: counts.expired, tone: counts.expired ? 'warning' : undefined }),
        ] },
        { key: 'live', title: t('console.sec.live'), entries: [
          e('users-sessions', t('console.users.sessions'), 'users', 'sessions', { count: counts.sessions, tone: counts.sessions ? 'ok' : undefined }),
        ] },
      ] },
    { key: 'traffic', title: t('console.domain.traffic'), icon: <IconRelay />,
      summary: <>
        <PanelStats items={[
          { label: t('nav.rules'), value: figures.rules ? figures.rules.rules.filter((rule) => rule.enabled).length : null,
            hint: counts.rules !== null ? t('console.enabledOf', { total: counts.rules }) : undefined, onClick: () => navigate('rules', 'list') },
          { label: t('nav.routes'), value: figures.routes ? figures.routes.route_intents.filter((route) => route.enabled).length : null,
            hint: counts.routes !== null ? t('console.enabledOf', { total: counts.routes }) : undefined, onClick: () => navigate('routes', 'list') },
        ]} />
        {figures.dns && (
          <PanelCard>
            <span style={{ fontSize: 'var(--stratum-text-2xs)', color: 'var(--stratum-text-muted)' }}>{t('nav.dns')}</span>
            <div style={{ display: 'flex', gap: 'var(--stratum-space-3)', alignItems: 'center', flexWrap: 'wrap' }}>
              <Badge size="sm" variant={figures.dns.dns ? 'accent' : 'neutral'}>{t(figures.dns.dns ? 'dns.custom' : 'dns.defaults')}</Badge>
              <span style={{ fontSize: 'var(--stratum-text-xs)', color: 'var(--stratum-text-secondary)' }}>
                {figures.dns.effective.nameservers?.length ? figures.dns.effective.nameservers.join(', ') : t('console.systemResolver')}
              </span>
            </div>
          </PanelCard>
        )}
      </>,
      sections: [
        { key: 'rules', title: t('nav.rules'), entries: [
          e('rules-list', t('console.rules.list'), 'rules', 'list', { count: counts.rules }),
          e('rules-test', t('console.rules.test'), 'rules', 'test'),
        ] },
        { key: 'routes', title: t('nav.routes'), entries: [
          e('routes-list', t('console.routes.list'), 'routes', 'list', { count: counts.routes }),
          e('routes-bindings', t('console.routes.bindings'), 'routes', 'bindings'),
        ] },
        { key: 'dns', title: t('nav.dns'), entries: [
          e('dns-policy', t('console.dns.policy'), 'dns', 'policy'),
          e('dns-geodata', t('console.dns.geodata'), 'dns', 'geodata'),
          e('dns-resolve', t('console.dns.resolve'), 'dns', 'resolve'),
        ] },
        { key: 'observe', title: t('console.sec.observe'), entries: [e('flows', t('nav.flows'), 'flows', null)] },
      ] },
    { key: 'mesh', title: t('nav.group.mesh'), icon: <IconPeers />,
      summary: peerCounts && (
        <PanelSplit label={t('nav.peers')} parts={[
          { label: t('console.peers.outbound'), value: peerCounts.outbound, tone: 'var(--stratum-accent)' },
          { label: t('console.peers.inbound'), value: peerCounts.inbound, tone: '#0ea5e9' },
          { label: t('console.peers.both'), value: peerCounts.bidirectional, tone: '#10b981' },
        ]} />
      ),
      sections: [
        { key: 'nodes', title: t('console.sec.nodes'), entries: [
          e('peers', t('nav.peers'), 'peers', null, { count: peers }),
          e('addressBook', t('nav.addressBook'), 'addressBook', null),
          e('nodeSecurity', t('nav.nodeSecurity'), 'nodeSecurity', null),
        ] },
        { key: 'transport', title: t('console.sec.transport'), entries: [
          e('profiles', t('nav.profiles'), 'profiles', null),
          e('paths', t('nav.paths'), 'paths', null),
        ] },
      ] },
    { key: 'services', title: t('console.domain.services'), icon: <IconGlobe />,
      summary: (
        <PanelStats items={[
          { label: t('console.listeners'), value: listeners, hint: t('console.enabledShort'), onClick: () => navigate('inbounds') },
          { label: t('console.bound'), value: bound, hint: t('console.reportedByXray'), onClick: () => navigate('inbounds') },
        ]} />
      ),
      sections: [
        { key: 'access', title: t('console.sec.access'), entries: [
          e('inbounds', t('nav.inbounds'), 'inbounds', null, { count: listeners }),
          e('vpn', t('nav.vpn'), 'vpn', null),
        ] },
        { key: 'gateway', title: t('console.sec.gateway'), entries: [
          e('forwarding', t('nav.forwarding'), 'forwarding', null),
          e('conn-mappings', t('console.conn.mappings'), 'connectivity', 'mappings'),
          e('conn-profiles', t('console.conn.profiles'), 'connectivity', 'profiles'),
          e('conn-probe', t('console.conn.probe'), 'connectivity', 'probe'),
        ] },
      ] },
    { key: 'settings', title: t('nav.settings'), icon: <IconSettings />, foot: true,
      summary: <>
        {health}
        {daemon && !daemonError && (
          <PanelStats items={[
            { label: t('overview.started'), value: <Timestamp value={daemon.started_at} display="relative" size="sm" /> },
            { label: t('overview.applied'), value: daemon.reconcile.applied_revision,
              hint: daemon.reconcile.state === 'applied' ? t('console.inForce') : stateWord(daemon.reconcile.state) },
          ]} />
        )}
      </>,
      sections: [
        { key: 'node', title: t('console.sec.node'), entries: [
          e('identity', t('nav.identity'), 'identity', null, { tone: local ? (local.identity.state === 'backed' ? 'ok' : 'warning') : undefined }),
          e('certificates', t('nav.certificates'), 'certificates', null),
        ] },
        { key: 'system', title: t('console.sec.system'), entries: [
          e('settings-limits', t('console.settings.limits'), 'settings', 'limits'),
          e('settings-account', t('console.settings.account'), 'settings', 'account'),
          e('runtime', t('nav.daemon'), 'runtime', null, { tone: daemonState ? (daemonState === 'running' ? 'ok' : 'warning') : undefined }),
          e('diagnostics', t('nav.diagnostics'), 'diagnostics', null),
        ] },
      ] },
  ];
}
