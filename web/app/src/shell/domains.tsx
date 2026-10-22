/* What the console rail and context panel offer. Each entry is a screen and,
 * where the screen is split into areas, the view (second route segment) that
 * shows one of them. Counts are read for the active domain only. */
import type { ReactNode } from 'react';
import {
  IconArrowBoth, IconBook, IconDaemon, IconDiagnostics, IconFilter, IconForward, IconGlobe, IconIdentity, IconInbound,
  IconLink, IconLock, IconOverview, IconPath, IconPeers, IconRelay, IconSettings, IconShield, IconSignal, IconTunnel, IconUsers,
} from '@stratum/ui';
import { getUserRuntime, getUsers } from '../api/users';
import { getRules } from '../api/rules';
import { getRoutes } from '../api/routes';
import { isExpired } from '../screens/users/userDraft';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useT } from '../i18n';
import type { ConsoleDomain, ConsoleEntry } from './ConsoleShell';

/** The domain a route belongs to, for deciding which counts to read. */
export function domainOf(screen: string): string {
  if (screen === 'overview') return 'dashboard';
  if (screen === 'users') return 'users';
  if (['rules', 'routes', 'dns', 'flows'].includes(screen)) return 'traffic';
  if (['peers', 'addressBook', 'nodeSecurity', 'profiles', 'paths'].includes(screen)) return 'mesh';
  if (['inbounds', 'vpn', 'forwarding', 'connectivity'].includes(screen)) return 'services';
  return 'settings';
}

function useDomainCounts(domain: string) {
  const { revision, epoch } = useControl();
  const users = useDomainRead('console-users', () => (domain === 'users' ? getUsers() : Promise.resolve(null)), [domain, revision, epoch]);
  const runtime = useDomainRead('console-users-runtime', () => (domain === 'users' ? getUserRuntime('') : Promise.resolve(null)), [domain, revision, epoch]);
  const rules = useDomainRead('console-rules', () => (domain === 'traffic' ? getRules() : Promise.resolve(null)), [domain, revision, epoch]);
  const routes = useDomainRead('console-routes', () => (domain === 'traffic' ? getRoutes() : Promise.resolve(null)), [domain, revision, epoch]);
  const list = users.data?.users ?? null;
  return {
    users: list?.length ?? null,
    enabled: list ? list.filter((user) => user.enabled).length : null,
    disabled: list ? list.filter((user) => !user.enabled).length : null,
    expired: list ? list.filter((user) => isExpired(user)).length : null,
    sessions: runtime.data?.sessions ? runtime.data.sessions.length : null,
    rules: rules.data?.rules.length ?? null,
    routes: routes.data?.route_intents.length ?? null,
  };
}

export function useConsoleDomains(screen: string): ConsoleDomain[] {
  const { t } = useT();
  const { local, daemon, daemonError } = useControl();
  const counts = useDomainCounts(domainOf(screen));
  const peers = local?.peer_counts ? local.peer_counts.inbound + local.peer_counts.outbound + local.peer_counts.bidirectional : null;
  const listeners = local ? (local.inbounds ?? []).filter((inbound) => inbound.enabled).length : null;
  const daemonTone = daemonError ? undefined : daemon ? (daemon.state === 'running' ? 'ok' : 'warning') : undefined;

  const e = (key: string, label: string, screenKey: string, view: string | null, icon?: ReactNode, extra?: Partial<ConsoleEntry>): ConsoleEntry =>
    ({ key, label, screen: screenKey, view, icon, ...extra });

  return [
    { key: 'dashboard', title: t('console.domain.dashboard'), icon: <IconOverview />, sections: [
      { key: 'main', entries: [e('overview', t('nav.overview'), 'overview', null)] },
    ] },
    { key: 'users', title: t('nav.users'), icon: <IconUsers />, sections: [
      { key: 'accounts', title: t('console.sec.accounts'), entries: [
        e('users-all', t('console.users.all'), 'users', 'all', undefined, { count: counts.users }),
        e('users-enabled', t('console.users.enabled'), 'users', 'enabled', undefined, { count: counts.enabled }),
        e('users-disabled', t('console.users.disabled'), 'users', 'disabled', undefined, { count: counts.disabled }),
        e('users-expired', t('console.users.expired'), 'users', 'expired', undefined, { count: counts.expired, tone: counts.expired ? 'warning' : undefined }),
      ] },
      { key: 'live', title: t('console.sec.live'), entries: [
        e('users-sessions', t('console.users.sessions'), 'users', 'sessions', undefined, { count: counts.sessions }),
      ] },
    ] },
    { key: 'traffic', title: t('console.domain.traffic'), icon: <IconRelay />, sections: [
      { key: 'rules', title: t('nav.rules'), entries: [
        e('rules-list', t('console.rules.list'), 'rules', 'list', <IconFilter />, { count: counts.rules }),
        e('rules-test', t('console.rules.test'), 'rules', 'test'),
      ] },
      { key: 'routes', title: t('nav.routes'), entries: [
        e('routes-list', t('console.routes.list'), 'routes', 'list', <IconRelay />, { count: counts.routes }),
        e('routes-bindings', t('console.routes.bindings'), 'routes', 'bindings'),
      ] },
      { key: 'dns', title: t('nav.dns'), entries: [
        e('dns-policy', t('console.dns.policy'), 'dns', 'policy', <IconGlobe />),
        e('dns-geodata', t('console.dns.geodata'), 'dns', 'geodata'),
        e('dns-resolve', t('console.dns.resolve'), 'dns', 'resolve'),
      ] },
      { key: 'observe', title: t('console.sec.observe'), entries: [
        e('flows', t('nav.flows'), 'flows', null, <IconArrowBoth />),
      ] },
    ] },
    { key: 'mesh', title: t('nav.group.mesh'), icon: <IconPeers />, sections: [
      { key: 'nodes', title: t('console.sec.nodes'), entries: [
        e('peers', t('nav.peers'), 'peers', null, <IconPeers />, { count: peers }),
        e('addressBook', t('nav.addressBook'), 'addressBook', null, <IconBook />),
        e('nodeSecurity', t('nav.nodeSecurity'), 'nodeSecurity', null, <IconLink />),
      ] },
      { key: 'transport', title: t('console.sec.transport'), entries: [
        e('profiles', t('nav.profiles'), 'profiles', null, <IconShield />),
        e('paths', t('nav.paths'), 'paths', null, <IconPath />),
      ] },
    ] },
    { key: 'services', title: t('console.domain.services'), icon: <IconGlobe />, sections: [
      { key: 'access', title: t('console.sec.access'), entries: [
        e('inbounds', t('nav.inbounds'), 'inbounds', null, <IconInbound />, { count: listeners }),
        e('vpn', t('nav.vpn'), 'vpn', null, <IconTunnel />),
      ] },
      { key: 'gateway', title: t('console.sec.gateway'), entries: [
        e('forwarding', t('nav.forwarding'), 'forwarding', null, <IconForward />),
        e('conn-mappings', t('console.conn.mappings'), 'connectivity', 'mappings', <IconSignal />),
        e('conn-profiles', t('console.conn.profiles'), 'connectivity', 'profiles'),
        e('conn-probe', t('console.conn.probe'), 'connectivity', 'probe'),
      ] },
    ] },
    { key: 'settings', title: t('nav.settings'), icon: <IconSettings />, foot: true, sections: [
      { key: 'node', title: t('console.sec.node'), entries: [
        e('identity', t('nav.identity'), 'identity', null, <IconIdentity />),
        e('certificates', t('nav.certificates'), 'certificates', null, <IconLock />),
      ] },
      { key: 'system', title: t('console.sec.system'), entries: [
        e('settings-limits', t('console.settings.limits'), 'settings', 'limits', <IconSettings />),
        e('settings-account', t('console.settings.account'), 'settings', 'account'),
        e('runtime', t('nav.daemon'), 'runtime', null, <IconDaemon />, { tone: daemonTone }),
        e('diagnostics', t('nav.diagnostics'), 'diagnostics', null, <IconDiagnostics />),
      ] },
    ] },
  ];
}
