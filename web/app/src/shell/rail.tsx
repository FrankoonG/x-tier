/* The console rail. Operational views on top, as a console's dashboard,
 * clients, topology and insights are; configuration lives in Settings at the
 * foot, whose panel lists its sections. */
import {
  IconArrowBoth, IconBook, IconDaemon, IconDiagnostics, IconFilter, IconForward, IconGlobe, IconIdentity, IconInbound,
  IconLink, IconLock, IconOverview, IconPath, IconPeers, IconPlug, IconRelay, IconSettings, IconShield, IconSignal, IconTunnel, IconUsers,
} from '@stratum/ui';
import { useControl } from '../state/store';
import { useT } from '../i18n';
import type { ReactNode } from 'react';

export type EntryTone = 'ok' | 'warning' | 'danger' | 'inactive';

export interface ConsoleEntry {
  key: string;
  label: string;
  icon?: ReactNode;
  screen: string;
  view: string | null;
  tone?: EntryTone;
}

export interface RailPage {
  key: string;
  title: string;
  icon: ReactNode;
  /** Screens this page owns; the first is where the rail button goes. */
  screens: string[];
  view?: string | null;
  foot?: boolean;
  /** Section navigation in the panel. */
  nav?: { key: string; title?: string; entries: ConsoleEntry[] }[];
  navSearchLabel?: string;
  footnote?: ReactNode;
}

export function useRailPages(): RailPage[] {
  const { t } = useT();
  const { local, daemon, daemonError } = useControl();
  const e = (key: string, label: string, screen: string, icon: ConsoleEntry['icon'], extra?: Partial<ConsoleEntry>): ConsoleEntry =>
    ({ key, label, screen, view: null, icon, ...extra });
  const identityTone = local ? (local.identity.state === 'backed' ? undefined : 'warning') : undefined;

  return [
    { key: 'dashboard', title: t('console.domain.dashboard'), icon: <IconOverview />, screens: ['overview'] },
    {
      key: 'topology', title: t('console.topology'), icon: <IconPeers />, screens: ['peers', 'paths'],
      nav: [{ key: 'topology', entries: [
        e('peers', t('nav.peers'), 'peers', <IconPeers />),
        e('paths', t('nav.paths'), 'paths', <IconPath />),
      ] }],
    },
    {
      key: 'services', title: t('console.domain.services'), icon: <IconInbound />, screens: ['inbounds', 'users'],
      nav: [{ key: 'services', entries: [
        e('inbounds', t('nav.inbounds'), 'inbounds', <IconInbound />),
        e('users', t('nav.users'), 'users', <IconUsers />),
        e('sessions', t('console.users.sessions'), 'users', <IconPlug />, { view: 'sessions' }),
      ] }],
    },
    {
      key: 'insights', title: t('console.insights'), icon: <IconArrowBoth />, screens: ['flows'],
      nav: [{ key: 'insights', entries: [e('flows', t('nav.flows'), 'flows', <IconArrowBoth />)] }],
    },
    {
      key: 'settings', title: t('nav.settings'), icon: <IconSettings />, foot: true,
      screens: ['config', 'vpn', 'rules', 'routes', 'dns', 'addressBook', 'nodeSecurity', 'profiles', 'forwarding', 'connectivity', 'identity', 'certificates', 'settings'],
      navSearchLabel: t('console.searchSettings'),
      nav: [
        { key: 'top', entries: [e('config', t('console.settingsOverview'), 'config', <IconOverview />)] },
        { key: 'access', title: t('console.sec.access'), entries: [
          e('vpn', t('nav.vpn'), 'vpn', <IconTunnel />),
        ] },
        { key: 'routing', title: t('nav.group.routing'), entries: [
          e('rules', t('nav.rules'), 'rules', <IconFilter />),
          e('routes', t('nav.routes'), 'routes', <IconRelay />),
          e('dns', t('nav.dns'), 'dns', <IconGlobe />),
        ] },
        { key: 'mesh', title: t('nav.group.mesh'), entries: [
          e('addressBook', t('nav.addressBook'), 'addressBook', <IconBook />),
          e('nodeSecurity', t('nav.nodeSecurity'), 'nodeSecurity', <IconLink />),
          e('profiles', t('nav.profiles'), 'profiles', <IconShield />),
        ] },
        { key: 'gateway', title: t('console.sec.gateway'), entries: [
          e('forwarding', t('nav.forwarding'), 'forwarding', <IconForward />),
          e('connectivity', t('nav.connectivity'), 'connectivity', <IconSignal />),
        ] },
        { key: 'system', title: t('console.sec.system'), entries: [
          e('identity', t('nav.identity'), 'identity', <IconIdentity />, { tone: identityTone }),
          e('certificates', t('nav.certificates'), 'certificates', <IconLock />),
          e('settings', t('console.settings.limits'), 'settings', <IconSettings />),
        ] },
      ],
      footnote: daemon && !daemonError ? t('shell.apiVersion', { version: daemon.api_version }) : t('shell.apiVersionUnread'),
    },
    { key: 'diagnostics', title: t('nav.diagnostics'), icon: <IconDiagnostics />, screens: ['diagnostics'], foot: true },
    { key: 'daemon', title: t('nav.daemon'), icon: <IconDaemon />, screens: ['runtime'], foot: true },
  ];
}
