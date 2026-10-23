/* The console rail. Operational views on top, as a console's dashboard,
 * clients, topology and insights are; configuration lives in Settings at the
 * foot, whose panel lists its sections. */
import {
  IconArrowBoth, IconDaemon, IconDiagnostics, IconFilter, IconGlobe, IconIdentity, IconInbound,
  IconLock, IconOverview, IconPath, IconPlug, IconRelay, IconSettings, IconSignal, IconTopology, IconTunnel, IconUsers, StatusDot,
} from '@stratum/ui';
import { useControl } from '../state/store';
import { useTarget } from '../state/target';
import { useT } from '../i18n';
import { TierBadge } from '../components/TierBadge';
import { treeEntries } from '../screens/realms/realmView';
import { getRealms, type RealmList } from '../api/realms';
import { useDomainRead } from '../state/useDomainRead';
import type { ReactNode } from 'react';

export type EntryTone = 'ok' | 'warning' | 'danger' | 'inactive';

export interface ConsoleEntry {
  key: string;
  label: string;
  icon?: ReactNode;
  screen: string;
  view: string | null;
  /** Query the entry navigates with (`id=realm-…`). */
  query?: string;
  /** For an entry that names one object: whether the screen and query on show are it. */
  matches?: (query: string, screen: string) => boolean;
  /** Trailing indicator in the panel (a tier, an attention dot). */
  badge?: ReactNode;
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
  const { local, daemon, daemonError, revision, epoch } = useControl();
  // Identity and certificates stay with this node's panel (16 §2.3).
  const remote = useTarget().target !== null;
  const e = (key: string, label: string, screen: string, icon: ConsoleEntry['icon'], extra?: Partial<ConsoleEntry>): ConsoleEntry =>
    ({ key, label, screen, view: null, icon, ...extra });
  const identityTone = local ? (local.identity.state === 'backed' ? undefined : 'warning') : undefined;
  // One entry per tree this node is in (16 §2.2); a realm opened from the
  // overview highlights the tree it belongs to.
  // The realm pages are this node's view whichever node is managed (16 §2.3),
  // so the trees come from the realm list, which always answers for this
  // node, not from the status of the node being managed. It also names a
  // tree after its top realm when that realm is only seen, not held.
  const realmList = useDomainRead<RealmList>('rail-realms', getRealms, [revision, epoch]);
  const held = realmList.data?.realms ?? [];
  // A tree's entry opens its map; the map and any realm page of that tree
  // highlight it.
  const trees = treeEntries(held).map((entry): ConsoleEntry => {
    const ids = new Set(held.filter((realm) => realm.tree === entry.tree).map((realm) => realm.realm_id));
    return {
      key: `tree:${entry.tree}`, label: entry.name, screen: 'map', view: null, icon: <IconTopology />,
      query: `tree=${encodeURIComponent(entry.tree)}`,
      matches: (query, screen) => {
        const params = new URLSearchParams(query);
        return screen === 'map' ? params.get('tree') === entry.tree : screen === 'realm' && ids.has(params.get('id') ?? '');
      },
      badge: entry.attention
        ? <StatusDot status="degraded" size="sm" label={t(entry.attention === 'behind' ? 'realm.nav.behind' : 'realm.nav.membersBehind')} />
        : <TierBadge fields={entry.realm} compact size="xs" />,
    };
  });

  return [
    { key: 'dashboard', title: t('console.domain.dashboard'), icon: <IconOverview />, screens: ['overview'] },
    {
      key: 'realms', title: t('nav.realms'), icon: <IconTopology />, screens: ['realms', 'realm', 'map'],
      nav: [{ key: 'realms', entries: [e('realms', t('realm.nav.overview'), 'realms', <IconOverview />), ...trees] }],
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
      key: 'insights', title: t('console.insights'), icon: <IconArrowBoth />, screens: ['flows', 'transit'],
      nav: [{ key: 'insights', entries: [
        e('flows', t('nav.flows'), 'flows', <IconArrowBoth />),
        e('transit', t('nav.transit'), 'transit', <IconRelay />),
      ] }],
    },
    {
      key: 'settings', title: t('nav.settings'), icon: <IconSettings />, foot: true,
      screens: ['vpn', 'rules', 'routes', 'dns', 'connectivity', 'identity', 'certificates', 'settings'],
      navSearchLabel: t('console.searchSettings'),
      nav: [
        { key: 'access', title: t('console.sec.access'), entries: [
          e('vpn', t('nav.vpn'), 'vpn', <IconTunnel />),
        ] },
        { key: 'routing', title: t('nav.group.routing'), entries: [
          e('rules', t('nav.rules'), 'rules', <IconFilter />),
          e('routes', t('nav.routes'), 'routes', <IconPath />),
          e('dns', t('nav.dns'), 'dns', <IconGlobe />),
        ] },
        { key: 'gateway', title: t('console.sec.gateway'), entries: [
          e('connectivity', t('nav.connectivity'), 'connectivity', <IconSignal />),
          e('transit-settings', t('nav.transitSettings'), 'connectivity', <IconRelay />, { view: 'transit' }),
        ] },
        { key: 'system', title: t('console.sec.system'), entries: [
          ...(remote ? [] : [
            e('identity', t('nav.identity'), 'identity', <IconIdentity />, { tone: identityTone }),
            e('certificates', t('nav.certificates'), 'certificates', <IconLock />),
          ]),
          e('settings', t('console.settings.limits'), 'settings', <IconSettings />),
        ] },
      ],
      footnote: daemon && !daemonError ? t('shell.apiVersion', { version: daemon.api_version }) : t('shell.apiVersionUnread'),
    },
    { key: 'diagnostics', title: t('nav.diagnostics'), icon: <IconDiagnostics />, screens: ['diagnostics'], foot: true },
    { key: 'daemon', title: t('nav.daemon'), icon: <IconDaemon />, screens: ['runtime'], foot: true },
  ];
}
