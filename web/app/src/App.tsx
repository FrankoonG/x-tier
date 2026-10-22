/* ===========================================================================
 * THE SHELL
 *
 * Navigation is grouped by WHERE THE ANSWER COMES FROM, not by feature, because
 * the backend has two planes that must never be confused:
 *
 *   Configuration   read from disk, valid with the daemon stopped
 *   Runtime         observed by the daemon, absent when it is not running
 *
 * A flat list would leave the operator to work out which half survives a daemon
 * restart. Split, it is structural: when the daemon is unreachable the runtime
 * group goes quiet and the configuration group is still authoritative.
 *
 * THE REVISION LIVES IN THE TOPBAR
 * --------------------------------
 * It is a compare-and-swap token, so it is the one number that invalidates work
 * in progress on any screen. In the chrome — with the time of the last read
 * beside it — an operator who has had a form open for ten minutes can see that
 * the configuration has moved without discovering it at submit.
 * ======================================================================== */
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import {
  AppShell,
  Badge,
  Button,
  IconDaemon,
  IconDiagnostics,
  IconArrowBoth,
  IconFilter,
  IconGlobe,
  IconIdentity,
  IconInbound,
  IconLock,
  IconMenu,
  IconMoon,
  IconOverview,
  IconPath,
  IconPeers,
  IconRefresh,
  IconRelay,
  IconSettings,
  IconShield,
  IconSignOut,
  IconSun,
  IconSystem,
  IconUsers,
  IconBook,
  IconForward,
  IconLink,
  IconSignal,
  IconTunnel,
  Mark,
  Row,
  Separator,
  Sidebar,
  StatusDot,
  Timestamp,
  Tooltip,
  Topbar,
  useMediaQuery,
  useTheme,
} from '@stratum/ui';
import type { SidebarSection } from '@stratum/ui';
import { ControlProvider, useControl } from './state/store';
import { Overview } from './screens/Overview';
import { Peers } from './screens/Peers';
import { Paths } from './screens/Paths';
import { Identity } from './screens/Identity';
import { Runtime } from './screens/Runtime';
import { Inbounds } from './screens/Inbounds';
import { Settings } from './screens/Settings';
import { Profiles } from './screens/Profiles';
import { Certificates } from './screens/Certificates';
import { Diagnostics } from './screens/Diagnostics';
import { PathEditor } from './screens/PathEditor';
import { Users } from './screens/Users';
import { Routes } from './screens/Routes';
import { Rules } from './screens/Rules';
import { DNS } from './screens/DNS';
import { Flows } from './screens/Flows';
import { VPN } from './screens/VPN';
import { Forwarding } from './screens/Forwarding';
import { Connectivity } from './screens/Connectivity';
import { NodeSecurity } from './screens/NodeSecurity';
import { AddressBook } from './screens/AddressBook';
import { AuthGate } from './auth/AuthGate.tsx';
import { ConsoleShell } from './shell/ConsoleShell';
import { useRailPages } from './shell/rail';
import { SettingsOverview } from './screens/SettingsOverview';
import { NavigateContext, ScreenViewContext } from './shell/view';
import { LanguageSwitcher, useT, type MessageKey } from './i18n';

const SCREENS = {
  overview: { title: 'Overview', icon: <IconOverview />, render: () => <Overview /> },
  users: { title: 'Users', icon: <IconUsers />, render: () => <Users /> },
  routes: { title: 'Routes', icon: <IconRelay />, render: () => <Routes /> },
  identity: { title: 'Identity', icon: <IconIdentity />, render: () => <Identity /> },
  profiles: { title: 'Profiles', icon: <IconShield />, render: () => <Profiles /> },
  certificates: { title: 'Certificates', icon: <IconLock />, render: () => <Certificates /> },
  rules: { title: 'Rules', icon: <IconFilter />, render: () => <Rules /> },
  dns: { title: 'DNS', icon: <IconGlobe />, render: () => <DNS /> },
  peers: { title: 'Peers', icon: <IconPeers />, render: () => <Peers /> },
  paths: { title: 'Paths', icon: <IconPath />, render: () => <Paths /> },
  inbounds: { title: 'Inbounds', icon: <IconInbound />, render: () => <Inbounds /> },
  settings: { title: 'Settings', icon: <IconSettings />, render: () => <Settings /> },
  runtime: { title: 'Daemon', icon: <IconDaemon />, render: () => <Runtime /> },
  flows: { title: 'Flows', icon: <IconArrowBoth />, render: () => <Flows /> },
  diagnostics: { title: 'Diagnostics', icon: <IconDiagnostics />, render: () => <Diagnostics /> },
  addressBook: { title: 'Address book', icon: <IconBook />, render: () => <AddressBook /> },
  nodeSecurity: { title: 'Node security', icon: <IconLink />, render: () => <NodeSecurity /> },
  vpn: { title: 'VPN', icon: <IconTunnel />, render: () => <VPN /> },
  forwarding: { title: 'Forwarding', icon: <IconForward />, render: () => <Forwarding /> },
  connectivity: { title: 'Connectivity', icon: <IconSignal />, render: () => <Connectivity /> },
  config: { title: 'Settings overview', icon: <IconSettings />, render: () => <SettingsOverview /> },
} as const;

type ScreenKey = keyof typeof SCREENS;

/* Translation keys for screen titles. A screen missing here shows its English title. */
const SCREEN_TITLE_KEYS: Partial<Record<string, MessageKey>> = {
  overview: 'nav.overview', users: 'nav.users', routes: 'nav.routes', identity: 'nav.identity', profiles: 'nav.profiles',
  certificates: 'nav.certificates', peers: 'nav.peers', paths: 'nav.paths', inbounds: 'nav.inbounds', settings: 'nav.settings',
  runtime: 'nav.daemon', diagnostics: 'nav.diagnostics', rules: 'nav.rules', dns: 'nav.dns', flows: 'nav.flows', vpn: 'nav.vpn',
  forwarding: 'nav.forwarding', connectivity: 'nav.connectivity', config: 'console.settingsOverview', nodeSecurity: 'nav.nodeSecurity', addressBook: 'nav.addressBook',
};

/**
 * Sub-route renderers, keyed `screen/sub`.
 *
 * Kept beside SCREENS rather than inside it so the nav, the transition order
 * and the sidebar highlight all keep working off the top-level key alone —
 * Paths stays lit while its editor is open, which is what makes the editor read
 * as a place inside Paths rather than a ninth destination.
 */
const SUB_RENDER: Record<string, (route: Route, go: (s: ScreenKey, sub?: string | null) => void) => ReactNode> = {
  'paths/edit': (route, go) => <PathEditor query={route.query} onLeave={() => go('paths')} />,
};

const isScreen = (v: string): v is ScreenKey => v in SCREENS;

/**
 * The sub-routes a screen may own. Two segments is the whole grammar; there is
 * no third level and no dependency.
 */
const SUBROUTES: Partial<Record<ScreenKey, readonly string[]>> = {
  paths: ['edit'],
  // Views: one functional area of a screen, linked from the console panel.
  users: ['all', 'enabled', 'disabled', 'expired', 'sessions', 'new'],
  rules: ['list', 'test'],
  routes: ['list', 'bindings'],
  dns: ['policy', 'geodata', 'resolve'],
  connectivity: ['mappings', 'profiles', 'probe'],
  settings: ['limits', 'account'],
};

export interface Route {
  screen: ScreenKey;
  /** The second segment, or null. */
  sub: string | null;
  /** Everything after `?`, verbatim, so a screen can own its own draft state. */
  query: string;
}

const isSub = (screen: ScreenKey, seg: string): boolean =>
  (SUBROUTES[screen] ?? []).includes(seg);

/**
 * Hash routing over two segments.
 *
 * Normalisation uses `replaceState`, never assignment. Assignment pushes a
 * history entry, so an unrecognised hash would need two presses of Back to
 * escape — and a screen that rewrites its own query on every keystroke would
 * bury the previous page under a hundred entries.
 */
function useHashRoute(): [Route, (screen: ScreenKey, sub?: string | null) => void] {
  const read = useCallback((): Route => {
    const raw = window.location.hash.replace(/^#\/?/, '');
    const [pathPart = '', ...rest] = raw.split('?');
    const query = rest.join('?');
    const [seg0 = '', seg1 = ''] = pathPart.split('/');

    if (!isScreen(seg0)) {
      window.history.replaceState(null, '', '#/overview');
      return { screen: 'overview', sub: null, query: '' };
    }
    if (!seg1) return { screen: seg0, sub: null, query };
    if (isSub(seg0, seg1)) return { screen: seg0, sub: seg1, query };
    window.history.replaceState(null, '', `#/${seg0}`);
    return { screen: seg0, sub: null, query };
  }, []);

  const [route, setRoute] = useState<Route>(read);

  useEffect(() => {
    const onHash = () => setRoute(read());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, [read]);

  return [
    route,
    useCallback((screen: ScreenKey, sub: string | null = null) => {
      window.location.hash = sub ? `#/${screen}/${sub}` : `#/${screen}`;
      setRoute({ screen, sub, query: '' });
    }, []),
  ];
}

/**
 * Three states, not two.
 *
 * `system` is a real preference and the one most operators want, so the control
 * cycles through all three and names which is in force. A two-way toggle
 * silently strands anyone who chose to follow the OS — and an emoji, which is
 * what stood here, is not an icon: it renders in the platform's colour font at
 * a size nobody controls and ignores `currentColor` entirely.
 */
function ThemeControl() {
  const { preference, theme, cycle } = useTheme();
  const { t } = useT();

  const icon =
    preference === 'system' ? <IconSystem /> : preference === 'dark' ? <IconMoon /> : <IconSun />;
  const next = preference === 'light' ? 'dark' : preference === 'dark' ? 'system' : 'light';
  const words = { preference: t(`shell.theme.${preference}`), theme: t(`shell.theme.${theme}`), next: t(`shell.theme.${next}`) };
  const system = preference === 'system';

  return (
    <Tooltip
      trigger={
        <Button
          variant="ghost"
          size="sm"
          iconOnly
          icon={icon}
          aria-label={t(system ? 'shell.theme.ariaSystem' : 'shell.theme.aria', words)}
          onClick={cycle}
        />
      }
    >
      {t(system ? 'shell.theme.tipSystem' : 'shell.theme.tip', words)}
    </Tooltip>
  );
}

function ControlIndicator({ compact = false }: { compact?: boolean }) {
  const { revision, revisionRead, fetchedAt, loading, refresh, daemon, daemonError } = useControl();
  const { t, stateWord } = useT();

  return (
    <Row gap="var(--stratum-space-6)" wrap={false}>
      <Tooltip
        trigger={
          <span style={{ display: 'inline-flex' }}>
            <StatusDot
              status={daemonError ? 'unknown' : daemon?.state === 'running' ? 'ok' : 'inactive'}
              label={daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : t('shell.unread')}
              labelVisible={!compact}
              size="sm"
            />
          </span>
        }
      >
        {daemonError
          ? t('shell.daemonTip.error')
          : daemon
            ? t('shell.daemonTip.state', { state: stateWord(daemon.state) })
            : t('shell.daemonTip.unread')}
      </Tooltip>

      {!compact && (
        <Separator orientation="vertical" decorative style={{ blockSize: 'var(--stratum-space-8)' }} />
      )}

      <Tooltip
        trigger={
          /* `rev 0` is not a safe placeholder: 0 is a real revision on a node
           * that has never been written, so the fallback is indistinguishable
           * from a reading. Unread says so instead — the dot to the left is
           * already careful about exactly this distinction, and a badge beside
           * it asserting a number nobody read undoes that. */
          <Badge variant={revisionRead ? 'neutral' : 'unknown'} size="xs">
            {revisionRead ? `rev ${revision}` : t('shell.revNotRead')}
          </Badge>
        }
      >
        {revisionRead ? t('shell.revTip.read') : t('shell.revTip.unread')}
      </Tooltip>

      {!compact && fetchedAt && (
        <span style={{ fontSize: 'var(--stratum-text-2xs)', color: 'var(--stratum-text-subtle)' }}>
          {t('shell.read')} <Timestamp value={fetchedAt} display="relative" size="sm" />
        </span>
      )}

      <Button
        size="xs"
        variant="default"
        iconOnly={compact}
        icon={<IconRefresh />}
        aria-label={compact ? t('shell.refresh') : undefined}
        loading={loading}
        onClick={() => void refresh()}
      >
        {compact ? null : t('shell.refresh')}
      </Button>
    </Row>
  );
}

function SignOutControl({ onSignOut }: { onSignOut: () => void }) {
  const { t } = useT();
  return (
    <Tooltip
      trigger={
        <Button
          variant="ghost"
          size="sm"
          iconOnly
          icon={<IconSignOut />}
          aria-label={t('shell.signOut')}
          onClick={onSignOut}
        />
      }
    >
      {t('shell.signOut')}
    </Tooltip>
  );
}

function Chrome({ onSignOut }: { onSignOut: () => void }) {
  const [route, navigate] = useHashRoute();
  const { screen, sub } = route;
  const { refresh, local, daemon, daemonError } = useControl();
  const { t, stateWord } = useT();

  /*
   * The sidebar has TWO modes and one button, and conflating them broke
   * navigation outright below 768px.
   *
   * `AppShell` takes the sidebar out of the grid under `mobileBreakpoint`,
   * positions it off-canvas and marks it `inert` unless `sidebarOpen` is set —
   * while neutralising `sidebarCollapsed` entirely (`collapsed && !overlayOpen`).
   * So a menu button wired only to `collapsed` toggles the one prop that has no
   * effect there, and the panel has no reachable navigation at all in a window
   * docked beside a terminal.
   *
   * Wide: the button collapses to icon width. Narrow: it opens the drawer.
   * The overlay, scrim, Escape handler and focus restore are all already built.
   */
  const isNarrow = useMediaQuery('(max-width: 767px)');
  const [collapsed, setCollapsed] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);
  // Console (rail + context panel) or the classic sidebar; kept while both are
  // compared. Phones always get the classic drawer.
  const [layout, setLayout] = useState<'console' | 'classic'>(() => {
    try { return localStorage.getItem('xtier.layout') === 'classic' ? 'classic' : 'console'; } catch { return 'console'; }
  });
  const railPages = useRailPages();
  const switchLayout = () => setLayout((current) => {
    const next = current === 'console' ? 'classic' : 'console';
    try { localStorage.setItem('xtier.layout', next); } catch { /* storage unavailable */ }
    return next;
  });

  const navToggle = isNarrow
    ? {
        label: drawerOpen ? t('shell.nav.close') : t('shell.nav.open'),
        onClick: () => setDrawerOpen((o) => !o),
      }
    : {
        label: collapsed ? t('shell.nav.expand') : t('shell.nav.collapse'),
        onClick: () => setCollapsed((c) => !c),
      };

  /*
   * Which way the screen should enter.
   *
   * Movement that always comes from the same side is decoration. Taking the
   * sign from the nav-order delta means the transition matches the direction
   * the operator actually travelled, so it reads as position rather than as an
   * effect. `useRef` because the previous index is not render state — reading
   * it must not itself cause one.
   */
  const order = Object.keys(SCREENS) as ScreenKey[];
  const previousIndex = useRef(order.indexOf(screen));
  const index = order.indexOf(screen);
  /*
   * Descending into a sub-route always reads as forward, and leaving it as
   * back, whatever the nav order says. Without this, entering the editor from
   * Paths would compare Paths to itself and enter from an arbitrary side.
   */
  const wasSub = useRef(sub);
  const direction = sub && !wasSub.current
    ? 1
    : !sub && wasSub.current
      ? -1
      : index >= previousIndex.current
        ? 1
        : -1;
  previousIndex.current = index;
  wasSub.current = sub;

  const counts = local?.peer_counts;
  const peerCount = counts ? counts.inbound + counts.outbound + counts.bidirectional : null;
  // `inbounds` is `null` for a node with no listeners — a nil Go slice, not an
  // empty array — so an absent count and a zero count are different facts.
  const enabledListeners = local ? (local.inbounds ?? []).filter((i) => i.enabled).length : null;

  const nav = (key: ScreenKey, count?: number | null) => ({
    key,
    label: SCREEN_TITLE_KEYS[key] ? t(SCREEN_TITLE_KEYS[key]!) : SCREENS[key].title,
    icon: SCREENS[key].icon,
    ...(count != null
      ? {
          badge: (
            <Badge size="xs" variant="neutral">
              {count}
            </Badge>
          ),
        }
      : null),
  });

  /*
   * Grouped by the operator's task (A-014). Whether a reading needs the running
   * daemon is shown on each screen, where it applies, rather than by the nav.
   */
  const sections: SidebarSection[] = [
    { key: 'top', items: [nav('overview')] },
    { key: 'access', title: t('nav.group.access'), items: [nav('users'), nav('inbounds', enabledListeners), nav('certificates')] },
    { key: 'routing', title: t('nav.group.routing'), items: [nav('rules'), nav('routes'), nav('dns')] },
    { key: 'mesh', title: t('nav.group.mesh'), items: [nav('addressBook'), nav('peers', peerCount), nav('profiles'), nav('nodeSecurity')] },
    { key: 'network', title: t('nav.group.network'), items: [nav('vpn'), nav('forwarding'), nav('connectivity')] },
    { key: 'system', title: t('nav.group.system'), items: [nav('identity'), nav('settings'), nav('runtime'), nav('flows'), nav('diagnostics'), nav('paths')] },
  ];

  // The overlay is always full width, so the compact brand belongs to the
  // collapsed DESKTOP rail only.
  const compact = collapsed && !isNarrow;

  const brand: ReactNode = (
    <Row gap="var(--stratum-space-6)" wrap={false}>
      <Mark size={22} />
      {!compact && (
        <span
          style={{
            fontWeight: 'var(--stratum-weight-semibold)',
            letterSpacing: '-0.01em',
          }}
        >
          X-Tier
        </span>
      )}
    </Row>
  );


  const layoutToggle = (
    <Tooltip placement="right" trigger={
      <Button size="sm" variant="ghost" iconOnly icon={<IconMenu />}
        aria-label={layout === 'console' ? t('shell.layout.toClassic') : t('shell.layout.toConsole')} onClick={switchLayout} />
    }>
      {layout === 'console' ? t('shell.layout.toClassic') : t('shell.layout.toConsole')}
    </Tooltip>
  );
  // A view narrows a screen to one area; keyed on the screen only, so moving
  // between views of one screen keeps its state and reads.
  const screenBody = (
    <div key={SUB_RENDER[`${screen}/${sub}`] ? `${screen}/${sub}` : screen} className="xtier-screen" style={{ '--_dy': direction } as React.CSSProperties}>
      <NavigateContext.Provider value={(key, view) => navigate(key as ScreenKey, view ?? null)}>
        <ScreenViewContext.Provider value={SUB_RENDER[`${screen}/${sub}`] ? null : sub}>
          {(sub && SUB_RENDER[`${screen}/${sub}`]?.(route, navigate)) ?? SCREENS[screen].render()}
        </ScreenViewContext.Provider>
      </NavigateContext.Provider>
    </div>
  );

  if (layout === 'console' && !isNarrow) {
    return (
      <ConsoleShell
        brand={<Mark size={22} />}
        pages={railPages}
        screen={screen}
        view={SUB_RENDER[`${screen}/${sub}`] ? null : sub}
        onNavigate={(key, view) => navigate(key as ScreenKey, view)}
        railLabel="Panel sections"
        contentLabel="Panel content"
        railFooter={
          <>
            {layoutToggle}
            <StatusDot
              status={daemonError ? 'unknown' : daemon?.state === 'running' ? 'ok' : 'inactive'}
              label={t('shell.daemonLabel', { state: daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : t('shell.unread') })}
              size="sm"
            />
          </>
        }
        collapseLabel={t('console.collapsePanel')}
        expandLabel={t('console.expandPanel')}
        barStart={<strong style={{ fontSize: 'var(--stratum-text-sm)' }}>{local?.display_name || t('shell.thisNode')}</strong>}
        barEnd={
          <>
            <ControlIndicator />
            <Separator orientation="vertical" decorative style={{ blockSize: 'var(--stratum-space-8)' }} />
            <LanguageSwitcher compact />
            <ThemeControl />
            <SignOutControl onSignOut={onSignOut} />
          </>
        }
      >
        {screenBody}
      </ConsoleShell>
    );
  }

  return (
    <AppShell
      contentLabel="Panel content"
      sidebarCollapsed={collapsed}
      sidebarOpen={drawerOpen}
      onSidebarOpenChange={setDrawerOpen}
      sidebar={
        <Sidebar
          label="Panel sections"
          activeKey={screen}
          collapsed={compact}
          onSelect={(k) => {
            navigate(k as ScreenKey);
            // The drawer is modal on narrow screens; leaving it open after a
            // selection hides the screen it just revealed.
            setDrawerOpen(false);
          }}
          sections={sections}
          header={brand}
          footer={
            compact ? (
              /* The same three-way model the topbar indicator uses, not
                * `daemon ? ok : unknown`. That collapsed two independent axes:
                * a daemon that ANSWERED "stopped" got the green dot, because
                * having a reply was being read as being healthy. Reachability
                * and run state are separate readings and the compact footer
                * does not get to merge them just because it is small.
                *
                * The label is the accessible name here — `labelVisible` is off,
                * so the dot is `role="img"` and this string is the only thing
                * a screen reader gets. "daemon" alone named the subject and
                * withheld the reading. */
              <StatusDot
                status={daemonError ? 'unknown' : daemon?.state === 'running' ? 'ok' : 'inactive'}
                label={t('shell.daemonLabel', { state: daemonError ? t('shell.notObserved') : daemon ? stateWord(daemon.state) : t('shell.unread') })}
                size="sm"
              />
            ) : (
              <span
                style={{ fontSize: 'var(--stratum-text-2xs)', color: 'var(--stratum-text-subtle)' }}
              >
                {daemon ? t('shell.apiVersion', { version: daemon.api_version }) : t('shell.apiVersionUnread')}
              </span>
            )
          }
        />
      }
      topbar={
        <Topbar
          start={
            <Row gap="var(--stratum-space-6)" wrap={false}>
              <Button
                size="xs"
                variant="ghost"
                iconOnly
                icon={<IconMenu />}
                aria-label={navToggle.label}
                onClick={navToggle.onClick}
              />
              <strong
                style={{
                  fontSize: 'var(--stratum-text-sm)',
                  maxWidth: isNarrow ? '30vw' : undefined,
                  overflow: isNarrow ? 'hidden' : undefined,
                  textOverflow: isNarrow ? 'ellipsis' : undefined,
                  whiteSpace: isNarrow ? 'nowrap' : undefined,
                }}
              >
                {local?.display_name || t('shell.thisNode')}
              </strong>
            </Row>
          }
          end={
            <Row gap="var(--stratum-space-6)" wrap={false}>
              <ControlIndicator compact={isNarrow} />
              <Separator orientation="vertical" decorative style={{ blockSize: 'var(--stratum-space-8)' }} />
              <LanguageSwitcher compact={isNarrow} />
              {!isNarrow && layoutToggle}
              <ThemeControl />
              <SignOutControl onSignOut={onSignOut} />
            </Row>
          }
        />
      }
    >
      {/* Keyed on the screen: React replaces the element rather than updating
        * it, and `@starting-style` only applies to something entering. */}
      <div
        key={`${screen}/${sub ?? ''}`}
        className="xtier-screen"
        style={{ '--_dy': direction } as React.CSSProperties}
      >
        {(sub && SUB_RENDER[`${screen}/${sub}`]?.(route, navigate)) ?? SCREENS[screen].render()}
      </div>
    </AppShell>
  );
}

/*
 * The gate is the outermost thing, and ControlProvider is inside it.
 *
 * That order is load-bearing in both directions. Downwards: the provider begins
 * polling session-protected routes the instant it mounts, so mounting it before
 * the session is known would produce a burst of 401s and put the shell on
 * screen behind them. Upwards: signing out unmounts the provider, and with it
 * every poll, timer and cached read — the next operator gets an empty panel
 * rather than the last one's node.
 */
export function App() {
  return (
    <AuthGate>
      {(signOut) => (
        <ControlProvider>
          <Chrome onSignOut={signOut} />
        </ControlProvider>
      )}
    </AuthGate>
  );
}
