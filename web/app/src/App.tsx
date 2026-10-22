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
import { useCallback, useEffect, useRef, useState } from 'react';
import {
  IconArrowBoth,
  IconDaemon,
  IconDiagnostics,
  IconFilter,
  IconGlobe,
  IconIdentity,
  IconInbound,
  IconLock,
  IconOverview,
  IconRelay,
  IconSettings,
  IconSignal,
  IconTunnel,
  IconUsers,
} from '@stratum/ui';
import { ControlProvider } from './state/store';
import { Overview } from './screens/Overview';
import { Identity } from './screens/Identity';
import { Runtime } from './screens/Runtime';
import { Inbounds } from './screens/Inbounds';
import { Settings } from './screens/Settings';
import { Certificates } from './screens/Certificates';
import { Diagnostics } from './screens/Diagnostics';
import { Users } from './screens/Users';
import { Routes } from './screens/Routes';
import { Rules } from './screens/Rules';
import { DNS } from './screens/DNS';
import { Flows } from './screens/Flows';
import { VPN } from './screens/VPN';
import { Connectivity } from './screens/Connectivity';
import { AuthGate } from './auth/AuthGate.tsx';
import { Shell } from './shell/Shell';
import { NavigateContext, ScreenViewContext } from './shell/view';
import { Retired } from './screens/Retired';
import { useT, type MessageKey } from './i18n';

const SCREENS = {
  overview: { title: 'Overview', icon: <IconOverview />, render: () => <Overview /> },
  users: { title: 'Users', icon: <IconUsers />, render: () => <Users /> },
  routes: { title: 'Routes', icon: <IconRelay />, render: () => <Routes /> },
  identity: { title: 'Identity', icon: <IconIdentity />, render: () => <Identity /> },
  certificates: { title: 'Certificates', icon: <IconLock />, render: () => <Certificates /> },
  rules: { title: 'Rules', icon: <IconFilter />, render: () => <Rules /> },
  dns: { title: 'DNS', icon: <IconGlobe />, render: () => <DNS /> },
  inbounds: { title: 'Inbounds', icon: <IconInbound />, render: () => <Inbounds /> },
  settings: { title: 'Settings', icon: <IconSettings />, render: () => <Settings /> },
  runtime: { title: 'Daemon', icon: <IconDaemon />, render: () => <Runtime /> },
  flows: { title: 'Flows', icon: <IconArrowBoth />, render: () => <Flows /> },
  diagnostics: { title: 'Diagnostics', icon: <IconDiagnostics />, render: () => <Diagnostics /> },
  vpn: { title: 'VPN', icon: <IconTunnel />, render: () => <VPN /> },
  connectivity: { title: 'Connectivity', icon: <IconSignal />, render: () => <Connectivity /> },
  // Where a bookmark to a page of the retired peer mesh lands. No rail page owns it.
  retired: { title: 'Page removed', icon: <IconOverview />, render: () => <Retired /> },
} as const;

type ScreenKey = keyof typeof SCREENS;

/* Translation keys for screen titles. A screen missing here shows its English title. */
const SCREEN_TITLE_KEYS: Partial<Record<string, MessageKey>> = {
  overview: 'nav.overview', users: 'nav.users', routes: 'nav.routes', identity: 'nav.identity',
  certificates: 'nav.certificates', inbounds: 'nav.inbounds', settings: 'nav.settings',
  runtime: 'nav.daemon', diagnostics: 'nav.diagnostics', rules: 'nav.rules', dns: 'nav.dns', flows: 'nav.flows', vpn: 'nav.vpn',
  connectivity: 'nav.connectivity', retired: 'retired.title',
};

const isScreen = (v: string): v is ScreenKey => v in SCREENS;

/**
 * The sub-routes a screen may own. Two segments is the whole grammar; there is
 * no third level and no dependency.
 */
const SUBROUTES: Partial<Record<ScreenKey, readonly string[]>> = {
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

/*
 * Bookmarks into pages the realm model removed. Where the content has a new
 * home the hash is redirected there; the peer mesh's own pages have none yet,
 * so they say they were removed instead of silently landing on the overview.
 */
const MOVED: Readonly<Record<string, ScreenKey>> = {
  paths: 'routes',
  profiles: 'inbounds',
  config: 'vpn',
};
const RETIRED = new Set(['peers', 'addressBook', 'nodeSecurity', 'forwarding']);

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

    const moved = MOVED[seg0];
    if (moved) {
      window.history.replaceState(null, '', `#/${moved}`);
      return { screen: moved, sub: null, query: '' };
    }
    if (RETIRED.has(seg0)) return { screen: 'retired', sub: null, query: '' };
    if (!isScreen(seg0) || seg0 === 'retired') {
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

function Chrome({ onSignOut }: { onSignOut: () => void }) {
  const [route, navigate] = useHashRoute();
  const { screen, sub } = route;
  const { t } = useT();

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
   * Descending into a view always reads as forward, and leaving it as back,
   * whatever the nav order says. Without this, opening a view of the screen
   * already shown would compare the screen to itself and enter from an
   * arbitrary side.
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

  // A view narrows a screen to one area; keyed on the screen only, so moving
  // between views of one screen keeps its state and reads.
  const screenBody = (
    <div key={screen} className="xtier-screen" style={{ '--_dy': direction } as React.CSSProperties}>
      <NavigateContext.Provider value={(key, view) => navigate(key as ScreenKey, view ?? null)}>
        <ScreenViewContext.Provider value={sub}>
          {SCREENS[screen].render()}
        </ScreenViewContext.Provider>
      </NavigateContext.Provider>
    </div>
  );

  return (
    <Shell screen={screen} view={sub}
      screenTitle={SCREEN_TITLE_KEYS[screen] ? t(SCREEN_TITLE_KEYS[screen]!) : SCREENS[screen].title}
      onNavigate={(key, view) => navigate(key as ScreenKey, view)} onSignOut={onSignOut}>
      {screenBody}
    </Shell>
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
