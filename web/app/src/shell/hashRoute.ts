/* Hash routing over two segments plus a verbatim query (16 §2.4). Pure, so
 * the redirect table is unit-tested.
 *
 * Bookmarks into pages the realm model removed go to where their content
 * lives now, by `replaceState`, rather than silently landing on the overview.
 * Manual forwarding became automatic transit, whose read-only view is
 * Insights › Transit. A page with no new home would keep one that says so. */

/** Old first segments and where they go now. */
export const MOVED: Readonly<Record<string, string>> = {
  peers: 'realms',
  addressBook: 'realms',
  nodeSecurity: 'realms',
  paths: 'routes',
  profiles: 'inbounds',
  config: 'vpn',
  forwarding: 'transit',
};

/** Old views and where they go now. */
export const MOVED_VIEWS: Readonly<Record<string, string>> = {
  'routes/bindings': 'inbounds',
};

/** Old pages with no new home yet. */
export const RETIRED: ReadonlySet<string> = new Set<string>();

export interface ResolvedRoute {
  screen: string;
  sub: string | null;
  query: string;
  /** Set when the address bar must be rewritten to this hash. */
  replace?: string;
}

/**
 * Resolves `location.hash`. `screens` are the known screens; `subroutes` the
 * views each may own. An unknown screen goes to the overview, an unknown view
 * to its screen.
 */
export function resolveHash(
  hash: string,
  screens: ReadonlySet<string>,
  subroutes: Readonly<Record<string, readonly string[] | undefined>>,
  retiredScreen = 'retired',
): ResolvedRoute {
  const raw = hash.replace(/^#\/?/, '');
  const [pathPart = '', ...rest] = raw.split('?');
  const query = rest.join('?');
  const [seg0 = '', seg1 = ''] = pathPart.split('/');

  const movedView = MOVED_VIEWS[`${seg0}/${seg1}`];
  if (movedView) return { screen: movedView, sub: null, query: '', replace: `#/${movedView}` };
  const moved = MOVED[seg0];
  if (moved) return { screen: moved, sub: null, query: '', replace: `#/${moved}` };
  if (RETIRED.has(seg0)) return { screen: retiredScreen, sub: null, query: '' };
  if (!screens.has(seg0) || seg0 === retiredScreen) return { screen: 'overview', sub: null, query: '', replace: '#/overview' };
  if (!seg1) return { screen: seg0, sub: null, query };
  if ((subroutes[seg0] ?? []).includes(seg1)) return { screen: seg0, sub: seg1, query };
  return { screen: seg0, sub: null, query, replace: hashFor(seg0, null, query) };
}

/** The hash for a screen, view and query. */
export function hashFor(screen: string, sub?: string | null, query?: string): string {
  return `#/${screen}${sub ? `/${sub}` : ''}${query ? `?${query}` : ''}`;
}
