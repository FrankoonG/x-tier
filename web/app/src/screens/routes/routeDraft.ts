/* Pure draft logic for route intents (13 §7.1): a route names its exit node
 * and, only when the operator wants, the nodes to pass on the way. Which
 * inbound and address each hop uses is derived by the daemon, never typed
 * in. Local validation names the exact problem; the daemon still decides. */
import type { RouteIntent, RouteIntentView, RouteNetwork, RouteStrategy, RoutesResponse } from '../../api/routes.ts';
import type { Tier, TreeView } from '../../api/realms.ts';
import { translate } from '../../i18n/core.ts';
import type { MessageKey } from '../../i18n/en.ts';

/** The screen's `t`; English when omitted, which is what the tests read. */
export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

export const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const NODE_ID_PATTERN = /^xtier-v2-ed25519-[a-z2-7]{52}$/;

/** One path: the nodes passed before the exit. None is the automatic path. */
export interface PathDraft { id: string; via: string[] }
export interface RouteDraft {
  id: string;
  name: string;
  tcp: boolean;
  udp: boolean;
  terminalNodeId: string;
  strategy: RouteStrategy;
  paths: PathDraft[];
}

export const AUTO_PATH_ID = 'auto';

export function newRouteDraft(existing: RouteIntent | null): RouteDraft {
  return {
    id: existing?.id ?? '',
    name: existing?.name ?? '',
    tcp: existing ? existing.networks.includes('tcp') : true,
    udp: existing ? existing.networks.includes('udp') : false,
    terminalNodeId: existing?.terminal_node_id ?? '',
    strategy: existing?.strategy ?? 'selector',
    paths: existing?.paths.length
      ? existing.paths.map((path) => ({ id: path.id, via: path.hops.slice(0, -1).map((hop) => hop.node_id) }))
      : [{ id: AUTO_PATH_ID, via: [] }],
  };
}

/** A path id not yet used by the draft. */
export function nextPathId(draft: RouteDraft): string {
  for (let n = draft.paths.length + 1; ; n++) {
    const id = `path-${n}`;
    if (!draft.paths.some((path) => path.id === id)) return id;
  }
}

/** A node a route may pass or end at: one the daemon reports a usable tier for. */
export interface RouteNode {
  nodeId: string;
  name: string;
  realmId: string;
  realmName: string;
  tier: Tier;
  firstHopRealm?: string;
  online: boolean;
}

const USABLE: ReadonlySet<string> = new Set(['member', 'full_control', 'direct_forward', 'via_forward']);

/**
 * The nodes of every tree this node is in, from the directory (16 §6.2):
 * members, full control, direct and via forward. Visible-only nodes and this
 * node are left out. A node in two trees is listed once, first tree wins.
 */
export function routeNodes(trees: readonly TreeView[]): RouteNode[] {
  const seen = new Set<string>();
  const out: RouteNode[] = [];
  for (const tree of trees) {
    const realmNames = new Map(tree.realms.map((realm) => [realm.realm_id, realm.name]));
    for (const node of tree.nodes) {
      if (node.self || seen.has(node.node_id) || !node.tier || !USABLE.has(node.tier)) continue;
      seen.add(node.node_id);
      out.push({
        nodeId: node.node_id, name: node.display_name || '', realmId: node.realm_id,
        realmName: realmNames.get(node.realm_id) || node.realm_id, tier: node.tier,
        ...(node.first_hop_realm ? { firstHopRealm: node.first_hop_realm } : {}), online: node.online,
      });
    }
  }
  return out.sort((a, b) => a.realmName.localeCompare(b.realmName) || (a.name || a.nodeId).localeCompare(b.name || b.nodeId));
}

function checkName(name: string, t: Translate) {
  if (!name || name.trim() !== name || [...name].length > 128 || /\p{Cc}/u.test(name)) {
    throw new Error(t('routes.err.name'));
  }
}

/** Builds the write request, or throws an operator-facing message. */
export function buildRouteIntent(
  draft: RouteDraft,
  existing: RouteIntentView | null,
  catalog: Pick<RoutesResponse, 'local_node_id' | 'limits'>,
  t: Translate = english,
): RouteIntent {
  const id = existing ? existing.id : draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error(t('routes.err.id'));
  checkName(draft.name, t);
  const networks: RouteNetwork[] = [...(draft.tcp ? ['tcp' as const] : []), ...(draft.udp ? ['udp' as const] : [])];
  if (!networks.length) throw new Error(t('routes.err.networks'));
  const terminal = draft.terminalNodeId.trim();
  if (!NODE_ID_PATTERN.test(terminal)) throw new Error(t('routes.err.chooseExit'));
  if (terminal === catalog.local_node_id) throw new Error(t('routes.err.endsHere'));
  if (!draft.paths.length) throw new Error(t('routes.err.noPaths'));
  if (draft.paths.length > catalog.limits.max_paths) throw new Error(t('routes.err.tooManyPaths', { max: catalog.limits.max_paths }));
  const strategy: RouteStrategy = draft.paths.length > 1 ? draft.strategy : 'selector';
  if (!catalog.limits.strategies.includes(strategy)) throw new Error(t('routes.err.strategy'));

  const pathIds = new Set<string>();
  const shapes = new Set<string>();
  const paths = draft.paths.map((path, index) => {
    const where = t('routes.err.wherePath', { path: index + 1 });
    if (!ID_PATTERN.test(path.id)) throw new Error(t('routes.err.pathId', { where }));
    if (pathIds.has(path.id)) throw new Error(t('routes.err.pathIdUnique', { where }));
    pathIds.add(path.id);
    const nodes = [...path.via.map((node) => node.trim()), terminal];
    if (nodes.length > catalog.limits.max_hops) throw new Error(t('routes.err.hopCount', { where, max: catalog.limits.max_hops }));
    const seen = new Set([catalog.local_node_id]);
    nodes.forEach((node, at) => {
      if (!node) throw new Error(t('routes.err.hopEmpty', { where, hop: at + 1 }));
      if (!NODE_ID_PATTERN.test(node)) throw new Error(t('routes.err.nodeId', { where }));
      if (seen.has(node)) throw new Error(t('routes.err.loop', { where }));
      seen.add(node);
    });
    const shape = nodes.join('>');
    if (shapes.has(shape)) throw new Error(t('routes.err.samePath', { where }));
    shapes.add(shape);
    return { id: path.id, hops: nodes.map((node_id) => ({ node_id })) };
  });
  return { id, name: draft.name, enabled: existing?.enabled ?? true, terminal_node_id: terminal, networks, strategy, paths };
}

/* Dictionary keys; screens call `t()` at render time. */
export const STRATEGY_LABEL: Record<RouteStrategy, MessageKey> = {
  selector: 'routes.strategy.selector',
  race: 'routes.strategy.race',
  bond: 'routes.strategy.bond',
};

export const STRATEGY_HINT: Record<RouteStrategy, MessageKey> = {
  selector: 'routes.strategy.selectorHint',
  race: 'routes.strategy.raceHint',
  bond: 'routes.strategy.bondHint',
};
