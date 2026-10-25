/* A route as the daemon derived it (13 §7.2, §12.3), for the routes list, the
 * status tab and the editor: each path's chain with how every hop is passed
 * (A → R1 (mapping :41234) → T, A → R1 (nesting) → T, D → C1 ⇒ P1), the
 * paths that share a transit node, and where a path failed. Pure, so the
 * arrangement is unit-tested; nothing here decides how a path goes. */
import type { PathHop } from '@stratum/ui';
import type { PathPlan, RouteBindingView, RouteExplainResponse } from '../../api/routes.ts';
import type { Translate } from './routeDraft.ts';

/** The port in a `host:port`, or the text as it is. */
function portText(listen: string): string {
  const at = listen.lastIndexOf(':');
  return at >= 0 ? listen.slice(at + 1) : listen;
}

/**
 * One derived path as a chain, from the first hop: a hop that maps a port or
 * carries nesting for the next one says so in its note, and the first node
 * after a hand-off joins with ⇒ (13 §7.1). Hops past a hand-off are the
 * hand-off node's to derive; they are listed, unmarked and unobserved.
 */
export function derivedChain(path: PathPlan, label: (nodeId: string) => string, t: Translate): PathHop[] {
  const notes = new Map<string, string>();
  for (const segment of path.segments ?? []) {
    if (segment.method === 'mapping') notes.set(segment.from, segment.listen ? t('routes.seg.mappingPort', { port: portText(segment.listen) }) : t('routes.seg.mapping'));
    else if (segment.method === 'nesting' && !notes.has(segment.from)) notes.set(segment.from, t('routes.seg.nesting'));
  }
  const hops: PathHop[] = path.hops.map((hop, index) => ({
    id: `${index}:${hop.node_id}`, label: label(hop.node_id), detail: hop.node_id,
    status: hop.online ? 'ok' : 'broken',
    ...(notes.has(hop.node_id) ? { note: notes.get(hop.node_id)! } : {}),
  }));
  (path.exit ?? []).forEach((node, index) => {
    hops.push({ id: `x${index}:${node}`, label: label(node), detail: node, status: 'unknown', ...(index === 0 ? { joint: 'handoff' as const } : {}) });
  });
  return hops;
}

/**
 * A derived path as route explain shows it (13 §12.3, 16 §6.2): from this
 * node, so a hand-off reads `D → C1 ⇒ P1` with the joint on the first node
 * after it.
 */
export function explainChain(path: PathPlan, localId: string, label: (nodeId: string) => string, t: Translate): PathHop[] {
  return [{ id: `self:${localId}`, label: label(localId), detail: localId, status: 'ok' }, ...derivedChain(path, label, t)];
}

/** The hand-off node of a path and the first node after it, or null when the path is not handed off. */
export function handoffOf(path: PathPlan): { node: string; next: string } | null {
  const next = path.exit?.[0];
  return next ? { node: path.rendr_terminal || path.hops[path.hops.length - 1]?.node_id || '', next } : null;
}

/** The binding of the route an explanation is about, with its plan if it has one. */
export function routeBinding(explain: RouteExplainResponse | null | undefined): RouteBindingView | null {
  if (!explain) return null;
  return (explain.runtime?.published_bindings ?? []).find((binding) => binding.id === explain.route_intent.id) ?? null;
}

/** Each derived path's chain, in plan order; null when nothing was derived. */
export function derivedChains(explain: RouteExplainResponse | null | undefined, label: (nodeId: string) => string, t: Translate): PathHop[][] | null {
  const plan = routeBinding(explain)?.plan;
  if (!plan?.paths.length) return null;
  return plan.paths.map((path) => derivedChain(path, label, t));
}

/**
 * Paths that pass the same transit node (13 §9.4): rendr treats them as one
 * fate group. Each group lists two or more path IDs.
 */
export function sharedFate(explain: RouteExplainResponse | null | undefined): string[][] {
  const groups = new Map<string, string[]>();
  for (const path of routeBinding(explain)?.plan?.paths ?? []) {
    if (!path.fate_group) continue;
    groups.set(path.fate_group, [...(groups.get(path.fate_group) ?? []), path.id]);
  }
  return [...groups.values()].filter((ids) => ids.length > 1);
}

/** Where a route's derivation failed: the path and the hop at fault, when the daemon names them. */
export function routeFailure(explain: RouteExplainResponse | null | undefined): { code: string; pathId?: string; nodeId?: string } | null {
  const error = routeBinding(explain)?.error;
  if (!error) return null;
  return { code: error.code, ...(error.path_id ? { pathId: error.path_id } : {}), ...(error.node_id ? { nodeId: error.node_id } : {}) };
}
