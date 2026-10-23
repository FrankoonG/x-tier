/* ===========================================================================
 * THE REALM MAP, AS DATA (16 §4)
 *
 * Pure helpers that turn the daemon's tree view (/v1/domain/realms/tree, the
 * map's one data source, 16 §4.7) into what the map draws: which subtrees
 * start open, which connectors are dashed, and the line from this node to a
 * chosen node. No React and no words, so the rules are unit-tested; the
 * component (RealmMap.tsx) puts the words on.
 *
 * Nothing here works out a tier or a path. The tier of every realm and node,
 * and the current link to every node, are the daemon's (16 §1.4); these
 * functions only arrange them.
 * ======================================================================== */
import type { LinkView, RealmSummary, TreeNodeView, TreeView } from '../api/realms.ts';

export type OverlayStatus = 'ok' | 'degraded' | 'broken' | 'unknown';

export interface SegmentSpec {
  status: OverlayStatus;
  /** direct | mapped | nested | handoff | none */
  kind: string;
  /** What the segment's label says: latency, a mapped port, nesting. */
  latency_ms?: number;
  port?: number;
}

export interface OverlaySpec {
  id: string;
  /** Node IDs the line passes, this node first. */
  through: string[];
  segments: SegmentSpec[];
  /** Ends in a handoff: drawn to the first hop, then a dotted tail to the target's realm. */
  handoff?: { group: string; realm?: string };
  /** p1, p2 … for the paths of a highlighted route. */
  tag?: string;
}

/** The realm every node of the view is in, by node ID. */
export function nodeIndex(view: TreeView): Map<string, TreeNodeView> {
  return new Map(view.nodes.map((node) => [node.node_id, node]));
}

export function realmIndex(view: TreeView): Map<string, RealmSummary> {
  return new Map(view.realms.map((realm) => [realm.realm_id, realm]));
}

/** This node's realm and every realm above it, nearest first. */
export function selfChain(view: TreeView): string[] {
  const realms = realmIndex(view);
  const chain: string[] = [];
  let cursor = realms.get(view.self_realm);
  for (let guard = 0; cursor && guard < 64; guard++) {
    chain.push(cursor.realm_id);
    cursor = cursor.parent ? realms.get(cursor.parent) : undefined;
  }
  return chain;
}

/**
 * The subtrees open at first (16 §4.3): this node's realm and its whole
 * ancestor chain are open, so their direct children show; every other
 * subtree starts folded into a placeholder.
 */
export function defaultExpanded(view: TreeView): Set<string> {
  return new Set(selfChain(view));
}

/**
 * Realms above a last layer on this node's chain (16 §4.5): seen from below
 * the cut, the connectors into them and their other children are dashed,
 * because this node reaches past the cut only by forwarding.
 */
export function aboveCut(view: TreeView): Set<string> {
  const realms = realmIndex(view);
  const out = new Set<string>();
  let crossed = false;
  for (const id of selfChain(view)) {
    if (crossed) out.add(id);
    if (realms.get(id)?.last_layer) crossed = true;
  }
  return out;
}

/** The groups to open so that `realm` shows: every realm above it. */
export function revealRealm(view: TreeView, realm: string, expanded: ReadonlySet<string>): Set<string> {
  const realms = realmIndex(view);
  const next = new Set(expanded);
  let cursor = realms.get(realm)?.parent ? realms.get(realms.get(realm)!.parent!) : undefined;
  for (let guard = 0; cursor && guard < 64; guard++) {
    next.add(cursor.realm_id);
    cursor = cursor.parent ? realms.get(cursor.parent) : undefined;
  }
  return next;
}

/** Nodes another node's current link passes through: they relay for this node. */
export function relayingNodes(view: TreeView): Set<string> {
  const out = new Set<string>();
  for (const node of view.nodes) {
    if ((node.link.shape === 'mapped' || node.link.shape === 'nested') && node.link.via) out.add(node.link.via);
  }
  return out;
}

/** The first node whose name or NodeID contains `query` (case-insensitive). */
export function findNode(view: TreeView, query: string): TreeNodeView | null {
  const needle = query.trim().toLowerCase();
  if (!needle) return null;
  return view.nodes.find((node) => node.node_id.toLowerCase() === needle)
    ?? view.nodes.find((node) => (node.display_name ?? '').toLowerCase().includes(needle))
    ?? view.nodes.find((node) => node.node_id.toLowerCase().includes(needle))
    ?? null;
}

function linkStatus(link: LinkView): OverlayStatus {
  if (link.healthy === true) return 'ok';
  if (link.healthy === false) return 'degraded';
  return 'unknown';
}

/**
 * The line from this node to `target` (16 §4.5), from the daemon's current
 * link to it. Offline targets and this node get none. A node with no current
 * link gets a line marked unknown and "not connected": the absence is a
 * fact, but it is not drawn as idle or as broken. A link nobody has measured
 * yet gets no line: there is no path to draw (16 §4.4).
 */
export function linkOverlay(view: TreeView, target: string): OverlaySpec | null {
  const nodes = nodeIndex(view);
  const self = view.nodes.find((node) => node.self);
  const node = nodes.get(target);
  if (!self || !node || node.self || !node.online) return null;
  const link = node.link;
  const status = linkStatus(link);
  switch (link.shape) {
    case 'direct':
      return { id: 'link', through: [self.node_id, node.node_id], segments: [{ status, kind: 'direct', ...(link.latency_ms !== undefined ? { latency_ms: link.latency_ms } : {}) }] };
    case 'mapped':
    case 'nested':
      if (link.via && nodes.has(link.via)) {
        return { id: 'link', through: [self.node_id, link.via, node.node_id], segments: [
          { status, kind: link.shape, ...(link.port ? { port: link.port } : {}) },
          { status, kind: link.shape, ...(link.latency_ms !== undefined ? { latency_ms: link.latency_ms } : {}) },
        ] };
      }
      return { id: 'link', through: [self.node_id, node.node_id], segments: [{ status, kind: link.shape }] };
    case 'handoff': {
      // Drawn to the first hop only: past it the traffic is the first hop
      // realm's, and this node does not observe it (16 §4.5).
      const realm = realmIndex(view).get(node.realm_id);
      if (link.via && nodes.has(link.via)) {
        return { id: 'link', through: [self.node_id, link.via], segments: [{ status, kind: 'handoff' }],
          handoff: { group: node.realm_id, realm: realm?.first_hop_realm } };
      }
      return null;
    }
    case 'unobserved':
      return null;
    default:
      return { id: 'link', through: [self.node_id, node.node_id], segments: [{ status: 'unknown', kind: 'none' }] };
  }
}

export interface ExplainedPath {
  id: string;
  hops: { node_id: string; shape?: string; online: boolean }[];
}

/**
 * The lines of a highlighted route (16 §4.5): one per path, each from this
 * node through its hops, tagged p1, p2 …. Hops the map does not show are
 * skipped; a path with nothing left to draw is dropped.
 */
export function routeOverlays(view: TreeView, paths: readonly ExplainedPath[]): OverlaySpec[] {
  const nodes = nodeIndex(view);
  const self = view.nodes.find((node) => node.self);
  if (!self) return [];
  const out: OverlaySpec[] = [];
  paths.forEach((path, index) => {
    const hops = path.hops.filter((hop) => nodes.has(hop.node_id) && hop.node_id !== self.node_id);
    if (!hops.length) return;
    out.push({
      id: `path-${index}`, tag: `p${index + 1}`,
      through: [self.node_id, ...hops.map((hop) => hop.node_id)],
      segments: hops.map((hop) => ({ status: hop.online ? 'unknown' : 'broken', kind: hop.shape || 'direct' })),
    });
  });
  return out;
}

/** Counts for the map's header: realms, nodes, and nodes online. */
export function treeCounts(view: TreeView): { realms: number; nodes: number; online: number } {
  return { realms: view.realms.length, nodes: view.nodes.length, online: view.nodes.filter((node) => node.self || node.online).length };
}

/** The top realm of the view, which names the tree (16 §2.2). */
export function topRealm(view: TreeView): RealmSummary | null {
  const realms = realmIndex(view);
  let cursor = realms.get(view.self_realm) ?? view.realms[0];
  for (let guard = 0; cursor?.parent && guard < 64; guard++) {
    const parent = realms.get(cursor.parent);
    if (!parent) break;
    cursor = parent;
  }
  return cursor ?? null;
}
