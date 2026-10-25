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
  // A mark on this node's own realm cuts only below it (10 §6): the realms
  // above are past the cut once a last layer lies strictly between.
  selfChain(view).forEach((id, index) => {
    if (crossed) out.add(id);
    if (index > 0 && realms.get(id)?.last_layer) crossed = true;
  });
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

/** A way of reaching a node that can be drawn: one somebody measured or decided. */
function drawable(link: LinkView): boolean {
  return link.shape === 'direct' || link.shape === 'mapped' || link.shape === 'nested';
}

/**
 * The legs of this node's current way to `target`, from the daemon's link:
 * straight to it, or to the transit node first and on through a port it
 * maps or nested inside the stream to it. The relayed leg carries the label,
 * as a route's derived segments do (13 §12.3).
 */
function waySegments(self: string, target: TreeNodeView, nodes: Map<string, TreeNodeView>): Pick<OverlaySpec, 'through' | 'segments'> {
  const link = target.link;
  const status = linkStatus(link);
  const latency = link.latency_ms !== undefined ? { latency_ms: link.latency_ms } : {};
  if ((link.shape === 'mapped' || link.shape === 'nested') && link.via && nodes.has(link.via)) {
    return { through: [self, link.via, target.node_id], segments: [
      { status, kind: 'direct' },
      { status, kind: link.shape, ...(link.port ? { port: link.port } : {}), ...latency },
    ] };
  }
  return { through: [self, target.node_id], segments: [{ status, kind: link.shape === 'direct' ? 'direct' : link.shape, ...latency }] };
}

/**
 * The member of the first-hop realm a line to a via-forward node is drawn
 * through (16 §4.5): this node reaches nodes above a last layer only through
 * a member of that last-layer realm. Which member carries a session is
 * chosen per session; the map draws the one this node reaches best now, so
 * the reader sees where the hand-off happens. The tier and the first-hop
 * realm are the daemon's; only the choice of card to draw through is made
 * here.
 */
export function handoffMember(view: TreeView, target: TreeNodeView): TreeNodeView | null {
  const realm = target.first_hop_realm ?? realmIndex(view).get(target.realm_id)?.first_hop_realm;
  if (!realm) return null;
  const rank = (node: TreeNodeView) => [node.link.healthy === false ? 1 : 0, node.link.shape === 'direct' ? 0 : 1, node.link.latency_ms ?? Number.MAX_VALUE];
  const candidates = view.nodes.filter((node) => node.realm_id === realm && !node.self && node.online && drawable(node.link));
  candidates.sort((a, b) => {
    const ra = rank(a);
    const rb = rank(b);
    for (let i = 0; i < ra.length; i++) if (ra[i] !== rb[i]) return ra[i]! - rb[i]!;
    return (a.display_name || a.node_id).localeCompare(b.display_name || b.node_id);
  });
  return candidates[0] ?? null;
}

/**
 * The line from this node to `target` (16 §4.5), from the daemon's current
 * link to it. Offline targets and this node get none. A node with no current
 * link gets a line marked unknown and "not connected": the absence is a
 * fact, but it is not drawn as idle or as broken. A link nobody has measured
 * yet gets no line: there is no path to draw (16 §4.4).
 *
 * A node above a last layer (tier via_forward) is drawn to a member of the
 * first-hop realm, with a hand-off mark there and a dotted tail to the
 * target's realm: past the hand-off the traffic is that realm's, and this
 * node does not observe it.
 */
export function linkOverlay(view: TreeView, target: string): OverlaySpec | null {
  const nodes = nodeIndex(view);
  const self = view.nodes.find((node) => node.self);
  const node = nodes.get(target);
  if (!self || !node || node.self || !node.online) return null;
  const link = node.link;
  const realm = realmIndex(view).get(node.realm_id);
  const viaForward = (node.tier ?? realm?.tier) === 'via_forward';
  const firstHopRealm = node.first_hop_realm ?? realm?.first_hop_realm;
  // A via-forward node is never reached directly: its realm holds no account
  // of this node's, so a sampled port says nothing about the way (13 §8).
  if (link.shape === 'handoff' || viaForward) {
    const hop = link.shape === 'handoff' && link.via ? nodes.get(link.via) ?? null : handoffMember(view, node);
    if (!hop) return null;
    const leg = drawable(hop.link) ? waySegments(self.node_id, hop, nodes)
      : { through: [self.node_id, hop.node_id], segments: [{ status: linkStatus(link), kind: 'direct' }] };
    return { id: 'link', ...leg, handoff: { group: node.realm_id, ...(firstHopRealm ? { realm: firstHopRealm } : {}) } };
  }
  switch (link.shape) {
    case 'direct':
    case 'mapped':
    case 'nested':
      return { id: 'link', ...waySegments(self.node_id, node, nodes) };
    case 'unobserved':
      return null;
    default:
      return { id: 'link', through: [self.node_id, node.node_id], segments: [{ status: 'unknown', kind: 'none' }] };
  }
}

export interface ExplainedHop {
  node_id: string;
  /** The segment into this hop: direct, mapping, nesting (route.Segment). */
  method?: string;
  /** The port the previous hop maps for this node (mapping). */
  port?: number;
  online: boolean;
}

export interface ExplainedPath {
  id: string;
  hops: ExplainedHop[];
  /** Nodes after a hand-off, which the hand-off node derives (13 §8). */
  exit?: string[];
}

const SEGMENT_KIND: Readonly<Record<string, string>> = { direct: 'direct', mapping: 'mapped', nesting: 'nested', mapped: 'mapped', nested: 'nested' };

/**
 * The lines of a highlighted route (16 §4.5): one per path, each from this
 * node through its hops, tagged p1, p2 …, every segment drawn as the
 * daemon derived it. A path that hands off ends at the hand-off node, with a
 * tail to the realm of the first node after it. Hops the map does not show
 * are skipped; a path with nothing left to draw is dropped.
 */
export function routeOverlays(view: TreeView, paths: readonly ExplainedPath[]): OverlaySpec[] {
  const nodes = nodeIndex(view);
  const self = view.nodes.find((node) => node.self);
  if (!self) return [];
  const out: OverlaySpec[] = [];
  paths.forEach((path, index) => {
    const hops = path.hops.filter((hop) => nodes.has(hop.node_id) && hop.node_id !== self.node_id);
    if (!hops.length) return;
    const after = (path.exit ?? []).map((id) => nodes.get(id)).find(Boolean);
    // The hand-off node's realm carries the rest: the tail says so.
    const carrier = nodes.get(hops[hops.length - 1]!.node_id)!.realm_id;
    out.push({
      id: `path-${index}`, tag: `p${index + 1}`,
      through: [self.node_id, ...hops.map((hop) => hop.node_id)],
      segments: hops.map((hop) => ({ status: hop.online ? 'unknown' : 'broken', kind: SEGMENT_KIND[hop.method ?? ''] ?? 'direct',
        ...(hop.port ? { port: hop.port } : {}) })),
      ...(after ? { handoff: { group: after.realm_id, realm: carrier } } : {}),
    });
  });
  return out;
}

/** Counts for the map's header: realms, nodes, and nodes online. */
export function treeCounts(view: TreeView): { realms: number; nodes: number; online: number } {
  return { realms: view.realms.length, nodes: view.nodes.length, online: view.nodes.filter((node) => node.self || node.online).length };
}

/** The top realm of the view, which names the tree (16 §2.2): the daemon's `top`, else the end of this node's chain. */
export function topRealm(view: TreeView): RealmSummary | null {
  const realms = realmIndex(view);
  const named = view.top ? realms.get(view.top) : undefined;
  if (named) return named;
  let cursor = realms.get(view.self_realm) ?? view.realms[0];
  for (let guard = 0; cursor?.parent && guard < 64; guard++) {
    const parent = realms.get(cursor.parent);
    if (!parent) break;
    cursor = parent;
  }
  return cursor ?? null;
}
