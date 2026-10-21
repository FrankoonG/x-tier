/* Pure draft logic for route intents: local validation that names the exact problem. */
// The framework's pure address parsers (no React, no CSS), imported from source so
// this module also runs under the Node test runner. They are re-exported by @stratum/ui.
import { parseIPv4, parseIPv6 } from '../../../../ui-framework/src/network/AddressInput/address.ts';
import type { RouteIntent, RouteIntentView, RouteNetwork, RouteNodeSecurity, RoutePeer, RouteStrategy, RoutesResponse } from '../../api/routes.ts';

export const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const NODE_ID_PATTERN = /^xtier-v2-ed25519-[a-z2-7]{52}$/;
const RUNTIME_PATTERN = /^[0-9a-f]{32}$/;

export interface HopDraft { nodeId: string; inboundId: string; locator: string; sourceIp: string }
export interface PathDraft { id: string; expectedRuntime: string; hops: HopDraft[] }
export interface RouteDraft {
  id: string;
  name: string;
  enabled: boolean;
  mode: 'direct' | 'paths';
  tcp: boolean;
  udp: boolean;
  /** Direct mode. */
  terminalNodeId: string;
  locator: string;
  sourceIp: string;
  /** Paths mode. */
  strategy: RouteStrategy;
  paths: PathDraft[];
  peakTargets: string[];
}

export const blankHop = (): HopDraft => ({ nodeId: '', inboundId: '', locator: '', sourceIp: '' });

export function newRouteDraft(existing: RouteIntent | null): RouteDraft {
  return {
    id: existing?.id ?? '',
    name: existing?.name ?? '',
    enabled: existing?.enabled ?? true,
    mode: existing?.version === 2 ? 'paths' : 'direct',
    tcp: existing ? existing.networks.includes('tcp') : true,
    udp: existing ? existing.networks.includes('udp') : false,
    terminalNodeId: existing?.version === 1 ? existing.terminal_node_id : '',
    locator: existing?.version === 1 ? existing.locator : '',
    sourceIp: existing?.version === 1 ? existing.source_ip ?? '' : '',
    strategy: existing?.version === 2 ? existing.strategy : 'selector',
    paths: existing?.version === 2
      ? (existing.paths ?? []).map((path) => ({
          id: path.id, expectedRuntime: path.expected_runtime_instance_id,
          hops: path.hops.map((hop) => ({ nodeId: hop.node_id, inboundId: hop.inbound_id, locator: hop.locator, sourceIp: hop.source_ip ?? '' })),
        }))
      : [{ id: 'primary', expectedRuntime: '', hops: [blankHop()] }],
    peakTargets: existing?.peak_targets ?? [],
  };
}

type Family = 4 | 6;

/** Canonical IP text and its family, or null. Matches Go netip's canonical form. */
export function canonicalIP(value: string): { text: string; family: Family } | null {
  const v4 = parseIPv4(value);
  if (v4.ok) return { text: v4.normalized, family: 4 };
  const v6 = parseIPv6(value, { allowZone: false });
  if (v6.ok && !v6.normalized.startsWith('::ffff:')) return { text: v6.normalized, family: 6 };
  return null;
}

/** Canonical `IP:port` / `[IPv6]:port`, or null. Hostnames are not locators. */
export function canonicalLocator(value: string): { text: string; family: Family } | null {
  const input = value.trim();
  let host: string;
  let port: string;
  if (input.startsWith('[')) {
    const close = input.indexOf(']');
    if (close < 0 || input[close + 1] !== ':') return null;
    host = input.slice(1, close);
    port = input.slice(close + 2);
  } else {
    const at = input.lastIndexOf(':');
    if (at < 0 || input.indexOf(':') !== at) return null;
    host = input.slice(0, at);
    port = input.slice(at + 1);
  }
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return null;
  const ip = canonicalIP(host);
  if (!ip || ip.text === '0.0.0.0' || ip.text === '::') return null;
  return { text: ip.family === 6 ? `[${ip.text}]:${Number(port)}` : `${ip.text}:${Number(port)}`, family: ip.family };
}

/** A peer's saved address as a locator, when it is already an IP literal. */
export function peerLocator(addr: string | undefined): string {
  return addr ? canonicalLocator(addr)?.text ?? '' : '';
}

export function bindingForPeer(peer: RoutePeer | undefined, catalog: Pick<RoutesResponse, 'node_security'>): RouteNodeSecurity | undefined {
  return peer ? catalog.node_security.find((binding) => binding.peer_name === peer.name) : undefined;
}

function checkName(name: string) {
  if (!name || name.trim() !== name || [...name].length > 128 || /\p{Cc}/u.test(name)) {
    throw new Error('Enter a name of at most 128 characters without leading or trailing spaces.');
  }
}

function checkSource(sourceIp: string, family: Family, where: string): string | undefined {
  if (!sourceIp.trim()) return undefined;
  const source = canonicalIP(sourceIp.trim());
  if (!source) throw new Error(`${where}: the source address must be an IP address.`);
  if (source.family !== family) throw new Error(`${where}: the source address must be the same IP family as the locator.`);
  return source.text;
}

/** Builds the write request, or throws an operator-facing message. */
export function buildRouteIntent(draft: RouteDraft, existing: RouteIntentView | null, catalog: RoutesResponse): RouteIntent {
  const id = existing ? existing.id : draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error('The ID must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).');
  const name = draft.name;
  checkName(name);
  const networks: RouteNetwork[] = [...(draft.tcp ? ['tcp' as const] : []), ...(draft.udp ? ['udp' as const] : [])];
  if (!networks.length) throw new Error('Choose TCP, UDP or both.');

  if (draft.mode === 'direct') {
    const peer = catalog.peers.find((item) => item.node_id === draft.terminalNodeId);
    if (!peer) throw new Error('Choose the peer this route ends at.');
    if (!peer.can_dial_outbound) throw new Error(`${peer.display_name || peer.name} does not allow this node to dial it.`);
    if (catalog.peers.filter((item) => item.node_id === peer.node_id).length !== 1) throw new Error('That node appears under more than one peer.');
    const locator = canonicalLocator(draft.locator);
    if (!locator) throw new Error('The address must be an IP and port, for example 203.0.113.5:443.');
    const source = checkSource(draft.sourceIp, locator.family, 'Route');
    return {
      version: 1, id, name, enabled: draft.enabled, terminal_node_id: peer.node_id, locator: locator.text,
      ...(source ? { source_ip: source } : {}), networks, strategy: 'selector',
    };
  }

  if (!draft.paths.length) throw new Error('Add at least one path.');
  if (draft.paths.length > catalog.limits.max_paths) throw new Error(`At most ${catalog.limits.max_paths} paths.`);
  if (!catalog.limits.v2_strategies.includes(draft.strategy)) throw new Error('Choose a strategy.');
  const pathIds = new Set<string>();
  let terminal = '';
  let runtime = '';
  let book = '';
  const paths = draft.paths.map((path, index) => {
    const label = `Path ${path.id || index + 1}`;
    if (!ID_PATTERN.test(path.id)) throw new Error(`${label}: give the path an ID.`);
    if (pathIds.has(path.id)) throw new Error(`${label}: path IDs must be unique.`);
    pathIds.add(path.id);
    if (!path.hops.length || path.hops.length > catalog.limits.max_hops) throw new Error(`${label}: use 1 to ${catalog.limits.max_hops} hops.`);
    const seen = new Set([catalog.local_node_id]);
    const hops = path.hops.map((hop, at) => {
      const where = `${label}, hop ${at + 1}`;
      const nodeId = hop.nodeId.trim();
      if (!NODE_ID_PATTERN.test(nodeId)) throw new Error(`${where}: enter a node ID.`);
      if (seen.has(nodeId)) throw new Error(`${where}: a path cannot visit a node twice or return to this node.`);
      seen.add(nodeId);
      if (!ID_PATTERN.test(hop.inboundId.trim())) throw new Error(`${where}: enter the inbound ID on that node.`);
      const locator = canonicalLocator(hop.locator);
      if (!locator) throw new Error(`${where}: the address must be an IP and port.`);
      const source = checkSource(hop.sourceIp, locator.family, where);
      if (source && at > 0) throw new Error(`${where}: only the first hop can choose a source address.`);
      return { node_id: nodeId, inbound_id: hop.inboundId.trim(), locator: locator.text, ...(source ? { source_ip: source } : {}) };
    });
    const last = hops[hops.length - 1]!.node_id;
    terminal ||= last;
    if (last !== terminal) throw new Error(`${label}: every path must end at the same node.`);
    const expected = path.expectedRuntime.trim().toLowerCase();
    if (!RUNTIME_PATTERN.test(expected) || /^0+$/.test(expected)) throw new Error(`${label}: enter the terminal runtime ID (32 hex characters).`);
    runtime ||= expected;
    if (expected !== runtime) throw new Error(`${label}: every path must expect the same terminal runtime.`);
    const first = catalog.peers.find((peer) => peer.node_id === hops[0]!.node_id);
    if (!first || !first.can_dial_outbound) throw new Error(`${label}: the first hop must be a peer this node may dial.`);
    const binding = bindingForPeer(first, catalog);
    if (!binding) throw new Error(`${label}: ${first.display_name || first.name} has no node security binding.`);
    if (binding.remote_inbound_id !== hops[0]!.inbound_id) {
      throw new Error(`${label}: the first hop must use ${binding.remote_inbound_id || 'the bound inbound'}, as its node security binding says.`);
    }
    book ||= binding.book_id;
    if (binding.book_id !== book) throw new Error(`${label}: all first hops must belong to the same address book.`);
    if (hops.length === 1 && binding.expected_runtime_instance_id && binding.expected_runtime_instance_id !== expected) {
      throw new Error(`${label}: a direct path must expect the runtime pinned by its node security binding.`);
    }
    return { id: path.id, hops, expected_runtime_instance_id: expected };
  });
  if (terminal === catalog.local_node_id) throw new Error('A route cannot end at this node.');
  const peaks = draft.strategy === 'peak' ? draft.peakTargets.filter((target) => pathIds.has(target)) : [];
  return {
    version: 2, id, name, enabled: draft.enabled, terminal_node_id: terminal, locator: '', networks,
    strategy: draft.strategy, paths, ...(peaks.length ? { peak_targets: peaks } : {}),
  };
}

export const STRATEGY_LABEL: Record<RouteStrategy, string> = {
  selector: 'Failover',
  race: 'Race',
  bond: 'Bond',
  peak: 'Peak',
};

export const STRATEGY_HINT: Record<RouteStrategy, string> = {
  selector: 'Use one path; switch when it fails.',
  race: 'Try paths together; keep the first that connects.',
  bond: 'Spread traffic over all paths.',
  peak: 'Use the chosen paths for bulk traffic.',
};
