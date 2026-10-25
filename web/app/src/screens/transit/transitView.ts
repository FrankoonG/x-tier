/* The transit view as rows (16 §6.6): what this node uses as transit and what
 * it provides, in one list. Pure, so the arrangement is unit-tested; the
 * screen puts the words on. Nothing here decides who may use transit: every
 * row is a lease, a nesting count, or a planner realisation the daemon
 * reported. */
import type { TransitBackendAttempt, TransitMapping, TransitView } from '../../api/transit.ts';

export type TransitDirection = 'using' | 'providing';
export type TransitWay = 'mapping' | 'nesting';
/**
 * What the transit runs on (13 §5.3, 14 WP5.2): a realm account, or a forward
 * grant, which is tree transit, a realm below using a node above it. Provided
 * transit is tree transit when the requester's account is a grant; transit in
 * use is when this node's tier over the relay is direct forward, so it is
 * this node's own grant that the relay accepts.
 */
export type TransitScope = 'realm' | 'tree';

export interface TransitRow {
  key: string;
  direction: TransitDirection;
  method: TransitWay;
  scope: TransitScope;
  /** The other side: the relay this node uses, or the realm whose account asked. */
  peer: { node?: string; realm?: string; tier?: string; class?: string };
  /** The node the transit reaches; absent for nesting this node carries (it names no target). */
  target?: string;
  /** Where: the relay's mapped port or nesting address (using), this node's mapped port (providing). */
  port?: string;
  established?: string;
  expires?: string;
  /** null: not counted; undefined: not reported for this kind of row. */
  bytes?: number | null;
  /** Lease or mapping state the daemon reported (active, lapsed, …) and the last failure. */
  state?: string;
  failure?: string;
  /** Flows open through a lease, carriers open through a mapping, inner dials open for nesting. */
  open?: number;
  backend?: string;
  inbound?: string;
  address?: string;
  /** Nesting this node carried: dials made, refused, failed. */
  dials?: { made: number; refused: number; failed: number };
  /** Backends tried for a lease and not used, each with the daemon's reason (the fallback). */
  passedOver?: { backend: string; reason: string }[];
}

/**
 * The backends a lease tried and did not run on, in the order tried, each
 * with the reason the daemon gave: why a mapping fell back. Empty when the
 * daemon does not report attempts or the first backend tried was used.
 */
export function passedOver(attempts: readonly TransitBackendAttempt[] | undefined): { backend: string; reason: string }[] {
  return (attempts ?? []).filter((attempt) => !attempt.selected && attempt.reason)
    .map((attempt) => ({ backend: attempt.backend, reason: attempt.reason! }));
}

function mappingOf(mappings: readonly TransitMapping[], relay: string, target: string): TransitMapping | undefined {
  return mappings.find((mapping) => mapping.relay.node_id === relay && mapping.target_node_id === target);
}

/**
 * Every transit row: first what this node uses (each node it reaches through
 * a relay), then what it provides (port mappings it grants, nesting it
 * carries). Direct and unreachable targets are not transit and are left out.
 */
export function transitRows(view: TransitView): TransitRow[] {
  const rows: TransitRow[] = [];
  for (const target of view.used.targets) {
    if ((target.method !== 'mapping' && target.method !== 'nesting') || !target.relay) continue;
    const mapping = target.method === 'mapping' ? mappingOf(view.used.mappings, target.relay.node_id, target.target.node_id) : undefined;
    rows.push({
      key: `using:${target.tree}:${target.target.node_id}`,
      direction: 'using',
      method: target.method,
      scope: target.relay.tier === 'direct_forward' ? 'tree' : 'realm',
      peer: { node: target.relay.node_id, ...(target.relay.realm ? { realm: target.relay.realm } : {}), ...(target.relay.tier ? { tier: target.relay.tier } : {}) },
      target: target.target.node_id,
      ...(target.method === 'mapping' ? (target.listen ?? mapping?.listen ? { port: target.listen ?? mapping?.listen } : {})
        : target.relay_address ? { port: target.relay_address } : {}),
      ...(mapping?.granted_at ?? target.since ? { established: mapping?.granted_at ?? target.since } : {}),
      ...(mapping ? { open: mapping.carriers, state: mapping.lapsed ? 'lapsed' : 'active' } : {}),
      ...(target.inbound_id ? { inbound: target.inbound_id } : {}),
      ...(target.address ? { address: target.address } : {}),
    });
  }
  const failures = new Map(view.provided.lease_failures.map((failure) => [failure.id, failure.reason]));
  for (const lease of view.provided.leases) {
    const fallback = passedOver(lease.attempts);
    rows.push({
      key: `providing:lease:${lease.id}`,
      direction: 'providing',
      method: 'mapping',
      scope: lease.requester.class === 'grant' ? 'tree' : 'realm',
      peer: { realm: lease.requester.realm, class: lease.requester.class, ...(lease.requester.tier ? { tier: lease.requester.tier } : {}) },
      target: lease.target_node_id,
      port: lease.listen,
      ...(lease.created_at ? { established: lease.created_at } : {}),
      expires: lease.expires_at,
      bytes: lease.bytes,
      state: lease.state,
      ...(failures.has(lease.id) ? { failure: failures.get(lease.id) } : {}),
      open: lease.active_flows,
      backend: lease.backend,
      ...(fallback.length ? { passedOver: fallback } : {}),
      inbound: lease.target_inbound_id,
      address: lease.target_address,
    });
  }
  view.provided.nesting.forEach((nesting, index) => {
    rows.push({
      key: `providing:nesting:${nesting.requester.tree}:${nesting.requester.realm}:${nesting.requester.class}:${index}`,
      direction: 'providing',
      method: 'nesting',
      scope: nesting.requester.class === 'grant' ? 'tree' : 'realm',
      peer: { realm: nesting.requester.realm, class: nesting.requester.class, ...(nesting.requester.tier ? { tier: nesting.requester.tier } : {}) },
      bytes: nesting.bytes_to_target + nesting.bytes_from_target,
      open: nesting.active,
      dials: { made: nesting.dials, refused: nesting.refused, failed: nesting.failed },
    });
  });
  return rows;
}

/** What the header says about this node's offer, or null while the transit service is not running. */
export function transitOffer(view: TransitView): { serve: boolean; portMapping: boolean; capacity: number } | null {
  if (!view.provided.available) return null;
  return { serve: view.provided.serve, portMapping: view.provided.port_mapping, capacity: view.provided.mapping_capacity };
}
