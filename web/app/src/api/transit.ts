/* ===========================================================================
 * TRANSIT
 *
 * GET /v1/domain/transit (13 §12.3, 14 §11.1), transcribed from
 * internal/controlapi/domain_transit.go: the port mappings this node grants as
 * a transit node, the nesting it carries, and how it reaches the nodes it
 * routes to. Transit is automatic, so the view is read-only and has no revoke:
 * an operator who stops offering transit turns transit.serve off (16 §6.6,
 * §6.7). Unlike the realm routes it may be read through remote control.
 *
 * The node-local transit setting (13 §5.9) is written through the settings
 * route. A daemon that does not report it there yet answers without it, and
 * the panel then shows the offer from this view, read-only.
 * ======================================================================== */
import { TransportFailure, domainMutation, readDomain, type DomainMutation } from './control.ts';

export const TRANSIT_ROUTE = '/v1/domain/transit';
const SETTINGS_ROUTE = '/v1/domain/settings';

/** The account a request came in on, as the transit node sees it (no node is named). */
export interface TransitRequester {
  tree: string;
  /** This node's own realm for a realm account; the granted descendant for a grant. */
  realm: string;
  class: 'realm' | 'grant' | 'stale' | string;
  /** full_control or direct_forward; absent for a stale account. */
  tier?: string;
}

export interface TransitLease {
  id: string;
  requester: TransitRequester;
  target_node_id: string;
  target_inbound_id: string;
  target_address: string;
  protocol: string;
  /** The port this node maps, on its own published address. */
  listen: string;
  backend: string;
  state: string;
  active_flows: number;
  /** null: the backend cannot count them. */
  bytes: number | null;
  created_at?: string;
  expires_at: string;
  /**
   * Every backend tried for the mapping, in order (13 §5.1); absent from a
   * daemon that does not report them. A mapping that runs on userspace while
   * transit.kernel is set names here why the kernel backend was passed over.
   */
  attempts?: TransitBackendAttempt[];
}

/** One backend tried for a mapping: why it was not used, or that the mapping runs on it. */
export interface TransitBackendAttempt {
  backend: string;
  reason?: string;
  selected?: boolean;
}

export interface TransitNesting {
  requester: TransitRequester;
  active: number;
  dials: number;
  refused: number;
  failed: number;
  bytes_to_target: number;
  bytes_from_target: number;
}

export interface TransitProvided {
  available: boolean;
  failure?: string;
  serve: boolean;
  port_mapping: boolean;
  mapping_capacity: number;
  leases: TransitLease[];
  nesting: TransitNesting[];
  lease_failures: { id: string; reason: string }[];
  revoked?: Record<string, number>;
  legacy_swept?: string[];
}

export interface TransitPeer {
  node_id: string;
  realm?: string;
  tier?: string;
}

export type TransitMethod = 'direct' | 'mapping' | 'nesting' | 'none' | 'pending';

export interface TransitTarget {
  tree: string;
  target: TransitPeer;
  method: TransitMethod | string;
  relay?: TransitPeer;
  listen?: string;
  relay_inbound_id?: string;
  relay_address?: string;
  inbound_id?: string;
  address?: string;
  since?: string;
}

export interface TransitMapping {
  tree: string;
  relay: TransitPeer;
  target_node_id: string;
  target_inbound_id: string;
  target_address: string;
  listen?: string;
  granted_at?: string;
  carriers: number;
  lapsed?: boolean;
}

export interface TransitUsed {
  available: boolean;
  generation: number;
  targets: TransitTarget[];
  mappings: TransitMapping[];
}

export interface TransitView {
  observed_at: string;
  provided: TransitProvided;
  used: TransitUsed;
}

const list = <T,>(value: unknown): T[] => (Array.isArray(value) ? value as T[] : []);

function isAttempt(value: unknown): value is TransitBackendAttempt {
  return !!value && typeof value === 'object' && typeof (value as TransitBackendAttempt).backend === 'string';
}

function invalid(): never {
  throw new TransportFailure('control.response_invalid: transit view is invalid');
}

/** Reads the transit view; nil lists arrive as empty, a missing half as unavailable. */
export async function getTransit(): Promise<TransitView> {
  const read = await readDomain<Partial<TransitView>>(TRANSIT_ROUTE);
  if (!read || typeof read !== 'object') invalid();
  const provided = (read.provided ?? {}) as Partial<TransitProvided>;
  const used = (read.used ?? {}) as Partial<TransitUsed>;
  return {
    observed_at: typeof read.observed_at === 'string' ? read.observed_at : '',
    provided: {
      available: provided.available === true,
      ...(provided.failure ? { failure: provided.failure } : {}),
      serve: provided.serve === true,
      port_mapping: provided.port_mapping === true,
      mapping_capacity: typeof provided.mapping_capacity === 'number' ? provided.mapping_capacity : 0,
      leases: list<TransitLease>(provided.leases).map((lease) => {
        const { attempts, ...rest } = lease;
        return {
          ...rest, bytes: typeof lease.bytes === 'number' ? lease.bytes : null,
          // Kept absent when the daemon does not report them, so the page can tell "none tried" from "not said".
          ...(Array.isArray(attempts) ? { attempts: attempts.filter(isAttempt) } : {}),
        };
      }),
      nesting: list<TransitNesting>(provided.nesting),
      lease_failures: list(provided.lease_failures),
      ...(provided.revoked ? { revoked: provided.revoked } : {}),
      legacy_swept: list<string>(provided.legacy_swept),
    },
    used: {
      available: used.available === true,
      generation: typeof used.generation === 'number' ? used.generation : 0,
      targets: list<TransitTarget>(used.targets),
      mappings: list<TransitMapping>(used.mappings),
    },
  };
}

/* -- the node-local setting (13 §5.9) ------------------------------------ */

export interface PortRange { first: number; last: number }

export interface KernelSpec {
  ingress_interface: string;
  egress_interface: string;
  conntrack_zone: number;
  flow_mark: number;
  egress_ports: PortRange;
}

export interface TransitSetting {
  serve: boolean;
  port_mapping: { enabled: boolean; port_range: PortRange | null };
  kernel: KernelSpec | null;
}

/**
 * The transit setting as the settings route reports it, or null when the
 * daemon does not report it there (and so does not take it there either).
 */
export async function getTransitSetting(): Promise<TransitSetting | null> {
  const read = await readDomain<Record<string, unknown>>(SETTINGS_ROUTE);
  const raw = (read.transit ?? (read.settings as Record<string, unknown> | undefined)?.transit) as Partial<TransitSetting> | undefined;
  if (!raw || typeof raw !== 'object' || typeof raw.serve !== 'boolean') return null;
  const mapping = (raw.port_mapping ?? {}) as Partial<TransitSetting['port_mapping']>;
  return {
    serve: raw.serve,
    port_mapping: { enabled: mapping.enabled === true, port_range: mapping.port_range ?? null },
    kernel: raw.kernel ?? null,
  };
}

/** Replaces the whole transit setting: the form holds every field, so nothing is merged. */
export function transitSettingMutation(setting: TransitSetting): DomainMutation {
  return domainMutation(SETTINGS_ROUTE, 'PATCH', { settings: { transit: setting } });
}
