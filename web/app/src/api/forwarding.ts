/* Forwarding intents: origin-signed requests this node forwards for. The panel
 * passes the signed document through unchanged; the daemon verifies it. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  forwarding: '/v1/domain/forwarding',
  state: '/v1/domain/forwarding/state',
  status: '/v1/domain/forwarding/status',
} as const;

export interface ForwardSpec {
  id: string;
  book_id: string;
  origin: string;
  forward: string;
  target_node: string;
  ordered_hops: string[] | null;
  protocol: 'tcp' | 'udp' | string;
  listen: string;
  target: string;
  source_ip?: string;
  target_inbound_id?: string;
  target_locator_id?: string;
  expires_at: string;
  [key: string]: unknown;
}

export interface ForwardIntent {
  enabled: boolean;
  spec: ForwardSpec;
  manifest: unknown;
}

export interface ForwardingResponse {
  ok: true;
  revision: number;
  intents: ForwardIntent[];
}

export interface ForwardLease {
  handle: { id: string; owner_generation: string; generation: string; fence: number };
  spec: ForwardSpec;
  backend: string;
  state: string;
  bytes: number;
  packets: number;
  dropped: number;
  active_flows: number;
  peer_verified: boolean;
  counters_available: boolean;
  accounting: string;
}

export interface ForwardingStatusResponse {
  ok: true;
  observed_at: string;
  forwarding: {
    state?: 'unavailable';
    leases?: ForwardLease[] | null;
    failures: Record<string, string> | null;
  };
}

export function getForwarding(): Promise<ForwardingResponse> {
  return readDomain<ForwardingResponse>(ROUTES.forwarding).then((read) => ({ ...read, intents: read.intents ?? [] }));
}

export function getForwardingStatus(): Promise<ForwardingStatusResponse> {
  return postDomainRead<ForwardingStatusResponse>(ROUTES.status, {});
}

export const forwardingMutations = {
  /** `intent` is the parsed signed document, sent verbatim. */
  put(id: string, intent: Record<string, unknown>, create: boolean): DomainMutation {
    return domainMutation(ROUTES.forwarding, 'PUT', { create, id, intent });
  },
  state(id: string, enabled: boolean): DomainMutation {
    return domainMutation(ROUTES.state, 'PATCH', { id, enabled });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.forwarding, 'DELETE', { id });
  },
};
