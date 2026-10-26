/* Rendr flows observed by the running daemon. A runtime read; nothing here is configuration. */
import { postDomainRead } from './control';

const ROUTES = {
  flows: '/v1/domain/flows',
} as const;

export const FLOW_PAGE_LIMIT = 32;

export interface ObservedPath {
  id: number;
  name: string;
  state: string;
  effective: boolean;
  rtt_ns?: number;
  jitter_ns?: number;
  loss_per_thousand?: number;
  /** RFC 3339; the zero time means never measured. */
  measured_at?: string;
  read_frames?: number;
  write_frames?: number;
  data_writes?: number;
  control_writes?: number;
}

export interface ObservedFlow {
  id: string;
  direction: string;
  state: string;
  peer_runtime: string;
  stats_available: boolean;
  migration_count?: number;
  duplicate_frames?: number;
  /** RFC 3339; the zero time means not reported. */
  created_at?: string;
  root_acked_application_bytes?: number;
  /** A client flow dialled on a route: the route and the node it ends at. */
  route?: string;
  terminal_node?: string;
  paths: ObservedPath[];
}

export interface FlowPage {
  observed_at: string;
  total: number;
  /** -1 when there are no more pages. */
  next_cursor: number;
  items: ObservedFlow[];
}

export interface FlowsResponse {
  ok: true;
  cursor: number;
  limit: number;
  flows: FlowPage;
}

export function getFlows(cursor: number, limit = FLOW_PAGE_LIMIT): Promise<FlowsResponse> {
  return postDomainRead<FlowsResponse>(ROUTES.flows, { cursor, limit }).then((read) => ({
    ...read,
    flows: {
      ...read.flows,
      items: (read.flows?.items ?? []).map((flow) => ({ ...flow, paths: flow.paths ?? [] })),
    },
  }));
}
