/* Route intents: persisted routes that user inbounds and users send traffic through. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  routes: '/v1/domain/routes',
  state: '/v1/domain/routes/state',
  explain: '/v1/domain/routes/explain',
  binding: '/v1/domain/routes/binding',
} as const;

export type RouteStrategy = 'selector' | 'race' | 'bond' | 'peak';
export type RouteNetwork = 'tcp' | 'udp';

export interface RouteHop {
  node_id: string;
  inbound_id: string;
  locator: string;
  source_ip?: string;
}

export interface RoutePath {
  id: string;
  hops: RouteHop[];
  expected_runtime_instance_id: string;
}

export interface RouteIntent {
  /** 1: one direct peer. 2: explicit paths through relays. */
  version: 1 | 2;
  id: string;
  name: string;
  enabled: boolean;
  terminal_node_id: string;
  /** IP:port of the terminal peer (version 1 only). */
  locator: string;
  source_ip?: string;
  networks: RouteNetwork[];
  strategy: RouteStrategy;
  paths?: RoutePath[];
  peak_targets?: string[];
}

export interface RouteIntentView extends RouteIntent {
  /** How the terminal is authenticated: a bearer credential, or a node session. */
  binding_assurance: 'xray_bearer' | 'node_session_required';
  bound_inbounds: string[];
}

export interface RoutePeer {
  name: string;
  display_name?: string;
  node_id: string;
  direction: string;
  can_dial_outbound: boolean;
  enabled: boolean;
  disabled_cause?: string;
  rendr_capable: boolean;
}

export interface RouteUserInbound {
  id: string;
  name?: string;
  protocol?: string;
  enabled: boolean;
  route_intent_id?: string;
  exit_peer?: string;
  disabled_cause?: string;
}

export interface RouteNodeSecurity {
  id: string;
  peer_name: string;
  book_id: string;
  mode: string;
  remote_inbound_id?: string;
  expected_runtime_instance_id?: string;
  enabled: boolean;
}

export interface RoutesResponse {
  ok: true;
  revision: number;
  local_node_id: string;
  route_intents: RouteIntentView[];
  peers: RoutePeer[];
  user_inbounds: RouteUserInbound[];
  node_security: RouteNodeSecurity[];
  limits: { max_paths: number; max_hops: number; v1_strategies: RouteStrategy[]; v2_strategies: RouteStrategy[] };
}

export interface DirectRouteBinding {
  id: string;
  revision: number;
  descriptor_digest: string;
  terminal_node_id: string;
  locator: string;
  source_ip?: string;
  networks: string[];
  outbound_tag: string;
  assurance: string;
  node_security_id?: string;
  strategy?: string;
  peak_targets?: string[];
  lanes?: { id: string; outbound_tag: string; descriptor_digest: string; entry_node_id: string; path: string }[];
}

export interface RouteExplainResponse {
  ok: true;
  revision: number;
  route_intent: RouteIntent;
  binding_assurance: string;
  bound_inbounds: string[];
  configured_candidate_available: boolean;
  configured_error?: string;
  runtime: {
    applied_revision: number;
    attempted_revision: number;
    state: string;
    outbound_generation: number;
    published_bindings: DirectRouteBinding[] | null;
    active_sessions: number;
  } | null;
  runtime_error?: string;
}

export function getRoutes(): Promise<RoutesResponse> {
  return readDomain<RoutesResponse>(ROUTES.routes).then((read) => ({
    ...read,
    route_intents: (read.route_intents ?? []).map((intent) => ({
      ...intent, networks: intent.networks ?? [], bound_inbounds: intent.bound_inbounds ?? [], paths: intent.paths ?? undefined,
    })),
    peers: read.peers ?? [],
    user_inbounds: read.user_inbounds ?? [],
    node_security: read.node_security ?? [],
  }));
}

export function explainRoute(id: string): Promise<RouteExplainResponse> {
  return postDomainRead<RouteExplainResponse>(ROUTES.explain, { id });
}

export const routeMutations = {
  put(intent: RouteIntent, create: boolean): DomainMutation {
    return domainMutation(ROUTES.routes, 'PUT', { create, route_intent: intent });
  },
  state(id: string, enabled: boolean): DomainMutation {
    return domainMutation(ROUTES.state, 'PATCH', { id, enabled });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.routes, 'DELETE', { id });
  },
  bind(inboundId: string, routeIntentId: string): DomainMutation {
    return domainMutation(ROUTES.binding, 'PUT', { inbound_id: inboundId, route_intent_id: routeIntentId });
  },
  unbind(inboundId: string): DomainMutation {
    return domainMutation(ROUTES.binding, 'DELETE', { inbound_id: inboundId });
  },
};
