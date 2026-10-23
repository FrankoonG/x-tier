/* Route intents: persisted routes that user inbounds and users send traffic through. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  routes: '/v1/domain/routes',
  state: '/v1/domain/routes/state',
  explain: '/v1/domain/routes/explain',
} as const;

export type RouteStrategy = 'selector' | 'race' | 'bond';
export type RouteNetwork = 'tcp' | 'udp';

/** One node of a path. The inbound and address used to reach it are derived. */
export interface RouteHop {
  node_id: string;
}

/** An ordered node sequence ending at the route's terminal. One hop is automatic. */
export interface RoutePath {
  id: string;
  hops: RouteHop[];
}

export interface RouteIntent {
  id: string;
  name: string;
  enabled: boolean;
  terminal_node_id: string;
  networks: RouteNetwork[];
  strategy: RouteStrategy;
  paths: RoutePath[];
}

export interface RouteIntentView extends RouteIntent {
  bound_inbounds: string[];
}

export interface RouteUserInbound {
  id: string;
  name?: string;
  protocol?: string;
  enabled: boolean;
  route_intent_id?: string;
  disabled_cause?: string;
}

export interface RoutesResponse {
  ok: true;
  revision: number;
  local_node_id: string;
  route_intents: RouteIntentView[];
  user_inbounds: RouteUserInbound[];
  limits: { max_paths: number; max_hops: number; strategies: RouteStrategy[] };
}

/** One derived hop of a path (route.HopPlan): how this node reaches it. No secret. */
export interface HopPlan {
  node_id: string;
  realm: string;
  tier?: { tier?: string; first_hop_realm?: string };
  inbound_id: string;
  protocol: string;
  address: string;
  shape?: string;
  online: boolean;
}

/**
 * How one segment of a derived path carries the bytes (route.Segment, 13
 * §12.3): `direct` from this node, `mapping` through a port the previous hop
 * maps, `nesting` inside the stream to the previous hop, `handoff` where the
 * previous hop ends this node's session and starts its own, `onward` after a
 * hand-off, which this node does not derive.
 */
export type SegmentMethod = 'direct' | 'mapping' | 'nesting' | 'handoff' | 'onward';

export interface PathSegment {
  from: string;
  to: string;
  method: SegmentMethod | string;
  inbound_id?: string;
  protocol?: string;
  address?: string;
  /** The port `from` maps for this node (mapping). */
  listen?: string;
}

export interface PathPlan {
  id: string;
  automatic: boolean;
  tree: string;
  hops: HopPlan[];
  rendr_terminal: string;
  exit?: string[];
  /** Names the paths that share an intermediate node (13 §9.4). */
  fate_group?: string;
  segments?: PathSegment[];
}

export interface RouteBindingView {
  id: string;
  revision: number;
  descriptor_digest: string;
  terminal_node_id: string;
  networks: string[];
  outbound_tag: string;
  state?: string;
  error?: { code: string; path_id?: string; node_id?: string };
  plan?: { strategy: string; rendr_terminal: string; paths: PathPlan[] };
  strategy?: string;
}

export interface RouteExplainResponse {
  ok: true;
  revision: number;
  route_intent: RouteIntent;
  bound_inbounds: string[];
  configured_candidate_available: boolean;
  configured_error?: string;
  runtime: {
    applied_revision: number;
    attempted_revision: number;
    state: string;
    outbound_generation: number;
    published_bindings: RouteBindingView[] | null;
    active_sessions: number;
  } | null;
  runtime_error?: string;
}

export function getRoutes(): Promise<RoutesResponse> {
  return readDomain<RoutesResponse>(ROUTES.routes).then((read) => ({
    ...read,
    route_intents: (read.route_intents ?? []).map((intent) => ({
      ...intent, networks: intent.networks ?? [], bound_inbounds: intent.bound_inbounds ?? [],
      paths: (intent.paths ?? []).map((path) => ({ ...path, hops: path.hops ?? [] })),
    })),
    user_inbounds: read.user_inbounds ?? [],
    limits: { ...read.limits, strategies: read.limits?.strategies ?? ['selector'] },
  }));
}

export function explainRoute(id: string): Promise<RouteExplainResponse> {
  return postDomainRead<RouteExplainResponse>(ROUTES.explain, { id }).then((read) => ({
    ...read,
    runtime: read.runtime ? {
      ...read.runtime,
      published_bindings: (read.runtime.published_bindings ?? []).map((binding) => binding.plan ? {
        ...binding,
        plan: { ...binding.plan, paths: (binding.plan.paths ?? []).map((path) => ({
          ...path, hops: path.hops ?? [], exit: path.exit ?? [], segments: path.segments ?? [],
        })) },
      } : binding),
    } : null,
  }));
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
};
