/* Routing rules: which connections on user inbounds go to a route, direct, or are blocked. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  rules: '/v1/domain/rules',
  state: '/v1/domain/rules/state',
  preview: '/v1/domain/rules/preview',
} as const;

export type RuleType = 'all' | 'domain' | 'ip';
export type RuleAction = 'route' | 'direct' | 'block';
export type RuleNetwork = 'tcp' | 'udp';

export interface RoutingRule {
  version: number;
  id: string;
  name: string;
  enabled: boolean;
  /** Lower runs first. 0..1000000. */
  priority: number;
  type: RuleType | string;
  targets: string[];
  /** Empty or absent matches every user inbound. */
  ingress?: string[];
  /** Empty or absent matches every user. */
  users?: string[];
  /** Empty or absent matches both. */
  networks?: string[];
  action: RuleAction | string;
  route_intent_id?: string;
}

/** The editor's wire form; the daemon owns `version`. */
export type RoutingRuleInput = Omit<RoutingRule, 'version'>;

export interface RuleInboundRef {
  id: string;
  name?: string;
  protocol?: string;
  enabled: boolean;
}

export interface RuleUserRef {
  id: string;
  username: string;
  enabled: boolean;
}

export interface RuleRouteIntentRef {
  id: string;
  name: string;
  enabled: boolean;
  networks: string[];
}

export interface RulesResponse {
  ok: true;
  revision: number;
  rules: RoutingRule[];
  user_inbounds: RuleInboundRef[];
  users: RuleUserRef[];
  route_intents: RuleRouteIntentRef[];
  /** Bound geodata names, e.g. `geosite.dat`. */
  geodata: string[];
  max_rules: number;
  max_rule_targets: number;
}

export interface RulePreviewRequest {
  inbound_id: string;
  user_id?: string;
  network: RuleNetwork;
  host: string;
  port: number;
}

export interface RuleDecision {
  matched: boolean;
  rule_id?: string;
  action?: RuleAction | string;
  route_intent_id?: string;
  revision: number;
  resolved_ips?: string[];
}

export interface RulePreviewResponse {
  ok: true;
  revision: number;
  source: string;
  decision: RuleDecision;
  rule?: RoutingRule;
}

function normalizeRule(rule: RoutingRule): RoutingRule {
  return { ...rule, targets: rule.targets ?? [] };
}

export function getRules(): Promise<RulesResponse> {
  return readDomain<RulesResponse>(ROUTES.rules).then((read) => ({
    ...read,
    rules: (read.rules ?? []).map(normalizeRule),
    user_inbounds: read.user_inbounds ?? [],
    users: read.users ?? [],
    route_intents: (read.route_intents ?? []).map((route) => ({ ...route, networks: route.networks ?? [] })),
    geodata: read.geodata ?? [],
  }));
}

/** Which configured rule a connection would match. Reads configuration only. */
export function previewRule(request: RulePreviewRequest): Promise<RulePreviewResponse> {
  const body: Record<string, unknown> = {
    inbound_id: request.inbound_id,
    network: request.network,
    host: request.host,
    port: request.port,
  };
  if (request.user_id) body.user_id = request.user_id;
  return postDomainRead<RulePreviewResponse>(ROUTES.preview, body).then((read) => ({
    ...read,
    ...(read.rule ? { rule: normalizeRule(read.rule) } : {}),
  }));
}

export const ruleMutations = {
  put(rule: RoutingRuleInput, create: boolean): DomainMutation {
    return domainMutation(ROUTES.rules, 'PUT', { create, rule });
  },
  state(id: string, enabled: boolean): DomainMutation {
    return domainMutation(ROUTES.state, 'PATCH', { id, enabled });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.rules, 'DELETE', { id });
  },
};
