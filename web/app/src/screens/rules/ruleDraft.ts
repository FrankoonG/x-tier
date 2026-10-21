/* Pure draft logic for the rule editor and rule tester: no React, unit-tested. */
import type {
  RoutingRule, RoutingRuleInput, RuleAction, RuleNetwork, RulePreviewRequest, RuleRouteIntentRef, RulesResponse, RuleType,
} from '../../api/rules.ts';
import { compareIP, isDNSHostName, parseCIDR, plainIP } from './ipLiteral.ts';

export const RULE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const MAX_PRIORITY = 1_000_000;
const MAX_NAME_BYTES = 512;
const MAX_TARGET_BYTES = 2048;

/** Bound names the `geoip:` and `geosite:` shorthands read. */
export const GEOIP_FILE = 'geoip.dat';
export const GEOSITE_FILE = 'geosite.dat';

export type NetworkChoice = 'both' | RuleNetwork;

export interface RuleDraft {
  id: string;
  name: string;
  enabled: boolean;
  priority: number | null;
  type: RuleType;
  targets: string[];
  ingress: string[];
  users: string[];
  network: NetworkChoice;
  action: RuleAction;
  routeIntentId: string;
}

type Catalog = Pick<RulesResponse, 'rules' | 'user_inbounds' | 'users' | 'route_intents' | 'geodata' | 'max_rule_targets'>;

const utf8 = new TextEncoder();

function plainText(value: string, maxBytes: number): boolean {
  return value !== '' && value.trim() === value && utf8.encode(value).length <= maxBytes && !/\p{Cc}/u.test(value);
}

function asType(value: string): RuleType {
  return value === 'domain' || value === 'ip' ? value : 'all';
}

function asAction(value: string): RuleAction {
  return value === 'route' || value === 'block' ? value : 'direct';
}

export function networkChoice(networks: readonly string[] | undefined): NetworkChoice {
  const set = new Set(networks ?? []);
  if (set.size === 1 && set.has('tcp')) return 'tcp';
  if (set.size === 1 && set.has('udp')) return 'udp';
  return 'both';
}

export function networksOf(choice: NetworkChoice): RuleNetwork[] {
  return choice === 'both' ? ['tcp', 'udp'] : [choice];
}

export function networkLabel(networks: readonly string[] | undefined): string {
  const choice = networkChoice(networks);
  return choice === 'both' ? 'TCP+UDP' : choice.toUpperCase();
}

/** Ten above the last rule, so a new rule lands at the end with room to insert. */
export function suggestedPriority(rules: readonly Pick<RoutingRule, 'priority'>[]): number {
  if (!rules.length) return 100;
  return Math.min(MAX_PRIORITY, Math.max(...rules.map((rule) => rule.priority)) + 10);
}

export function newRuleDraft(existing: RoutingRule | null, catalog: Pick<RulesResponse, 'rules'>): RuleDraft {
  return {
    id: existing?.id ?? '',
    name: existing?.name ?? '',
    enabled: existing?.enabled ?? true,
    priority: existing ? existing.priority : suggestedPriority(catalog.rules),
    type: existing ? asType(existing.type) : 'domain',
    targets: [...(existing?.targets ?? [])],
    ingress: [...(existing?.ingress ?? [])],
    users: [...(existing?.users ?? [])],
    network: networkChoice(existing?.networks),
    action: existing ? asAction(existing.action) : 'direct',
    routeIntentId: existing?.route_intent_id ?? '',
  };
}

/** Route intents that carry every selected network; only these may be chosen. */
export function intentsCovering(network: NetworkChoice, intents: readonly RuleRouteIntentRef[]): RuleRouteIntentRef[] {
  const wanted = networksOf(network);
  return intents.filter((intent) => wanted.every((value) => intent.networks.includes(value)));
}

/** Prefixes the targets field offers for the bound geodata files. */
export function geodataPrefixes(type: RuleType, bound: readonly string[]): string[] {
  if (type === 'all') return [];
  const out: string[] = [];
  if (type === 'domain' && bound.includes(GEOSITE_FILE)) out.push('geosite:');
  if (type === 'ip' && bound.includes(GEOIP_FILE)) out.push('geoip:');
  for (const name of bound) {
    if (name !== GEOIP_FILE && name !== GEOSITE_FILE) out.push(`ext:${name}:`);
  }
  return out;
}

const GEO_CODE = /^[A-Za-z0-9!_@-]{1,257}$/;

function geoProblem(type: 'domain' | 'ip', value: string, bound: readonly string[]): string | null {
  let file: string;
  let code: string;
  if (value.startsWith('geoip:')) {
    if (type !== 'ip') return 'geoip: is for IP rules. Use geosite: here.';
    file = GEOIP_FILE;
    code = value.slice('geoip:'.length);
  } else if (value.startsWith('geosite:')) {
    if (type !== 'domain') return 'geosite: is for domain rules. Use geoip: here.';
    file = GEOSITE_FILE;
    code = value.slice('geosite:'.length);
  } else {
    const parts = value.split(':');
    if (parts.length !== 3 || !parts[1] || !parts[2]) return 'Use ext:<file>:<tag>.';
    file = parts[1];
    code = parts[2];
  }
  if (type === 'ip' && code.startsWith('!')) code = code.slice(1);
  let attrs = '';
  if (type === 'domain') [code = '', attrs = ''] = code.split(/@(.*)/s);
  else if (code.includes('@')) return 'Attributes (@) apply to domain lists only.';
  if (!code || code.length > 128 || attrs.length > 128 || !GEO_CODE.test(code) || (attrs && !GEO_CODE.test(attrs))
    || value.endsWith('@') || value.includes('@@')) {
    return 'Use letters, digits, "-" or "_" for the tag.';
  }
  if (!bound.includes(file)) return `${file} is not bound.`;
  return null;
}

/**
 * Why a target would be refused, or null. Mirrors the daemon's target grammar:
 * domain rules take a host, `*.host`, `domain:` `full:` `keyword:` `regexp:`,
 * `geosite:` or `ext:`; IP rules take an address, CIDR, range `a-b`, an
 * optional leading `!`, `geoip:` or `ext:`.
 */
export function targetProblem(type: RuleType, target: string, bound: readonly string[]): string | null {
  if (type === 'all') return 'A rule that matches everything has no targets.';
  if (!plainText(target, MAX_TARGET_BYTES)) return 'Remove spaces and control characters.';
  if (type === 'domain') {
    if (/^(geoip|geosite|ext):/.test(target)) return geoProblem('domain', target, bound);
    if (target.startsWith('!')) return 'Domain rules cannot be negated.';
    if (target.startsWith('*.')) {
      return isDNSHostName(target.slice(2).toLowerCase()) ? null : 'Use *.example.com.';
    }
    if (!target.includes(':')) {
      if (plainIP(target) || parseCIDR(target)) return 'This is an address. Use an IP rule.';
      return isDNSHostName(target.toLowerCase()) ? null : 'Not a valid domain.';
    }
    const colon = target.indexOf(':');
    const prefix = target.slice(0, colon);
    const value = target.slice(colon + 1);
    switch (prefix) {
      case 'domain':
      case 'full':
        return isDNSHostName(value.toLowerCase()) ? null : 'Not a valid domain.';
      case 'keyword':
        return value ? null : 'Enter a keyword.';
      case 'regexp':
        if (!value) return 'Enter a pattern.';
        try {
          new RegExp(value);
          return null;
        } catch {
          return 'Not a valid pattern.';
        }
      default:
        return 'Use domain:, full:, keyword:, regexp:, geosite: or ext:.';
    }
  }
  const value = target.startsWith('!') ? target.slice(1) : target;
  if (/^(geoip|geosite|ext):/.test(value)) return geoProblem('ip', value, bound);
  if (value.includes('-')) {
    const [first = '', last = '', ...rest] = value.split('-');
    const a = plainIP(first);
    const b = plainIP(last);
    if (rest.length || !a || !b) return 'Use a range like 10.0.0.1-10.0.0.9.';
    if (a.family !== b.family) return 'Both ends must be the same family.';
    if (compareIP(a, b) > 0) return 'The range runs backwards.';
    return null;
  }
  if (value.includes('/')) return parseCIDR(value) ? null : 'Not a valid CIDR.';
  if (plainIP(value)) return null;
  return isDNSHostName(value.toLowerCase()) ? 'This is a domain. Use a domain rule.' : 'Not a valid IP, CIDR or range.';
}

/** Builds the write request, or throws an operator-facing message. */
export function buildRuleInput(draft: RuleDraft, existing: RoutingRule | null, catalog: Catalog): RoutingRuleInput {
  const id = existing ? existing.id : draft.id.trim();
  if (!RULE_ID_PATTERN.test(id)) throw new Error('The ID must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).');
  if (!existing && catalog.rules.some((rule) => rule.id === id)) throw new Error('That rule ID already exists.');
  if (!plainText(draft.name, MAX_NAME_BYTES)) throw new Error('Enter a name without leading or trailing spaces.');
  const priority = draft.priority;
  if (priority === null || !Number.isInteger(priority) || priority < 0 || priority > MAX_PRIORITY) {
    throw new Error(`Priority must be a whole number from 0 to ${MAX_PRIORITY}.`);
  }

  const targets = draft.type === 'all' ? [] : draft.targets;
  if (draft.type !== 'all') {
    if (!targets.length) throw new Error('Add at least one target.');
    if (targets.length > catalog.max_rule_targets) throw new Error(`Use at most ${catalog.max_rule_targets} targets.`);
    if (new Set(targets).size !== targets.length) throw new Error('Remove duplicate targets.');
    for (const target of targets) {
      const problem = targetProblem(draft.type, target, catalog.geodata);
      if (problem) throw new Error(`${target}: ${problem}`);
    }
  }

  const known = (values: readonly string[], ids: readonly string[], what: string) => {
    const missing = values.find((value) => !ids.includes(value));
    if (missing) throw new Error(`${what} ${missing} no longer exists. Remove it.`);
  };
  known(draft.ingress, catalog.user_inbounds.map((inbound) => inbound.id), 'Inbound');
  known(draft.users, catalog.users.map((user) => user.id), 'User');

  // Keep an explicit tcp+udp list as saved rather than rewriting it to "any".
  const savedBoth = existing && networkChoice(existing.networks) === 'both' && (existing.networks?.length ?? 0) > 0;
  const networks = draft.network === 'both' ? (savedBoth ? [...existing.networks!] : []) : [draft.network];

  let routeIntentId = '';
  if (draft.action === 'route') {
    routeIntentId = draft.routeIntentId;
    const intent = catalog.route_intents.find((item) => item.id === routeIntentId);
    if (!routeIntentId || !intent) throw new Error('Choose a route.');
    if (draft.enabled && !intentsCovering(draft.network, [intent]).length) {
      throw new Error(`Route ${intent.name || intent.id} does not carry ${networkLabel(networks)}.`);
    }
  }

  return {
    id,
    name: draft.name,
    enabled: draft.enabled,
    priority,
    type: draft.type,
    targets: [...targets],
    ...(draft.ingress.length ? { ingress: [...draft.ingress] } : {}),
    ...(draft.users.length ? { users: [...draft.users] } : {}),
    ...(networks.length ? { networks } : {}),
    action: draft.action,
    ...(routeIntentId ? { route_intent_id: routeIntentId } : {}),
  };
}

/** The first targets to show in a table cell and how many more there are. */
export function targetSummary(targets: readonly string[], shown = 2): { shown: string[]; more: number } {
  return { shown: targets.slice(0, shown), more: Math.max(0, targets.length - shown) };
}

export interface PreviewDraft {
  inboundId: string;
  userId: string;
  network: RuleNetwork;
  host: string;
  port: number | null;
}

export function newPreviewDraft(catalog: Pick<RulesResponse, 'user_inbounds'>): PreviewDraft {
  return { inboundId: catalog.user_inbounds[0]?.id ?? '', userId: '', network: 'tcp', host: '', port: 443 };
}

/** Builds the preview request, or throws an operator-facing message. */
export function buildPreviewRequest(draft: PreviewDraft): RulePreviewRequest {
  if (!draft.inboundId) throw new Error('Choose an inbound.');
  const host = draft.host.trim();
  if (!host) throw new Error('Enter a host or IP.');
  if (draft.port === null || !Number.isInteger(draft.port) || draft.port < 1 || draft.port > 65535) {
    throw new Error('Port must be from 1 to 65535.');
  }
  return {
    inbound_id: draft.inboundId,
    ...(draft.userId ? { user_id: draft.userId } : {}),
    network: draft.network,
    host,
    port: draft.port,
  };
}
