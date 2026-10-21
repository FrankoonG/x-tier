/* Pure draft logic for the rule editor and rule tester: no React, unit-tested. */
import type {
  RoutingRule, RoutingRuleInput, RuleAction, RuleNetwork, RulePreviewRequest, RuleRouteIntentRef, RulesResponse, RuleType,
} from '../../api/rules.ts';
import { compareIP, isDNSHostName, parseCIDR, plainIP } from './ipLiteral.ts';
import { translate } from '../../i18n/core.ts';
import type { MessageKey } from '../../i18n/en.ts';

/** The screen's `t`; English when omitted, which is what the tests read. */
export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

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

function geoProblem(type: 'domain' | 'ip', value: string, bound: readonly string[], t: Translate): string | null {
  let file: string;
  let code: string;
  if (value.startsWith('geoip:')) {
    if (type !== 'ip') return t('rules.err.geoipInDomain');
    file = GEOIP_FILE;
    code = value.slice('geoip:'.length);
  } else if (value.startsWith('geosite:')) {
    if (type !== 'domain') return t('rules.err.geositeInIp');
    file = GEOSITE_FILE;
    code = value.slice('geosite:'.length);
  } else {
    const parts = value.split(':');
    if (parts.length !== 3 || !parts[1] || !parts[2]) return t('rules.err.extShape');
    file = parts[1];
    code = parts[2];
  }
  if (type === 'ip' && code.startsWith('!')) code = code.slice(1);
  let attrs = '';
  if (type === 'domain') [code = '', attrs = ''] = code.split(/@(.*)/s);
  else if (code.includes('@')) return t('rules.err.attrsDomainOnly');
  if (!code || code.length > 128 || attrs.length > 128 || !GEO_CODE.test(code) || (attrs && !GEO_CODE.test(attrs))
    || value.endsWith('@') || value.includes('@@')) {
    return t('rules.err.tagChars');
  }
  if (!bound.includes(file)) return t('rules.err.notBound', { file });
  return null;
}

/**
 * Why a target would be refused, or null. Mirrors the daemon's target grammar:
 * domain rules take a host, `*.host`, `domain:` `full:` `keyword:` `regexp:`,
 * `geosite:` or `ext:`; IP rules take an address, CIDR, range `a-b`, an
 * optional leading `!`, `geoip:` or `ext:`.
 */
export function targetProblem(type: RuleType, target: string, bound: readonly string[], t: Translate = english): string | null {
  if (type === 'all') return t('rules.err.allNoTargets');
  if (!plainText(target, MAX_TARGET_BYTES)) return t('rules.err.spaces');
  if (type === 'domain') {
    if (/^(geoip|geosite|ext):/.test(target)) return geoProblem('domain', target, bound, t);
    if (target.startsWith('!')) return t('rules.err.domainNegated');
    if (target.startsWith('*.')) {
      return isDNSHostName(target.slice(2).toLowerCase()) ? null : t('rules.err.wildcard');
    }
    if (!target.includes(':')) {
      if (plainIP(target) || parseCIDR(target)) return t('rules.err.addressInDomain');
      return isDNSHostName(target.toLowerCase()) ? null : t('rules.err.domain');
    }
    const colon = target.indexOf(':');
    const prefix = target.slice(0, colon);
    const value = target.slice(colon + 1);
    switch (prefix) {
      case 'domain':
      case 'full':
        return isDNSHostName(value.toLowerCase()) ? null : t('rules.err.domain');
      case 'keyword':
        return value ? null : t('rules.err.keyword');
      case 'regexp':
        if (!value) return t('rules.err.pattern');
        try {
          new RegExp(value);
          return null;
        } catch {
          return t('rules.err.badPattern');
        }
      default:
        return t('rules.err.prefix');
    }
  }
  const value = target.startsWith('!') ? target.slice(1) : target;
  if (/^(geoip|geosite|ext):/.test(value)) return geoProblem('ip', value, bound, t);
  if (value.includes('-')) {
    const [first = '', last = '', ...rest] = value.split('-');
    const a = plainIP(first);
    const b = plainIP(last);
    if (rest.length || !a || !b) return t('rules.err.range');
    if (a.family !== b.family) return t('rules.err.rangeFamily');
    if (compareIP(a, b) > 0) return t('rules.err.rangeBackwards');
    return null;
  }
  if (value.includes('/')) return parseCIDR(value) ? null : t('rules.err.cidr');
  if (plainIP(value)) return null;
  return isDNSHostName(value.toLowerCase()) ? t('rules.err.domainInIp') : t('rules.err.ip');
}

/** Builds the write request, or throws an operator-facing message. */
export function buildRuleInput(draft: RuleDraft, existing: RoutingRule | null, catalog: Catalog, t: Translate = english): RoutingRuleInput {
  const id = existing ? existing.id : draft.id.trim();
  if (!RULE_ID_PATTERN.test(id)) throw new Error(t('rules.err.id'));
  if (!existing && catalog.rules.some((rule) => rule.id === id)) throw new Error(t('rules.err.idExists'));
  if (!plainText(draft.name, MAX_NAME_BYTES)) throw new Error(t('rules.err.name'));
  const priority = draft.priority;
  if (priority === null || !Number.isInteger(priority) || priority < 0 || priority > MAX_PRIORITY) {
    throw new Error(t('rules.err.priority', { max: MAX_PRIORITY }));
  }

  const targets = draft.type === 'all' ? [] : draft.targets;
  if (draft.type !== 'all') {
    if (!targets.length) throw new Error(t('rules.err.noTargets'));
    if (targets.length > catalog.max_rule_targets) throw new Error(t('rules.err.tooManyTargets', { max: catalog.max_rule_targets }));
    if (new Set(targets).size !== targets.length) throw new Error(t('rules.err.duplicateTargets'));
    for (const target of targets) {
      const problem = targetProblem(draft.type, target, catalog.geodata, t);
      if (problem) throw new Error(t('rules.err.target', { target, problem }));
    }
  }

  const known = (values: readonly string[], ids: readonly string[], key: MessageKey) => {
    const missing = values.find((value) => !ids.includes(value));
    if (missing) throw new Error(t(key, { id: missing }));
  };
  known(draft.ingress, catalog.user_inbounds.map((inbound) => inbound.id), 'rules.err.inboundGone');
  known(draft.users, catalog.users.map((user) => user.id), 'rules.err.userGone');

  // Keep an explicit tcp+udp list as saved rather than rewriting it to "any".
  const savedBoth = existing && networkChoice(existing.networks) === 'both' && (existing.networks?.length ?? 0) > 0;
  const networks = draft.network === 'both' ? (savedBoth ? [...existing.networks!] : []) : [draft.network];

  let routeIntentId = '';
  if (draft.action === 'route') {
    routeIntentId = draft.routeIntentId;
    const intent = catalog.route_intents.find((item) => item.id === routeIntentId);
    if (!routeIntentId || !intent) throw new Error(t('rules.err.chooseRoute'));
    if (draft.enabled && !intentsCovering(draft.network, [intent]).length) {
      throw new Error(t('rules.err.routeNetworks', { name: intent.name || intent.id, networks: networkLabel(networks) }));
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
export function buildPreviewRequest(draft: PreviewDraft, t: Translate = english): RulePreviewRequest {
  if (!draft.inboundId) throw new Error(t('rules.err.chooseInbound'));
  const host = draft.host.trim();
  if (!host) throw new Error(t('rules.err.host'));
  if (draft.port === null || !Number.isInteger(draft.port) || draft.port < 1 || draft.port > 65535) {
    throw new Error(t('rules.err.port'));
  }
  return {
    inbound_id: draft.inboundId,
    ...(draft.userId ? { user_id: draft.userId } : {}),
    network: draft.network,
    host,
    port: draft.port,
  };
}
