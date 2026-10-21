/* Pure draft logic for the DNS policy editor: no React, unit-tested. */
import type { DNSLimits, DNSPolicy, DNSPolicyInput, DomainStrategy } from '../../api/dns.ts';
import { isDNSHostName, plainIP, type ParsedIP } from '../rules/ipLiteral.ts';
import { translate } from '../../i18n/core.ts';
import type { Translate } from '../rules/ruleDraft.ts';

const english: Translate = (key, vars) => translate('en', key, vars);

export type ServerProtocol = 'udp' | 'tcp';

export interface ServerDraft {
  protocol: ServerProtocol;
  address: string;
  port: string;
}

export interface HostDraft {
  /** Lowercase host name. */
  key: string;
  /** Addresses separated by commas or spaces. */
  value: string;
}

export interface DNSDraft {
  strategy: DomainStrategy;
  mode: 'system' | 'explicit';
  servers: ServerDraft[];
  hosts: HostDraft[];
  /** Null uses the default. */
  timeoutMs: number | null;
}

export const DEFAULT_TIMEOUT_MS = 3000;

export const STRATEGY_LABEL: Record<DomainStrategy, string> = {
  as_is: 'As is',
  ip_if_non_match: 'IP if no match',
  ip_on_demand: 'IP on demand',
};

export function strategyLabel(value: string): string {
  return STRATEGY_LABEL[(value || 'as_is') as DomainStrategy] ?? value;
}

function asStrategy(value: string | undefined): DomainStrategy {
  return value === 'ip_if_non_match' || value === 'ip_on_demand' ? value : 'as_is';
}

/** `udp://1.1.1.1:53` or `tcp://[2001:db8::1]:53`; null when it is not that shape. */
export function parseServer(text: string): ServerDraft | null {
  const match = /^(udp|tcp):\/\/(?:\[([^\]]+)\]|([^:/[\]]+)):(\d+)$/.exec(text);
  if (!match) return null;
  return { protocol: match[1] as ServerProtocol, address: match[2] ?? match[3] ?? '', port: match[4]! };
}

function routeLiteral(ip: ParsedIP): boolean {
  const unspecified = ip.bytes.every((b) => b === 0);
  const multicast = ip.family === 4 ? (ip.bytes[0]! & 0xf0) === 0xe0 : ip.bytes[0] === 0xff;
  return !unspecified && !multicast;
}

export function serverProblem(server: ServerDraft, t: Translate = english): string | null {
  const ip = plainIP(server.address.trim());
  if (!ip) return t('dns.err.serverIp');
  if (!routeLiteral(ip)) return t('dns.err.unicast');
  const port = server.port.trim();
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return t('dns.err.port');
  return null;
}

/** The canonical wire form the daemon compares against. */
export function formatServer(server: ServerDraft): string {
  const ip = plainIP(server.address.trim());
  const host = ip ? ip.canonical : server.address.trim();
  return `${server.protocol}://${ip?.family === 6 ? `[${host}]` : host}:${Number(server.port.trim())}`;
}

export function splitAddresses(value: string): string[] {
  return value.split(/[\s,;]+/).filter(Boolean);
}

export function hostProblem(host: HostDraft, maxAddresses: number, t: Translate = english): string | null {
  const name = host.key.trim();
  if (!isDNSHostName(name)) return name && isDNSHostName(name.toLowerCase()) ? t('dns.err.lowercase') : t('dns.err.hostName');
  const addresses = splitAddresses(host.value);
  if (!addresses.length) return t('dns.err.noAddress');
  if (addresses.length > maxAddresses) return t('dns.err.tooManyAddresses', { max: maxAddresses });
  const seen = new Set<string>();
  for (const raw of addresses) {
    const ip = plainIP(raw);
    if (!ip) return t('dns.err.notIp', { address: raw });
    if (seen.has(ip.canonical)) return t('dns.err.twice', { value: raw });
    seen.add(ip.canonical);
  }
  return null;
}

export function newDNSDraft(policy: DNSPolicy | null): DNSDraft {
  const saved = policy?.nameservers ?? [];
  const explicit = saved.length > 0 && saved[0] !== 'system';
  return {
    strategy: asStrategy(policy?.domain_strategy),
    mode: explicit ? 'explicit' : 'system',
    servers: explicit ? saved.map((text) => parseServer(text) ?? { protocol: 'udp', address: text, port: '' }) : [],
    hosts: Object.keys(policy?.hosts ?? {}).sort().map((key) => ({ key, value: (policy!.hosts![key] ?? []).join(', ') })),
    timeoutMs: policy?.timeout_ms ? policy.timeout_ms : null,
  };
}

export function emptyServer(): ServerDraft {
  return { protocol: 'udp', address: '', port: '53' };
}

function blankHost(host: HostDraft): boolean {
  return !host.key.trim() && !host.value.trim();
}

function blankServer(server: ServerDraft): boolean {
  return !server.address.trim();
}

/** The draft differs from what was read. Blank rows do not count as edits. */
export function isDNSDraftDirty(draft: DNSDraft, policy: DNSPolicy | null): boolean {
  const comparable = (value: DNSDraft) => JSON.stringify({
    ...value,
    servers: value.mode === 'explicit' ? value.servers.filter((server) => !blankServer(server)) : [],
    hosts: value.hosts.filter((host) => !blankHost(host)),
  });
  return comparable(draft) !== comparable(newDNSDraft(policy));
}

/** Builds the write request, or throws an operator-facing message. */
export function buildDNSPolicy(draft: DNSDraft, limits: DNSLimits, t: Translate = english): DNSPolicyInput {
  const policy: DNSPolicyInput = { domain_strategy: draft.strategy };

  if (draft.mode === 'explicit') {
    const servers = draft.servers.filter((server) => !blankServer(server));
    if (!servers.length) throw new Error(t('dns.err.needServer'));
    if (servers.length > limits.max_nameservers) throw new Error(t('dns.err.tooManyServers', { max: limits.max_nameservers }));
    const wire: string[] = [];
    for (const server of servers) {
      const problem = serverProblem(server, t);
      if (problem) throw new Error(t('dns.err.server', { address: server.address.trim(), problem }));
      const text = formatServer(server);
      if (wire.includes(text)) throw new Error(t('dns.err.twice', { value: text }));
      wire.push(text);
    }
    policy.nameservers = wire;
  }

  const hosts = draft.hosts.filter((host) => !blankHost(host));
  if (hosts.length > limits.max_hosts) throw new Error(t('dns.err.tooManyHosts', { max: limits.max_hosts }));
  if (hosts.length) {
    const out: Record<string, string[]> = {};
    for (const host of hosts) {
      const name = host.key.trim();
      const problem = hostProblem(host, limits.max_host_addresses, t);
      if (problem) throw new Error(t('dns.err.host', { host: name || t('dns.err.staticHost'), problem }));
      if (out[name]) throw new Error(t('dns.err.twice', { value: name }));
      out[name] = splitAddresses(host.value).map((raw) => plainIP(raw)!.canonical);
    }
    policy.hosts = out;
  }

  if (draft.timeoutMs !== null) {
    const timeout = draft.timeoutMs;
    if (!Number.isInteger(timeout) || timeout < limits.min_timeout_ms || timeout > limits.max_timeout_ms) {
      throw new Error(t('dns.err.timeout', { min: limits.min_timeout_ms, max: limits.max_timeout_ms }));
    }
    policy.timeout_ms = timeout;
  }
  return policy;
}
