/* The DNS policy used when rules are evaluated: strategy, nameservers, static hosts. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  dns: '/v1/domain/dns',
  resolve: '/v1/domain/dns/resolve',
} as const;

export type DomainStrategy = 'as_is' | 'ip_if_non_match' | 'ip_on_demand';

export interface DNSPolicy {
  version: number;
  /** Empty means as_is. */
  domain_strategy: DomainStrategy | '' | string;
  /** Absent uses the system resolver; otherwise `system` alone or `udp://IP:port` / `tcp://IP:port`. */
  nameservers?: string[];
  hosts?: Record<string, string[]>;
  /** Absent or 0 means the default (3000). */
  timeout_ms?: number;
}

export type DNSPolicyInput = Omit<DNSPolicy, 'version'>;

/** What the rule evaluator actually applies, defaults filled in. */
export interface DNSEffective {
  domain_strategy: DomainStrategy | string;
  mode: 'system' | 'explicit_tcp_udp' | string;
  nameservers: string[];
  timeout_ms: number;
  /** Number of static host names. */
  hosts: number;
}

export interface DNSLimits {
  max_nameservers: number;
  max_hosts: number;
  max_host_addresses: number;
  min_timeout_ms: number;
  max_timeout_ms: number;
}

export interface DNSResponse {
  ok: true;
  revision: number;
  /** Null when no policy is saved and the defaults apply. */
  dns: DNSPolicy | null;
  effective: DNSEffective;
  limits: DNSLimits;
}

export interface DNSResolveResponse {
  ok: true;
  revision: number;
  host: string;
  addresses: string[];
  effective: DNSEffective;
}

function normalizeEffective(effective: DNSEffective): DNSEffective {
  return { ...effective, nameservers: effective.nameservers ?? [] };
}

export function getDNS(): Promise<DNSResponse> {
  return readDomain<DNSResponse>(ROUTES.dns).then((read) => ({
    ...read,
    dns: read.dns ?? null,
    effective: normalizeEffective(read.effective),
  }));
}

/** Resolves a host exactly as rule evaluation would. Reads configuration only. */
export function resolveHost(host: string): Promise<DNSResolveResponse> {
  return postDomainRead<DNSResolveResponse>(ROUTES.resolve, { host }).then((read) => ({
    ...read,
    addresses: read.addresses ?? [],
    effective: normalizeEffective(read.effective),
  }));
}

export const dnsMutations = {
  put(dns: DNSPolicyInput): DomainMutation {
    return domainMutation(ROUTES.dns, 'PUT', { dns });
  },
  /** Removes the saved policy so the defaults apply. */
  reset(): DomainMutation {
    return domainMutation(ROUTES.dns, 'PUT', { reset: true });
  },
};
