/* Pure draft logic for connectivity profiles and the probe tool. */
import type {
  ConnectivityProfile, ConnectivityProfileInput, InterfaceSource, MappingLease, MappingProtocol, MappingTransport, ProbeInput,
} from '../../api/connectivity.ts';
import type { InboundConfig } from '../../api/types.ts';
import { ID_PATTERN, canonicalAddrPort, portNumber } from '../network/address.ts';

export const PROTOCOL_LABEL: Record<MappingProtocol, string> = { pcp: 'PCP', nat_pmp: 'NAT-PMP', upnp: 'UPnP' };
export const GATEWAY_PORT = 5351;
export const LIFETIME = { min: 30, max: 3600, default: 60 } as const;

export interface ProfileDraft {
  id: string;
  protocol: MappingProtocol;
  /** The daemon only creates mappings for TCP, so new profiles start there. */
  transport: MappingTransport;
  sourceKey: string;
  gateway: string;
  deviceUrl: string;
  internalPort: string;
  externalPort: string;
  inboundId: string;
  lifetime: string;
  enabled: boolean;
  trustedNetwork: boolean;
}

const family = (address: string) => (address.includes(':') ? 6 : 4);
const portOf = (endpoint: string) => {
  const at = endpoint.lastIndexOf(':');
  return at < 0 ? '' : endpoint.slice(at + 1);
};

/** Sources the daemon can bind: up, not excluded. */
export function usableSources(sources: readonly InterfaceSource[]): InterfaceSource[] {
  return sources.filter((source) => source.up && !source.excluded_reason);
}

/** The inventory entry a saved profile was resolved from, if it still exists. */
export function sourceKeyFor(selection: { interface_index: number; address: string } | undefined, sources: readonly InterfaceSource[]): string {
  if (!selection) return '';
  return sources.find((source) => source.interface_index === selection.interface_index && source.address === selection.address)?.key ?? '';
}

export function newProfileDraft(id: string, existing: ConnectivityProfile | null, sources: readonly InterfaceSource[]): ProfileDraft {
  const fallback = usableSources(sources).find((source) => source.default_candidate && family(source.address) === 4);
  return {
    id,
    protocol: existing?.protocol ?? 'pcp',
    transport: existing?.transport ?? 'tcp',
    sourceKey: existing ? sourceKeyFor(existing.source, sources) : fallback?.key ?? '',
    gateway: existing?.gateway ?? '',
    deviceUrl: existing?.device_url ?? '',
    internalPort: existing ? portOf(existing.internal) : '',
    externalPort: existing ? String(existing.external_port) : '',
    inboundId: existing?.inbound_id ?? '',
    lifetime: String(existing?.lifetime_seconds ?? LIFETIME.default),
    enabled: existing?.enabled ?? true,
    trustedNetwork: existing?.trusted_network ?? false,
  };
}

/** Builds the write request, or throws an operator-facing message. */
export function buildProfileInput(
  draft: ProfileDraft,
  existingId: string | null,
  catalog: { sources: readonly InterfaceSource[]; inboundIds: readonly string[] },
): ConnectivityProfileInput {
  const id = existingId ?? draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error('The ID must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).');
  const source = catalog.sources.find((item) => item.key === draft.sourceKey);
  if (!source) throw new Error('Choose the local source address.');
  if (!source.up || source.excluded_reason) throw new Error(`${source.address} on ${source.interface_name} cannot be used (${(source.excluded_reason ?? 'interface down').replaceAll('_', ' ')}).`);
  const sourceFamily = family(source.address);
  if ((draft.protocol === 'nat_pmp' || draft.protocol === 'upnp') && sourceFamily !== 4) {
    throw new Error(`${PROTOCOL_LABEL[draft.protocol]} maps IPv4 only. Choose an IPv4 source.`);
  }
  const gateway = canonicalAddrPort(draft.gateway);
  if (!gateway) throw new Error('The gateway must be an IP address and port, for example 192.168.1.1:5351.');
  if (gateway.family !== sourceFamily) throw new Error('The gateway and the source must be the same IP family.');
  let deviceUrl: string | undefined;
  if (draft.protocol === 'upnp') {
    let url: URL;
    try { url = new URL(draft.deviceUrl.trim()); } catch { throw new Error('Enter the gateway’s UPnP device URL.'); }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error('The device URL must use http or https.');
    if (url.username || url.password || url.hash) throw new Error('The device URL cannot carry a user name, password or fragment.');
    if (url.hostname.replace(/^\[|\]$/g, '') !== gateway.host) throw new Error('The device URL must point at the gateway address.');
    deviceUrl = draft.deviceUrl.trim();
  } else if (gateway.port !== GATEWAY_PORT) {
    throw new Error(`${PROTOCOL_LABEL[draft.protocol]} gateways listen on port ${GATEWAY_PORT}.`);
  }
  const internal = portNumber(draft.internalPort);
  if (internal === null) throw new Error('The internal port must be 1 to 65535.');
  const external = portNumber(draft.externalPort);
  if (external === null) throw new Error('The external port must be 1 to 65535.');
  const lifetime = Number(draft.lifetime.trim());
  if (!Number.isInteger(lifetime) || lifetime < LIFETIME.min || lifetime > LIFETIME.max) {
    throw new Error(`The lease lifetime must be ${LIFETIME.min} to ${LIFETIME.max} seconds.`);
  }
  if (!catalog.inboundIds.includes(draft.inboundId)) throw new Error('Choose the inbound this mapping exposes.');
  return {
    id, protocol: draft.protocol, transport: draft.transport, gateway: gateway.text, source: source.address,
    interface_index: source.interface_index, internal_port: internal, external_port: external, inbound_id: draft.inboundId,
    lifetime_seconds: lifetime, ...(deviceUrl ? { device_url: deviceUrl } : {}), enabled: draft.enabled, trusted_network: draft.trustedNetwork,
  };
}

/** A node inbound a mapping can expose: enabled, node purpose, with a TLS certificate. */
export function mappableInbound(inbound: InboundConfig): boolean {
  return inbound.enabled && inbound.purpose === 'node' && !!inbound.certificate_id;
}

/**
 * Why a profile cannot hold a mapping yet, or null when it can. With the
 * inbound list it also checks what the daemon will: the inbound is an enabled
 * node TLS inbound listening on the internal port (any address or the source).
 */
export function mappingBlocker(profile: ConnectivityProfile, inbounds?: readonly InboundConfig[]): string | null {
  if (!profile.enabled) return 'The profile is disabled.';
  if (!profile.trusted_network) return 'The profile is not marked as a trusted network.';
  if (profile.transport !== 'tcp') return 'The daemon maps TCP only.';
  if (!inbounds) return null;
  const inbound = inbounds.find((item) => item.id === profile.inbound_id);
  if (!inbound) return `Inbound ${profile.inbound_id} no longer exists.`;
  if (!mappableInbound(inbound)) return `${profile.inbound_id} must be an enabled node inbound with a TLS certificate.`;
  const listen = canonicalAddrPort(inbound.listen);
  const internal = canonicalAddrPort(profile.internal);
  const unspecified = /^(0\.0\.0\.0|\[::\]):/.test(inbound.listen.trim());
  if (!listen || !internal || listen.port !== internal.port || listen.family !== internal.family
    || (!unspecified && listen.host !== internal.host)) {
    return `${profile.inbound_id} listens on ${inbound.listen}, not on ${profile.internal}.`;
  }
  return null;
}

/** The configured profile a lease belongs to, matched by value as the daemon does. */
export function leaseProfileId(lease: MappingLease, profiles: Record<string, ConnectivityProfile>): string | null {
  const wanted = JSON.stringify(lease.profile);
  for (const [id, profile] of Object.entries(profiles)) {
    if (JSON.stringify(profile) === wanted) return id;
  }
  return null;
}

export interface ProbeDraft { helper: string; sourceKey: string; sourcePort: string }

export function buildProbe(draft: ProbeDraft, sources: readonly InterfaceSource[]): ProbeInput {
  const helper = canonicalAddrPort(draft.helper);
  if (!helper) throw new Error('The helper must be an IP address and port, for example 198.51.100.7:3478.');
  const source = sources.find((item) => item.key === draft.sourceKey);
  if (!source) throw new Error('Choose the local source address.');
  if (helper.family !== family(source.address)) throw new Error('The helper and the source must be the same IP family.');
  let sourcePort: number | undefined;
  if (draft.sourcePort.trim()) {
    const port = portNumber(draft.sourcePort);
    if (port === null) throw new Error('The source port must be 1 to 65535, or empty for any.');
    sourcePort = port;
  }
  return { helper: helper.text, source: source.address, interface_index: source.interface_index, ...(sourcePort ? { source_port: sourcePort } : {}) };
}
