/* Connectivity: gateway port-mapping profiles, the host's interfaces, mapping
 * leases owned by the daemon, and a diagnostic STUN probe. */
import { domainMutation, postDomainRead, readDomain, registerRuntimeActionPath, type DomainMutation } from './control';

const ROUTES = {
  profiles: '/v1/domain/connectivity',
  interfaces: '/v1/domain/connectivity/interfaces',
  probe: '/v1/domain/connectivity/probe',
  mappings: '/v1/domain/connectivity/mappings',
  mappingStatus: '/v1/domain/connectivity/mappings/status',
} as const;

// Add, renew and remove change daemon-owned leases, not configuration.
registerRuntimeActionPath(ROUTES.mappings);

export type MappingProtocol = 'pcp' | 'nat_pmp' | 'upnp';
export type MappingTransport = 'udp' | 'tcp';

export interface SourceSelection {
  interface_index: number;
  address: string;
  generation: string;
}

export interface ConnectivityProfile {
  enabled: boolean;
  trusted_network: boolean;
  protocol: MappingProtocol;
  transport: MappingTransport;
  gateway: string;
  device_url?: string;
  source: SourceSelection;
  /** `address:port` on this host. */
  internal: string;
  external_port: number;
  lifetime_seconds: number;
  inbound_id: string;
}

export interface ConnectivityResponse {
  ok: true;
  revision: number;
  max_profiles: number;
  profiles: Record<string, ConnectivityProfile>;
}

export interface ConnectivityProfileInput {
  id: string;
  protocol: MappingProtocol;
  transport: MappingTransport;
  gateway: string;
  source: string;
  interface_index: number;
  internal_port: number;
  external_port: number;
  inbound_id: string;
  lifetime_seconds: number;
  device_url?: string;
  enabled: boolean;
  trusted_network: boolean;
}

export interface InterfaceSource {
  key: string;
  interface_index: number;
  interface_name: string;
  address: string;
  prefix_bits: number;
  mtu: number;
  up: boolean;
  generation: string;
  default_candidate: boolean;
  excluded_reason?: string;
}

export interface InterfacesResponse {
  ok: true;
  scope: 'host-local';
  inventory: { observed_at: string; generation: string; sources: InterfaceSource[] | null };
}

export interface ProbeObservation {
  source: SourceSelection;
  local: string;
  observer: string;
  mapped: string;
  observed_at: string;
  valid_until: string;
  peer_verified: false;
}

export interface ProbeResponse {
  ok: true;
  observation: ProbeObservation;
  socket_retained: false;
  candidate_usable: false;
}

export interface MappingHandle {
  id: string;
  owner_generation: string;
  fence: number;
}

export interface MappingLease {
  handle: MappingHandle;
  profile: ConnectivityProfile;
  inbound_generation: string;
  state: 'preparing' | 'active' | 'uncertain' | 'recovery_required' | 'expired' | 'removed' | string;
  external: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
  gateway_expires_at: string;
  renew_after: string;
  peer_verified: boolean;
  last_error?: string;
}

export interface MappingStatusResponse {
  ok: true;
  observed_at: string;
  leases: MappingLease[];
}

export interface ProbeInput {
  helper: string;
  source: string;
  interface_index: number;
  source_port?: number;
}

export function getConnectivity(): Promise<ConnectivityResponse> {
  return readDomain<ConnectivityResponse>(ROUTES.profiles).then((read) => ({ ...read, profiles: read.profiles ?? {} }));
}

export function getInterfaces(): Promise<InterfacesResponse> {
  return readDomain<InterfacesResponse>(ROUTES.interfaces).then((read) => ({
    ...read, inventory: { ...read.inventory, sources: read.inventory?.sources ?? [] },
  }));
}

/** A diagnostic read: one STUN request from the chosen source, then the socket closes. */
export function probe(input: ProbeInput): Promise<ProbeResponse> {
  return postDomainRead<ProbeResponse>(ROUTES.probe, { ...input });
}

export function getMappings(): Promise<MappingStatusResponse> {
  return postDomainRead<MappingStatusResponse>(ROUTES.mappingStatus, {}).then((read) => ({ ...read, leases: read.leases ?? [] }));
}

export const connectivityMutations = {
  put(profile: ConnectivityProfileInput, create: boolean): DomainMutation {
    return domainMutation(ROUTES.profiles, 'PUT', { create, profile });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.profiles, 'DELETE', { id });
  },
  addMapping(id: string, profileId: string): DomainMutation {
    return domainMutation(ROUTES.mappings, 'POST', { id, profile_id: profileId });
  },
  renewMapping(handle: MappingHandle): DomainMutation {
    return domainMutation(ROUTES.mappings, 'PATCH', { ...handle });
  },
  removeMapping(handle: MappingHandle): DomainMutation {
    return domainMutation(ROUTES.mappings, 'DELETE', { ...handle });
  },
};
