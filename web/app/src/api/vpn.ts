/* VPN services: IPsec (L2TP, IKEv2) owned by the daemon, and WireGuard / TUN
 * services layered on a native inbound of the same ID. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  vpn: '/v1/domain/vpn',
  state: '/v1/domain/vpn/state',
  status: '/v1/domain/vpn/status',
  capabilities: '/v1/domain/vpn/capabilities',
} as const;

export type VPNProtocol = 'l2tp' | 'ikev2' | 'wireguard' | 'tun';
export type VPNAuth = 'mschapv2' | 'psk' | 'eap-mschapv2';

export interface VPNUserBinding {
  user_id: string;
  addresses: string[];
}

export interface VPNService {
  version: number;
  id: string;
  enabled: boolean;
  protocol: VPNProtocol;
  listen?: string;
  pool?: string;
  mtu?: number;
  dns?: string[];
  local_id?: string;
  auth?: VPNAuth;
  certificate_id?: string;
  /** A pre-shared key is saved. The key itself is never returned. */
  psk_configured: boolean;
  users: VPNUserBinding[];
}

export interface VPNResponse {
  ok: true;
  revision: number;
  max_services: number;
  runtime_checked: false;
  services: VPNService[];
}

export interface VPNServiceInput {
  id: string;
  enabled: boolean;
  protocol: VPNProtocol;
  listen?: string;
  pool?: string;
  mtu?: number;
  dns?: string[];
  local_id?: string;
  auth?: VPNAuth;
  certificate_id?: string;
  /** Write-only. Empty keeps the saved key while protocol and auth are unchanged. */
  psk?: string;
  users: VPNUserBinding[];
}

export interface VPNSession {
  id: string;
  service_id: string;
  user_id: string;
  protocol: string;
  interface: string;
  interface_index: number;
  address: string;
  started_at: string;
}

export interface VPNApplicationFlow {
  id: string;
  user_id: string;
  inbound_id?: string;
  network?: string;
  source?: string;
  target?: string;
  started_at: string;
  metered_upload_bytes: number;
  metered_download_bytes: number;
  metering_healthy: boolean;
}

/** IPsec status, or the WireGuard / TUN listener view. */
export interface VPNStatus {
  id: string;
  protocol: string;
  state: string;
  failure?: string;
  sessions?: VPNSession[];
  application_flows?: VPNApplicationFlow[];
  tunnel_count_observed?: false;
}

export interface VPNStatusResponse {
  ok: true;
  id: string;
  observed_at: string;
  status: VPNStatus;
}

/** IPsec reports what the host is missing; other protocols return a fixed descriptor. */
export interface VPNCapabilities {
  platform?: string;
  available?: boolean;
  missing?: string[];
  protocol?: string;
  identity?: string;
  ipv4?: boolean;
  ipv6?: boolean;
  application_networks?: string[];
  requires_exclusive_native_device?: boolean;
}

export interface VPNCapabilitiesResponse {
  ok: true;
  id: string;
  observed_at: string;
  capabilities: VPNCapabilities;
}

export function getVPN(): Promise<VPNResponse> {
  return readDomain<VPNResponse>(ROUTES.vpn).then((read) => ({
    ...read,
    services: (read.services ?? []).map((service) => ({
      ...service,
      dns: service.dns ?? [],
      users: (service.users ?? []).map((user) => ({ ...user, addresses: user.addresses ?? [] })),
    })),
  }));
}

export function getVPNStatus(id: string): Promise<VPNStatusResponse> {
  return postDomainRead<VPNStatusResponse>(ROUTES.status, { id }).then((read) => ({
    ...read,
    status: {
      ...read.status,
      ...(read.status.sessions !== undefined ? { sessions: read.status.sessions ?? [] } : {}),
      ...(read.status.application_flows !== undefined ? { application_flows: read.status.application_flows ?? [] } : {}),
    },
  }));
}

export function getVPNCapabilities(id: string): Promise<VPNCapabilitiesResponse> {
  return postDomainRead<VPNCapabilitiesResponse>(ROUTES.capabilities, { id });
}

export const vpnMutations = {
  put(service: VPNServiceInput, create: boolean): DomainMutation {
    return domainMutation(ROUTES.vpn, 'PUT', { create, service }, service.psk ? [service.psk] : undefined);
  },
  state(id: string, enabled: boolean): DomainMutation {
    return domainMutation(ROUTES.state, 'PATCH', { id, enabled });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.vpn, 'DELETE', { id });
  },
};
