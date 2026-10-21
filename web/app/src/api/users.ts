/* Managed users: accounts that authenticate on user inbounds and VPN services. */
import { domainMutation, postDomainRead, readDomain, registerRuntimeActionPath, type DomainMutation } from './control';

const ROUTES = {
  users: '/v1/domain/users',
  state: '/v1/domain/users/state',
  reset: '/v1/domain/users/reset-traffic',
  runtime: '/v1/domain/users/runtime',
  kick: '/v1/domain/users/kick',
  share: '/v1/domain/users/share',
} as const;

registerRuntimeActionPath(ROUTES.kick);

export type CredentialKind = 'password' | 'uuid' | 'shadowsocks-key' | 'wireguard-key' | 'local-binding';

export interface PublicUserCredential {
  enabled: boolean;
  kind: CredentialKind | string;
  method?: string;
  /** A secret is saved. The secret itself is never returned. */
  configured: boolean;
}

export interface PublicUser {
  version: number;
  id: string;
  username: string;
  enabled: boolean;
  comment?: string;
  /** Unix seconds; absent means no expiry. */
  expires_at?: number;
  traffic_limit_bytes?: number;
  upload_bytes_per_second?: number;
  download_bytes_per_second?: number;
  max_sessions?: number;
  traffic_reset_generation?: number;
  inbound_ids: string[];
  route_intent_id?: string;
  credentials: Record<string, PublicUserCredential>;
}

export interface ManagedInbound {
  id: string;
  name?: string;
  protocol: string;
  /** Key of the user credential this inbound consumes. */
  credential_protocol: string;
  credential_kind: CredentialKind | string;
  method?: string;
  listen?: string;
  enabled: boolean;
}

export interface UserVPNService {
  id: string;
  protocol: string;
  credential_kind: CredentialKind | string;
  enabled: boolean;
  user_ids: string[];
}

export interface UsersResponse {
  ok: true;
  revision: number;
  users: PublicUser[];
  managed_inbounds: ManagedInbound[];
  vpn_services: UserVPNService[];
  route_intents: { id: string; enabled: boolean }[];
  max_users: number;
}

export interface UserUsage {
  user_id: string;
  usage_revision: number;
  upload_bytes: number;
  download_bytes: number;
  imported_bytes?: number;
  uncertain_bytes: number;
  reserved_bytes: number;
  reset_generation: number;
  charged_bytes: number;
  active_sessions: number;
  healthy: boolean;
}

export interface UserSession {
  id: string;
  user_id: string;
  inbound_id: string;
  network: string;
  source?: string;
  target: string;
  started_at: string;
  metered_upload_bytes: number;
  metered_download_bytes: number;
  metering_healthy: boolean;
}

export interface UserRuntimeResponse {
  ok: true;
  id: string;
  usage: UserUsage[] | null;
  sessions: UserSession[] | null;
  observed_at: string;
}

export interface UserCredentialInput {
  enabled: boolean;
  kind: string;
  /** Empty keeps the saved secret (same kind and method only). */
  secret?: string;
  method?: string;
}

export interface UserInput {
  id: string;
  username: string;
  enabled: boolean;
  comment?: string;
  expires_at?: number;
  traffic_limit_bytes?: number;
  upload_bytes_per_second?: number;
  download_bytes_per_second?: number;
  max_sessions?: number;
  inbound_ids: string[];
  route_intent_id?: string;
  credentials: Record<string, UserCredentialInput>;
}

export function getUsers(): Promise<UsersResponse> {
  return readDomain<UsersResponse>(ROUTES.users).then((read) => ({
    ...read,
    users: read.users ?? [],
    managed_inbounds: read.managed_inbounds ?? [],
    vpn_services: (read.vpn_services ?? []).map((vpn) => ({ ...vpn, user_ids: vpn.user_ids ?? [] })),
    route_intents: read.route_intents ?? [],
  }));
}

/** Usage and sessions from the running daemon. An empty ID reads every user. */
export function getUserRuntime(id = ''): Promise<UserRuntimeResponse> {
  return postDomainRead<UserRuntimeResponse>(ROUTES.runtime, { id });
}

export interface UserShareInput {
  id: string;
  inbound_id: string;
  host: string;
  port: number;
  format: 'url' | 'client-json';
  name?: string;
  server_name?: string;
}

/** Reveals a client link carrying the user's credential. Not cached, not journaled in full. */
export function getUserShare(input: UserShareInput): Promise<{ ok: true; format: string; share: string }> {
  return postDomainRead(ROUTES.share, { ...input });
}

export const userMutations = {
  put(user: UserInput, create: boolean): DomainMutation {
    const secrets = Object.values(user.credentials).map((c) => c.secret ?? '').filter(Boolean);
    return domainMutation(ROUTES.users, 'PUT', { create, user }, secrets);
  },
  state(id: string, enabled: boolean): DomainMutation {
    return domainMutation(ROUTES.state, 'PATCH', { id, enabled });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.users, 'DELETE', { id });
  },
  resetTraffic(id: string): DomainMutation {
    return domainMutation(ROUTES.reset, 'POST', { id });
  },
  /** Disconnects one session, or every session of the user when sessionId is empty. */
  kick(id: string, sessionId = ''): DomainMutation {
    return domainMutation(ROUTES.kick, 'POST', { id, session_id: sessionId });
  },
};
