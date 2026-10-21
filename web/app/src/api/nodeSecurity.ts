/* Node security bindings: which address book authenticates a directly managed peer. */
import { domainMutation, postDomainRead, readDomain, type DomainMutation } from './control';

const ROUTES = {
  nodeSecurity: '/v1/domain/node-security',
  status: '/v1/domain/node-security/status',
} as const;

export type CredentialMode = '' | 'static' | 'pairwise';

export interface NodeSecurityBinding {
  credential_mode?: CredentialMode;
  version?: number;
  mode: 'direct-v1';
  book_id: string;
  peer_name: string;
  local_inbound_id?: string;
  remote_inbound_id?: string;
  expected_runtime_instance_id?: string;
  enabled: boolean;
  /** Explicit consent for other nodes to relay through this one. Omitted means no. */
  allow_relay?: boolean;
}

export interface NodeSecurityEntry {
  id: string;
  binding: NodeSecurityBinding;
}

export interface NodeSecurityResponse {
  ok: true;
  revision: number;
  max_bindings: number;
  runtime_checked: false;
  book_authorization_checked: false;
  bindings: NodeSecurityEntry[];
}

export interface NodeSecurityBindingStatus {
  id: string;
  state: string;
  reason?: string;
  dial_state: string;
  accept_state: string;
}

export interface NodeSecurityStatusResponse {
  ok: true;
  id: string;
  observed_at: string;
  node_security: { applied_revision: number; bindings: NodeSecurityBindingStatus[] | null };
}

export function getNodeSecurity(): Promise<NodeSecurityResponse> {
  return readDomain<NodeSecurityResponse>(ROUTES.nodeSecurity).then((read) => ({ ...read, bindings: read.bindings ?? [] }));
}

/** An empty ID reports every applied binding. */
export function getNodeSecurityStatus(id = ''): Promise<NodeSecurityStatusResponse> {
  return postDomainRead<NodeSecurityStatusResponse>(ROUTES.status, { id }).then((read) => ({
    ...read,
    node_security: { ...read.node_security, bindings: read.node_security?.bindings ?? [] },
  }));
}

export const nodeSecurityMutations = {
  put(id: string, binding: NodeSecurityBinding, create: boolean): DomainMutation {
    return domainMutation(ROUTES.nodeSecurity, 'PUT', { create, id, binding });
  },
  remove(id: string): DomainMutation {
    return domainMutation(ROUTES.nodeSecurity, 'DELETE', { id });
  },
};
