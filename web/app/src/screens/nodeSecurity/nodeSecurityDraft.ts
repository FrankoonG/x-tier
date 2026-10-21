/* Pure draft logic for node security bindings. */
import type { CredentialMode, NodeSecurityBinding, NodeSecurityEntry } from '../../api/nodeSecurity.ts';
import type { Direction, InboundConfig, PeerConfig } from '../../api/types.ts';
import { BOOK_ID_PATTERN, ID_PATTERN, RUNTIME_ID_PATTERN } from '../network/address.ts';

export const CREDENTIAL_MODE_LABEL: Record<CredentialMode, string> = { '': 'Default', static: 'Static', pairwise: 'Pairwise' };

export interface BindingDraft {
  id: string;
  peerName: string;
  bookId: string;
  credentialMode: CredentialMode;
  localInboundId: string;
  remoteInboundId: string;
  expectedRuntime: string;
  enabled: boolean;
  /** Off unless the operator consents. A replace that leaves it off withdraws consent. */
  allowRelay: boolean;
}

export const acceptsInbound = (direction: Direction) => direction === 'inbound' || direction === 'bidirectional';
export const dialsOutbound = (direction: Direction) => direction === 'outbound' || direction === 'bidirectional';

export function newBindingDraft(existing: NodeSecurityEntry | null): BindingDraft {
  const binding = existing?.binding;
  return {
    id: existing?.id ?? '',
    peerName: binding?.peer_name ?? '',
    bookId: binding?.book_id ?? '',
    credentialMode: binding?.credential_mode ?? '',
    localInboundId: binding?.local_inbound_id ?? '',
    remoteInboundId: binding?.remote_inbound_id ?? '',
    expectedRuntime: binding?.expected_runtime_instance_id ?? '',
    enabled: binding?.enabled ?? true,
    allowRelay: binding?.allow_relay ?? false,
  };
}

/** Local carriers a binding may name: one node-purpose VLESS inbound without native settings. */
export function nodeCarriers(inbounds: readonly InboundConfig[]): InboundConfig[] {
  return inbounds.filter((inbound) => inbound.purpose === 'node' && (inbound.protocol ?? '') === 'vless' && !inbound.native
    && !inbound.managed_users && !inbound.xray_profile_id && !inbound.exit_peer && !inbound.route_intent_id
    && (inbound.id || inbound.kind === 'node-vless'));
}

export const carrierId = (inbound: InboundConfig) => inbound.id || inbound.kind || '';

/** Builds the binding, or throws an operator-facing message. */
export function buildBinding(
  draft: BindingDraft,
  existing: NodeSecurityEntry | null,
  catalog: { peers: readonly PeerConfig[]; inbounds: readonly InboundConfig[]; bindings: readonly NodeSecurityEntry[] },
): { id: string; binding: NodeSecurityBinding } {
  const id = existing ? existing.id : draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error('The ID must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).');
  const matches = catalog.peers.filter((peer) => peer.name === draft.peerName);
  if (!matches.length) throw new Error('Choose the peer this binding secures.');
  if (matches.length > 1) throw new Error('That peer name appears more than once.');
  const peer = matches[0]!;
  if (!/^xtier-v2-ed25519-[a-z2-7]{52}$/.test(peer.node_id)) throw new Error(`${peer.name} has no node identity yet.`);
  const other = catalog.bindings.find((entry) => entry.binding.peer_name === peer.name && entry.id !== id);
  if (other) throw new Error(`${peer.name} is already bound by ${other.id}.`);
  const bookId = draft.bookId.trim().toLowerCase();
  if (!BOOK_ID_PATTERN.test(bookId) || /^0+$/.test(bookId)) throw new Error('Choose the address book (a 64-character hex ID).');

  const binding: NodeSecurityBinding = { mode: 'direct-v1', book_id: bookId, peer_name: peer.name, enabled: draft.enabled };
  if (draft.credentialMode) binding.credential_mode = draft.credentialMode;
  if (acceptsInbound(peer.direction)) {
    if (!nodeCarriers(catalog.inbounds).some((inbound) => carrierId(inbound) === draft.localInboundId)) {
      throw new Error(`${peer.name} dials this node: choose the node inbound it arrives on.`);
    }
    binding.local_inbound_id = draft.localInboundId;
  }
  if (dialsOutbound(peer.direction)) {
    if (!ID_PATTERN.test(draft.remoteInboundId.trim())) throw new Error(`This node dials ${peer.name}: enter the inbound ID on that node.`);
    const runtime = draft.expectedRuntime.trim().toLowerCase();
    if (!RUNTIME_ID_PATTERN.test(runtime) || /^0+$/.test(runtime)) throw new Error('Enter the peer’s runtime instance ID (32 hex characters).');
    binding.remote_inbound_id = draft.remoteInboundId.trim();
    binding.expected_runtime_instance_id = runtime;
  }
  // Always explicit: omitting it on replace would silently withdraw consent.
  binding.allow_relay = draft.allowRelay;
  return { id, binding };
}
