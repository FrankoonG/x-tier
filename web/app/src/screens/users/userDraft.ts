/* Pure draft logic for the user editor: no React, unit-tested. */
import type { ManagedInbound, PublicUser, UserCredentialInput, UserInput, UsersResponse, UserVPNService } from '../../api/users.ts';
import { translate } from '../../i18n/core.ts';
import type { MessageKey } from '../../i18n/en.ts';

/** The screen's `t`; English when omitted, which is what the tests read. */
export type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

export const ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const MAX_NUMERIC = 2 ** 53 - 1;
const MAX_EXPIRY = 253402300799;

/** One credential the editor must ask for, keyed by credential protocol. */
export interface CredentialSlot {
  protocol: string;
  kind: string;
  method?: string;
  /** Inbound and VPN names that consume this credential. */
  usedBy: string[];
  /** A secret is already saved for this protocol, kind and method. */
  saved: boolean;
}

export interface CredentialDraft {
  secret: string;
  enabled: boolean;
}

export interface UserDraft {
  id: string;
  username: string;
  enabled: boolean;
  comment: string;
  inboundIds: string[];
  routeIntentId: string;
  trafficLimit: number | null;
  uploadRate: number | null;
  downloadRate: number | null;
  maxSessions: string;
  /** `YYYY-MM-DDTHH:mm` in local time, or '' for no expiry. */
  expires: string;
  credentials: Record<string, CredentialDraft>;
}

function pad(value: number): string {
  return String(value).padStart(2, '0');
}

export function expiryToLocal(seconds: number | undefined): string {
  if (!seconds) return '';
  const d = new Date(seconds * 1000);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function localToExpiry(value: string, t: Translate = english): number | undefined {
  if (!value) return undefined;
  const ms = new Date(value).getTime();
  if (!Number.isFinite(ms)) throw new Error(t('users.err.expiryInvalid'));
  return Math.floor(ms / 1000);
}

export function newUserDraft(existing: PublicUser | null): UserDraft {
  const credentials: Record<string, CredentialDraft> = {};
  for (const [protocol, credential] of Object.entries(existing?.credentials ?? {})) {
    credentials[protocol] = { secret: '', enabled: credential.enabled };
  }
  return {
    id: existing?.id ?? '',
    username: existing?.username ?? '',
    enabled: existing?.enabled ?? true,
    comment: existing?.comment ?? '',
    inboundIds: [...(existing?.inbound_ids ?? [])],
    routeIntentId: existing?.route_intent_id ?? '',
    trafficLimit: existing?.traffic_limit_bytes ?? null,
    uploadRate: existing?.upload_bytes_per_second ?? null,
    downloadRate: existing?.download_bytes_per_second ?? null,
    maxSessions: existing?.max_sessions ? String(existing.max_sessions) : '',
    expires: expiryToLocal(existing?.expires_at),
    credentials,
  };
}

/** VPN services this user is bound to (bindings are owned by the VPN side). */
export function boundVPNs(userId: string, vpns: readonly UserVPNService[]): UserVPNService[] {
  return userId ? vpns.filter((vpn) => vpn.user_ids.includes(userId)) : [];
}

/**
 * The credentials the selected inbounds and bound VPN services require, in a
 * stable order. Two inbounds of the same protocol share one credential.
 */
export function credentialSlots(
  draft: UserDraft,
  existing: PublicUser | null,
  catalog: Pick<UsersResponse, 'managed_inbounds' | 'vpn_services'>,
): CredentialSlot[] {
  const slots = new Map<string, CredentialSlot>();
  const add = (protocol: string, kind: string, method: string | undefined, name: string) => {
    const slot = slots.get(protocol);
    if (slot) {
      slot.usedBy.push(name);
      return;
    }
    const saved = existing?.credentials[protocol];
    slots.set(protocol, {
      protocol, kind, method, usedBy: [name],
      saved: !!saved?.configured && saved.kind === kind && (saved.method ?? '') === (method ?? ''),
    });
  };
  for (const id of draft.inboundIds) {
    const inbound = catalog.managed_inbounds.find((item) => item.id === id);
    if (inbound) add(inbound.credential_protocol, inbound.credential_kind, inbound.method, inbound.name || inbound.id);
  }
  for (const vpn of boundVPNs(draft.id, catalog.vpn_services)) {
    add(vpn.protocol, vpn.credential_kind, undefined, vpn.id);
  }
  return [...slots.values()].sort((a, b) => a.protocol.localeCompare(b.protocol));
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function base64Bytes(value: string): number | null {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) return null;
  try {
    return atob(value).length;
  } catch {
    return null;
  }
}

/** Validates a newly entered secret for a slot; returns an operator-facing message or null. */
export function secretProblem(slot: CredentialSlot, secret: string, t: Translate = english): string | null {
  if (!secret) return null;
  if (secret.trim() !== secret) return t('users.err.secretSpaces');
  switch (slot.kind) {
    case 'uuid':
      return UUID.test(secret) ? null : t('users.err.uuid');
    case 'shadowsocks-key': {
      const want = slot.method === '2022-blake3-aes-128-gcm' ? 16 : 32;
      return base64Bytes(secret) === want ? null : t('users.err.ssKey', { bytes: want });
    }
    case 'wireguard-key':
      return base64Bytes(secret) === 32 ? null : t('users.err.wgKey');
    case 'local-binding':
      return ID_PATTERN.test(secret) ? null : t('users.err.tunBinding');
    default:
      return secret.length > 255 ? t('users.err.secretLength') : null;
  }
}

export function generateSecret(slot: CredentialSlot): string | null {
  const bytes = (n: number) => {
    const out = new Uint8Array(n);
    crypto.getRandomValues(out);
    return out;
  };
  const b64 = (raw: Uint8Array) => btoa(String.fromCharCode(...raw));
  switch (slot.kind) {
    case 'uuid':
      return crypto.randomUUID();
    case 'shadowsocks-key':
      return b64(bytes(slot.method === '2022-blake3-aes-128-gcm' ? 16 : 32));
    case 'password':
      return b64(bytes(18)).replace(/[+/=]/g, '').slice(0, 24);
    default:
      // WireGuard keys belong to the client; TUN bindings name an inbound.
      return null;
  }
}

/** Builds the write request, or throws an operator-facing message. */
export function buildUserInput(
  draft: UserDraft,
  existing: PublicUser | null,
  catalog: Pick<UsersResponse, 'managed_inbounds' | 'vpn_services'>,
  t: Translate = english,
): UserInput {
  const id = existing ? existing.id : draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error(t('users.err.id'));
  const username = draft.username;
  if (!username || username.trim() !== username) throw new Error(t('users.err.username'));
  if ([...username].length > 128 || username.includes(':') || /\p{Cc}/u.test(username)) {
    throw new Error(t('users.err.usernameChars'));
  }
  const comment = draft.comment.trim();
  if ([...comment].length > 1024 || /\p{Cc}/u.test(comment)) throw new Error(t('users.err.comment'));
  const sessions = draft.maxSessions.trim();
  if (sessions && (!/^\d+$/.test(sessions) || Number(sessions) > 65535)) throw new Error(t('users.err.sessions'));
  const ranges = [['users.err.trafficRange', draft.trafficLimit], ['users.err.uploadRange', draft.uploadRate], ['users.err.downloadRange', draft.downloadRate]] as const;
  for (const [message, value] of ranges) {
    if (value !== null && (!Number.isInteger(value) || value < 0 || value > MAX_NUMERIC)) throw new Error(t(message));
  }
  const expiresAt = localToExpiry(draft.expires, t);
  if (expiresAt !== undefined && (expiresAt <= 0 || expiresAt >= MAX_EXPIRY)) throw new Error(t('users.err.expiryRange'));

  const slots = credentialSlots({ ...draft, id }, existing, catalog);
  const credentials: Record<string, UserCredentialInput> = {};
  // Credentials no longer required by any binding are kept as saved: removing
  // an inbound must not silently destroy a secret that is reused elsewhere.
  for (const [protocol, credential] of Object.entries(existing?.credentials ?? {})) {
    credentials[protocol] = { enabled: draft.credentials[protocol]?.enabled ?? credential.enabled, kind: credential.kind, ...(credential.method ? { method: credential.method } : {}) };
  }
  for (const slot of slots) {
    const entry = draft.credentials[slot.protocol] ?? { secret: '', enabled: true };
    const problem = secretProblem(slot, entry.secret, t);
    if (problem) throw new Error(t('users.err.credential', { protocol: slot.protocol, problem }));
    if (!entry.secret && !slot.saved) throw new Error(t('users.err.credentialMissing', { protocol: slot.protocol, usedBy: slot.usedBy.join(', ') }));
    credentials[slot.protocol] = { enabled: entry.enabled, kind: slot.kind, ...(slot.method ? { method: slot.method } : {}), ...(entry.secret ? { secret: entry.secret } : {}) };
  }

  const inboundIds = draft.inboundIds.filter((value) => catalog.managed_inbounds.some((item) => item.id === value));
  // VPN memberships are part of inbound_ids too, and are owned by the VPN side.
  for (const vpn of boundVPNs(id, catalog.vpn_services)) {
    if (!inboundIds.includes(vpn.id) && existing?.inbound_ids.includes(vpn.id)) inboundIds.push(vpn.id);
  }
  return {
    id,
    username,
    enabled: draft.enabled,
    ...(comment ? { comment } : {}),
    ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
    ...(draft.trafficLimit ? { traffic_limit_bytes: draft.trafficLimit } : {}),
    ...(draft.uploadRate ? { upload_bytes_per_second: draft.uploadRate } : {}),
    ...(draft.downloadRate ? { download_bytes_per_second: draft.downloadRate } : {}),
    ...(sessions && Number(sessions) > 0 ? { max_sessions: Number(sessions) } : {}),
    inbound_ids: inboundIds,
    ...(draft.routeIntentId ? { route_intent_id: draft.routeIntentId } : {}),
    credentials,
  };
}

/** Share of the traffic limit already charged, 0..1, or null without a limit or reading. */
export function quotaShare(limit: number | undefined, charged: number | undefined): number | null {
  if (!limit || charged === undefined) return null;
  return Math.min(1, charged / limit);
}

export function isExpired(user: PublicUser, now = Date.now()): boolean {
  return !!user.expires_at && user.expires_at * 1000 <= now;
}

export type { ManagedInbound };
