/* Pure draft logic for VPN services and the per-user VPN credentials they need. */
import type { VPNAuth, VPNProtocol, VPNService, VPNServiceInput, VPNUserBinding } from '../../api/vpn.ts';
import type { PublicUser, UserInput } from '../../api/users.ts';
import type { InboundConfig } from '../../api/types.ts';
import { ID_PATTERN, canonicalCIDR, intToIPv4, ipv4ToInt, isPrivate4, isUsableUnicast4, parsePrefix4 } from '../network/address.ts';

export const PROTOCOL_LABEL: Record<VPNProtocol, string> = {
  l2tp: 'L2TP/IPsec',
  ikev2: 'IKEv2',
  wireguard: 'WireGuard',
  tun: 'TUN',
};

export const IPSEC: readonly VPNProtocol[] = ['l2tp', 'ikev2'];
export const isIPsec = (protocol: VPNProtocol) => IPSEC.includes(protocol);

/** The user credential kind a protocol consumes, keyed on the user by protocol name. */
export const CREDENTIAL_KIND: Record<VPNProtocol, 'password' | 'wireguard-key' | 'local-binding'> = {
  l2tp: 'password',
  ikev2: 'password',
  wireguard: 'wireguard-key',
  tun: 'local-binding',
};

export const CREDENTIAL_LABEL: Record<VPNProtocol, string> = {
  l2tp: 'Password',
  ikev2: 'Password',
  wireguard: 'Client public key',
  tun: 'Bound inbound',
};

export interface BindingDraft { userId: string; addresses: string }

export interface VPNDraft {
  id: string;
  protocol: VPNProtocol;
  enabled: boolean;
  listen: string;
  pool: string;
  mtu: string;
  dns: string[];
  localId: string;
  auth: VPNAuth;
  certificateId: string;
  /** Write-only. Empty keeps the saved key when protocol and auth are unchanged. */
  psk: string;
  users: BindingDraft[];
}

export function defaultAuth(protocol: VPNProtocol): VPNAuth | undefined {
  if (protocol === 'l2tp') return 'mschapv2';
  if (protocol === 'ikev2') return 'eap-mschapv2';
  return undefined;
}

export function newVPNDraft(existing: VPNService | null): VPNDraft {
  const protocol = existing?.protocol ?? 'l2tp';
  return {
    id: existing?.id ?? '',
    protocol,
    enabled: existing?.enabled ?? true,
    listen: existing?.listen ?? '',
    pool: existing?.pool ?? '',
    mtu: existing?.mtu ? String(existing.mtu) : '',
    dns: [...(existing?.dns ?? [])],
    localId: existing?.local_id ?? '',
    auth: existing?.auth ?? defaultAuth(protocol) ?? 'mschapv2',
    certificateId: existing?.certificate_id ?? '',
    psk: '',
    users: (existing?.users ?? []).map((user) => ({ userId: user.user_id, addresses: user.addresses.join(', ') })),
  };
}

/** A switch of protocol keeps what still applies and resets the rest. */
export function withProtocol(draft: VPNDraft, protocol: VPNProtocol): VPNDraft {
  return { ...draft, protocol, auth: defaultAuth(protocol) ?? draft.auth, ...(protocol === 'l2tp' ? { certificateId: '' } : {}) };
}

/** The saved PSK is kept only while protocol and auth stay as saved. */
export function pskSaved(draft: VPNDraft, existing: VPNService | null): boolean {
  return !!existing?.psk_configured && existing.protocol === draft.protocol && existing.auth === draft.auth;
}

/** Native inbounds a WireGuard or TUN service can attach to: user purpose, same protocol. */
export function attachableInbounds(protocol: VPNProtocol, inbounds: readonly InboundConfig[]): InboundConfig[] {
  return inbounds.filter((inbound) => inbound.id && inbound.purpose === 'user' && inbound.native
    && (inbound.protocol ?? inbound.kind) === protocol);
}

export type CredentialState = 'saved' | 'disabled' | 'missing' | 'mismatch';

/** Whether a user can be bound: VPN logins use the user's credential named after the protocol. */
export function credentialState(user: PublicUser | undefined, protocol: VPNProtocol): CredentialState {
  const credential = user?.credentials[protocol];
  if (!credential || !credential.configured) return 'missing';
  if (credential.kind !== CREDENTIAL_KIND[protocol] || credential.method) return 'mismatch';
  return credential.enabled ? 'saved' : 'disabled';
}

function splitList(value: string): string[] {
  return value.split(/[\s,]+/).map((item) => item.trim()).filter(Boolean);
}

/** Builds the write request, or throws an operator-facing message. */
export function buildVPNInput(
  draft: VPNDraft,
  existing: VPNService | null,
  catalog: { users: readonly PublicUser[]; inbounds: readonly InboundConfig[]; certificateIds: readonly string[] },
): VPNServiceInput {
  const id = existing ? existing.id : draft.id.trim();
  if (!ID_PATTERN.test(id)) throw new Error('The ID must start with a letter or digit and use letters, digits, ".", "_" or "-" (64 at most).');
  const protocol = draft.protocol;
  const ipsec = isIPsec(protocol);
  const input: VPNServiceInput = { id, enabled: draft.enabled, protocol, users: [] };
  let pool: ReturnType<typeof parsePrefix4> = null;

  if (ipsec) {
    const listen = ipv4ToInt(draft.listen);
    if (listen === null || !isUsableUnicast4(listen)) throw new Error('Listen must be one IPv4 address of this host, for example 203.0.113.10.');
    input.listen = intToIPv4(listen);
    pool = parsePrefix4(draft.pool);
    if (!pool || pool.bits < 16 || pool.bits > 30 || pool.address !== pool.network + 1 || !isPrivate4(pool.address)) {
      throw new Error('The pool must be a private IPv4 network written as its first address, /16 to /30, for example 10.10.0.1/24.');
    }
    input.pool = `${intToIPv4(pool.address)}/${pool.bits}`;
    if (draft.mtu.trim()) {
      const mtu = Number(draft.mtu.trim());
      if (!Number.isInteger(mtu) || mtu < 576 || mtu > 9000) throw new Error('MTU must be 576 to 9000, or empty for the default.');
      input.mtu = mtu;
    }
    if (draft.dns.length > 2) throw new Error('At most two DNS servers.');
    input.dns = draft.dns.map((server) => {
      const value = ipv4ToInt(server);
      if (value === null || value === 0 || (value >>> 24) >= 224 && (value >>> 24) <= 239) throw new Error(`${server} is not a usable IPv4 DNS server.`);
      return intToIPv4(value);
    });
    const localId = draft.localId.trim();
    if (!localId || localId.length > 255 || /[%*?="\\\p{Cc}]/u.test(localId)) {
      throw new Error('Local ID is required and cannot contain % * ? = " or \\.');
    }
    input.local_id = localId;
    if (protocol === 'l2tp') {
      input.auth = 'mschapv2';
      if (draft.psk) {
        if (draft.psk.length > 255 || /\p{Cc}/u.test(draft.psk)) throw new Error('The pre-shared key must be at most 255 characters without control characters.');
        input.psk = draft.psk;
      } else if (!pskSaved(draft, existing)) {
        throw new Error('Enter the pre-shared key.');
      }
    } else if (draft.auth === 'eap-mschapv2') {
      input.auth = 'eap-mschapv2';
      if (!draft.certificateId) throw new Error('Choose the server certificate.');
      if (!catalog.certificateIds.includes(draft.certificateId)) throw new Error('The chosen certificate no longer exists.');
      input.certificate_id = draft.certificateId;
    } else {
      input.auth = 'psk';
    }
  } else if (!attachableInbounds(protocol, catalog.inbounds).some((inbound) => inbound.id === id)) {
    throw new Error(`A ${protocol === 'wireguard' ? 'WireGuard' : 'TUN'} service needs a native user inbound with the same ID.`);
  }

  if (protocol === 'tun' && draft.users.length > 1) throw new Error('A TUN service has one dedicated user.');
  const seen = new Set<string>();
  const taken: { label: string; network: number; broadcast: number }[] = [];
  input.users = draft.users.map((row, index): VPNUserBinding => {
    const where = `User ${index + 1}`;
    const user = catalog.users.find((item) => item.id === row.userId);
    if (!user) throw new Error(`${where}: choose a user.`);
    if (seen.has(user.id)) throw new Error(`${user.username} is listed twice.`);
    seen.add(user.id);
    const state = credentialState(user, protocol);
    if (state === 'missing' || state === 'mismatch') {
      throw new Error(`${user.username} has no ${PROTOCOL_LABEL[protocol]} credential. Set one first.`);
    }
    const raw = splitList(row.addresses);
    if (!raw.length || raw.length > 32) throw new Error(`${user.username}: enter 1 to 32 addresses.`);
    if (ipsec && raw.length !== 1) throw new Error(`${user.username}: an IPsec user has exactly one address.`);
    const addresses = raw.map((text) => {
      const cidr = canonicalCIDR(text.includes('/') ? text : `${text}/${text.includes(':') ? 128 : 32}`);
      if (!cidr) throw new Error(`${user.username}: ${text} is not an address or network.`);
      if (cidr.prefix4) {
        const { network, broadcast } = cidr.prefix4;
        if (!isUsableUnicast4(network)) throw new Error(`${user.username}: ${text} is not usable.`);
        if (ipsec && pool) {
          if (cidr.prefix4.bits !== 32 || network < pool.network || network > pool.broadcast
            || network === pool.address || network === pool.network || network === pool.broadcast) {
            throw new Error(`${user.username}: the address must be one host inside the pool, not its first, network or broadcast address.`);
          }
        }
        const clash = taken.find((other) => network <= other.broadcast && broadcast >= other.network);
        if (clash) throw new Error(`${user.username}: ${cidr.text} overlaps ${clash.label}.`);
        taken.push({ label: cidr.text, network, broadcast });
      } else if (ipsec) {
        throw new Error(`${user.username}: IPsec addresses are IPv4.`);
      }
      return cidr.text;
    });
    return { user_id: user.id, addresses };
  });
  return input;
}

/** The next free host in the pool, for a new IPsec binding row. */
export function suggestAddress(pool: string, used: readonly string[]): string {
  const prefix = parsePrefix4(pool);
  if (!prefix || prefix.address !== prefix.network + 1) return '';
  const taken = new Set(used.map((value) => ipv4ToInt(value.split('/')[0] ?? '')).filter((value): value is number => value !== null));
  for (let candidate = prefix.address + 1; candidate < prefix.broadcast; candidate += 1) {
    if (!taken.has(candidate)) return intToIPv4(candidate);
  }
  return '';
}

/* ---- User credential update ------------------------------------------- */

export interface CredentialDraft { userId: string; protocol: VPNProtocol; secret: string; enabled: boolean }

/** Checks one credential the way the daemon will. Null when acceptable. */
export function credentialProblem(protocol: VPNProtocol, secret: string, user: PublicUser | undefined): string | null {
  if (!secret) return 'Enter the credential.';
  if (/\p{Cc}/u.test(secret)) return 'Control characters are not allowed.';
  if (protocol === 'l2tp' || protocol === 'ikev2') {
    if (secret.length > 255) return 'At most 255 characters.';
    if (protocol === 'l2tp' && secret.startsWith('@')) return 'An L2TP password cannot start with "@".';
    if (user && !/^[A-Za-z0-9._-]{1,128}$/.test(user.username)) return `${user.username} cannot log in to IPsec: use letters, digits, ".", "_" or "-" in the username.`;
    return null;
  }
  if (protocol === 'wireguard') {
    if (!/^[A-Za-z0-9+/]{43}=$/.test(secret)) return 'A WireGuard public key is 44 base64 characters ending in "=".';
    return /^A{43}=$/.test(secret) ? 'The all-zero key is not a public key.' : null;
  }
  return ID_PATTERN.test(secret) ? null : 'Enter the ID of the TUN inbound this user is bound to.';
}

/**
 * Replaces one user with every saved field kept and one VPN credential set.
 * Other saved secrets are sent empty, which the daemon reads as "keep".
 */
export function userWithCredential(user: PublicUser, draft: CredentialDraft): UserInput {
  const problem = credentialProblem(draft.protocol, draft.secret, user);
  if (problem) throw new Error(problem);
  const credentials: UserInput['credentials'] = {};
  for (const [protocol, credential] of Object.entries(user.credentials)) {
    credentials[protocol] = { enabled: credential.enabled, kind: credential.kind, ...(credential.method ? { method: credential.method } : {}), secret: '' };
  }
  credentials[draft.protocol] = { enabled: draft.enabled, kind: CREDENTIAL_KIND[draft.protocol], secret: draft.secret };
  return {
    id: user.id,
    username: user.username,
    enabled: user.enabled,
    ...(user.comment ? { comment: user.comment } : {}),
    ...(user.expires_at ? { expires_at: user.expires_at } : {}),
    ...(user.traffic_limit_bytes ? { traffic_limit_bytes: user.traffic_limit_bytes } : {}),
    ...(user.upload_bytes_per_second ? { upload_bytes_per_second: user.upload_bytes_per_second } : {}),
    ...(user.download_bytes_per_second ? { download_bytes_per_second: user.download_bytes_per_second } : {}),
    ...(user.max_sessions ? { max_sessions: user.max_sessions } : {}),
    inbound_ids: [...user.inbound_ids],
    ...(user.route_intent_id ? { route_intent_id: user.route_intent_id } : {}),
    credentials,
  };
}
