import type { InboundConfig, InboundProtocol, NativeInboundInput } from '../../api/types.ts';
import type { InboundInstanceInput } from '../../api/control.ts';
import type { MessageKey } from '../../i18n/en.ts';
import { translate } from '../../i18n/core.ts';
import type { Translate } from '../rules/ruleDraft.ts';

const english: Translate = (key, vars) => translate('en', key, vars);

export type BlockMode = 'keep' | 'form' | 'json';
export interface InboundAccountDraft { username: string; secret: string; email: string }
export interface InboundDraft {
  id: string; name: string; protocol: string; purpose: 'user' | 'node'; listen: string;
  exitPeer: string; certificateID: string;
  settingsMode: BlockMode; settingsJSON: string;
  streamMode: BlockMode; streamJSON: string;
  sniffingMode: 'keep' | 'json'; sniffingJSON: string;
  accounts: InboundAccountDraft[]; authenticate: boolean; udp: boolean; method: string;
  /** Accounts come from the Users page. */
  managedUsers: boolean;
  /** Shadowsocks 2022 server key; required with managed users. */
  serverKey: string;
  security: 'none' | 'tls'; network: string; transportPath: string; serviceName: string;
}
export const structuredProtocols = new Set(['socks', 'http', 'mixed', 'vless', 'vmess', 'trojan', 'shadowsocks']);
/** Protocols whose accounts can come from the Users page. */
export const managedProtocols = new Set(['socks', 'http', 'mixed', 'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria']);
export const isSS2022 = (method: string) => method.startsWith('2022-');
export const inboundID = (inbound: InboundConfig) => inbound.id ?? inbound.kind ?? '';
export const inboundProtocol = (inbound: InboundConfig) => inbound.protocol ?? (inbound.kind === 'node-vless' ? 'vless' : inbound.kind ?? '');
export const legacyInbound = (inbound: InboundConfig | null) => Boolean(inbound && !inbound.native && inbound.kind);
export const blankAccount = (): InboundAccountDraft => ({ username: '', secret: '', email: '' });

export function newInboundDraft(existing: InboundConfig | null, protocol?: InboundProtocol): InboundDraft {
  const selected = existing ? inboundProtocol(existing) : protocol?.name ?? 'socks';
  const defaultStream = protocol?.default_stream_settings;
  const tls = selected === 'vless' || selected === 'trojan' || selected === 'hysteria';
  return {
    id: existing ? inboundID(existing) : '', name: existing?.name ?? '',
    protocol: selected, purpose: existing?.purpose === 'node' ? 'node' : 'user',
    listen: existing?.listen ?? (protocol?.listen_required === false ? '' : '127.0.0.1:1080'),
    exitPeer: existing?.exit_peer ?? '', certificateID: existing?.certificate_id ?? '',
    settingsMode: existing ? 'keep' : structuredProtocols.has(selected) ? 'form' : 'json',
    settingsJSON: JSON.stringify(protocol?.default_settings ?? {}, null, 2),
    streamMode: existing ? 'keep' : defaultStream ? 'json' : structuredProtocols.has(selected) ? 'form' : 'keep',
    streamJSON: JSON.stringify(defaultStream ?? {}, null, 2),
    sniffingMode: 'keep', sniffingJSON: JSON.stringify({ enabled: true, destOverride: ['http', 'tls', 'quic'], routeOnly: true }, null, 2),
    accounts: [blankAccount()], authenticate: true, udp: true, method: 'chacha20-ietf-poly1305',
    managedUsers: existing?.managed_users ?? false, serverKey: '',
    security: existing ? existing.certificate_id ? 'tls' : 'none' : tls ? 'tls' : 'none',
    network: 'tcp', transportPath: '/', serviceName: '',
  };
}

export function selectInboundProtocol(draft: InboundDraft, protocol: InboundProtocol): InboundDraft {
  const reset = newInboundDraft(null, protocol);
  return { ...reset, id: draft.id, name: draft.name, purpose: draft.purpose,
    managedUsers: draft.managedUsers && managedProtocols.has(protocol.name),
    streamMode: reset.streamMode === 'keep' ? 'json' : reset.streamMode,
    listen: protocol.listen_required ? draft.listen || '127.0.0.1:1080' : '', exitPeer: draft.exitPeer };
}

export function structuredSettings(draft: InboundDraft): Record<string, unknown> {
  if (draft.managedUsers) return managedSettings(draft);
  const accounts = draft.accounts;
  switch (draft.protocol) {
    case 'socks':
    case 'mixed':
      return { auth: draft.authenticate ? 'password' : 'noauth',
        ...(draft.authenticate ? { accounts: accounts.map((account) => ({ user: account.username, pass: account.secret })) } : {}),
        udp: draft.udp };
    case 'http':
      return draft.authenticate ? { accounts: accounts.map((account) => ({ user: account.username, pass: account.secret })) } : {};
    case 'vless':
    case 'vmess':
      return { clients: accounts.map((account) => ({ id: account.secret, ...(account.email ? { email: account.email } : {}) })),
        ...(draft.protocol === 'vless' ? { decryption: 'none' } : {}) };
    case 'trojan':
      return { clients: accounts.map((account) => ({ password: account.secret, ...(account.email ? { email: account.email } : {}) })) };
    case 'shadowsocks':
      return { method: draft.method, password: accounts[0]?.secret ?? '', network: draft.udp ? 'tcp,udp' : 'tcp' };
    default: return {};
  }
}

/** Account-free settings: the daemon adds each eligible user's credential. */
function managedSettings(draft: InboundDraft): Record<string, unknown> {
  switch (draft.protocol) {
    case 'socks':
    case 'mixed':
      return { auth: 'password', udp: draft.udp };
    case 'vless':
      return { decryption: 'none' };
    case 'shadowsocks':
      return { method: draft.method, network: draft.udp ? 'tcp,udp' : 'tcp', ...(isSS2022(draft.method) ? { password: draft.serverKey } : {}) };
    default:
      return {};
  }
}

export function structuredStream(draft: InboundDraft): Record<string, unknown> {
  return {
    network: draft.network, security: draft.security,
    ...(draft.network === 'ws' ? { wsSettings: { path: draft.transportPath || '/' } } : {}),
    ...(draft.network === 'grpc' ? { grpcSettings: { serviceName: draft.serviceName } } : {}),
  };
}

function parseBlock(text: string, labelKey: MessageKey, t: Translate): Record<string, unknown> {
  const label = t(labelKey);
  if (text.length > 128 * 1024) throw new Error(t('inbounds.err.blockTooLarge', { label }));
  let value: unknown;
  try { value = JSON.parse(text); } catch { throw new Error(t('inbounds.err.blockInvalidJson', { label })); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('inbounds.err.blockNotObject', { label }));
  return value as Record<string, unknown>;
}

export function buildInboundInput(
  draft: InboundDraft, existing: InboundConfig | null, descriptor?: InboundProtocol, t: Translate = english,
): InboundInstanceInput {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(draft.id)) throw new Error(t('inbounds.err.id'));
  if (!draft.protocol) throw new Error(t('inbounds.err.protocol'));
  if (draft.name.length > 128) throw new Error(t('inbounds.err.name'));
  if ((draft.purpose === 'node' || descriptor?.listen_required !== false) && !draft.listen.trim()) throw new Error(t('inbounds.err.listen'));
  if (draft.purpose === 'node' && draft.protocol !== 'vless') throw new Error(t('inbounds.err.nodeVless'));
  if (existing && draft.id !== inboundID(existing)) throw new Error(t('inbounds.err.idFixed'));
  const native: NativeInboundInput = {};
  const legacy = legacyInbound(existing);
  if (draft.managedUsers && (draft.purpose !== 'user' || legacy || !managedProtocols.has(draft.protocol))) {
    throw new Error(t('inbounds.err.managedUnsupported'));
  }
  if (draft.purpose === 'user' && !legacy) {
    if (draft.settingsMode === 'form' && draft.managedUsers) {
      if (draft.protocol === 'shadowsocks' && isSS2022(draft.method) && !draft.serverKey) {
        throw new Error(t('inbounds.err.serverKey'));
      }
      native.settings = structuredSettings(draft);
    } else if (draft.settingsMode === 'form') {
      const authRequired = !['socks', 'http', 'mixed'].includes(draft.protocol) || draft.authenticate;
      if (authRequired) {
        if (!draft.accounts.length || draft.accounts.some((account) => !account.secret
          || (['socks', 'http', 'mixed'].includes(draft.protocol) && !account.username))) {
          throw new Error(t('inbounds.err.accounts'));
        }
        if (['vless', 'vmess'].includes(draft.protocol) && draft.accounts.some((account) =>
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(account.secret))) {
          throw new Error(t('inbounds.err.uuid'));
        }
      }
      native.settings = structuredSettings(draft);
    } else if (draft.settingsMode === 'json') native.settings = parseBlock(draft.settingsJSON, 'inbounds.block.settings', t);
    else if (!existing) native.settings = {};
    if (draft.streamMode === 'form') native.stream_settings = structuredStream(draft);
    else if (draft.streamMode === 'json') native.stream_settings = parseBlock(draft.streamJSON, 'inbounds.block.transportSettings', t);
    if (draft.sniffingMode === 'json') native.sniffing = parseBlock(draft.sniffingJSON, 'inbounds.block.sniffing', t);
  }
  const selectedTLS = draft.purpose === 'node' ? draft.security === 'tls'
    : native.stream_settings?.security === 'tls';
  if (selectedTLS && !draft.certificateID) throw new Error(t('inbounds.err.tlsCertificate'));
  if (!existing && native.settings) {
    if (draft.protocol === 'wireguard' && (!native.settings.secretKey || !Array.isArray(native.settings.peers)
      || !native.settings.peers.length || native.settings.peers.some((peer) => !peer || typeof peer !== 'object' || !(peer as Record<string, unknown>).publicKey))) {
      throw new Error(t('inbounds.err.wireguard'));
    }
    if (draft.protocol === 'hysteria' && (!Array.isArray(native.settings.users) || !native.settings.users.length
      || native.settings.users.some((user) => !user || typeof user !== 'object' || !(user as Record<string, unknown>).auth))) {
      throw new Error(t('inbounds.err.hysteria'));
    }
    if (draft.protocol === 'tun' && !native.settings.name) throw new Error(t('inbounds.err.tun'));
  }
  const input: InboundInstanceInput = {
    id: draft.id, name: legacy ? undefined : draft.name.trim(), listen: draft.listen.trim(),
    exitPeer: draft.purpose === 'user' ? draft.exitPeer : undefined,
    certificateId: draft.certificateID,
  };
  if (!existing) { input.protocol = draft.protocol; input.purpose = draft.purpose; }
  else if (!legacy && draft.protocol !== inboundProtocol(existing)) input.protocol = draft.protocol;
  if (draft.purpose === 'node' && draft.security === 'none') input.certificateId = '';
  if (draft.purpose === 'user' && draft.streamMode === 'form' && draft.security === 'none') input.certificateId = '';
  if (!existing ? draft.managedUsers : draft.managedUsers !== (existing.managed_users ?? false)) input.managedUsers = draft.managedUsers;
  if (Object.keys(native).length) input.native = native;
  return input;
}
