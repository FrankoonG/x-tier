import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildInboundInput, inboundID, inboundProtocol, legacyInbound, newInboundDraft,
  selectInboundProtocol, structuredSettings,
} from './inboundDraft.ts';
import type { InboundConfig, InboundProtocol } from '../../api/types.ts';

const socks: InboundProtocol = { name: 'socks', label: 'SOCKS', listen_required: true,
  default_settings: { auth: 'password', accounts: [{ user: '', pass: '' }], udp: true } };
const vless: InboundProtocol = { name: 'vless', label: 'VLESS', listen_required: true,
  default_settings: { clients: [{ id: '', email: '' }], decryption: 'none' } };
const existing: InboundConfig = { id: 'socks-one', name: 'Office', protocol: 'socks',
  purpose: 'user', listen: '127.0.0.1:1080', enabled: true, runtime_tag: 'xtier-inbound/user/socks-one',
  native: { settings_configured: true, stream_settings_configured: true, sniffing_configured: false } };
const uuid = 'b9c8a2a6-506d-4c38-a37a-99ef1bbcf341';

test('separate instances of one protocol retain distinct identities', () => {
  const second = { ...existing, id: 'socks-two', listen: '127.0.0.1:2080' };
  assert.notEqual(inboundID(existing), inboundID(second));
  assert.equal(inboundProtocol(existing), inboundProtocol(second));
});

test('metadata edits omit saved write-only blocks entirely', () => {
  const draft = newInboundDraft(existing, socks);
  assert.equal(draft.settingsMode, 'keep');
  assert.equal(draft.accounts[0]?.secret, '');
  const input = buildInboundInput({ ...draft, name: 'New display name' }, existing, socks);
  assert.equal(input.name, 'New display name');
  assert.equal(input.native, undefined);
  assert.equal(input.protocol, undefined);
  assert.equal(input.purpose, undefined);
  assert.equal(JSON.stringify(input).includes('configured'), false);
});

test('a selected replacement is a full block while an explicit empty object is retained', () => {
  const draft = newInboundDraft(existing, socks);
  const input = buildInboundInput({ ...draft, sniffingMode: 'json', sniffingJSON: '{}' }, existing, socks);
  assert.deepEqual(input.native, { sniffing: {} });
  const accounts = [{ username: 'operator', secret: 'new-password-1', email: '' }];
  const replacement = buildInboundInput({ ...draft, settingsMode: 'form', accounts }, existing, socks);
  assert.deepEqual(replacement.native, { settings: { auth: 'password', accounts: [{ user: 'operator', pass: 'new-password-1' }], udp: true } });
  assert.throws(() => buildInboundInput({ ...draft, settingsMode: 'form' }, existing, socks), /Complete every account/);
});

test('legacy listeners retain their profile and native state by omission', () => {
  const legacy: InboundConfig = { kind: 'socks', purpose: 'user', listen: '127.0.0.1:1080',
    enabled: true, xray_profile_id: 'saved-profile', exit_peer: 'peer-a' };
  assert.equal(legacyInbound(legacy), true);
  const draft = newInboundDraft(legacy, socks);
  const input = buildInboundInput({ ...draft, listen: '127.0.0.1:2080' }, legacy, socks);
  assert.equal(input.id, 'socks');
  assert.equal(input.protocol, undefined);
  assert.equal(input.native, undefined);
  assert.equal(input.name, undefined);
  assert.equal(input.exitPeer, 'peer-a');
  assert.equal('xrayProfileId' in input, false);
});

test('protocol changes reset account secrets and explicitly replace transport', () => {
  const draft = { ...newInboundDraft(existing, socks), accounts: [{ username: 'operator', secret: 'must-not-transfer', email: '' }] };
  const changed = selectInboundProtocol(draft, vless);
  assert.equal(changed.id, existing.id);
  assert.equal(changed.settingsMode, 'form');
  assert.equal(changed.accounts[0]?.secret, '');
  assert.equal(changed.streamMode, 'form');
  assert.equal(changed.security, 'tls');
  assert.equal(JSON.stringify(changed).includes('must-not-transfer'), false);
});

test('managed node carrier never accepts a user-native block', () => {
  const draft = { ...newInboundDraft(null, vless), id: 'node-entry', purpose: 'node' as const,
    certificateID: 'node-cert', settingsMode: 'json' as const, settingsJSON: '{"clients":[{"id":"user-controlled"}]}' };
  const input = buildInboundInput(draft, null, vless);
  assert.equal(input.purpose, 'node');
  assert.equal(input.protocol, 'vless');
  assert.equal(input.native, undefined);
  assert.equal(input.certificateId, 'node-cert');
  assert.throws(() => buildInboundInput({ ...draft, protocol: 'trojan' }, null, vless), /managed VLESS/);
});

test('VLESS uses entered UUIDs and managed TLS rather than embedded private keys', () => {
  const draft = { ...newInboundDraft(null, vless), id: 'vless-one', certificateID: 'server-cert',
    accounts: [{ username: '', secret: uuid, email: 'device' }] };
  const input = buildInboundInput(draft, null, vless);
  assert.deepEqual(input.native?.settings, { clients: [{ id: uuid, email: 'device' }], decryption: 'none' });
  assert.deepEqual(input.native?.stream_settings, { network: 'tcp', security: 'tls' });
  assert.equal(input.certificateId, 'server-cert');
  assert.throws(() => buildInboundInput({ ...draft, certificateID: '' }, null, vless), /TLS certificate/);
});

test('native JSON parse failures never include credential text', () => {
  const draft = { ...newInboundDraft(existing, socks), settingsMode: 'json' as const,
    settingsJSON: '{"password":"synthetic-secret' };
  assert.throws(() => buildInboundInput(draft, existing, socks), (error: unknown) =>
    error instanceof Error && !error.message.includes('synthetic-secret') && /JSON object/.test(error.message));
  assert.throws(() => buildInboundInput({ ...draft, settingsJSON: '[]' }, existing, socks), /JSON object/);
});

test('TUN has no listen requirement and native templates keep credentials blank', () => {
  const tun: InboundProtocol = { name: 'tun', label: 'TUN', listen_required: false, default_settings: { name: 'xtier-tun0', mtu: 1500, gateway: [], dns: [] } };
  const draft = { ...newInboundDraft(null, tun), id: 'host-tun' };
  assert.equal(draft.listen, '');
  assert.equal(buildInboundInput(draft, null, tun).native?.settings?.name, 'xtier-tun0');
  const guard: InboundProtocol = { name: 'wireguard', label: 'WireGuard', listen_required: true,
    default_settings: { secretKey: '', peers: [{ publicKey: '' }] } };
  assert.throws(() => buildInboundInput({ ...newInboundDraft(null, guard), id: 'wg-one' }, null, guard), /WireGuard private key/);
});

test('unauthenticated SOCKS must be explicitly selected', () => {
  const draft = { ...newInboundDraft(null, socks), id: 'local-socks' };
  assert.throws(() => buildInboundInput(draft, null, socks), /Complete every account/);
  assert.deepEqual(structuredSettings({ ...draft, authenticate: false }), { auth: 'noauth', udp: true });
});

test('managed-user inbounds carry no embedded accounts', () => {
  const socks = { ...newInboundDraft(null), id: 'users', listen: '127.0.0.1:1080', managedUsers: true };
  const input = buildInboundInput(socks, null);
  assert.equal(input.managedUsers, true);
  assert.deepEqual(input.native?.settings, { auth: 'password', udp: true });

  const ss = { ...socks, protocol: 'shadowsocks', method: '2022-blake3-aes-128-gcm' };
  assert.throws(() => buildInboundInput(ss, null), /server key/);
  const keyed = buildInboundInput({ ...ss, serverKey: 'AAAAAAAAAAAAAAAAAAAAAA==' }, null);
  assert.deepEqual(keyed.native?.settings, { method: '2022-blake3-aes-128-gcm', network: 'tcp,udp', password: 'AAAAAAAAAAAAAAAAAAAAAA==' });

  assert.throws(() => buildInboundInput({ ...socks, protocol: 'tun' }, null), /User accounts/);
});
