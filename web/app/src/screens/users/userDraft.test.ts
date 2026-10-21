import assert from 'node:assert/strict';
import test from 'node:test';
import type { PublicUser, UsersResponse } from '../../api/users.ts';
import { translate } from '../../i18n/core.ts';
import { buildUserInput, credentialSlots, expiryToLocal, generateSecret, localToExpiry, newUserDraft, quotaShare, secretProblem } from './userDraft.ts';

const catalog: Pick<UsersResponse, 'managed_inbounds' | 'vpn_services'> = {
  managed_inbounds: [
    { id: 'socks-a', name: 'SOCKS A', protocol: 'socks', credential_protocol: 'socks', credential_kind: 'password', enabled: true },
    { id: 'socks-b', protocol: 'socks', credential_protocol: 'socks', credential_kind: 'password', enabled: true },
    { id: 'ss', protocol: 'shadowsocks', credential_protocol: 'shadowsocks-2022', credential_kind: 'shadowsocks-key', method: '2022-blake3-aes-128-gcm', enabled: true },
    { id: 'vless', protocol: 'vless', credential_protocol: 'vless', credential_kind: 'uuid', enabled: true },
  ],
  vpn_services: [{ id: 'wg', protocol: 'wireguard', credential_kind: 'wireguard-key', enabled: true, user_ids: ['alice'] }],
};

const alice: PublicUser = {
  version: 1, id: 'alice', username: 'alice', enabled: true, inbound_ids: ['socks-a', 'wg'],
  credentials: {
    socks: { enabled: true, kind: 'password', configured: true },
    wireguard: { enabled: true, kind: 'wireguard-key', configured: true },
    trojan: { enabled: false, kind: 'password', configured: true },
  },
};

test('inbounds of one protocol share a credential and VPN bindings add theirs', () => {
  const draft = newUserDraft(alice);
  draft.inboundIds = ['socks-a', 'socks-b', 'vless'];
  const slots = credentialSlots(draft, alice, catalog);
  assert.deepEqual(slots.map((slot) => slot.protocol), ['socks', 'vless', 'wireguard']);
  assert.deepEqual(slots[0]!.usedBy, ['SOCKS A', 'socks-b']);
  assert.equal(slots[0]!.saved, true);
  assert.equal(slots[1]!.saved, false);
});

test('an edit without a new secret keeps saved ones and refuses missing ones', () => {
  const draft = newUserDraft(alice);
  const kept = buildUserInput(draft, alice, catalog);
  assert.equal(kept.credentials.socks!.secret, undefined);
  // Credentials no longer bound are still sent, so the backend keeps them.
  assert.equal(kept.credentials.trojan!.kind, 'password');
  assert.deepEqual(kept.inbound_ids, ['socks-a', 'wg']);

  draft.inboundIds = ['socks-a', 'vless'];
  assert.throws(() => buildUserInput(draft, alice, catalog), /vless credential/);
  draft.credentials.vless = { secret: 'not-a-uuid', enabled: true };
  assert.throws(() => buildUserInput(draft, alice, catalog), /UUID/);
  draft.credentials.vless = { secret: '6f1c3a0e-0d7b-4c62-9d8a-2b1a9f6e4c11', enabled: true };
  assert.equal(buildUserInput(draft, alice, catalog).credentials.vless!.secret, '6f1c3a0e-0d7b-4c62-9d8a-2b1a9f6e4c11');
});

test('a new user needs a valid ID, username and every bound credential', () => {
  const draft = newUserDraft(null);
  assert.throws(() => buildUserInput(draft, null, catalog), /ID/);
  draft.id = 'bob';
  assert.throws(() => buildUserInput(draft, null, catalog), /username/);
  draft.username = 'b:ob';
  assert.throws(() => buildUserInput(draft, null, catalog), /":"/);
  draft.username = 'bob';
  draft.inboundIds = ['ss'];
  assert.throws(() => buildUserInput(draft, null, catalog), /shadowsocks-2022 credential/);
  const slot = credentialSlots(draft, null, catalog)[0]!;
  draft.credentials['shadowsocks-2022'] = { secret: generateSecret(slot)!, enabled: true };
  const input = buildUserInput(draft, null, catalog);
  assert.equal(input.credentials['shadowsocks-2022']!.method, '2022-blake3-aes-128-gcm');
  assert.equal(secretProblem(slot, input.credentials['shadowsocks-2022']!.secret!), null);
  assert.match(secretProblem(slot, btoa('x'.repeat(32)))!, /16 bytes/);
});

test('numeric limits and expiry round-trip', () => {
  const draft = newUserDraft(null);
  Object.assign(draft, { id: 'carol', username: 'carol', maxSessions: '70000' });
  assert.throws(() => buildUserInput(draft, null, catalog), /65535/);
  draft.maxSessions = '3';
  draft.expires = '2031-02-03T04:05';
  const input = buildUserInput(draft, null, catalog);
  assert.equal(input.max_sessions, 3);
  assert.equal(expiryToLocal(input.expires_at), '2031-02-03T04:05');
  assert.equal(localToExpiry(''), undefined);
  assert.equal(quotaShare(undefined, 10), null);
  assert.equal(quotaShare(100, 250), 1);
});

test('messages follow the screen language when a translator is passed', () => {
  const zh = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('zh', key, vars);
  const draft = newUserDraft(null);
  Object.assign(draft, { id: 'dave', username: 'dave', inboundIds: ['vless'] });
  assert.throws(() => buildUserInput(draft, null, catalog, zh), { message: '请为 vless 输入 vless 凭据。' });
  const slot = credentialSlots(draft, null, catalog)[0]!;
  assert.equal(secretProblem(slot, 'nope', zh), '请输入 UUID。');
});
