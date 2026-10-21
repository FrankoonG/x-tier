import assert from 'node:assert/strict';
import test from 'node:test';
import type { PublicUser } from '../../api/users.ts';
import type { VPNService } from '../../api/vpn.ts';
import {
  buildVPNInput, credentialProblem, credentialState, newVPNDraft, pskSaved, suggestAddress, userWithCredential, withProtocol,
} from './vpnDraft.ts';

const user = (id: string, credentials: PublicUser['credentials'] = {}): PublicUser => ({
  version: 1, id, username: id, enabled: true, inbound_ids: ['socks-in'], credentials,
});
const alice = user('alice', { l2tp: { enabled: true, kind: 'password', configured: true }, socks: { enabled: true, kind: 'password', configured: true } });
const bob = user('bob');
const catalog = {
  users: [alice, bob],
  inbounds: [
    { id: 'wg-in', protocol: 'wireguard', purpose: 'user', listen: '0.0.0.0:51820', enabled: true, native: { settings_configured: true, stream_settings_configured: false, sniffing_configured: false } },
    { id: 'socks-in', protocol: 'socks', purpose: 'user', listen: '127.0.0.1:1080', enabled: true },
  ],
  certificateIds: ['vpn-cert'],
};

const l2tp = () => ({
  ...newVPNDraft(null), id: 'office', listen: '203.0.113.10', pool: '10.10.0.1/24', localId: 'vpn.example', psk: 'shared-secret',
  users: [{ userId: 'alice', addresses: '10.10.0.2' }],
});

test('an L2TP service is built with a host address inside the pool', () => {
  const input = buildVPNInput(l2tp(), null, catalog);
  assert.deepEqual(input, {
    id: 'office', enabled: true, protocol: 'l2tp', listen: '203.0.113.10', pool: '10.10.0.1/24', dns: [],
    local_id: 'vpn.example', auth: 'mschapv2', psk: 'shared-secret', users: [{ user_id: 'alice', addresses: ['10.10.0.2/32'] }],
  });
});

test('pool and addresses follow the daemon rules', () => {
  assert.throws(() => buildVPNInput({ ...l2tp(), pool: '10.10.0.0/24' }, null, catalog), /first address/);
  assert.throws(() => buildVPNInput({ ...l2tp(), pool: '8.8.8.1/24' }, null, catalog), /private/);
  for (const address of ['10.10.0.1', '10.10.0.255', '10.10.1.5', '10.10.0.2, 10.10.0.3']) {
    assert.throws(() => buildVPNInput({ ...l2tp(), users: [{ userId: 'alice', addresses: address }] }, null, catalog));
  }
  assert.throws(() => buildVPNInput({ ...l2tp(), mtu: '500' }, null, catalog), /MTU/);
  assert.throws(() => buildVPNInput({ ...l2tp(), localId: 'a*b' }, null, catalog), /Local ID/);
});

test('a user without the protocol credential cannot be bound', () => {
  assert.throws(() => buildVPNInput({ ...l2tp(), users: [{ userId: 'bob', addresses: '10.10.0.3' }] }, null, catalog), /no L2TP\/IPsec credential/);
  assert.equal(credentialState(alice, 'l2tp'), 'saved');
  assert.equal(credentialState(alice, 'ikev2'), 'missing');
});

test('the PSK is write-only and kept only for the same protocol and auth', () => {
  const saved: VPNService = { version: 1, id: 'office', enabled: true, protocol: 'l2tp', listen: '203.0.113.10', pool: '10.10.0.1/24', local_id: 'vpn.example', auth: 'mschapv2', psk_configured: true, users: [] };
  const draft = { ...newVPNDraft(saved) };
  assert.equal(pskSaved(draft, saved), true);
  assert.equal(buildVPNInput(draft, saved, catalog).psk, undefined);
  const switched = withProtocol(draft, 'ikev2');
  assert.equal(pskSaved(switched, saved), false);
  assert.throws(() => buildVPNInput(withProtocol(draft, 'ikev2'), saved, catalog), /certificate/);
  assert.equal(buildVPNInput({ ...switched, certificateId: 'vpn-cert' }, saved, catalog).auth, 'eap-mschapv2');
  assert.equal(buildVPNInput({ ...switched, auth: 'psk' }, saved, catalog).auth, 'psk');
});

test('WireGuard needs a native user inbound of the same ID and takes allowed networks', () => {
  const draft = { ...newVPNDraft(null), id: 'wg-x', protocol: 'wireguard' as const };
  assert.throws(() => buildVPNInput(draft, null, catalog), /native user inbound/);
  const wgUser = user('carol', { wireguard: { enabled: true, kind: 'wireguard-key', configured: true } });
  const input = buildVPNInput({ ...draft, id: 'wg-in', users: [{ userId: 'carol', addresses: '10.8.0.2/32, fd00::2/128' }] },
    null, { ...catalog, users: [wgUser] });
  assert.deepEqual(input.users, [{ user_id: 'carol', addresses: ['10.8.0.2/32', 'fd00::2/128'] }]);
  assert.equal(input.listen, undefined);
  assert.throws(() => buildVPNInput({ ...draft, id: 'wg-in', users: [{ userId: 'carol', addresses: '10.8.0.0/24, 10.8.0.9/32' }] },
    null, { ...catalog, users: [wgUser] }), /overlaps/);
});

test('credentials are checked by kind and the rest of the user is kept', () => {
  assert.match(credentialProblem('wireguard', 'abc', undefined) ?? '', /44 base64/);
  assert.equal(credentialProblem('wireguard', 'q'.repeat(43) + '=', undefined), null);
  assert.match(credentialProblem('l2tp', '@file', undefined) ?? '', /cannot start/);
  const input = userWithCredential(alice, { userId: 'alice', protocol: 'ikev2', secret: 'pw-123456', enabled: true });
  assert.deepEqual(input.credentials, {
    l2tp: { enabled: true, kind: 'password', secret: '' },
    socks: { enabled: true, kind: 'password', secret: '' },
    ikev2: { enabled: true, kind: 'password', secret: 'pw-123456' },
  });
  assert.deepEqual(input.inbound_ids, ['socks-in']);
});

test('a new IPsec row gets the next free host', () => {
  assert.equal(suggestAddress('10.10.0.1/24', ['10.10.0.2/32']), '10.10.0.3');
  assert.equal(suggestAddress('10.10.0.0/24', []), '');
});
