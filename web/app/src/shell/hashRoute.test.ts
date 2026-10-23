/* Old bookmarks go to where their content lives now (16 §2.4). */
import assert from 'node:assert/strict';
import test from 'node:test';
import { hashFor, resolveHash } from './hashRoute.ts';

const SCREENS = new Set(['overview', 'realms', 'realm', 'routes', 'inbounds', 'vpn', 'users', 'transit', 'connectivity', 'retired']);
const SUBROUTES = { users: ['sessions'], routes: ['list'] };
const resolve = (hash: string) => resolveHash(hash, SCREENS, SUBROUTES);

test('the peer mesh pages redirect to the realms', () => {
  for (const old of ['peers', 'addressBook', 'nodeSecurity']) {
    assert.deepEqual(resolve(`#/${old}`), { screen: 'realms', sub: null, query: '', replace: '#/realms' });
    assert.equal(resolve(`#/${old}/anything?x=1`).replace, '#/realms');
  }
});

test('paths, profiles and the VPN config page redirect to their new homes', () => {
  assert.equal(resolve('#/paths').replace, '#/routes');
  assert.equal(resolve('#/paths/edit').replace, '#/routes');
  assert.equal(resolve('#/profiles').replace, '#/inbounds');
  assert.equal(resolve('#/config').replace, '#/vpn');
});

test('the route bindings view moved to the inbound editor', () => {
  assert.deepEqual(resolve('#/routes/bindings'), { screen: 'inbounds', sub: null, query: '', replace: '#/inbounds' });
});

test('forwarding became the transit view', () => {
  assert.deepEqual(resolve('#/forwarding'), { screen: 'transit', sub: null, query: '', replace: '#/transit' });
  assert.deepEqual(resolveHash('#/connectivity/transit', SCREENS, { connectivity: ['mappings', 'transit'] }), { screen: 'connectivity', sub: 'transit', query: '' });
});

test('the realm page keeps its query', () => {
  assert.deepEqual(resolve('#/realm?id=realm-abc&tab=events'), { screen: 'realm', sub: null, query: 'id=realm-abc&tab=events' });
  assert.equal(hashFor('realm', null, 'id=realm-abc'), '#/realm?id=realm-abc');
  assert.equal(hashFor('users', 'sessions'), '#/users/sessions');
});

test('unknown screens and views fall back without losing the screen', () => {
  assert.equal(resolve('#/nowhere').replace, '#/overview');
  assert.equal(resolve('').replace, '#/overview');
  assert.equal(resolve('#/retired').replace, '#/overview');
  assert.deepEqual(resolve('#/users/bogus?q=1'), { screen: 'users', sub: null, query: 'q=1', replace: '#/users?q=1' });
  assert.deepEqual(resolve('#/users/sessions'), { screen: 'users', sub: 'sessions', query: '' });
});
