import assert from 'node:assert/strict';
import test from 'node:test';
import type { RoutesResponse } from '../../api/routes.ts';
import type { TreeView } from '../../api/realms.ts';
import { translate } from '../../i18n/core.ts';
import { AUTO_PATH_ID, buildRouteIntent, newRouteDraft, nextPathId, routeNodes } from './routeDraft.ts';

const node = (c: string) => 'xtier-v2-ed25519-' + c.repeat(52);
const LOCAL = node('a');
const RELAY = node('b');
const EXIT = node('c');

const catalog: Pick<RoutesResponse, 'local_node_id' | 'limits'> = {
  local_node_id: LOCAL,
  limits: { max_paths: 16, max_hops: 3, strategies: ['selector', 'race', 'bond'] },
};

test('a new route has one automatic path and is enabled', () => {
  const draft = { ...newRouteDraft(null), id: 'via-exit', name: 'Exit', terminalNodeId: EXIT };
  assert.deepEqual(draft.paths, [{ id: AUTO_PATH_ID, via: [] }]);
  const intent = buildRouteIntent(draft, null, catalog);
  assert.deepEqual(intent, {
    id: 'via-exit', name: 'Exit', enabled: true, terminal_node_id: EXIT, networks: ['tcp'], strategy: 'selector',
    paths: [{ id: AUTO_PATH_ID, hops: [{ node_id: EXIT }] }],
  });
});

test('a hand-written path lists the nodes to pass and ends at the exit', () => {
  const draft = { ...newRouteDraft(null), id: 'relayed', name: 'Relayed', terminalNodeId: EXIT, udp: true, strategy: 'bond' as const };
  draft.paths = [{ id: AUTO_PATH_ID, via: [] }, { id: nextPathId(draft), via: [RELAY] }];
  const intent = buildRouteIntent(draft, null, catalog);
  assert.deepEqual(intent.paths[1], { id: 'path-2', hops: [{ node_id: RELAY }, { node_id: EXIT }] });
  assert.equal(intent.strategy, 'bond');
  assert.deepEqual(intent.networks, ['tcp', 'udp']);
});

test('one path is always the selector, whatever the draft held', () => {
  const draft = { ...newRouteDraft(null), id: 'one', name: 'One', terminalNodeId: EXIT, strategy: 'race' as const };
  assert.equal(buildRouteIntent(draft, null, catalog).strategy, 'selector');
});

test('paths are checked before the daemon sees them', () => {
  const base = { ...newRouteDraft(null), id: 'bad', name: 'Bad', terminalNodeId: EXIT };
  assert.throws(() => buildRouteIntent({ ...base, terminalNodeId: '' }, null, catalog), /exit node/);
  assert.throws(() => buildRouteIntent({ ...base, terminalNodeId: LOCAL }, null, catalog), /cannot end at this node/);
  assert.throws(() => buildRouteIntent({ ...base, paths: [{ id: 'p', via: [LOCAL] }] }, null, catalog), /twice or return/);
  assert.throws(() => buildRouteIntent({ ...base, paths: [{ id: 'p', via: [''] }] }, null, catalog), /choose node 1/);
  assert.throws(() => buildRouteIntent({ ...base, paths: [{ id: 'p', via: [RELAY, node('d'), node('e')] }] }, null, catalog), /1 to 3 hops/);
  assert.throws(() => buildRouteIntent({ ...base, paths: [{ id: 'p', via: [] }, { id: 'q', via: [] }] }, null, catalog), /same way/);
  assert.throws(() => buildRouteIntent({ ...base, paths: [{ id: 'p', via: [] }, { id: 'p', via: [RELAY] }] }, null, catalog), /unique/);
  assert.throws(() => buildRouteIntent({ ...base, tcp: false }, null, catalog), /TCP, UDP or both/);
});

test('an edit keeps the route enabled state and reads paths back', () => {
  const existing = {
    id: 'kept', name: 'Kept', enabled: false, terminal_node_id: EXIT, networks: ['udp' as const], strategy: 'race' as const,
    paths: [{ id: 'a', hops: [{ node_id: EXIT }] }, { id: 'b', hops: [{ node_id: RELAY }, { node_id: EXIT }] }], bound_inbounds: [],
  };
  const draft = newRouteDraft(existing);
  assert.deepEqual(draft.paths, [{ id: 'a', via: [] }, { id: 'b', via: [RELAY] }]);
  assert.equal(buildRouteIntent(draft, existing, catalog).enabled, false);
});

test('route nodes come from the directory with a usable tier, never this node', () => {
  const tree: TreeView = {
    tree: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa', self_realm: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa',
    realms: [{ realm_id: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa', tree: 'x', name: 'Home', last_layer: false, held: true, members: 3, members_online: 3, members_behind: 0 }],
    nodes: [
      { node_id: LOCAL, realm_id: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa', self: true, tier: 'member', online: true, behind: false, public_address: false, transit: { serve: true, port_mapping: false }, addresses: [], link: { shape: 'none' } },
      { node_id: EXIT, display_name: 'tokyo', realm_id: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa', tier: 'member', online: false, behind: false, public_address: true, transit: { serve: true, port_mapping: false }, addresses: [], link: { shape: 'none' } },
      { node_id: RELAY, realm_id: 'realm-aaaaaaaaaaaaaaaaaaaaaaaaaa', tier: 'visible', online: true, behind: false, public_address: true, transit: { serve: true, port_mapping: false }, addresses: [], link: { shape: 'none' } },
    ],
  };
  assert.deepEqual(routeNodes([tree]).map((item) => [item.name, item.realmName, item.tier, item.online]), [['tokyo', 'Home', 'member', false]]);
});

test('messages are translated', () => {
  const zh = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('zh', key, vars);
  assert.throws(() => buildRouteIntent({ ...newRouteDraft(null), id: 'x', name: 'X' }, null, catalog, zh), /出口节点/);
});
