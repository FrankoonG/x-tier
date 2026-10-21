import assert from 'node:assert/strict';
import test from 'node:test';
import type { RoutesResponse } from '../../api/routes.ts';
import { translate } from '../../i18n/core.ts';
import { buildRouteIntent, canonicalLocator, newRouteDraft } from './routeDraft.ts';

const node = (c: string) => 'xtier-v2-ed25519-' + c.repeat(52);
const LOCAL = node('a');
const RELAY = node('b');
const EXIT = node('c');

const catalog: RoutesResponse = {
  ok: true, revision: 4, local_node_id: LOCAL, route_intents: [], user_inbounds: [],
  peers: [
    { name: 'relay', node_id: RELAY, direction: 'outbound', can_dial_outbound: true, enabled: true, rendr_capable: true },
    { name: 'exit', node_id: EXIT, direction: 'inbound', can_dial_outbound: false, enabled: true, rendr_capable: true },
  ],
  node_security: [{ id: 'sec-relay', peer_name: 'relay', book_id: 'book-1', mode: 'pairwise', remote_inbound_id: 'node-in', expected_runtime_instance_id: 'ab'.repeat(16), enabled: true }],
  limits: { max_paths: 16, max_hops: 8, v1_strategies: ['selector'], v2_strategies: ['selector', 'race', 'bond', 'peak'] },
};

test('locators are canonical IP literals', () => {
  assert.equal(canonicalLocator('203.0.113.5:443')?.text, '203.0.113.5:443');
  assert.equal(canonicalLocator('[2001:DB8:0:0:0:0:0:1]:8443')?.text, '[2001:db8::1]:8443');
  assert.equal(canonicalLocator('example.com:443'), null);
  assert.equal(canonicalLocator('0.0.0.0:443'), null);
  assert.equal(canonicalLocator('203.0.113.5:0'), null);
});

test('a direct route needs a peer this node may dial', () => {
  const draft = { ...newRouteDraft(null), id: 'via-exit', name: 'Exit', terminalNodeId: EXIT, locator: '198.51.100.7:443' };
  assert.throws(() => buildRouteIntent(draft, null, catalog), /does not allow/);
  draft.terminalNodeId = RELAY;
  draft.sourceIp = '2001:db8::5';
  assert.throws(() => buildRouteIntent(draft, null, catalog), /same IP family/);
  draft.sourceIp = '';
  const intent = buildRouteIntent(draft, null, catalog);
  assert.deepEqual(intent, { version: 1, id: 'via-exit', name: 'Exit', enabled: true, terminal_node_id: RELAY, locator: '198.51.100.7:443', networks: ['tcp'], strategy: 'selector' });
});

test('paths follow the node security binding of their first hop', () => {
  const draft = { ...newRouteDraft(null), id: 'relayed', name: 'Relayed', mode: 'paths' as const, udp: true };
  draft.paths = [{ id: 'p1', expectedRuntime: 'cd'.repeat(16), hops: [
    { nodeId: RELAY, inboundId: 'other-in', locator: '198.51.100.7:443', sourceIp: '' },
    { nodeId: EXIT, inboundId: 'exit-in', locator: '192.0.2.9:443', sourceIp: '' },
  ] }];
  assert.throws(() => buildRouteIntent(draft, null, catalog), /node-in/);
  draft.paths[0]!.hops[0]!.inboundId = 'node-in';
  const intent = buildRouteIntent(draft, null, catalog);
  assert.equal(intent.terminal_node_id, EXIT);
  assert.deepEqual(intent.networks, ['tcp', 'udp']);

  draft.paths.push({ id: 'p2', expectedRuntime: 'ab'.repeat(16), hops: [{ nodeId: RELAY, inboundId: 'node-in', locator: '198.51.100.7:443', sourceIp: '' }] });
  assert.throws(() => buildRouteIntent(draft, null, catalog), /same node/);
  draft.paths[1]!.hops.push({ nodeId: EXIT, inboundId: 'exit-in', locator: '192.0.2.9:443', sourceIp: '' });
  assert.throws(() => buildRouteIntent(draft, null, catalog), /same terminal runtime/);
  draft.paths[1]!.expectedRuntime = 'cd'.repeat(16);
  draft.strategy = 'peak';
  draft.peakTargets = ['p2', 'missing'];
  assert.deepEqual(buildRouteIntent(draft, null, catalog).peak_targets, ['p2']);
});

test('editing keeps the ID and round-trips a saved intent', () => {
  const saved = buildRouteIntent({ ...newRouteDraft(null), id: 'r', name: 'R', terminalNodeId: RELAY, locator: '198.51.100.7:443' }, null, catalog);
  const view = { ...saved, binding_assurance: 'xray_bearer' as const, bound_inbounds: [] };
  assert.deepEqual(buildRouteIntent(newRouteDraft(view), view, catalog), saved);
});

test('messages follow the screen language when a translator is passed', () => {
  const ko = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('ko', key, vars);
  const draft = { ...newRouteDraft(null), id: 'r', name: 'R', mode: 'paths' as const };
  draft.paths = [{ id: 'p1', expectedRuntime: 'cd'.repeat(16), hops: [{ nodeId: 'bad', inboundId: 'node-in', locator: '198.51.100.7:443', sourceIp: '' }] }];
  assert.throws(() => buildRouteIntent(draft, null, catalog, ko), /^Error: 패스 p1, 홉 1: 노드 ID를 입력하세요\.$/);
});
