import assert from 'node:assert/strict';
import test from 'node:test';
import type { PathPlan, RouteExplainResponse } from '../../api/routes.ts';
import { translate } from '../../i18n/core.ts';
import { derivedChain, derivedChains, explainChain, handoffOf, routeFailure, sharedFate } from './routeChain.ts';

const t = (key: Parameters<typeof translate>[1], vars?: Record<string, string | number>) => translate('en', key, vars);
const hop = (node_id: string, online = true) => ({ node_id, realm: 'realm-x', inbound_id: 'node-in', protocol: 'vless', address: '', online });
const label = (id: string) => id.toUpperCase();

test('a relay that maps a port says so, and nesting after it is noted on the hop that nests', () => {
  const path: PathPlan = {
    id: 'p1', automatic: false, tree: 'tr', rendr_terminal: 't', hops: [hop('r1'), hop('r2'), hop('t')],
    segments: [
      { from: 'a', to: 'r1', method: 'direct', address: '198.51.100.4:443' },
      { from: 'r1', to: 'r2', method: 'mapping', listen: '198.51.100.4:41234' },
      { from: 'r2', to: 't', method: 'nesting' },
    ],
  };
  const chain = derivedChain(path, label, t);
  assert.deepEqual(chain.map((item) => [item.label, item.note]), [['R1', 'mapping :41234'], ['R2', 'nesting'], ['T', undefined]]);
});

test('a hand-off joins with ⇒ and what follows is not observed', () => {
  const path: PathPlan = { id: 'p1', automatic: true, tree: 'tr', rendr_terminal: 'c1', hops: [hop('c1')], exit: ['p1', 'p2'],
    segments: [{ from: 'd', to: 'c1', method: 'direct' }, { from: 'c1', to: 'p1', method: 'handoff' }, { from: 'p1', to: 'p2', method: 'onward' }] };
  const chain = derivedChain(path, label, t);
  assert.deepEqual(chain.map((item) => [item.label, item.joint, item.status]), [['C1', undefined, 'ok'], ['P1', 'handoff', 'unknown'], ['P2', undefined, 'unknown']]);
});

test('route explain reads from this node: D → C1 ⇒ P1, and names the hand-off node', () => {
  const path: PathPlan = { id: 'auto', automatic: true, tree: 'tr', rendr_terminal: 'c1', hops: [hop('c1')], exit: ['p1'],
    segments: [{ from: 'd', to: 'c1', method: 'direct' }, { from: 'c1', to: 'p1', method: 'handoff' }] };
  const chain = explainChain(path, 'd', label, t);
  assert.deepEqual(chain.map((item) => [item.label, item.joint ?? null]), [['D', null], ['C1', null], ['P1', 'handoff']]);
  assert.deepEqual(handoffOf(path), { node: 'c1', next: 'p1' });
  assert.equal(handoffOf({ ...path, exit: undefined }), null, 'a path that is not handed off has no hand-off node');
});

test('shared transit nodes and failures come from the route\'s own binding', () => {
  const explain = {
    ok: true, revision: 3, route_intent: { id: 'r', name: 'r', enabled: true, terminal_node_id: 't', networks: ['tcp'], strategy: 'bond', paths: [] },
    bound_inbounds: [], configured_candidate_available: true,
    runtime: { applied_revision: 3, attempted_revision: 3, state: 'ready', outbound_generation: 1, active_sessions: 0, published_bindings: [
      { id: 'other', revision: 3, descriptor_digest: 'x', terminal_node_id: 't', networks: [], outbound_tag: 'o', error: { code: 'route.no_path' } },
      { id: 'r', revision: 3, descriptor_digest: 'y', terminal_node_id: 't', networks: [], outbound_tag: 'o',
        error: { code: 'route.handoff_invalid', path_id: 'p2', node_id: 'p1' },
        plan: { strategy: 'bond', rendr_terminal: 't', paths: [
          { id: 'p1', automatic: false, tree: 'tr', rendr_terminal: 't', hops: [hop('r1'), hop('t')], fate_group: 'r:aa' },
          { id: 'p2', automatic: false, tree: 'tr', rendr_terminal: 't', hops: [hop('r1'), hop('t')], fate_group: 'r:aa' },
          { id: 'p3', automatic: true, tree: 'tr', rendr_terminal: 't', hops: [hop('t')] },
        ] } },
    ] },
  } as RouteExplainResponse;
  assert.deepEqual(sharedFate(explain), [['p1', 'p2']]);
  assert.deepEqual(routeFailure(explain), { code: 'route.handoff_invalid', pathId: 'p2', nodeId: 'p1' });
  assert.equal(derivedChains(explain, label, t)?.length, 3);
  assert.equal(derivedChains(null, label, t), null);
});
