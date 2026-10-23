import assert from 'node:assert/strict';
import test from 'node:test';
import type { RealmSummary, TreeNodeView, TreeView } from '../api/realms.ts';
import { aboveCut, defaultExpanded, findNode, handoffMember, linkOverlay, relayingNodes, revealRealm, routeOverlays, topRealm, treeCounts } from './realmMapView.ts';

const id = (c: string) => 'realm-' + c.repeat(26);
const realm = (name: string, over: Partial<RealmSummary> = {}): RealmSummary => ({
  realm_id: id(name.toLowerCase()), tree: id('d'), name, last_layer: false, held: false, tier: 'full_control',
  members: 1, members_online: 1, members_behind: 0, ...over,
});
const node = (node_id: string, realm_id: string, over: Partial<TreeNodeView> = {}): TreeNodeView => ({
  node_id, realm_id, online: true, behind: false, public_address: false, transit: { serve: true, port_mapping: false },
  addresses: [], link: { shape: 'none' }, ...over,
});

// 10 §4.4 seen from D: P > {S, C [last layer] > D > {E, F}}.
const view: TreeView = {
  tree: id('d'), self_realm: id('d'),
  realms: [
    realm('P', { tier: 'via_forward', first_hop_realm: id('c') }),
    realm('S', { parent: id('p'), tier: 'visible' }),
    realm('C', { parent: id('p'), last_layer: true, tier: 'direct_forward' }),
    realm('D', { parent: id('c'), tier: 'member', held: true }),
    realm('E', { parent: id('d') }),
    realm('F', { parent: id('d') }),
    realm('G', { parent: id('e') }),
  ],
  nodes: [
    node('d1', id('d'), { self: true }),
    node('d2', id('d'), { display_name: 'xray-station', link: { shape: 'direct', healthy: true, latency_ms: 1.4 } }),
    node('e1', id('e'), { display_name: 'imaging', link: { shape: 'mapped', via: 'd2', port: 40711, healthy: false } }),
    node('c1', id('c'), { display_name: 'clinic-gw', link: { shape: 'direct', healthy: true } }),
    node('p1', id('p'), { display_name: 'sg-home', link: { shape: 'handoff', via: 'c1' } }),
    node('p2', id('p'), { display_name: 'offline', online: false, link: { shape: 'direct' } }),
    node('s1', id('s'), { display_name: 'studio' }),
  ],
};

test('the default view opens this node\'s realm and its ancestors, folding the rest', () => {
  assert.deepEqual([...defaultExpanded(view)].sort(), [id('c'), id('d'), id('p')].sort());
  assert.ok(!defaultExpanded(view).has(id('e')), 'a child subtree starts folded');
});

test('from below a last layer the realms above the cut are dashed', () => {
  assert.deepEqual([...aboveCut(view)], [id('p')]);
  const fromP = { ...view, self_realm: id('p') };
  assert.equal(aboveCut(fromP).size, 0);
  const fromC = { ...view, self_realm: id('c') };
  assert.equal(aboveCut(fromC).size, 0, "a mark on this node's own realm cuts only below it");
});

test('revealing a deep realm opens every realm above it', () => {
  const open = revealRealm(view, id('g'), defaultExpanded(view));
  assert.ok(open.has(id('e')) && open.has(id('d')));
});

test("the line to a node follows the daemon's link and never invents one", () => {
  assert.deepEqual(linkOverlay(view, 'd2'), { id: 'link', through: ['d1', 'd2'], segments: [{ status: 'ok', kind: 'direct', latency_ms: 1.4 }] });
  const mapped = linkOverlay(view, 'e1')!;
  assert.deepEqual(mapped.through, ['d1', 'd2', 'e1']);
  assert.deepEqual(mapped.segments.map((segment) => segment.kind), ['direct', 'mapped'], 'the relayed leg carries the mapping');
  assert.equal(mapped.segments[1]!.port, 40711);
  assert.equal(mapped.segments[1]!.status, 'degraded');
  const handoff = linkOverlay(view, 'p1')!;
  assert.deepEqual(handoff.through, ['d1', 'c1'], 'drawn to the first hop only');
  assert.deepEqual(handoff.handoff, { group: id('p'), realm: id('c') });
  assert.equal(linkOverlay(view, 'p2'), null, 'an offline node gets no line');
  assert.equal(linkOverlay(view, 'd1'), null, 'this node gets no line');
  assert.deepEqual(linkOverlay(view, 's1')!.segments, [{ status: 'unknown', kind: 'none' }], 'no link is unknown, not idle');
  const fresh = { ...view, nodes: [...view.nodes, node('s2', id('s'), { display_name: 'fresh', link: { shape: 'unobserved' } })] };
  assert.equal(linkOverlay(fresh, 's2'), null, 'a link nobody has measured gets no line');
});

test('a node above a last layer is drawn to the best-reached member of the first-hop realm, then handed off', () => {
  // The daemon names no hand-off node for p3: the tier and first-hop realm say where it happens.
  const above = { ...view, nodes: [...view.nodes,
    node('c2', id('c'), { display_name: 'clinic-b', link: { shape: 'mapped', via: 'd2', port: 41000, healthy: true } }),
    node('c3', id('c'), { display_name: 'clinic-down', online: false, link: { shape: 'direct', healthy: true } }),
    node('p3', id('p'), { display_name: 'tokyo', tier: 'via_forward', first_hop_realm: id('c'), link: { shape: 'unobserved' } }),
  ] };
  assert.equal(handoffMember(above, above.nodes.find((item) => item.node_id === 'p3')!)?.node_id, 'c1', 'direct and healthy beats relayed; offline is never chosen');
  const line = linkOverlay(above, 'p3')!;
  assert.deepEqual(line.through, ['d1', 'c1']);
  assert.deepEqual(line.handoff, { group: id('p'), realm: id('c') });
  const onlyRelayed = { ...above, nodes: above.nodes.filter((item) => item.node_id !== 'c1') };
  const relayed = linkOverlay(onlyRelayed, 'p3')!;
  assert.deepEqual(relayed.through, ['d1', 'd2', 'c2'], "the leg to the hand-off node follows that node's own way");
  assert.deepEqual(relayed.segments.map((segment) => segment.kind), ['direct', 'mapped']);
  const nobody = { ...above, nodes: above.nodes.filter((item) => item.realm_id !== id('c')) };
  assert.equal(linkOverlay(nobody, 'p3'), null, 'no member to hand off at: no line');
});

test('relays, search, counts and the top realm', () => {
  assert.deepEqual([...relayingNodes(view)], ['d2']);
  assert.equal(findNode(view, 'IMAG')?.node_id, 'e1');
  assert.equal(findNode(view, 'c1')?.node_id, 'c1');
  assert.equal(findNode(view, '  '), null);
  assert.deepEqual(treeCounts(view), { realms: 7, nodes: 7, online: 6 });
  assert.equal(topRealm(view)?.name, 'P');
});

test('a highlighted route draws one tagged line per path, segment by segment as derived', () => {
  const lines = routeOverlays(view, [
    { id: 'a', hops: [{ node_id: 'd2', method: 'direct', online: true }, { node_id: 'e1', method: 'mapping', port: 40711, online: true }] },
    { id: 'b', hops: [{ node_id: 'gone', online: true }] },
    { id: 'c', hops: [{ node_id: 'p2', online: false }] },
    { id: 'd', hops: [{ node_id: 'c1', method: 'direct', online: true }], exit: ['p1'] },
  ]);
  assert.deepEqual(lines.map((line) => [line.tag, line.through]), [['p1', ['d1', 'd2', 'e1']], ['p3', ['d1', 'p2']], ['p4', ['d1', 'c1']]]);
  assert.deepEqual(lines[0]!.segments.map((segment) => [segment.kind, segment.port]), [['direct', undefined], ['mapped', 40711]]);
  assert.equal(lines[1]!.segments[0]!.status, 'broken');
  assert.deepEqual(lines[2]!.handoff, { group: id('p'), realm: id('c') }, 'a hand-off ends at the hand-off node with a tail');
});

test("the top realm is the daemon's when it names one", () => {
  assert.equal(topRealm({ ...view, top: id('c') })?.name, 'C');
  assert.equal(topRealm({ ...view, top: id('z') })?.name, 'P', 'an unknown top falls back to the chain');
});
