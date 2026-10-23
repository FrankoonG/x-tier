import assert from 'node:assert/strict';
import test from 'node:test';
import type { RealmSummary, TreeNodeView } from '../../api/realms.ts';
import { epochState, manageableNodes, realmBanner, realmTrees, removedBy, shortNodeId, shortRealmId, treeEntries } from './realmView.ts';

const id = (c: string) => 'realm-' + c.repeat(26);
const realm = (over: Partial<RealmSummary>): RealmSummary => ({
  realm_id: id('a'), tree: id('a'), name: 'Home', last_layer: false, held: true, role: 'member', status: 'current',
  tier: 'member', epoch: 3, members: 3, members_online: 2, members_behind: 0, ...over,
});

test('short identifiers', () => {
  assert.equal(shortRealmId('realm-abcdefghijklmnopqrstuvwxyz'), 'abcdefgh');
  assert.equal(shortNodeId('xtier-v2-ed25519-nds5y7yele6a32q54vcqzi2jaoezibjhou5mypgycypshkytz35a'), 'nds5y7ye');
});

test('realms nest under their parent, one root per tree, nothing dropped', () => {
  const top = realm({ realm_id: id('p'), tree: id('c'), name: 'P', tier: 'direct_forward' });
  const child = realm({ realm_id: id('c'), tree: id('c'), name: 'C', parent: id('p') });
  const orphan = realm({ realm_id: id('d'), tree: id('c'), name: 'D', parent: id('x') });
  const other = realm({ realm_id: id('w'), tree: id('w'), name: 'W' });
  const rows = realmTrees([child, other, top, orphan]);
  assert.deepEqual(rows.map((row) => row.realm.name), ['D', 'P', 'W']);
  assert.deepEqual(rows[1]!.children.map((row) => row.realm.name), ['C']);
});

test('one navigation entry per tree, named after its top realm', () => {
  const top = realm({ realm_id: id('p'), tree: id('c'), name: 'Parent', held: false, role: undefined, status: undefined, tier: 'direct_forward' });
  const self = realm({ realm_id: id('c'), tree: id('c'), name: 'Child', parent: id('p'), members_behind: 1 });
  const kicked = realm({ realm_id: id('k'), tree: id('k'), name: 'Gone', status: 'kicked', tier: undefined });
  const behind = realm({ realm_id: id('b'), tree: id('b'), name: 'Late', status: 'behind' });
  const entries = treeEntries([top, self, kicked, behind]);
  assert.deepEqual(entries.map((entry) => [entry.name, entry.realm.name, entry.attention]), [
    ['Late', 'Late', 'behind'],
    ['Parent', 'Child', 'members_behind'],
  ]);
});

test('one banner, the most severe first', () => {
  assert.deepEqual(realmBanner(realm({ status: 'kicked', last_layer: true }), true), { kind: 'kicked', variant: 'danger' });
  assert.deepEqual(realmBanner(realm({ status: 'behind', leaving: true }), true), { kind: 'behind', variant: 'warning' });
  assert.deepEqual(realmBanner(realm({ leaving: true, last_layer: true }), true), { kind: 'leaving', variant: 'info' });
  assert.deepEqual(realmBanner(realm({ last_layer: true }), false), { kind: 'last_layer', variant: 'info' });
  assert.deepEqual(realmBanner(realm({}), false), { kind: 'no_directory', variant: 'info' });
  assert.equal(realmBanner(realm({}), true), null);
  assert.equal(realmBanner(realm({ held: false, status: undefined }), false), null);
});

test('the epoch column never invents a state', () => {
  assert.equal(epochState(realm({ epoch: undefined })), null);
  assert.deepEqual(epochState(realm({})), { key: 'realm.epoch.consistent' });
  assert.deepEqual(epochState(realm({ members_behind: 2 })), { key: 'realm.epoch.behind', vars: { count: 2 } });
});

test('who removed this node comes from the daemon', () => {
  assert.deepEqual(removedBy(realm({ removed_by: ['a'] })), ['a']);
  assert.deepEqual(removedBy(realm({ last_rotation: { cause: 'kick', initiator: 'b', removed: [], from_epoch: 1, to_epoch: 2 } })), ['b']);
  assert.deepEqual(removedBy(realm({})), []);
});

test('the managed-node switch offers members and full-control nodes once each, never this node', () => {
  const node = (over: Partial<TreeNodeView>): TreeNodeView => ({
    node_id: 'n', realm_id: id('p'), online: true, behind: false, public_address: false,
    transit: { serve: true, port_mapping: false }, addresses: [], link: { shape: 'none' }, ...over,
  });
  const list = { trees: [
    { tree: id('p'), self_realm: id('p'), realms: [realm({ realm_id: id('p'), name: 'Home' }), realm({ realm_id: id('c'), name: 'Clinic', parent: id('p') })], nodes: [
      node({ node_id: 'self', self: true, tier: 'member' }),
      node({ node_id: 'b', display_name: 'tokyo', tier: 'member' }),
      node({ node_id: 'c1', display_name: 'clinic-gw', realm_id: id('c'), tier: 'full_control' }),
      node({ node_id: 'up', tier: 'direct_forward' }),
      node({ node_id: 'seen', tier: 'visible' }),
      node({ node_id: 'none' }),
    ] },
    { tree: id('w'), self_realm: id('w'), realms: [realm({ realm_id: id('w'), name: 'Work' })], nodes: [
      node({ node_id: 'b', display_name: 'tokyo', realm_id: id('w'), tier: 'member' }),
    ] },
  ] };
  assert.deepEqual(manageableNodes(list).map((item) => [item.node_id, item.realm_name]), [['b', 'Home'], ['c1', 'Clinic']]);
  assert.deepEqual(manageableNodes(null), []);
});

test('a split realm shows its banner first after a removal', () => {
  const chain = { initiator: 'a', removed: [], from_epoch: 7, to_epoch: 8, digest: 'x', adopted: true };
  const split = realm({ split: { detected_at: '2026-10-23T00:00:00Z', chains: [chain, { ...chain, adopted: false }] }, status: 'behind' });
  assert.equal(realmBanner(split, true)?.kind, 'split');
  assert.equal(realmBanner({ ...split, status: 'kicked' }, true)?.kind, 'kicked');
});
