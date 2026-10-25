import assert from 'node:assert/strict';
import test from 'node:test';
import type { TransitView } from '../../api/transit.ts';
import { passedOver, transitOffer, transitRows } from './transitView.ts';

const view: TransitView = {
  observed_at: '2026-10-24T00:00:00Z',
  provided: {
    available: true, serve: true, port_mapping: true, mapping_capacity: 30,
    leases: [{
      id: 'l1', requester: { tree: 'tr', realm: 'realm-d', class: 'grant', tier: 'direct_forward' },
      target_node_id: 'n-t', target_inbound_id: 'node-in', target_address: '10.0.0.9:443', protocol: 'vless',
      listen: '203.0.113.4:41234', backend: 'userspace', state: 'active', active_flows: 2, bytes: null,
      created_at: '2026-10-24T00:00:00Z', expires_at: '2026-10-24T01:00:00Z',
    }],
    nesting: [{ requester: { tree: 'tr', realm: 'realm-p', class: 'realm', tier: 'full_control' }, active: 1, dials: 4, refused: 1, failed: 0, bytes_to_target: 10, bytes_from_target: 32 }],
    lease_failures: [{ id: 'l1', reason: 'target_unverified' }],
    legacy_swept: [],
  },
  used: {
    available: true, generation: 3,
    targets: [
      { tree: 'tr', target: { node_id: 'n-direct', tier: 'member' }, method: 'direct' },
      { tree: 'tr', target: { node_id: 'n-none' }, method: 'none' },
      { tree: 'tr', target: { node_id: 'n-m' }, method: 'mapping', relay: { node_id: 'r1', realm: 'realm-p', tier: 'direct_forward' }, listen: '198.51.100.4:40000', since: '2026-10-23T23:00:00Z' },
      { tree: 'tr', target: { node_id: 'n-n' }, method: 'nesting', relay: { node_id: 'r2', realm: 'realm-p' }, relay_address: '198.51.100.5:443', relay_inbound_id: 'node-in' },
    ],
    mappings: [{ tree: 'tr', relay: { node_id: 'r1' }, target_node_id: 'n-m', target_inbound_id: 'node-in', target_address: '10.0.0.7:443', listen: '198.51.100.4:40000', granted_at: '2026-10-23T23:30:00Z', carriers: 3, lapsed: true }],
  },
};

test('only relayed targets are transit in use; direct and unreachable ones are left out', () => {
  const using = transitRows(view).filter((row) => row.direction === 'using');
  assert.deepEqual(using.map((row) => [row.target, row.method, row.peer.node]), [['n-m', 'mapping', 'r1'], ['n-n', 'nesting', 'r2']]);
  const mapped = using[0]!;
  assert.equal(mapped.port, '198.51.100.4:40000');
  assert.equal(mapped.established, '2026-10-23T23:30:00Z', 'the grant time of the mapping wins over the plan time');
  assert.equal(mapped.state, 'lapsed');
  assert.equal(mapped.open, 3);
  assert.equal(using[1]!.port, '198.51.100.5:443', 'nesting shows where this node dials the relay');
});

test('provided leases and nesting keep the requester as a realm and tier, and bytes nobody counted stay null', () => {
  const providing = transitRows(view).filter((row) => row.direction === 'providing');
  assert.equal(providing.length, 2);
  const lease = providing[0]!;
  assert.deepEqual(lease.peer, { realm: 'realm-d', class: 'grant', tier: 'direct_forward' });
  assert.equal(lease.bytes, null);
  assert.equal(lease.failure, 'target_unverified');
  assert.equal(lease.expires, '2026-10-24T01:00:00Z');
  const nesting = providing[1]!;
  assert.equal(nesting.target, undefined, 'nesting names no target (12 §9.4)');
  assert.equal(nesting.bytes, 42);
  assert.deepEqual(nesting.dials, { made: 4, refused: 1, failed: 0 });
});

test('the offer is read only while the transit service runs', () => {
  assert.deepEqual(transitOffer(view), { serve: true, portMapping: true, capacity: 30 });
  assert.equal(transitOffer({ ...view, provided: { ...view.provided, available: false } }), null);
});

test('a lease that fell back names each backend it passed over and why; one that did not, or a daemon that does not say, shows none', () => {
  const lease = view.provided.leases[0]!;
  const withAttempts = (attempts: typeof lease.attempts): TransitView => ({ ...view, provided: { ...view.provided, leases: [{ ...lease, attempts }] } });
  const fellBack = transitRows(withAttempts([
    { backend: 'kernel_nftables', reason: 'kernel_egress_ports_ephemeral' },
    { backend: 'userspace_stream', selected: true },
  ])).find((row) => row.key === 'providing:lease:l1')!;
  assert.deepEqual(fellBack.passedOver, [{ backend: 'kernel_nftables', reason: 'kernel_egress_ports_ephemeral' }]);
  const first = transitRows(withAttempts([{ backend: 'kernel_nftables', selected: true }])).find((row) => row.key === 'providing:lease:l1')!;
  assert.equal(first.passedOver, undefined, 'the first backend tried was used: nothing fell back');
  const silent = transitRows(view).find((row) => row.key === 'providing:lease:l1')!;
  assert.equal(silent.passedOver, undefined, 'a daemon without attempts shows nothing');
  // The selected backend is never a fallback reason, even if it carries one.
  assert.deepEqual(passedOver([{ backend: 'a', reason: 'x' }, { backend: 'b', reason: 'y', selected: true }, { backend: 'c' }]), [{ backend: 'a', reason: 'x' }]);
});

test('tree transit is transit on a forward grant: a grant asked here, or this node\'s grant at a relay above', () => {
  const rows = transitRows(view);
  assert.deepEqual(rows.map((row) => [row.key, row.scope]), [
    ['using:tr:n-m', 'tree'],
    ['using:tr:n-n', 'realm'],
    ['providing:lease:l1', 'tree'],
    ['providing:nesting:tr:realm-p:realm:0', 'realm'],
  ]);
});
