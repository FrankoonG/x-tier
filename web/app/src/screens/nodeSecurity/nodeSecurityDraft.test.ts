import assert from 'node:assert/strict';
import test from 'node:test';
import type { NodeSecurityEntry } from '../../api/nodeSecurity.ts';
import type { InboundConfig, PeerConfig } from '../../api/types.ts';
import { buildBinding, newBindingDraft, nodeCarriers } from './nodeSecurityDraft.ts';

const node = (c: string) => 'xtier-v2-ed25519-' + c.repeat(52);
const peer = (name: string, direction: PeerConfig['direction'], nodeId = node('b')): PeerConfig => ({
  name, node_id: nodeId, direction, nested_enabled: false, enabled: true, rendr_capable: true,
});
const inbounds: InboundConfig[] = [
  { id: 'node-in', protocol: 'vless', purpose: 'node', listen: '0.0.0.0:443', enabled: true },
  { id: 'user-in', protocol: 'vless', purpose: 'user', listen: '0.0.0.0:8443', enabled: true },
];
const BOOK = 'ab'.repeat(32);
const RUNTIME = 'cd'.repeat(16);
const catalog = { peers: [peer('east', 'outbound'), peer('west', 'inbound', node('c')), peer('both', 'bidirectional', node('d'))], inbounds, bindings: [] as NodeSecurityEntry[] };

test('only node VLESS carriers are offered', () => {
  assert.deepEqual(nodeCarriers(inbounds).map((inbound) => inbound.id), ['node-in']);
});

test('an outbound peer needs the remote inbound and runtime; relay stays off by default', () => {
  const draft = { ...newBindingDraft(null), id: 'sec-east', peerName: 'east', bookId: BOOK };
  assert.equal(draft.allowRelay, false);
  assert.throws(() => buildBinding(draft, null, catalog), /inbound ID on that node/);
  const built = buildBinding({ ...draft, remoteInboundId: 'node-in', expectedRuntime: RUNTIME.toUpperCase() }, null, catalog);
  assert.deepEqual(built, { id: 'sec-east', binding: {
    mode: 'direct-v1', book_id: BOOK, peer_name: 'east', enabled: true, remote_inbound_id: 'node-in', expected_runtime_instance_id: RUNTIME, allow_relay: false,
  } });
});

test('an inbound peer needs a local node carrier', () => {
  const draft = { ...newBindingDraft(null), id: 'sec-west', peerName: 'west', bookId: BOOK, localInboundId: 'user-in' };
  assert.throws(() => buildBinding(draft, null, catalog), /node inbound/);
  assert.equal(buildBinding({ ...draft, localInboundId: 'node-in' }, null, catalog).binding.local_inbound_id, 'node-in');
});

test('relay consent is sent explicitly and a peer is bound once', () => {
  const draft = { ...newBindingDraft(null), id: 'sec-both', peerName: 'both', bookId: BOOK, localInboundId: 'node-in', remoteInboundId: 'node-in', expectedRuntime: RUNTIME, allowRelay: true, credentialMode: 'pairwise' as const };
  const built = buildBinding(draft, null, catalog);
  assert.equal(built.binding.allow_relay, true);
  assert.equal(built.binding.credential_mode, 'pairwise');
  const saved: NodeSecurityEntry = { id: built.id, binding: built.binding };
  assert.throws(() => buildBinding({ ...draft, id: 'another' }, null, { ...catalog, bindings: [saved] }), /already bound by sec-both/);
  // Editing the same binding is allowed, and dropping consent is explicit.
  assert.equal(buildBinding({ ...newBindingDraft(saved), allowRelay: false }, saved, { ...catalog, bindings: [saved] }).binding.allow_relay, false);
  assert.throws(() => buildBinding({ ...draft, bookId: 'xyz' }, null, catalog), /address book/);
});
