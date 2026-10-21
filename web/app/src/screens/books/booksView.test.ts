import assert from 'node:assert/strict';
import test from 'node:test';
import type { HeadView } from '../../api/books.ts';
import { bookHealth, buildSyncPull, enrollmentCancellable, headFlags, inviteRevocable, presenceLifetimeProblem } from './booksView.ts';

const head = (flags: Partial<HeadView> = {}): HeadView => ({
  kind: 'directory', stream_id: 's', digest: 'd', key_epoch: 1, per_epoch_sequence: 1, issued_at: 1, valid_until: 2,
  stale: false, quarantined: false, fork: false, ...flags,
});
const BOOK = 'ab'.repeat(32);
const PEER = 'xtier-v2-ed25519-' + 'b'.repeat(52);

test('a fork outranks quarantine, which outranks staleness', () => {
  assert.equal(bookHealth({ heads: [head()], keyset_stale: false }), 'ok');
  assert.equal(bookHealth({ heads: [head()], keyset_stale: true }), 'stale');
  assert.equal(bookHealth({ heads: [head({ stale: true }), head({ quarantined: true })], keyset_stale: false }), 'quarantined');
  assert.equal(bookHealth({ heads: [head({ quarantined: true }), head({ fork: true })], keyset_stale: false }), 'fork');
  assert.deepEqual(headFlags([head({ stale: true }), head({ fork: true, stale: true })]), { total: 2, stale: 2, quarantined: 0, fork: 1 });
});

test('only open requests and live invites offer their action', () => {
  assert.equal(enrollmentCancellable({ state: 'pending' }), true);
  assert.equal(enrollmentCancellable({ state: 'completed' }), false);
  assert.equal(inviteRevocable({ state: 'issued' }), true);
  assert.equal(inviteRevocable({ state: 'consumed' }), false);
  assert.equal(inviteRevocable({ state: 'revoked' }), false);
});

test('a pull names the peer by node ID and an IP target', () => {
  assert.deepEqual(buildSyncPull(BOOK, { peerNodeId: PEER, target: '203.0.113.5:7443', inboundId: 'sync-in' }),
    { bookId: BOOK, peerNodeId: PEER, target: '203.0.113.5:7443', inboundId: 'sync-in' });
  assert.throws(() => buildSyncPull(BOOK, { peerNodeId: 'east', target: '203.0.113.5:7443', inboundId: 'sync-in' }), /node ID/);
  assert.throws(() => buildSyncPull(BOOK, { peerNodeId: PEER, target: 'sync.example:7443', inboundId: 'sync-in' }), /IP and port/);
  assert.throws(() => buildSyncPull(BOOK, { peerNodeId: PEER, target: '203.0.113.5:7443', inboundId: '' }), /inbound ID/);
});

test('presence lifetime is 1 to 300 seconds', () => {
  assert.equal(presenceLifetimeProblem(60), null);
  assert.match(presenceLifetimeProblem(0) ?? '', /1 to 300/);
  assert.match(presenceLifetimeProblem(301) ?? '', /1 to 300/);
  assert.match(presenceLifetimeProblem(null) ?? '', /whole number/);
});
