import assert from 'node:assert/strict';
import test from 'node:test';
import { parseIntent, specSummary } from './forwardingDraft.ts';

const LOCAL = 'xtier-v2-ed25519-' + 'a'.repeat(52);
const now = Date.parse('2026-10-22T10:00:00Z');
const intent = (spec: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) => JSON.stringify({
  enabled: true,
  spec: { id: 'web-fwd', forward: LOCAL, protocol: 'tcp', listen: '0.0.0.0:8443', target: '192.0.2.10:443', expires_at: '2026-10-22T10:00:45Z', ...spec },
  manifest: { payload: 'x', signature: 'y' },
  ...extra,
});

test('a valid intent is passed through unchanged with its expiry', () => {
  const text = intent();
  const parsed = parseIntent(text, LOCAL, now);
  assert.equal(parsed.id, 'web-fwd');
  assert.equal(parsed.expiresIn, 45);
  assert.deepEqual(parsed.problems, []);
  assert.deepEqual(parsed.intent, JSON.parse(text));
  assert.equal(specSummary(parsed.spec), 'TCP 0.0.0.0:8443 → 192.0.2.10:443');
});

test('shape errors are refused before the daemon is asked', () => {
  assert.throws(() => parseIntent('', LOCAL, now), /Paste/);
  assert.throws(() => parseIntent('{', LOCAL, now), /valid JSON/);
  assert.throws(() => parseIntent('[]', LOCAL, now), /one JSON object/);
  assert.throws(() => parseIntent(intent({}, { note: 1 }), LOCAL, now), /Unknown field: note/);
  assert.throws(() => parseIntent(intent({ id: '../x' }), LOCAL, now), /spec.id/);
  assert.throws(() => parseIntent(JSON.stringify({ enabled: true, spec: { id: 'a' } }), LOCAL, now), /manifest/);
});

test('another forwarder and an expired intent are reported, not hidden', () => {
  const parsed = parseIntent(intent({ forward: 'xtier-v2-ed25519-' + 'b'.repeat(52), expires_at: '2026-10-22T09:59:00Z' }), LOCAL, now);
  assert.equal(parsed.problems.length, 2);
  assert.equal(parsed.expiresIn, -60);
});
