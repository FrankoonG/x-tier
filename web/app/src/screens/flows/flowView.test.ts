import assert from 'node:assert/strict';
import test from 'node:test';
import type { ObservedPath } from '../../api/flows.ts';
import {
  clampCursor, cursorOfPage, flowKey, hasQuality, lossPercent, nsToMs, observedTime, orderedPaths, pageCount, pageOfCursor, shortHex, stateLabel, stateTone,
} from './flowView.ts';

test('unset Go times and absent metrics are not observed, never zero', () => {
  assert.equal(observedTime('0001-01-01T00:00:00Z'), null);
  assert.equal(observedTime(undefined), null);
  assert.equal(observedTime('nonsense'), null);
  assert.equal(observedTime('2026-10-22T01:02:03Z'), '2026-10-22T01:02:03Z');
  assert.equal(nsToMs(undefined), null);
  assert.equal(nsToMs(0), 0);
  assert.equal(nsToMs(12_500_000), 12.5);
  assert.equal(lossPercent(undefined), null);
  assert.equal(lossPercent(7), 0.7);
});

test('paths read effective first and know whether quality was measured', () => {
  const path = (id: number, effective: boolean, extra: Partial<ObservedPath> = {}): ObservedPath => ({ id, name: `p${id}`, state: 'attached', effective, ...extra });
  assert.deepEqual(orderedPaths([path(1, false), path(3, true), path(2, true)]).map((p) => p.id), [2, 3, 1]);
  assert.equal(hasQuality(path(1, true)), false);
  assert.equal(hasQuality(path(1, true, { rtt_ns: 0 })), true);
});

test('states map to tones without inventing health', () => {
  assert.equal(stateTone('attached'), 'success');
  assert.equal(stateTone('degraded'), 'warning');
  assert.equal(stateTone('unavailable'), 'danger');
  assert.equal(stateTone('something-new'), 'neutral');
  assert.equal(stateLabel('rolled_back'), 'rolled back');
  assert.equal(stateLabel(''), 'unknown');
});

test('cursor pages', () => {
  assert.equal(pageCount(0, 32), 1);
  assert.equal(pageCount(65, 32), 3);
  assert.equal(pageOfCursor(64, 32), 3);
  assert.equal(cursorOfPage(3, 32), 64);
  assert.equal(cursorOfPage(0, 32), 0);
  assert.equal(clampCursor(64, 40, 32), 32);
  assert.equal(clampCursor(32, 40, 32), 32);
  assert.equal(clampCursor(0, 0, 32), 0);
  assert.equal(shortHex('0123456789abcdef0123456789abcdef'), '01234567…cdef');
  assert.equal(shortHex('abc'), 'abc');
});

test('a flow is keyed by direction and ID: the same ID can come back the other way', () => {
  assert.equal(flowKey({ direction: 'client', id: 'ab' }), 'client:ab');
  assert.notEqual(flowKey({ direction: 'client', id: 'ab' }), flowKey({ direction: 'accepted', id: 'ab' }));
});
