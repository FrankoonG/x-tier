import assert from 'node:assert/strict';
import test from 'node:test';
import { compareSortValues, toSortValue } from './sortValues.ts';

test('every flavour of an unobserved value is folded into undefined', () => {
  for (const missing of [null, undefined, '', Number.NaN, new Date('not a date')]) {
    assert.equal(toSortValue(missing), undefined, String(missing));
  }
});

test('real values pass through untouched, including the falsy ones', () => {
  const when = new Date(0);
  assert.equal(toSortValue(0), 0);
  assert.equal(toSortValue(false), false);
  assert.equal(toSortValue(' '), ' ');
  assert.equal(toSortValue(when), when);
});

test('numbers compare by magnitude, not as text', () => {
  const sorted = [10, -3, 2, 0.5].sort(compareSortValues);
  assert.deepEqual(sorted, [-3, 0.5, 2, 10]);
});

test('text compares naturally: embedded numbers by value, case and accents not deciding', () => {
  const sorted = ['node-10', 'node-2', 'Node-1'].sort(compareSortValues);
  assert.deepEqual(sorted, ['Node-1', 'node-2', 'node-10']);
  assert.equal(compareSortValues('alpha', 'Alpha'), 0);
  assert.equal(compareSortValues('resume', 'résumé'), 0);
});

test('dates compare by time and booleans false before true', () => {
  assert.ok(compareSortValues(new Date(1000), new Date(2000)) < 0);
  assert.ok(compareSortValues(true, false) > 0);
});
