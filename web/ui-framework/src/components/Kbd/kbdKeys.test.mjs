import assert from 'node:assert/strict';
import test from 'node:test';

import { splitKeys } from './kbdKeys.ts';

test('a combo splits into its keys', () => {
  assert.deepEqual(splitKeys('Ctrl+Shift+K', '+'), ['Ctrl', 'Shift', 'K']);
  assert.deepEqual(splitKeys('Ctrl + K', '+'), ['Ctrl', 'K']);
  assert.deepEqual(splitKeys('Esc', '+'), ['Esc']);
});

test('a trailing separator is the separator key, not a stray', () => {
  assert.deepEqual(splitKeys('Ctrl++', '+'), ['Ctrl', '+']);
  assert.deepEqual(splitKeys('Ctrl+Shift++', '+'), ['Ctrl', 'Shift', '+']);
  assert.deepEqual(splitKeys('Ctrl+', '+'), ['Ctrl', '+']);
});

test('a combo made only of separators is still one key', () => {
  assert.deepEqual(splitKeys('+', '+'), ['+']);
  assert.deepEqual(splitKeys('++', '+'), ['+']);
});

test('separators elsewhere are dropped and empty input draws nothing', () => {
  assert.deepEqual(splitKeys('+Ctrl+K', '+'), ['Ctrl', 'K']);
  assert.deepEqual(splitKeys('', '+'), []);
  assert.deepEqual(splitKeys('Ctrl then K', ' then '), ['Ctrl', 'K']);
});
