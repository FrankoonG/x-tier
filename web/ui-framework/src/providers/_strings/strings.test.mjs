import assert from 'node:assert/strict';
import test from 'node:test';
import { componentStringsA } from './components-a.ts';
import { mergeStrings } from './merge.ts';

test('a provided string replaces the default; the rest of the group stays English', () => {
  const merged = mergeStrings(componentStringsA, { copyButton: { copy: '复制' } });
  assert.equal(merged.copyButton.copy, '复制');
  assert.equal(merged.copyButton.copied, componentStringsA.copyButton.copied);
  assert.equal(merged.dialog, componentStringsA.dialog);
  assert.equal(componentStringsA.copyButton.copy, 'Copy', 'the defaults are not mutated');
});

test('undefined entries never blank a default, and providers nest', () => {
  const outer = mergeStrings(componentStringsA, { dialog: { close: 'Schließen' } });
  const inner = mergeStrings(outer, { dialog: { close: undefined }, copyButton: { copied: '已复制' } });
  assert.equal(inner.dialog.close, 'Schließen');
  assert.equal(inner.copyButton.copied, '已复制');
  assert.equal(mergeStrings(componentStringsA, undefined), componentStringsA);
});
