import assert from 'node:assert/strict';
import test from 'node:test';

import { getInitials } from './getInitials.ts';

test('a Latin name gives the first and last initials', () => {
  assert.equal(getInitials('Ada Lovelace'), 'AL');
  assert.equal(getInitials('Ada Byron Lovelace'), 'AL');
  assert.equal(getInitials('  ada   lovelace  '), 'AL');
});

test('a single word keeps its first two characters', () => {
  assert.equal(getInitials('admin'), 'AD');
  assert.equal(getInitials('admin', 1), 'A');
});

test('a name written without separators gives its single leading character', () => {
  assert.equal(getInitials('王小明'), '王');
  assert.equal(getInitials('김민준'), '김');
  assert.equal(getInitials('やまだ'), 'や');
  assert.equal(getInitials('𠀋太郎'), '𠀋');
});

test('punctuation is never an initial', () => {
  assert.equal(getInitials('Maria (interpreter)'), 'MI');
  assert.equal(getInitials('(bob)'), 'BO');
  assert.equal(getInitials('x-tier'), 'XT');
  assert.equal(getInitials('— ops'), 'OP');
  assert.equal(getInitials('-- ##'), '');
});

test('astral characters stay whole', () => {
  assert.equal(getInitials('🎩h'), '🎩H');
  assert.equal(getInitials('🎩 Hat'), '🎩H');
});

test('an empty name gives nothing', () => {
  assert.equal(getInitials(''), '');
  assert.equal(getInitials('   '), '');
  assert.equal(getInitials('Ada', 0), '');
});
