import assert from 'node:assert/strict';
import test from 'node:test';
import { checkIsStale, requestRevision, revisionLabel } from './mutationScope.ts';

test('config changes check against the expected revision, else the store', () => {
  assert.equal(requestRevision({ scope: 'config', storeRevision: 9, scopeRevision: undefined }), 9);
  assert.equal(requestRevision({ scope: 'config', storeRevision: 9, scopeRevision: 7 }), 7);
  assert.equal(checkIsStale(9, { scope: 'config', storeRevision: 9, scopeRevision: 7 }), false);
  assert.equal(checkIsStale(8, { scope: 'config', storeRevision: 9, scopeRevision: undefined }), true);
});

test('books changes never fall back to the configuration revision', () => {
  assert.equal(requestRevision({ scope: 'books', storeRevision: 9, scopeRevision: 2 }), 2);
  assert.throws(() => requestRevision({ scope: 'books', storeRevision: 9, scopeRevision: undefined }), /books_revision_missing/);
  assert.throws(() => requestRevision({ scope: 'books', storeRevision: 9, scopeRevision: -1 }), /books_revision_missing/);
});

test('a books check is stale only when the books revision moved', () => {
  // The configuration moving under a books check does not matter.
  assert.equal(checkIsStale(2, { scope: 'books', storeRevision: 40, scopeRevision: 2 }), false);
  assert.equal(checkIsStale(2, { scope: 'books', storeRevision: 9, scopeRevision: 3 }), true);
  assert.equal(checkIsStale(2, { scope: 'books', storeRevision: 9, scopeRevision: undefined }), true);
});

test('the success line names the counter', () => {
  assert.equal(revisionLabel('config'), 'revision');
  assert.equal(revisionLabel('books'), 'address-book revision');
});
