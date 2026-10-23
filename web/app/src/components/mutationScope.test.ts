import assert from 'node:assert/strict';
import test from 'node:test';
import { checkIsStale, namesRevision, requestRevision, revisionLabel } from './mutationScope.ts';

test('config changes check against the expected revision, else the store', () => {
  assert.equal(requestRevision({ scope: 'config', storeRevision: 9, scopeRevision: undefined }), 9);
  assert.equal(requestRevision({ scope: 'config', storeRevision: 9, scopeRevision: 7 }), 7);
  assert.equal(checkIsStale(9, { scope: 'config', storeRevision: 9, scopeRevision: 7 }), false);
  assert.equal(checkIsStale(8, { scope: 'config', storeRevision: 9, scopeRevision: undefined }), true);
});

test('a realm operation is not bound to the configuration revision', () => {
  assert.equal(requestRevision({ scope: 'realm', storeRevision: 9, scopeRevision: 2 }), 9);
  // The configuration moving under a realm check does not make it stale.
  assert.equal(checkIsStale(2, { scope: 'realm', storeRevision: 40, scopeRevision: undefined }), false);
  assert.equal(namesRevision('realm'), false);
  assert.equal(namesRevision('config'), true);
});

test('the success line names the counter', () => {
  assert.equal(revisionLabel('config'), 'revision');
});
