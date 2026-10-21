import assert from 'node:assert/strict';
import test from 'node:test';
import {
  CSRF_HEADER,
  TransportFailure,
  activateControlSession,
  domainMutation,
  executeMutation,
  registerBooksMutationPath,
  resetControlSession,
} from './control.ts';

class MemoryStorage implements Storage {
  readonly #values = new Map<string, string>();
  get length() { return this.#values.size; }
  clear() { this.#values.clear(); }
  getItem(key: string) { return this.#values.get(key) ?? null; }
  key(index: number) { return [...this.#values.keys()][index] ?? null; }
  removeItem(key: string) { this.#values.delete(key); }
  setItem(key: string, value: string) { this.#values.set(key, String(value)); }
}
Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: new MemoryStorage() });

const REVOKE = '/v1/domain/books/invites/revoke';
registerBooksMutationPath(REVOKE);
const revoke = domainMutation(REVOKE, 'POST', { book_id: 'b'.repeat(64), invite_id: 'invite-1' });
const configWrite = domainMutation('/v1/domain/vpn/state', 'PATCH', { id: 'vpn-1', enabled: true });

function session() {
  resetControlSession();
  assert.equal(activateControlSession(new Response(null, { headers: { [CSRF_HEADER]: 'csrf' } })), true);
}

async function answer<T>(operation: typeof revoke, revision: number, dryRun: boolean, body: Record<string, unknown>): Promise<T> {
  session();
  const original = globalThis.fetch;
  globalThis.fetch = async () => Response.json({ api_version: 1, ok: true, ...body });
  try {
    return await executeMutation<T>(operation, { revision, dryRun });
  } finally {
    globalThis.fetch = original;
  }
}

const applied = { applied: true, outcome: 'applied' };

test('a books mutation advances the books revision by one when it changes something', async () => {
  const result = await answer<{ after_revision: number }>(revoke, 4, false, {
    ...applied, dry_run: false, changed: true, revision_scope: 'books', before_revision: 4, after_revision: 5, result: {},
  });
  assert.equal(result.after_revision, 5);
});

test('a repeated revoke is unchanged and keeps the books revision', async () => {
  const result = await answer<{ changed: boolean }>(revoke, 4, false, {
    ...applied, dry_run: false, changed: false, revision_scope: 'books', before_revision: 4, after_revision: 4, result: {},
  });
  assert.equal(result.changed, false);
});

test('a books dry run uses the same transition rule', async () => {
  const result = await answer<{ after_revision: number }>(revoke, 2, true, {
    dry_run: true, changed: true, revision_scope: 'books', before_revision: 2, after_revision: 3, result: {},
  });
  assert.equal(result.after_revision, 3);
});

test('books responses that break the transition are refused', async () => {
  const cases: Record<string, unknown>[] = [
    // unchanged but moved
    { changed: false, revision_scope: 'books', before_revision: 4, after_revision: 5 },
    // changed but skipped a revision
    { changed: true, revision_scope: 'books', before_revision: 4, after_revision: 6 },
    // answered against another revision
    { changed: true, revision_scope: 'books', before_revision: 3, after_revision: 4 },
    // config-scoped answer on a books path
    { changed: true, before_revision: 4, after_revision: 5 },
  ];
  for (const body of cases) {
    await assert.rejects(
      answer(revoke, 4, false, { ...applied, dry_run: false, result: {}, ...body }),
      (error: unknown) => error instanceof TransportFailure && error.message.startsWith('control.response_invalid'),
    );
  }
});

test('the configuration path still requires after = requested + 1', async () => {
  await assert.rejects(
    answer(configWrite, 7, false, { ...applied, dry_run: false, changed: false, before_revision: 7, after_revision: 7, result: {} }),
    (error: unknown) => error instanceof TransportFailure && /revision transition/.test(error.message),
  );
  const ok = await answer<{ after_revision: number }>(configWrite, 7, false, {
    ...applied, dry_run: false, changed: true, before_revision: 7, after_revision: 8, result: {},
  });
  assert.equal(ok.after_revision, 8);
});
