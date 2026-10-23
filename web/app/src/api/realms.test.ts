/* The join token is the realm key in text (11 §11.1). These tests pin where
 * it may go: the join request body and the token response, nowhere else —
 * not the URL, not the journal, not storage, not an error. */
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import test from 'node:test';
import {
  CSRF_HEADER, CommandFailure, activateControlSession, clearJournal, executeMutation, getJournal,
  resetControlSession as clearControlSession,
} from './control.ts';
import { confirmPassword, exportToken, getRealms, normaliseToken, realmMutations, REALM_ROUTES } from './realms.ts';

class MemoryStorage implements Storage {
  readonly #values = new Map<string, string>();
  get length() { return this.#values.size; }
  clear() { this.#values.clear(); }
  getItem(key: string) { return this.#values.get(key) ?? null; }
  key(index: number) { return [...this.#values.keys()][index] ?? null; }
  removeItem(key: string) { this.#values.delete(key); }
  setItem(key: string, value: string) { this.#values.set(key, String(value)); }
}
const session = new MemoryStorage();
const local = new MemoryStorage();
Object.defineProperty(globalThis, 'sessionStorage', { configurable: true, value: session });
Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: local });

const TOKEN = 'XTJ1-' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.repeat(6);
const REALM = 'realm-abcdefghijklmnopqrstuvwxyz';

function signIn() {
  clearControlSession();
  assert.equal(activateControlSession(new Response(null, { headers: { [CSRF_HEADER]: 'csrf-token' } })), true);
}

interface Seen { url: string; method: string; body: string }

async function withFetch<T>(answer: (seen: Seen) => Response, run: (seen: Seen[]) => Promise<T>): Promise<T> {
  const original = globalThis.fetch;
  const seen: Seen[] = [];
  globalThis.fetch = async (input, init) => {
    const entry = { url: String(input), method: init?.method ?? 'GET', body: typeof init?.body === 'string' ? init.body : '' };
    seen.push(entry);
    return answer(entry);
  };
  try {
    return await run(seen);
  } finally {
    globalThis.fetch = original;
  }
}

test('a token is checked for shape and line breaks are dropped', () => {
  const wrapped = `  ${TOKEN.slice(0, 40)}\n${TOKEN.slice(40)}\r\n`;
  assert.deepEqual(normaliseToken(wrapped), { token: TOKEN, ok: true });
  assert.equal(normaliseToken('XTJ1-abc').ok, false);
  assert.equal(normaliseToken('XTJ2-' + TOKEN.slice(5)).ok, false);
  assert.equal(normaliseToken(TOKEN.replace('A', '1')).ok, false);
  assert.equal(normaliseToken('').ok, false);
});

test('a join sends the token in the body only, and no record keeps it', async () => {
  signIn();
  clearJournal();
  local.clear();
  // The daemon never echoes a token; this one does, to prove the panel redacts anyway.
  await withFetch(() => Response.json({ api_version: 1, ok: false, error_code: 'realm.token_invalid', message: `bad token ${TOKEN}`, applied: false, outcome: 'not_applied' }, { status: 400 }),
    async (seen) => {
      const failure = await executeMutation(realmMutations.join(TOKEN), { dryRun: true }).then(() => null, (error: unknown) => error);
      assert.ok(failure instanceof CommandFailure);
      assert.equal(failure.code, 'realm.token_invalid');
      assert.equal(failure.message.includes(TOKEN), false);
      assert.equal(failure.detail.includes(TOKEN), false);
      assert.equal(seen.length, 1);
      assert.equal(seen[0]!.url, REALM_ROUTES.join);
      assert.equal(seen[0]!.url.includes('XTJ1'), false);
      assert.equal(JSON.parse(seen[0]!.body).token, TOKEN);
    });
  const journal = JSON.stringify(getJournal());
  assert.equal(journal.includes(TOKEN), false);
  assert.equal(journal.includes('XTJ1'), false);
  for (const storage of [local, session]) {
    for (let index = 0; index < storage.length; index++) {
      assert.equal(storage.getItem(storage.key(index)!)!.includes('XTJ1'), false);
    }
  }
});

test('an exported token comes back to the caller and nowhere else', async () => {
  signIn();
  clearJournal();
  local.clear();
  const exported = await withFetch(() => Response.json({ api_version: 1, ok: true, realm_id: REALM, name: 'Home', epoch: 3, token: TOKEN }),
    async (seen) => {
      const result = await exportToken(REALM);
      assert.equal(seen[0]!.url, REALM_ROUTES.token);
      assert.deepEqual(JSON.parse(seen[0]!.body), { api_version: 1, realm: REALM });
      return result;
    });
  assert.equal(exported.token, TOKEN);
  assert.equal(JSON.stringify(getJournal()).includes(TOKEN), false);
  assert.equal(local.length, 0);
});

test('a token answer that is not a token is refused', async () => {
  signIn();
  await withFetch(() => Response.json({ api_version: 1, ok: true, realm_id: REALM, name: 'Home', epoch: 3, token: 'hello' }),
    async () => { await assert.rejects(exportToken(REALM), /token response is invalid/); });
});

test('the password goes to the reauth route once and a refusal names its code', async () => {
  signIn();
  await withFetch((seen) => seen.body.includes('right')
    ? Response.json({ api_version: 1, ok: true, valid_until: '2026-10-23T12:05:00Z' })
    : Response.json({ api_version: 1, ok: false, error_code: 'webbridge.credential_invalid', message: 'The password was not accepted.' }, { status: 401 }),
  async (seen) => {
    assert.deepEqual(await confirmPassword('right'), { validUntil: '2026-10-23T12:05:00Z' });
    assert.equal(seen[0]!.url, '/v1/web/session/reauth');
    assert.deepEqual(JSON.parse(seen[0]!.body), { password: 'right' });
    await assert.rejects(confirmPassword('wrong'), (error: unknown) => error instanceof CommandFailure && error.code === 'webbridge.credential_invalid');
  });
});

test('realm reads tolerate null lists and refuse a realm without an ID', async () => {
  signIn();
  await withFetch(() => Response.json({ api_version: 1, ok: true, trees: 1, realms: [
    { realm_id: REALM, tree: REALM, name: 'Home', held: true, role: 'member', status: 'current', members: 2, members_online: null, members_behind: 0,
      last_rotation: { cause: 'kick', initiator: 'n', removed: null, from_epoch: 1, to_epoch: 2 } },
  ] }), async () => {
    const list = await getRealms();
    assert.equal(list.realms[0]!.members_online, null);
    assert.deepEqual(list.realms[0]!.last_rotation!.removed, []);
    assert.equal(list.realms[0]!.last_layer, false);
  });
  await withFetch(() => Response.json({ api_version: 1, ok: true, trees: 1, realms: [{ tree: 'x', name: 'Bad', held: true, members: 1 }] }),
    async () => { await assert.rejects(getRealms(), /realm is invalid/); });
});

test('no panel source writes a token to storage, the address or table preferences', () => {
  const root = new URL('../', import.meta.url);
  const sources = (readdirSync(root, { recursive: true }) as string[])
    .map((name) => name.replaceAll('\\', '/'))
    .filter((name) => /\.tsx?$/.test(name) && !name.endsWith('.test.ts') && !name.startsWith('i18n/'));
  const tokenFiles = ['screens/realms/ImportTokenDialog.tsx', 'screens/realms/InviteDialog.tsx'];
  for (const name of tokenFiles) {
    const text = readFileSync(new URL(name, root), 'utf8');
    for (const sink of ['localStorage', 'sessionStorage', 'location.hash', 'history.', 'replaceScreenQuery', 'useTablePrefs', 'navigate(']) {
      assert.equal(text.includes(sink), false, `${name} reaches ${sink}`);
    }
  }
  // Only the two dialogs and the API module handle token text at all.
  for (const name of sources) {
    if (tokenFiles.includes(name) || name === 'api/realms.ts') continue;
    const text = readFileSync(new URL(name, root), 'utf8');
    assert.equal(/exportToken\(|realmMutations\.join\(/.test(text), false, `${name} handles a token`);
  }
});
