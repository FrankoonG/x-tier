import assert from 'node:assert/strict';
import test from 'node:test';
import { cleanStoredPrefs, staleStoredKeys, TABLE_KEYS } from './storedPrefs.ts';

/** A Storage over a Map, enough for the clean-up. */
function memoryStorage(entries: Record<string, string>): Storage {
  const map = new Map(Object.entries(entries));
  return {
    get length() { return map.size; },
    key: (index: number) => [...map.keys()][index] ?? null,
    getItem: (key: string) => map.get(key) ?? null,
    setItem: (key: string, value: string) => { map.set(key, value); },
    removeItem: (key: string) => { map.delete(key); },
    clear: () => map.clear(),
  };
}

test('display choices of lists that are gone and retired notices are stale; the rest is kept', () => {
  const stale = staleStoredKeys([
    'xtier.table.peers', 'xtier.table.books', 'xtier.table.node-security', 'xtier.table.forwarding', 'xtier.table.xray-profiles',
    'xtier.table.route-exits', 'xtier.paths.plan-notice', 'xtier.peers.intent-notice', 'xtier.settings.no-save',
    'xtier.table.routes', 'xtier.table.transit', 'xtier.locale', 'xtier.theme', 'xtier.panel.collapsed', 'other.app.key',
  ]);
  assert.deepEqual(stale, [
    'xtier.table.peers', 'xtier.table.books', 'xtier.table.node-security', 'xtier.table.forwarding', 'xtier.table.xray-profiles',
    'xtier.table.route-exits', 'xtier.paths.plan-notice', 'xtier.peers.intent-notice', 'xtier.settings.no-save',
  ]);
  assert.deepEqual(staleStoredKeys(TABLE_KEYS.map((key) => `xtier.table.${key}`)), [], 'every current list keeps its choices');
});

test('the clean-up removes only the stale keys and survives storage that throws', () => {
  const storage = memoryStorage({ 'xtier.table.peers': '{}', 'xtier.table.users': '{"pageSize":50}', 'xtier.locale': 'zh', 'xtier.peers.intent-notice': 'dismissed' });
  cleanStoredPrefs(storage);
  assert.deepEqual([...Array(storage.length).keys()].map((index) => storage.key(index)).sort(), ['xtier.locale', 'xtier.table.users']);
  assert.equal(storage.getItem('xtier.table.users'), '{"pageSize":50}');
  const broken = { get length(): number { throw new Error('denied'); } } as unknown as Storage;
  assert.doesNotThrow(() => cleanStoredPrefs(broken));
});
