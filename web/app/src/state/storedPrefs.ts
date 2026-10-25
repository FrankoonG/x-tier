/* What the panel keeps in the browser's localStorage, and the clean-up of
 * what earlier versions kept there (14 WP5.4).
 *
 * Kept: the language (xtier.locale), the theme (xtier.theme), whether the
 * side panel is open (xtier.panel.collapsed), and each list's display
 * choices under xtier.table.<table>, for the tables in TABLE_KEYS only.
 *
 * Earlier versions also kept display choices for lists that no longer exist
 * (peers, books, node security, forwarding, xray profiles, route exits) and
 * dismissed notices of retired pages. They are removed at start so they do
 * not linger, and a future table that reuses a name starts clean. Keys the
 * panel does not know are left alone: they may belong to someone else on
 * the same origin. Nothing secret was ever stored here; a token never is
 * (11 §11.1). Pure apart from cleanStoredPrefs, so the rule is unit-tested. */

/** Every list whose display choices are kept, by the key it is stored under. */
export const TABLE_KEYS = [
  'certificates',
  'connectivity-interfaces',
  'connectivity-mappings',
  'connectivity-profiles',
  'flows',
  'inbounds',
  'realm-children',
  'realm-events',
  'realm-members',
  'routes',
  'rules',
  'transit',
  'user-sessions',
  'users',
  'vpn',
] as const;

export type TableKey = (typeof TABLE_KEYS)[number];

export const TABLE_PREFIX = 'xtier.table.';

/** Dismissed notices of pages that were removed with the address-book model. */
const RETIRED_KEYS: ReadonlySet<string> = new Set([
  'xtier.paths.plan-notice',
  'xtier.peers.intent-notice',
  'xtier.settings.no-save',
]);

/** The stored keys to remove: display choices of lists that are gone, and retired notices. */
export function staleStoredKeys(keys: Iterable<string>): string[] {
  const tables: ReadonlySet<string> = new Set(TABLE_KEYS);
  const out: string[] = [];
  for (const key of keys) {
    if (RETIRED_KEYS.has(key) || (key.startsWith(TABLE_PREFIX) && !tables.has(key.slice(TABLE_PREFIX.length)))) out.push(key);
  }
  return out;
}

/** Removes the stale keys from `storage` (localStorage by default); storage that cannot be read is left alone. */
export function cleanStoredPrefs(storage?: Storage): void {
  try {
    const store = storage ?? window.localStorage;
    const keys: string[] = [];
    for (let index = 0; index < store.length; index++) {
      const key = store.key(index);
      if (key !== null) keys.push(key);
    }
    for (const key of staleStoredKeys(keys)) store.removeItem(key);
  } catch {
    // Storage access throws under a restrictive policy or in private mode.
  }
}
