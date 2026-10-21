/* Pure merge for the built-in strings, kept free of React and of value
 * imports so it runs under the Node test runner. */

/** Any subset of the groups, and any subset of the strings in each group. */
export type StringOverrides<S> = { [G in keyof S]?: Partial<S[G]> };

/**
 * Overlays `overrides` on `base`, one level deep: a group in `overrides`
 * replaces only the strings it names. `undefined` entries are ignored, so a
 * partially filled object never blanks a default.
 */
export function mergeStrings<S extends object>(base: S, overrides?: StringOverrides<S> | null): S {
  if (!overrides) return base;
  const merged: Record<string, unknown> = { ...(base as Record<string, unknown>) };
  for (const [group, patch] of Object.entries(overrides as Record<string, unknown>)) {
    if (!patch || typeof patch !== 'object') continue;
    const next: Record<string, unknown> = { ...(merged[group] as Record<string, unknown> | undefined) };
    for (const [key, value] of Object.entries(patch as Record<string, unknown>)) {
      if (value !== undefined) next[key] = value;
    }
    merged[group] = next;
  }
  return merged as S;
}
