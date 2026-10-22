/**
 * Splits a combo string such as `Ctrl+Shift+K` into the keys to draw.
 *
 * The separator can itself be a key, which is what stops this from being a
 * plain `split`: `Ctrl++` is Control and the plus key, and splitting it naively
 * yields `['Ctrl', '', '']` — the plus key silently vanished and the hint told
 * the user to press Control alone. So an empty token in the FINAL position is
 * read back as the literal separator, and empty tokens anywhere else are
 * dropped as the stray separators they are. A string that is nothing but
 * separators (`+`, `++`) therefore still renders as the one key it names.
 */
export function splitKeys(combo: string, separator: string): string[] {
  if (!separator) return combo.trim() ? [combo.trim()] : [];

  const raw = combo.split(separator);
  const keys: string[] = [];

  raw.forEach((part, index) => {
    const key = part.trim();
    if (key) {
      keys.push(key);
    } else if (index > 0 && index === raw.length - 1) {
      keys.push(separator.trim() || separator);
    }
  });

  return keys;
}
