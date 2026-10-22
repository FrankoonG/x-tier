/**
 * Reduces a display name to the characters an avatar can show.
 *
 * Splitting on spaces and taking first letters is wrong for a large share of
 * the names this panel will meet. Scripts written without word separators are
 * the loud failure: 王小明 is one "word", so a Latin rule yields 王小 — the
 * surname plus half of the given name, which is no convention anyone uses. The
 * abbreviation a Chinese, Japanese or Korean reader expects is the single
 * leading character, so an ideographic, kana or Hangul start short-circuits to
 * exactly that one character.
 *
 * The other rules exist for what turns up in real data. A token with no letter,
 * digit or pictograph in it is punctuation and is skipped, so
 * "Maria (interpreter)" does not become "M(" and "— ops" does not become "—";
 * inside a word the first meaningful character is taken, so "(bob)" gives "B".
 * Every character is taken through `Array.from`, so an astral code point — an
 * emoji, a CJK extension character — is kept whole instead of being sliced into
 * a lone surrogate that renders as a replacement glyph.
 */

const SINGLE_CHARACTER_SCRIPTS =
  /^[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}]/u;

/** A character that can stand for a word: a letter, a digit or a pictograph. */
const MEANINGFUL = /[\p{L}\p{N}\p{Extended_Pictographic}]/u;

function meaningfulCharacters(word: string): string[] {
  return Array.from(word).filter((character) => MEANINGFUL.test(character));
}

export function getInitials(name: string, max = 2): string {
  const trimmed = name.trim();
  if (!trimmed || max < 1) return '';

  if (SINGLE_CHARACTER_SCRIPTS.test(trimmed)) {
    return Array.from(trimmed)[0] ?? '';
  }

  const words = trimmed.split(/\s+/).filter((word) => MEANINGFUL.test(word));
  if (words.length === 0) return '';

  if (words.length === 1) {
    return meaningfulCharacters(words[0] ?? '').slice(0, max).join('').toLocaleUpperCase();
  }

  const first = meaningfulCharacters(words[0] ?? '')[0] ?? '';
  const last = meaningfulCharacters(words[words.length - 1] ?? '')[0] ?? '';
  return [first, last].slice(0, max).join('').toLocaleUpperCase();
}
