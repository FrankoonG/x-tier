/**
 * Sort semantics for DataTable columns, kept apart from the component so the
 * ordering rules can be asserted against plain values.
 *
 * MISSING IS NOT A VALUE
 * ----------------------
 * A cell with nothing observed — `null`, `undefined`, an empty string, `NaN`,
 * an invalid date — renders as a blank. The engine's stock comparators order
 * those blanks by accident: `null` compares like 0, `''` sorts before every
 * word, and `undefined` is moved to the end ascending and then flipped to the
 * TOP when the direction reverses. A column sorted to find the slowest peer
 * then opens on a screen of empty rows. `toSortValue` folds every kind of
 * "missing" into `undefined`, and the column asks the engine to keep
 * `undefined` last in both directions.
 */
export type SortableValue = string | number | boolean | Date | null | undefined;

export function toSortValue(value: SortableValue): Exclude<SortableValue, null> {
  if (value === null || value === undefined || value === '') return undefined;
  if (typeof value === 'number' && Number.isNaN(value)) return undefined;
  if (value instanceof Date && Number.isNaN(value.getTime())) return undefined;
  return value;
}

/*
 * Locale-aware and numeric-aware: "node-2" before "node-10", "Örebro" with
 * the O's rather than after "Z", and case or accents alone never decide an
 * order — rows that compare equal keep their original order instead.
 */
const collator =
  typeof Intl === 'undefined'
    ? null
    : new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

function rank(value: Exclude<SortableValue, null | undefined>): number | string {
  if (value instanceof Date) return value.getTime();
  if (typeof value === 'boolean') return value ? 1 : 0;
  return value;
}

/** Ascending comparison of two present values. Direction is the caller's. */
export function compareSortValues(
  a: Exclude<SortableValue, null | undefined>,
  b: Exclude<SortableValue, null | undefined>,
): number {
  const left = rank(a);
  const right = rank(b);
  if (typeof left === 'number' && typeof right === 'number') {
    return left === right ? 0 : left < right ? -1 : 1;
  }
  const leftText = String(left);
  const rightText = String(right);
  if (collator) return collator.compare(leftText, rightText);
  return leftText.localeCompare(rightText);
}
