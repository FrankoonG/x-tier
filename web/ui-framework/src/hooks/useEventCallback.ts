import { useCallback, useInsertionEffect, useRef } from 'react';

/**
 * Returns a stable function identity that always calls the latest callback.
 *
 * Lets a component put a handler in a `useEffect` dependency array, or hand it
 * to a memoised child, without re-subscribing on every render — while still
 * seeing current props and state when it fires.
 *
 * `useInsertionEffect` rather than `useLayoutEffect` because it runs before
 * any layout effect in the tree, so a child's layout effect that invokes the
 * callback already sees the current version. This is the same approach React
 * uses in its own `useEffectEvent` prototype.
 *
 * The ref starts out holding the first callback rather than nothing. A ref
 * callback or a child's render can call the handler before any insertion
 * effect has run; with an empty ref that call silently did nothing and
 * returned `undefined`, which looked like a dropped event rather than a bug.
 */
// Two overloads rather than one optional parameter. A handler that is always
// supplied must keep its exact return type; widening every call site to
// `R | undefined` to accommodate the optional form would push a meaningless
// null check onto code that can never see one.
export function useEventCallback<Args extends unknown[], R>(
  fn: (...args: Args) => R,
): (...args: Args) => R;
export function useEventCallback<Args extends unknown[], R>(
  fn: ((...args: Args) => R) | undefined,
): (...args: Args) => R | undefined;
export function useEventCallback<Args extends unknown[], R>(
  fn: ((...args: Args) => R) | undefined,
): (...args: Args) => R | undefined {
  const ref = useRef(fn);

  useInsertionEffect(() => {
    ref.current = fn;
  });

  return useCallback((...args: Args) => ref.current?.(...args), []);
}
