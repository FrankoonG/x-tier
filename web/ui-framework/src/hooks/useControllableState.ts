import { useEffect, useRef, useState } from 'react';
import { useEventCallback } from './useEventCallback';

export interface UseControllableStateOptions<T> {
  /** Controlled value. When not `undefined`, the component is controlled. */
  value?: T | undefined;
  /** Initial value for the uncontrolled case. */
  defaultValue: T;
  /** Called on every change, in both controlled and uncontrolled modes. */
  onChange?: ((value: T) => void) | undefined;
}

/**
 * Supports controlled and uncontrolled usage from one implementation.
 *
 * Every stateful component in the framework uses this, so `<Select value>` and
 * `<Select defaultValue>` behave identically from the component's point of
 * view and `onChange` always fires — including when the parent controls the
 * value, which is the case consumers most often find broken elsewhere.
 *
 * The setter is referentially stable, so it is safe in a dependency array and
 * in a callback handed to a memoised child. The stability comes from
 * `useEventCallback`, which parks the latest closure in an insertion effect,
 * not from refs assigned during render. Under concurrent rendering React can
 * run a render body and then throw the result away; a ref written there is
 * left holding a value from an attempt the user never saw, and the next
 * setter call compares against — or hands `onChange` — state that was never
 * on screen.
 *
 * Mode is decided per render by whether `value` is `undefined`. Flipping
 * between the two silently strands state, so it is reported in development —
 * from an effect, once per flip, rather than from the render body, where a
 * discarded or double-invoked render would report it again.
 */
export function useControllableState<T>({
  value,
  defaultValue,
  onChange,
}: UseControllableStateOptions<T>): [T, (next: T | ((prev: T) => T)) => void] {
  const [uncontrolled, setUncontrolled] = useState<T>(defaultValue);
  const isControlled = value !== undefined;
  const current = isControlled ? (value as T) : uncontrolled;

  const wasControlled = useRef(isControlled);
  useEffect(() => {
    if (!import.meta.env?.DEV) return;
    if (wasControlled.current === isControlled) return;
    console.warn(
      `[stratum] A component changed from ${
        wasControlled.current ? 'controlled to uncontrolled' : 'uncontrolled to controlled'
      }. Decide once and keep \`value\` either always defined or always undefined.`,
    );
    wasControlled.current = isControlled;
  }, [isControlled]);

  const setValue = useEventCallback((next: T | ((prev: T) => T)) => {
    const resolved = typeof next === 'function' ? (next as (prev: T) => T)(current) : next;
    if (Object.is(resolved, current)) return;
    if (!isControlled) setUncontrolled(resolved);
    onChange?.(resolved);
  });

  return [current, setValue];
}
