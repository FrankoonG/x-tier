import { useEffect } from 'react';
import type { MiddlewareData } from '@floating-ui/react';
import { useEventCallback } from '../../hooks/useEventCallback';

/**
 * Closes an anchored popup once its trigger has been scrolled or clipped out
 * of sight.
 *
 * The popups are portalled and `position: fixed`, so nothing clips them when
 * their trigger leaves view. In an app shell, where the scroller is an inner
 * element rather than the document, scrolling with a menu or listbox open slid
 * the trigger under the header while the popup stayed on screen over the
 * header, attached to nothing — a piece of detached chrome with no visible
 * relation to anything, still holding focus.
 *
 * Detection is Floating UI's `hide()` middleware (`referenceHidden`), which
 * checks the trigger against all of its clipping ancestors, not only the
 * viewport — the inner scroller is exactly the case that matters. Pair this
 * hook with `hide()` at the END of the middleware list.
 *
 * Gated on `isPositioned`: middleware data survives a close, so a popup that
 * was closed this way would otherwise read the stale `referenceHidden` on the
 * first render of its next open and shut again immediately. `isPositioned`
 * resets on close and only turns true once a fresh measurement has landed.
 */
export function useCloseWhenAnchorHidden(
  open: boolean,
  isPositioned: boolean,
  middlewareData: MiddlewareData,
  close: () => void,
): void {
  const onHidden = useEventCallback(close);
  const hidden = middlewareData.hide?.referenceHidden === true;

  useEffect(() => {
    if (open && isPositioned && hidden) onHidden();
  }, [open, isPositioned, hidden, onHidden]);
}
