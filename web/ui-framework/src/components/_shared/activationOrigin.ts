/* ---------------------------------------------------------------------------
 * Where the control that opened an overlay was, measured before it moved.
 *
 * A dialog grows out of the control that opened it, and the obvious way to find
 * that control — `document.activeElement` when `open` flips — is wrong in
 * three common cases, each of which made the panel zoom from the middle of the
 * screen instead:
 *
 *   - Safari, and Firefox on macOS, do not focus a `<button>` on click, so the
 *     active element is still `<body>`.
 *   - The click handler blurs the button, or opening the dialog removes it
 *     (a menu item whose menu closes, a row action whose row re-renders, a
 *     "Next" button whose step unmounts).
 *   - The dialog opens a little later than the click — after a request
 *     resolves — by which time focus may be anywhere.
 *
 * So the activating control is captured at the source instead: the capture
 * phase of `pointerdown`, `click` and Enter/Space `keydown`, which runs before
 * any handler of the page can move, blur or unmount it. The centre point is
 * measured right there and kept for a short window, long enough to cover an
 * asynchronous open, short enough that an unrelated click several seconds
 * earlier is never mistaken for the trigger.
 *
 * One listener set for the whole document, installed on first import. It does
 * nothing but read a bounding rect on an activation the user performed, and it
 * never calls `preventDefault` or stops anything.
 * ------------------------------------------------------------------------- */

export interface ActivationPoint {
  x: number;
  y: number;
}

/** How long an activation counts as "the one that opened this". */
const ACTIVATION_WINDOW_MS = 1000;

/** What a user can activate. Anything focusable by script counts too. */
const ACTIVATABLE =
  'button, a[href], summary, input[type="button"], input[type="submit"], input[type="reset"], ' +
  '[role="button"], [role="menuitem"], [role="menuitemcheckbox"], [role="menuitemradio"], ' +
  '[role="option"], [role="tab"], [tabindex]';

let last: { point: ActivationPoint; at: number } | null = null;

function centreOf(element: Element | null): ActivationPoint | null {
  if (!element || !element.isConnected) return null;
  const rect = element.getBoundingClientRect();
  if (rect.width === 0 && rect.height === 0) return null;
  return { x: rect.left + rect.width / 2, y: rect.top + rect.height / 2 };
}

function remember(target: EventTarget | null): void {
  const element = target instanceof Element ? target.closest(ACTIVATABLE) : null;
  const point = centreOf(element);
  // A press on nothing activatable clears the record rather than leaving the
  // previous control in place: it is no longer the most recent thing touched.
  last = point ? { point, at: Date.now() } : null;
}

function onPointer(event: Event): void {
  remember(event.target);
}

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Enter' || event.key === ' ' || event.key === 'Spacebar') {
    remember(event.target);
  }
}

if (typeof document !== 'undefined') {
  const options = { capture: true, passive: true } as const;
  document.addEventListener('pointerdown', onPointer, options);
  // `click` as well as `pointerdown`: a click synthesised by the keyboard or by
  // assistive technology has no pointerdown in front of it.
  document.addEventListener('click', onPointer, options);
  document.addEventListener('keydown', onKey, options);
  import.meta.hot?.dispose(() => {
    document.removeEventListener('pointerdown', onPointer, options);
    document.removeEventListener('click', onPointer, options);
    document.removeEventListener('keydown', onKey, options);
  });
}

/**
 * Centre of the control the user most recently activated, if that happened
 * within the last second. Viewport coordinates, measured before the control's
 * own handler ran.
 */
export function recentActivationPoint(): ActivationPoint | null {
  if (!last || Date.now() - last.at > ACTIVATION_WINDOW_MS) return null;
  return last.point;
}
