/* ---------------------------------------------------------------------------
 * Stacking order between modal layers that do not know about each other.
 *
 * Floating UI resolves "is this press outside me?" through its tree, and the
 * tree is built from React context — so it only forms when one layer is
 * rendered INSIDE another's children. Rendering two layers as siblings, each
 * driven by its own piece of state, is at least as natural and renders
 * identically:
 *
 *     <Drawer open={editing}>…</Drawer>
 *     <Dialog open={confirming}>…</Dialog>     // ← no parent in context
 *
 * Those are two unrelated roots, and the lower one classifies every press
 * inside the upper one as an outside press and dismisses itself: pressing
 * Cancel on a confirmation closed the sheet that raised it, and whatever was
 * typed into it was gone.
 *
 * The order is recoverable without the tree. `FloatingPortal` appends each
 * overlay as it opens, so document order IS z-order, and a press landing in an
 * overlay that follows this one belongs to that overlay.
 *
 * Deliberately one-directional: a press on the LOWER panel while an upper layer
 * is open still dismisses the upper one, because the lower overlay precedes it
 * — which is what a user expects, and what a blanket "ignore presses in other
 * overlays" rule would break.
 * ------------------------------------------------------------------------- */

/** The full-viewport wrappers a modal layer portals into. */
export const MODAL_LAYER_SELECTOR = '.stratum-dialog__overlay, .stratum-drawer__overlay';

/**
 * True when `event` landed inside a modal layer stacked above the one that
 * contains `panel`. Such a press must not dismiss `panel`'s layer.
 */
export function isPressInLayerAbove(panel: Element | null, event: Event): boolean {
  const target = event.target as Element | null;
  if (!target?.closest) return false;
  const own = panel?.closest(MODAL_LAYER_SELECTOR) ?? null;
  const hit = target.closest(MODAL_LAYER_SELECTOR);
  if (!own || !hit || hit === own) return false;
  return (own.compareDocumentPosition(hit) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
}
