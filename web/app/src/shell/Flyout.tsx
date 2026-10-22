/* A properties flyout: slides in from the right edge over the content, below
 * the top bar, the way console detail panels do. Not modal: there is no scrim,
 * the list behind stays usable, and choosing another row swaps what the
 * flyout shows. Escape or the close button dismisses it. Portalled to the
 * body because the screen transition's translate would otherwise become the
 * containing block of a fixed element. */
import { useEffect, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import './flyout.css';

export function Flyout({ open, onClose, label, children }: { open: boolean; onClose: () => void; label: string; children: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      // A dialog or menu above handles its own Escape first.
      if (event.key === 'Escape' && !event.defaultPrevented && !document.querySelector('[role="dialog"][aria-modal="true"], [role="menu"]')) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <section className="xtier-flyout" role="region" aria-label={label}>{children}</section>,
    document.body,
  );
}
