/* The console panel belongs to the page on screen: a screen renders its
 * search, facets, figures and actions with <ConsolePanel>, and they appear in
 * the panel beside it. The shell keeps the panel mounted, so the slot is
 * there even while the panel is collapsed. */
import { createContext, useContext, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

export const PanelSlotContext = createContext<HTMLElement | null | undefined>(undefined);

export function ConsolePanel({ children }: { children: ReactNode }) {
  const slot = useContext(PanelSlotContext);
  return slot ? createPortal(children, slot) : null;
}
