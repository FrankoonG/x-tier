/* The view a screen is showing, from the second route segment (#/dns/geodata).
 * The console's context panel links to views; a screen without a view shows
 * everything, which is what the classic sidebar and old links get. */
import { createContext, useContext } from 'react';

export const ScreenViewContext = createContext<string | null>(null);

export function useScreenView(): string | null {
  return useContext(ScreenViewContext);
}

/** True when a section belongs to the current view (or no view narrows the screen). */
export function useShows(): (...views: (string | null)[]) => boolean {
  const view = useScreenView();
  return (...views) => view === null || views.includes(view);
}

/** Moves to a screen and view; provided by the shell. */
export const NavigateContext = createContext<(screen: string, view?: string | null) => void>(() => {});

export function useNavigate() {
  return useContext(NavigateContext);
}
