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

/**
 * The route's query (`#/realm?id=…&tab=…`), verbatim. A screen owns its own
 * query; dynamic values such as a realm ID live here because the route
 * grammar has two segments and no more (16 §2.4).
 */
export const ScreenQueryContext = createContext<string>('');

export function useScreenQuery(): URLSearchParams {
  return new URLSearchParams(useContext(ScreenQueryContext));
}

/**
 * Rewrites the query of the current screen without a history entry, for
 * state the address should keep (the open tab) but Back should not step
 * through.
 */
export function replaceScreenQuery(params: URLSearchParams): void {
  const [path = ''] = window.location.hash.split('?');
  const query = params.toString();
  window.history.replaceState(null, '', query ? `${path}?${query}` : path);
}

/** Moves to a screen, view and query; provided by the shell. */
export const NavigateContext = createContext<(screen: string, view?: string | null, query?: string) => void>(() => {});

export function useNavigate() {
  return useContext(NavigateContext);
}
