/* Console layout, after the UniFi OS consoles.
 *
 * The rail holds the operational views (dashboard, users, topology, services,
 * insights) and, at its foot, settings, diagnostics and the daemon. The panel
 * beside it belongs to the page on screen: the page puts its search, facets,
 * figures and actions there (<ConsolePanel>), and Settings adds its section
 * list. The panel can be collapsed; the content takes the room. */
import { useState, type ReactNode } from 'react';
import { Tooltip, useMediaQuery } from '@stratum/ui';
import { PanelSlotContext } from './panelSlot';
import './console.css';

export type EntryTone = 'ok' | 'warning' | 'danger' | 'inactive';

export interface ConsoleEntry {
  key: string;
  label: string;
  icon?: ReactNode;
  screen: string;
  view: string | null;
  count?: number | null;
  tone?: EntryTone;
}

export interface ConsoleSection {
  key: string;
  title?: string;
  entries: ConsoleEntry[];
}

export interface RailPage {
  key: string;
  title: string;
  icon: ReactNode;
  /** Screens this page owns; the first is where the rail button goes. */
  screens: string[];
  view?: string | null;
  foot?: boolean;
  /** Section navigation in the panel (Settings). */
  nav?: ConsoleSection[];
  navSearchLabel?: string;
  /** Under the panel: version, a support link. */
  footnote?: ReactNode;
}

interface ConsoleShellProps {
  brand: ReactNode;
  pages: RailPage[];
  screen: string;
  view: string | null;
  onNavigate: (screen: string, view: string | null) => void;
  railFooter: ReactNode;
  barStart: ReactNode;
  barEnd: ReactNode;
  railLabel: string;
  contentLabel: string;
  collapseLabel: string;
  expandLabel: string;
  children: ReactNode;
}

const COLLAPSE_KEY = 'xtier.panel.collapsed';

export function ConsoleShell({
  brand, pages, screen, view, onNavigate, railFooter, barStart, barEnd, railLabel, contentLabel, collapseLabel, expandLabel, children,
}: ConsoleShellProps) {
  const page = pages.find((item) => item.screens.includes(screen)) ?? pages[0]!;
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const [search, setSearch] = useState('');
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem(COLLAPSE_KEY) === '1'; } catch { return false; }
  });
  // Phones: the panel is an overlay beside the rail, closed until asked for,
  // and closes again once the operator moves to another page.
  const narrow = useMediaQuery('(max-width: 767px)');
  const [overlayOpen, setOverlayOpen] = useState(false);
  const open = narrow ? overlayOpen : !collapsed;
  const toggle = () => {
    if (narrow) { setOverlayOpen((current) => !current); return; }
    setCollapsed((current) => {
      try { localStorage.setItem(COLLAPSE_KEY, current ? '0' : '1'); } catch { /* storage unavailable */ }
      return !current;
    });
  };
  const go = (target: string, targetView: string | null) => {
    onNavigate(target, targetView);
    if (narrow) setOverlayOpen(false);
  };

  const railButton = (item: RailPage) => {
    const active = item === page;
    return (
      <li key={item.key}>
        <Tooltip placement="right" trigger={
          <button type="button" className="xtier-console__group" aria-label={item.title}
            aria-current={active ? 'true' : undefined} data-active={active || undefined}
            onClick={() => go(item.screens[0]!, item.view ?? null)}>
            {item.icon}
          </button>
        }>
          {item.title}
        </Tooltip>
      </li>
    );
  };

  const needle = search.trim().toLowerCase();
  const nav = page.nav?.map((section) => ({
    ...section,
    entries: section.entries.filter((entry) => !needle || entry.label.toLowerCase().includes(needle)),
  })).filter((section) => section.entries.length);

  return (
    <div className="xtier-console" data-panel={(open && !narrow) || undefined} data-narrow={narrow || undefined}>
      <nav className="xtier-console__rail" aria-label={railLabel}>
        <button type="button" className="xtier-console__brand" onClick={() => go(pages[0]!.screens[0]!, null)}>{brand}</button>
        <ul className="xtier-console__groups">{pages.filter((item) => !item.foot).map(railButton)}</ul>
        <div className="xtier-console__rail-foot">
          <ul className="xtier-console__groups">{pages.filter((item) => item.foot).map(railButton)}</ul>
          {railFooter}
        </div>
      </nav>

      {/* Always mounted, so a page's <ConsolePanel> has somewhere to render;
        * hidden while collapsed. */}
      {(
        <aside className="xtier-console__panel" aria-label={page.title} data-open={open || undefined}>
          <div className="xtier-console__panel-head">
            <h2 className="xtier-console__panel-title">{page.title}</h2>
            <button type="button" className="xtier-console__collapse" aria-label={collapseLabel} onClick={toggle}>⇤</button>
          </div>
          {nav && (
            <>
              <div className="xtier-console__panel-search">
                <input type="search" value={search} onChange={(event) => setSearch(event.currentTarget.value)}
                  placeholder={page.navSearchLabel} aria-label={page.navSearchLabel} />
              </div>
              {nav.map((section) => (
                <div key={section.key} className="xtier-console__section">
                  {section.title && <h3 className="xtier-console__section-title">{section.title}</h3>}
                  <ul className="xtier-console__pages">
                    {section.entries.map((entry) => {
                      const active = entry.screen === screen && (entry.view === view || entry.view === null);
                      return (
                        <li key={entry.key}>
                          <button type="button" className="xtier-console__page" aria-current={active ? 'page' : undefined}
                            data-active={active || undefined} onClick={() => go(entry.screen, entry.view)}>
                            {entry.icon && <span className="xtier-console__page-icon" aria-hidden="true">{entry.icon}</span>}
                            <span className="xtier-console__page-label">{entry.label}</span>
                            {entry.tone && <span className="xtier-console__tone" data-tone={entry.tone} aria-hidden="true" />}
                            {entry.count != null && <span className="xtier-console__count">{entry.count}</span>}
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              ))}
            </>
          )}
          <div ref={setSlot} className="xtier-console__slot" />
          {page.footnote && <div className="xtier-console__panel-foot">{page.footnote}</div>}
        </aside>
      )}

      <div className="xtier-console__main">
        <header className="xtier-console__bar">
          <div className="xtier-console__bar-start">
            {!open && <button type="button" className="xtier-console__collapse" aria-label={expandLabel} onClick={toggle}>⇥</button>}
            {barStart}
          </div>
          <div className="xtier-console__bar-end">{barEnd}</div>
        </header>
        <main className="xtier-console__content" aria-label={contentLabel}>
          <PanelSlotContext.Provider value={slot}>{children}</PanelSlotContext.Provider>
        </main>
      </div>
    </div>
  );
}
