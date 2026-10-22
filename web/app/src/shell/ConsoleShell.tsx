/* Console layout, after the UniFi OS consoles: an icon rail of domains, the
 * active domain's functional areas in a context panel (views, filters,
 * sections, with counts and state), and the work in the remaining space.
 * Settings sit at the foot of the rail. The panel is always there. */
import type { ReactNode } from 'react';
import { Tooltip } from '@stratum/ui';
import './console.css';

export type EntryTone = 'ok' | 'warning' | 'danger' | 'inactive';

export interface ConsoleEntry {
  key: string;
  label: string;
  icon?: ReactNode;
  screen: string;
  /** Second route segment; null for a screen's whole page. */
  view: string | null;
  /** Shown at the end of the row. `null` means not read yet, and shows nothing. */
  count?: number | null;
  tone?: EntryTone;
  /** A link into another domain; never marks itself or its domain as current. */
  shortcut?: boolean;
}

export interface ConsoleSection {
  key: string;
  title?: string;
  entries: ConsoleEntry[];
}

export interface ConsoleDomain {
  key: string;
  title: string;
  icon: ReactNode;
  sections: ConsoleSection[];
  /** Beside the title: the domain's primary action (add, refresh). */
  action?: ReactNode;
  /** Above the areas: the domain's state and figures, in whatever components fit. */
  summary?: ReactNode;
  /** Pinned to the foot of the rail, as console settings are. */
  foot?: boolean;
}

interface ConsoleShellProps {
  brand: ReactNode;
  domains: ConsoleDomain[];
  screen: string;
  view: string | null;
  onNavigate: (screen: string, view: string | null) => void;
  railFooter: ReactNode;
  panelFooter?: ReactNode;
  barStart: ReactNode;
  barEnd: ReactNode;
  railLabel: string;
  contentLabel: string;
  children: ReactNode;
}

const entriesOf = (domain: ConsoleDomain) => domain.sections.flatMap((section) => section.entries);

/** The entry for the current route: exact view first, then the screen's first entry. */
function activeEntry(domains: ConsoleDomain[], screen: string, view: string | null) {
  const all = domains.flatMap(entriesOf).filter((entry) => !entry.shortcut);
  return all.find((entry) => entry.screen === screen && entry.view === view)
    ?? all.find((entry) => entry.screen === screen)
    ?? all[0]!;
}

export function ConsoleShell({
  brand, domains, screen, view, onNavigate, railFooter, panelFooter, barStart, barEnd, railLabel, contentLabel, children,
}: ConsoleShellProps) {
  const current = activeEntry(domains, screen, view);
  const domain = domains.find((item) => entriesOf(item).includes(current))!;
  const go = (entry: ConsoleEntry) => onNavigate(entry.screen, entry.view);

  const railButton = (item: ConsoleDomain) => {
    const active = item === domain;
    return (
      <li key={item.key}>
        <Tooltip placement="right" trigger={
          <button type="button" className="xtier-console__group" aria-label={item.title}
            aria-current={active ? 'true' : undefined} data-active={active || undefined}
            onClick={() => { if (!active) go(entriesOf(item)[0]!); }}>
            {item.icon}
          </button>
        }>
          {item.title}
        </Tooltip>
      </li>
    );
  };

  return (
    <div className="xtier-console" data-panel>
      <nav className="xtier-console__rail" aria-label={railLabel}>
        <button type="button" className="xtier-console__brand" onClick={() => go(entriesOf(domains[0]!)[0]!)}>{brand}</button>
        <ul className="xtier-console__groups">{domains.filter((item) => !item.foot).map(railButton)}</ul>
        <div className="xtier-console__rail-foot">
          <ul className="xtier-console__groups">{domains.filter((item) => item.foot).map(railButton)}</ul>
          {railFooter}
        </div>
      </nav>

      {(
        <nav className="xtier-console__panel" aria-label={domain.title}>
          <div className="xtier-console__panel-head">
            <h2 className="xtier-console__panel-title">{domain.title}</h2>
            {domain.action}
          </div>
          {domain.summary && <div className="xtier-console__summary">{domain.summary}</div>}
          {domain.sections.map((section) => (
            <div key={section.key} className="xtier-console__section">
              {section.title && <h3 className="xtier-console__section-title">{section.title}</h3>}
              <ul className="xtier-console__pages">
                {section.entries.map((entry) => {
                  const active = entry === current;
                  return (
                    <li key={entry.key}>
                      <button type="button" className="xtier-console__page" aria-current={active ? 'page' : undefined}
                        data-active={active || undefined} onClick={() => go(entry)}>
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
          {panelFooter && <div className="xtier-console__panel-foot">{panelFooter}</div>}
        </nav>
      )}

      <div className="xtier-console__main">
        <header className="xtier-console__bar">
          <div className="xtier-console__bar-start">{barStart}</div>
          <div className="xtier-console__bar-end">{barEnd}</div>
        </header>
        <main className="xtier-console__content" aria-label={contentLabel}>{children}</main>
      </div>
    </div>
  );
}
