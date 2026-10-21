/* Console layout: an icon rail of task groups, the active group's pages in a
 * context panel beside it, and the screen in the remaining space. A group
 * with a single page (Overview) has no panel; the screen takes the room. */
import type { ReactNode } from 'react';
import { Tooltip } from '@stratum/ui';
import './console.css';

export interface ConsolePage {
  key: string;
  label: string;
  icon: ReactNode;
  badge?: ReactNode;
}

export interface ConsoleGroup {
  key: string;
  title: string;
  icon: ReactNode;
  pages: ConsolePage[];
}

interface ConsoleShellProps {
  brand: ReactNode;
  groups: ConsoleGroup[];
  activePage: string;
  onNavigate: (page: string) => void;
  /** Rail foot: daemon state, language, theme, sign out. */
  railFooter: ReactNode;
  /** Context-panel foot, under the page list. */
  panelFooter?: ReactNode;
  /** The slim bar above the screen: node name on the left, readings on the right. */
  barStart: ReactNode;
  barEnd: ReactNode;
  railLabel: string;
  contentLabel: string;
  children: ReactNode;
}

export function ConsoleShell({
  brand, groups, activePage, onNavigate, railFooter, panelFooter, barStart, barEnd, railLabel, contentLabel, children,
}: ConsoleShellProps) {
  const activeGroup = groups.find((group) => group.pages.some((page) => page.key === activePage)) ?? groups[0]!;
  const withPanel = activeGroup.pages.length > 1;

  return (
    <div className="xtier-console" data-panel={withPanel || undefined}>
      <nav className="xtier-console__rail" aria-label={railLabel}>
        <button type="button" className="xtier-console__brand" onClick={() => onNavigate(groups[0]!.pages[0]!.key)}>
          {brand}
        </button>
        <ul className="xtier-console__groups">
          {groups.map((group) => {
            const active = group === activeGroup;
            return (
              <li key={group.key}>
                <Tooltip
                  placement="right"
                  trigger={
                    <button
                      type="button"
                      className="xtier-console__group"
                      aria-label={group.title}
                      aria-current={active ? 'true' : undefined}
                      data-active={active || undefined}
                      onClick={() => {
                        // Entering a group lands on its first page unless the
                        // current page already belongs to it.
                        if (!active) onNavigate(group.pages[0]!.key);
                      }}
                    >
                      {group.icon}
                    </button>
                  }
                >
                  {group.title}
                </Tooltip>
              </li>
            );
          })}
        </ul>
        <div className="xtier-console__rail-foot">{railFooter}</div>
      </nav>

      {withPanel && (
        <nav className="xtier-console__panel" aria-label={activeGroup.title}>
          <h2 className="xtier-console__panel-title">{activeGroup.title}</h2>
          <ul className="xtier-console__pages">
            {activeGroup.pages.map((page) => {
              const active = page.key === activePage;
              return (
                <li key={page.key}>
                  <button
                    type="button"
                    className="xtier-console__page"
                    aria-current={active ? 'page' : undefined}
                    data-active={active || undefined}
                    onClick={() => onNavigate(page.key)}
                  >
                    <span className="xtier-console__page-icon" aria-hidden="true">{page.icon}</span>
                    <span className="xtier-console__page-label">{page.label}</span>
                    {page.badge && <span className="xtier-console__page-badge">{page.badge}</span>}
                  </button>
                </li>
              );
            })}
          </ul>
          {panelFooter && <div className="xtier-console__panel-foot">{panelFooter}</div>}
        </nav>
      )}

      <div className="xtier-console__main">
        <header className="xtier-console__bar">
          <div className="xtier-console__bar-start">{barStart}</div>
          <div className="xtier-console__bar-end">{barEnd}</div>
        </header>
        <main className="xtier-console__content" aria-label={contentLabel}>
          {children}
        </main>
      </div>
    </div>
  );
}
