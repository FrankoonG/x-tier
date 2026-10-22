/* The console panel belongs to the page on screen: a screen renders its
 * search, facets, figures and actions with <ConsolePanel>, and they appear in
 * the panel beside it. Where there is no panel (phones, the classic layout)
 * the same controls render inline above the screen's content. */
import { createContext, useContext, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

export const PanelSlotContext = createContext<HTMLElement | null | undefined>(undefined);

export function ConsolePanel({ children }: { children: ReactNode }) {
  const slot = useContext(PanelSlotContext);
  if (slot === undefined) return <div className="xtier-panel-inline">{children}</div>;
  return slot ? createPortal(children, slot) : null;
}

/** A titled group in the panel, with an optional control on the right. */
export function PanelGroup({ title, aside, children }: { title?: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="xtier-pgroup">
      {(title || aside) && (
        <header className="xtier-pgroup__head">
          {title && <h3>{title}</h3>}
          {aside}
        </header>
      )}
      {children}
    </section>
  );
}

/** Checkbox facets with counts, as console list filters are. */
export function PanelFacets<T extends string>({ options, selected, onChange }: {
  options: { value: T; label: string; count: number | null }[];
  selected: ReadonlySet<T>;
  onChange: (next: Set<T>) => void;
}) {
  return (
    <ul className="xtier-facets">
      {options.map((option) => {
        const checked = selected.has(option.value);
        return (
          <li key={option.value}>
            <label data-empty={option.count === 0 || undefined}>
              <input type="checkbox" checked={checked} onChange={() => {
                const next = new Set(selected);
                if (checked) next.delete(option.value); else next.add(option.value);
                onChange(next);
              }} />
              <span>{option.label}</span>
              {option.count !== null && <span className="xtier-facets__count">{option.count}</span>}
            </label>
          </li>
        );
      })}
    </ul>
  );
}

/** Text links at the foot of a panel group: Add, Clear filters, Manage. */
export function PanelLinks({ links }: { links: { label: string; onClick: () => void; disabled?: boolean }[] }) {
  return (
    <div className="xtier-plinks">
      {links.map((link) => (
        <button key={link.label} type="button" disabled={link.disabled} onClick={link.onClick}>{link.label}</button>
      ))}
    </div>
  );
}
