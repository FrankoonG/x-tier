import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';
import clsx from 'clsx';
import { StatusDot, type StatusDotStatus } from '../StatusDot/StatusDot';
import type { HierarchyDensity, HierarchyOverlayStatus } from './HierarchyMap';

/* ---------------------------------------------------------------------------
 * Content parts for HierarchyMap. The map only places cards and title bars;
 * these give them the house layout so a consumer does not hand-roll one:
 *
 *   HierarchyMapCard     status dot, name, tag and badges; a second line of
 *                        detail at full density, one line at compact.
 *   HierarchyMapHeader   title, badges after it, meta pushed to the end.
 *   HierarchyMapLegend   sections of symbol + label rows, and the swatches
 *                        that draw the map's own line styles.
 * ------------------------------------------------------------------------- */

export interface HierarchyMapCardProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  density: HierarchyDensity;
  /** Status of the thing on the card. Shape as well as colour (StatusDot). */
  status?: StatusDotStatus;
  /** Accessible name of the status, read with the card. */
  statusLabel?: string;
  title: ReactNode;
  /** A short marker on the second line, before `meta`, such as "this node". */
  tag?: ReactNode;
  /** Second line: how it is reached, when it was last seen. */
  meta?: ReactNode;
  /** Small icons in the top-right corner. Give each a `title`. */
  badges?: ReactNode;
}

export const HierarchyMapCard = forwardRef<HTMLDivElement, HierarchyMapCardProps>(function HierarchyMapCard(
  { density, status = 'unknown', statusLabel, title, tag, meta, badges, className, ...rest },
  ref,
) {
  if (density === 'hidden') return null;
  return (
    <div {...rest} ref={ref} data-density={density} className={clsx('stratum-hmap-card', className)}>
      <div className="stratum-hmap-card__row">
        <StatusDot status={status} size="sm" label={statusLabel} className="stratum-hmap-card__dot" />
        <span className="stratum-hmap-card__title">{title}</span>
        {density === 'full' && badges != null && <span className="stratum-hmap-card__badges">{badges}</span>}
      </div>
      {density === 'full' && (meta != null || tag != null) && (
        <div className="stratum-hmap-card__meta">
          {tag != null && <span className="stratum-hmap-card__tag">{tag}</span>}
          {meta != null && <span className="stratum-hmap-card__meta-text">{meta}</span>}
        </div>
      )}
    </div>
  );
});

export interface HierarchyMapHeaderProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  title: ReactNode;
  /** Right after the title: a tier, a role, a boundary tag. */
  badges?: ReactNode;
  /** At the end of the bar: counts, health, version state. */
  meta?: ReactNode;
}

export const HierarchyMapHeader = forwardRef<HTMLDivElement, HierarchyMapHeaderProps>(function HierarchyMapHeader(
  { title, badges, meta, className, ...rest },
  ref,
) {
  return (
    <div {...rest} ref={ref} className={clsx('stratum-hmap-header', className)}>
      <span className="stratum-hmap-header__title">{title}</span>
      {badges != null && <span className="stratum-hmap-header__badges">{badges}</span>}
      {meta != null && <span className="stratum-hmap-header__meta">{meta}</span>}
    </div>
  );
});

export interface HierarchyMapLegendEntry {
  key: string;
  symbol: ReactNode;
  label: ReactNode;
}

export interface HierarchyMapLegendSection {
  key: string;
  title?: ReactNode;
  entries: HierarchyMapLegendEntry[];
}

export interface HierarchyMapLegendProps extends HTMLAttributes<HTMLDivElement> {
  sections: HierarchyMapLegendSection[];
}

export function HierarchyMapLegend({ sections, className, ...rest }: HierarchyMapLegendProps) {
  return (
    <div {...rest} className={clsx('stratum-hmap-legend', className)}>
      {sections.map((section) => (
        <div key={section.key} className="stratum-hmap-legend__section">
          {section.title != null && <div className="stratum-hmap-legend__title">{section.title}</div>}
          <ul className="stratum-hmap-legend__list">
            {section.entries.map((entry) => (
              <li key={entry.key} className="stratum-hmap-legend__entry">
                <span className="stratum-hmap-legend__symbol" aria-hidden="true">
                  {entry.symbol}
                </span>
                <span>{entry.label}</span>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

/** A short sample of an overlay line, drawn exactly as the map draws it. */
export function HierarchyMapRouteSwatch({ status, handoff = false }: { status: HierarchyOverlayStatus; handoff?: boolean }) {
  return (
    <svg viewBox="0 0 28 12" width="28" height="12" className="stratum-hmap__route stratum-hmap-swatch" data-status={status} data-handoff={handoff || undefined} aria-hidden="true" focusable="false">
      <path d="M2 6h24" className="stratum-hmap__route-line" />
      {status === 'broken' && <path d="M11.5 3.5l5 5M16.5 3.5l-5 5" className="stratum-hmap-swatch__x" />}
    </svg>
  );
}

/** The tree connector, solid or dashed, or with the cut marker on it. */
export function HierarchyMapTreeSwatch({ variant = 'solid' }: { variant?: 'solid' | 'dashed' | 'cut' }) {
  return (
    <svg viewBox="0 0 28 16" width="28" height="16" className="stratum-hmap-swatch" aria-hidden="true" focusable="false">
      {variant === 'cut' ? (
        <>
          <path d="M14 1v4M14 11v4" className="stratum-hmap__link" />
          <path d="M8 5h12M8 11h12" className="stratum-hmap__link stratum-hmap-swatch__bar" />
        </>
      ) : (
        <path d="M14 1v14" className="stratum-hmap__link" data-dashed={variant === 'dashed' || undefined} />
      )}
    </svg>
  );
}
