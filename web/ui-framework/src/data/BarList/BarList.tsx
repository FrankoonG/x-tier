/* ===========================================================================
 * BAR LIST
 *
 * A ranked list: label, a bar proportional to the largest value, and the value
 * as text. Every value is printed, so the bar is never the only carrier of the
 * number. The caller formats values (bytes, counts) through `format`.
 * ======================================================================== */
import clsx from 'clsx';
import type { ReactNode } from 'react';
import './BarList.css';

export interface BarListItem {
  key: string;
  label: ReactNode;
  value: number;
}

export interface BarListProps {
  items: readonly BarListItem[];
  /** Renders a value as text. Defaults to the number itself. */
  format?: (value: number) => ReactNode;
  /** Accessible name for the list. */
  label: string;
  className?: string;
}

export function BarList({ items, format = (value) => value, label, className }: BarListProps) {
  const max = Math.max(0, ...items.map((item) => item.value));
  return (
    <ul className={clsx('stratum-barlist', className)} aria-label={label} data-stratum="bar-list">
      {items.map((item) => (
        <li key={item.key} className="stratum-barlist__item">
          <span className="stratum-barlist__label">{item.label}</span>
          <span className="stratum-barlist__track" aria-hidden="true">
            <span className="stratum-barlist__fill" style={{ inlineSize: `${max > 0 ? Math.max(2, (item.value / max) * 100) : 0}%` }} />
          </span>
          <span className="stratum-barlist__value">{format(item.value)}</span>
        </li>
      ))}
    </ul>
  );
}
