/* ===========================================================================
 * FACET LIST
 *
 * Checkbox filters with a count beside each, the way list consoles narrow a
 * table. Nothing checked means no narrowing. A count of null means "not read"
 * and shows nothing; a zero count dims its row but stays selectable, because
 * a filter that matches nothing today is still a valid filter.
 * ======================================================================== */
import clsx from 'clsx';
import { Checkbox } from '../Checkbox/Checkbox';
import './FacetList.css';

export interface FacetOption<T extends string> {
  value: T;
  label: string;
  count?: number | null;
}

export interface FacetListProps<T extends string> {
  options: readonly FacetOption<T>[];
  /** The checked values. */
  value: readonly T[];
  onChange: (next: T[]) => void;
  /** Accessible name for the group. */
  label: string;
  className?: string;
}

export function FacetList<T extends string>({ options, value, onChange, label, className }: FacetListProps<T>) {
  const checked = new Set(value);
  return (
    <ul className={clsx('stratum-facets', className)} role="group" aria-label={label} data-stratum="facet-list">
      {options.map((option) => (
        <li key={option.value} className="stratum-facets__item" data-empty={option.count === 0 || undefined}>
          <Checkbox
            checked={checked.has(option.value)}
            onCheckedChange={(next) => onChange(next
              ? [...value, option.value]
              : value.filter((item) => item !== option.value))}
          >
            {option.label}
          </Checkbox>
          {option.count != null && <span className="stratum-facets__count" aria-hidden="true">{option.count}</span>}
        </li>
      ))}
    </ul>
  );
}
