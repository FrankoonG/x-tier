/* ===========================================================================
 * DESCRIPTION LIST
 *
 * Label and value pairs as a real <dl>, labels aligned in one column. Values
 * may be anything (a meter, tags, a timestamp); unlike StateMatrix this makes
 * no claim about observation state and sets values in the text face.
 * `stacked` puts each label above its value, for narrow containers.
 * ======================================================================== */
import clsx from 'clsx';
import type { CSSProperties, ReactNode } from 'react';
import './DescriptionList.css';

export interface DescriptionItem {
  key: string;
  label: ReactNode;
  value: ReactNode;
}

export interface DescriptionListProps {
  items: readonly DescriptionItem[];
  layout?: 'inline' | 'stacked';
  /** Width of the label column in the inline layout. */
  labelWidth?: string;
  className?: string;
}

export function DescriptionList({ items, layout = 'inline', labelWidth = '7rem', className }: DescriptionListProps) {
  return (
    <dl
      className={clsx('stratum-dlist', className)}
      data-stratum="description-list"
      data-layout={layout}
      style={{ '--_label': labelWidth } as CSSProperties}
    >
      {items.map((item) => (
        <div key={item.key} className="stratum-dlist__row">
          <dt className="stratum-dlist__label">{item.label}</dt>
          <dd className="stratum-dlist__value">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}
