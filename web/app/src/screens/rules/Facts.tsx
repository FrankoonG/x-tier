/* A compact term/value list for change summaries and effective settings. */
import { Fragment, type ReactNode } from 'react';

export interface Fact {
  label: string;
  value: ReactNode;
}

export function Facts({ items, labelWidth = '9rem' }: { items: readonly Fact[]; labelWidth?: string }) {
  return (
    <dl style={{
      display: 'grid',
      gridTemplateColumns: `minmax(0, ${labelWidth}) minmax(0, 1fr)`,
      gap: 'var(--stratum-space-4) var(--stratum-space-8)',
      alignItems: 'baseline',
      margin: 0,
      fontSize: 'var(--stratum-text-sm)',
      overflowWrap: 'anywhere',
    }}>
      {items.map((item) => (
        <Fragment key={item.label}>
          <dt style={{ color: 'var(--stratum-text-muted)' }}>{item.label}</dt>
          <dd style={{ margin: 0, minInlineSize: 0 }}>{item.value}</dd>
        </Fragment>
      ))}
    </dl>
  );
}

/** Quiet text for "not set" values that are not errors. */
export function Muted({ children }: { children: ReactNode }) {
  return <span style={{ color: 'var(--stratum-text-muted)' }}>{children}</span>;
}
