/* Building blocks for the console's context panel: the panel is a working
 * surface of its own, so a domain can put its state, figures and actions
 * beside its areas rather than only links to them. */
import type { ReactNode } from 'react';
import { StatusDot } from '@stratum/ui';

/** A compact grid of figures. `value` null means not read, shown as a dash. */
export function PanelStats({ items }: { items: { label: string; value: ReactNode | null; hint?: ReactNode; onClick?: () => void }[] }) {
  return (
    <dl className="xtier-pstats">
      {items.map((item) => {
        const body = (
          <>
            <dt>{item.label}</dt>
            <dd>{item.value ?? <span className="xtier-pstats__none">—</span>}</dd>
            {item.hint && <dd className="xtier-pstats__hint">{item.hint}</dd>}
          </>
        );
        return item.onClick
          ? <button key={item.label} type="button" className="xtier-pstats__item" onClick={item.onClick}>{body}</button>
          : <div key={item.label} className="xtier-pstats__item">{body}</div>;
      })}
    </dl>
  );
}

export type HealthStatus = 'ok' | 'degraded' | 'failed' | 'inactive' | 'unknown';

/** Named readings with a state dot, for the things that run. */
export function PanelHealth({ items }: { items: { label: string; status: HealthStatus; value: ReactNode }[] }) {
  return (
    <ul className="xtier-phealth">
      {items.map((item) => (
        <li key={item.label}>
          <StatusDot status={item.status} label={item.label} size="sm" />
          <span className="xtier-phealth__label">{item.label}</span>
          <span className="xtier-phealth__value">{item.value}</span>
        </li>
      ))}
    </ul>
  );
}

/** A proportional bar with a legend: how a whole splits into parts. */
export function PanelSplit({ label, parts }: { label: string; parts: { label: string; value: number; tone: string }[] }) {
  const total = parts.reduce((sum, part) => sum + part.value, 0);
  return (
    <div className="xtier-psplit">
      <div className="xtier-psplit__head"><span>{label}</span><strong>{total}</strong></div>
      <div className="xtier-psplit__bar" role="img" aria-label={`${label}: ${parts.map((part) => `${part.label} ${part.value}`).join(', ')}`}>
        {total === 0
          ? <span style={{ flex: 1, background: 'var(--stratum-border-subtle)' }} />
          : parts.filter((part) => part.value > 0).map((part) => <span key={part.label} style={{ flex: part.value, background: part.tone }} />)}
      </div>
      <ul className="xtier-psplit__legend">
        {parts.map((part) => (
          <li key={part.label}><span className="xtier-psplit__swatch" style={{ background: part.tone }} />{part.label}<strong>{part.value}</strong></li>
        ))}
      </ul>
    </div>
  );
}

/** A framed block inside the panel: the node card, a mode, a note. */
export function PanelCard({ children }: { children: ReactNode }) {
  return <div className="xtier-pcard">{children}</div>;
}

/** Label and value rows, for a handful of facts. */
export function PanelFacts({ items }: { items: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="xtier-pfacts">
      {items.map((item) => (
        <div key={item.label}>
          <dt>{item.label}</dt>
          <dd>{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}
