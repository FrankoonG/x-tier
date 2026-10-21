/* Small pieces shared by the network screens (VPN, forwarding, connectivity,
 * node security, address book). Runtime readings use one vocabulary:
 * "Daemon not running" when the daemon cannot answer at all, "Not observed"
 * when it answered with an error. Neither is ever drawn as zero or off. */
import { useEffect, type ReactNode } from 'react';
import { Badge, Row, Switch, Timestamp, Tooltip } from '@stratum/ui';
import type { BadgeVariant } from '@stratum/ui';
import type { FailureView } from '../../api/errors';

export const LIVE_INTERVAL_MS = 5000;

/** Why a runtime reading is missing, in the operator's words. */
export function absenceLabel(failure: FailureView | null | undefined): string {
  if (!failure) return 'Not observed';
  if (failure.code.endsWith('.runtime_required')) return 'Daemon not running';
  if (failure.code === 'control.unreachable') return 'Daemon unreachable';
  return 'Not observed';
}

/** The badge for a runtime reading that is not available. */
export function NotObserved({ failure, label }: { failure?: FailureView | null; label?: string }) {
  const text = label ?? absenceLabel(failure);
  if (!failure) return <Badge size="sm" variant="unknown">{text}</Badge>;
  return (
    <Tooltip trigger={<Badge size="sm" variant="unknown" tabIndex={0}>{text}</Badge>}>
      {failure.code}{failure.detail ? ` · ${failure.detail}` : ''}
    </Tooltip>
  );
}

/** Re-reads one runtime table every few seconds while the operator keeps Live on. */
export function useLive(live: boolean, reload: () => Promise<void>, intervalMs = LIVE_INTERVAL_MS) {
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => void reload(), intervalMs);
    return () => window.clearInterval(timer);
  }, [live, reload, intervalMs]);
}

export function LiveSwitch({ live, onChange, disabled, what }: {
  live: boolean; onChange: (live: boolean) => void; disabled?: boolean; what: string;
}) {
  return (
    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)', fontSize: 'var(--stratum-text-sm)' }}>
      <Switch checked={live} onCheckedChange={onChange} disabled={disabled} aria-label={`Refresh ${what} every 5 seconds`} /> Live
    </label>
  );
}

/** "Observed 4 s ago", or why there is no observation. */
export function Observed({ at, fallback = 'Read from the running daemon.' }: { at?: string | null; fallback?: ReactNode }) {
  return at ? <>Observed <Timestamp value={at} display="relative" size="sm" /></> : <>{fallback}</>;
}

/** Runtime state words the daemon reports, mapped to a badge colour. Unknown words stay neutral. */
export function stateVariant(state: string | undefined): BadgeVariant {
  switch (state) {
    case 'running': case 'active': case 'bound': case 'applied': case 'ready': case 'up': case 'established':
      return 'success';
    case 'failed': case 'recovery_required': case 'refused': case 'expired':
      return 'danger';
    case 'uncertain': case 'preparing': case 'starting': case 'degraded': case 'pending': case 'unavailable':
      return 'warning';
    case 'disabled': case 'removed': case 'stopped': case 'inactive':
      return 'neutral';
    default:
      return 'neutral';
  }
}

export function StateBadge({ state, note }: { state: string; note?: string }) {
  const badge = <Badge size="sm" variant={stateVariant(state)} tabIndex={note ? 0 : undefined}>{state.replaceAll('_', ' ')}</Badge>;
  return note ? <Tooltip trigger={badge}>{note}</Tooltip> : badge;
}

export function Muted({ children }: { children: ReactNode }) {
  return <span style={{ color: 'var(--stratum-text-muted)' }}>{children}</span>;
}

export function Small({ children }: { children: ReactNode }) {
  return <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>{children}</span>;
}

/** A node ID shortened to its distinctive head, full value on hover. */
export function shortNode(nodeId: string): string {
  const body = nodeId.replace(/^xtier-v2-ed25519-/, '');
  return body.length > 10 ? `${body.slice(0, 10)}…` : body;
}

export function shortHex(value: string, head = 8): string {
  return value.length > head + 2 ? `${value.slice(0, head)}…` : value;
}

/** Two lines in a cell: the main value and a muted detail. */
export function Stack({ main, detail }: { main: ReactNode; detail?: ReactNode }) {
  return (
    <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
      <div style={{ minInlineSize: 0, overflowWrap: 'anywhere' }}>{main}</div>
      {detail !== undefined && detail !== null && detail !== '' && <Small>{detail}</Small>}
    </div>
  );
}

export function Toolbar({ children }: { children: ReactNode }) {
  return <Row gap="var(--stratum-space-6)" wrap={false}>{children}</Row>;
}

/** Unix seconds → milliseconds for Timestamp. */
export function unixMs(seconds: number | undefined | null): number | null {
  return seconds ? seconds * 1000 : null;
}
