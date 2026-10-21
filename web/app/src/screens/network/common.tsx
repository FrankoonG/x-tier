/* Small pieces shared by the network screens (VPN, forwarding, connectivity,
 * node security, address book). Runtime readings use one vocabulary:
 * "Daemon not running" when the daemon cannot answer at all, "Not observed"
 * when it answered with an error. Neither is ever drawn as zero or off. */
import { useEffect, type ReactNode } from 'react';
import { Badge, Row, Switch, Table, Timestamp, Tooltip } from '@stratum/ui';
import type { BadgeVariant } from '@stratum/ui';
import type { FailureView } from '../../api/errors';
import { useT, type MessageKey } from '../../i18n';

export const LIVE_INTERVAL_MS = 5000;

/** Why a runtime reading is missing, in the operator's words. */
export function absenceKey(failure: FailureView | null | undefined): MessageKey {
  if (!failure) return 'net.notObserved';
  if (failure.code.endsWith('.runtime_required')) return 'net.daemonNotRunning';
  if (failure.code === 'control.unreachable') return 'net.daemonUnreachable';
  return 'net.notObserved';
}

/** The badge for a runtime reading that is not available. */
export function NotObserved({ failure, label }: { failure?: FailureView | null; label?: string }) {
  const { t } = useT();
  const text = label ?? t(absenceKey(failure));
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
  const { t } = useT();
  return (
    <label style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--stratum-space-4)', fontSize: 'var(--stratum-text-sm)' }}>
      <Switch checked={live} onCheckedChange={onChange} disabled={disabled} aria-label={t('net.liveAria', { what })} /> {t('net.live')}
    </label>
  );
}

/** "Observed 4 s ago", or why there is no observation. */
export function Observed({ at, fallback }: { at?: string | null; fallback?: ReactNode }) {
  const { t } = useT();
  return at ? <>{t('net.observed')} <Timestamp value={at} display="relative" size="sm" /></> : <>{fallback ?? t('net.readFromDaemon')}</>;
}

/** Runtime state words the daemon reports, mapped to a badge colour. Unknown words stay neutral. */
export function stateVariant(state: string | undefined): BadgeVariant {
  switch (state) {
    case 'running': case 'active': case 'bound': case 'applied': case 'ready': case 'up': case 'established':
      return 'success';
    case 'failed': case 'recovery_required': case 'refused': case 'expired':
      return 'danger';
    case 'uncertain': case 'preparing': case 'starting': case 'degraded': case 'unavailable':
      return 'warning';
    case 'pending': case 'pending-invitation':
      return 'info';
    case 'disabled': case 'removed': case 'stopped': case 'inactive':
      return 'neutral';
    default:
      return 'neutral';
  }
}

export function StateBadge({ state, note }: { state: string; note?: string }) {
  const { t } = useT();
  const key = `state.${state}` as MessageKey;
  const label = (STATE_KEYS as readonly string[]).includes(key) ? t(key) : state.replaceAll('_', ' ');
  const badge = <Badge size="sm" variant={stateVariant(state)} tabIndex={note ? 0 : undefined}>{label}</Badge>;
  return note ? <Tooltip trigger={badge}>{note}</Tooltip> : badge;
}

/** Daemon state words with a translation; anything else is shown as the daemon wrote it. */
const STATE_KEYS = [
  'state.running', 'state.active', 'state.failed', 'state.disabled', 'state.unavailable', 'state.uncertain', 'state.preparing',
  'state.recovery_required', 'state.expired', 'state.removed', 'state.pending', 'state.completed', 'state.canceled',
  'state.consumed', 'state.revoked', 'state.ready', 'state.paused', 'state.closed', 'state.applied', 'state.stopped',
  'state.pending-invitation', 'state.bound',
] as const;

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

/** Go's zero time ("0001-01-01T00:00:00Z") means "not set", never a date two millennia ago. */
export function goTime(value: string | undefined | null): string | null {
  return value && !value.startsWith('0001-01-01') ? value : null;
}

/** Unix seconds → milliseconds for Timestamp. */
export function unixMs(seconds: number | undefined | null): number | null {
  return seconds ? seconds * 1000 : null;
}

/** A field of a dry-run result, read defensively: the daemon's answer is evidence, not a promise. */
export function field(value: unknown, ...path: string[]): unknown {
  let current: unknown = value;
  for (const key of path) {
    if (current === null || typeof current !== 'object' || Array.isArray(current)) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

export type PreviewRow = [label: string, value: ReactNode];

/** The daemon's proposed values in a change dialog, in the operator's terms. Empty values are left out. */
export function PreviewRows({ rows, note }: { rows: PreviewRow[]; note?: ReactNode }) {
  const { t } = useT();
  const data = rows.filter(([, value]) => value !== undefined && value !== null && value !== '').map(([label, value]) => ({ label, value }));
  return (
    <div style={{ display: 'grid', gap: 'var(--stratum-space-5)', overflowWrap: 'anywhere' }}>
      {data.length > 0 && <Table data={data} rowKey={(row) => row.label} layout="fixed" aria-label={t('net.proposedChanges')}
        style={{ fontSize: 'var(--stratum-text-md)', color: 'var(--stratum-text)' }}
        columns={[
          { key: 'field', header: t('net.field'), width: '40%', cell: (row) => row.label },
          { key: 'proposed', header: t('net.proposed'), cell: (row) => <strong>{row.value}</strong> },
        ]} />}
      {note && <p style={{ margin: 0, color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-sm)' }}>{note}</p>}
    </div>
  );
}
