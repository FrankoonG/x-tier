/* Pure presentation logic for the Flows page: no React, unit-tested. */
import type { ObservedFlow, ObservedPath } from '../../api/flows.ts';

export type StateTone = 'success' | 'warning' | 'danger' | 'neutral';

/** Go marshals an unset time.Time as year 1; that is "not reported", never a date. */
export function observedTime(value: string | undefined): string | null {
  if (!value || value.startsWith('0001-01-01')) return null;
  return Number.isFinite(Date.parse(value)) ? value : null;
}

export function nsToMs(ns: number | undefined): number | null {
  return typeof ns === 'number' && Number.isFinite(ns) ? ns / 1e6 : null;
}

/** Loss reported per thousand, as a percentage. */
export function lossPercent(perThousand: number | undefined): number | null {
  return typeof perThousand === 'number' && Number.isFinite(perThousand) ? perThousand / 10 : null;
}

const GOOD = new Set(['attached', 'native', 'open', 'established', 'active', 'connected']);
const TRANSIENT = new Set(['pending', 'dialing', 'handshaking', 'degraded', 'migrating', 'closing', 'draining']);
const BAD = new Set(['unavailable', 'failed', 'error']);

export function stateTone(state: string): StateTone {
  const value = state.toLowerCase();
  if (GOOD.has(value)) return 'success';
  if (TRANSIENT.has(value)) return 'warning';
  if (BAD.has(value)) return 'danger';
  return 'neutral';
}

export function stateLabel(state: string): string {
  return state ? state.replace(/_/g, ' ') : 'unknown';
}

/** Effective paths first, then by ID, so the path carrying traffic reads first. */
export function orderedPaths(paths: readonly ObservedPath[]): ObservedPath[] {
  return [...paths].sort((a, b) => Number(b.effective) - Number(a.effective) || a.id - b.id);
}

export function hasQuality(path: ObservedPath): boolean {
  return path.rtt_ns !== undefined || path.jitter_ns !== undefined || path.loss_per_thousand !== undefined;
}

export function pageCount(total: number, limit: number): number {
  return Math.max(1, Math.ceil(total / limit));
}

export function pageOfCursor(cursor: number, limit: number): number {
  return Math.floor(cursor / limit) + 1;
}

export function cursorOfPage(page: number, limit: number): number {
  return Math.max(0, (page - 1) * limit);
}

/** When the total shrank under the open page, fall back to the last page that exists. */
export function clampCursor(cursor: number, total: number, limit: number): number {
  if (cursor < total || cursor === 0) return cursor;
  return cursorOfPage(pageCount(total, limit), limit);
}

/** A long hex ID shortened for a table cell; the full value stays copyable. */
export function shortHex(id: string, keep = 8): string {
  return id.length > keep * 2 + 1 ? `${id.slice(0, keep)}…${id.slice(-4)}` : id;
}

/** A flow's row key: an ID is unique per direction only. */
export function flowKey(flow: Pick<ObservedFlow, 'direction' | 'id'>): string {
  return `${flow.direction}:${flow.id}`;
}
