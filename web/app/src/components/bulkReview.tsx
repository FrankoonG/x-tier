/* One action on the rows checked in a list, reviewed as one change.
 *
 * The caller narrows the checked rows to those the action changes (enable
 * only reaches disabled rows). One row reads exactly as the row's own action;
 * several become one batch, titled with the count, naming every row, and a
 * failure names the row it stopped at. */
import type { ReactNode } from 'react';
import { batchMutation, type DomainMutation } from '../api/control';
import type { MessageKey } from '../i18n';
import type { MutationSpec } from './MutationDialog';

export interface BulkReview<T> {
  /** The rows the action changes, in list order. */
  targets: readonly T[];
  label: (row: T) => string;
  operation: (row: T) => DomainMutation;
  /** The row's own review, for a single row. */
  single: (row: T) => void;
  /** Title for several rows, e.g. "Disable 3 rules". */
  title: (count: number) => string;
  confirmLabel: string;
  /** What the action does, before the list of rows. */
  help?: ReactNode;
  destructive?: boolean;
  /** The configuration revision the list was read at. */
  expectedRevision?: number;
}

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;

export function reviewBulk<T>(bulk: BulkReview<T>, open: (spec: MutationSpec) => void, t: Translate): void {
  const [only] = bulk.targets;
  if (!only) return;
  if (bulk.targets.length === 1) {
    bulk.single(only);
    return;
  }
  const names = bulk.targets.map(bulk.label);
  open({
    operation: batchMutation(bulk.targets.map(bulk.operation)),
    expectedRevision: bulk.expectedRevision,
    destructive: bulk.destructive,
    title: bulk.title(bulk.targets.length),
    confirmLabel: bulk.confirmLabel,
    description: <>{bulk.help} {t('bulk.items', { names: names.join(t('bulk.separator')) })}</>,
    items: names,
  });
}
