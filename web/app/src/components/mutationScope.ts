/* Pure revision rules for the change dialog. No React, unit-tested.
 *
 * Most writes are checked and applied against the CONFIGURATION revision the
 * store holds: it is their compare-and-swap token. Realm operations (create,
 * join, kick, leave, rename, key reset) change realm state, not the
 * configuration: the daemon answers them with the configuration revision
 * unchanged on both sides, so for them that number is neither a guard nor
 * news, and the dialog does not talk about it (16 §5: the books scope became
 * the realm scope). */

import { translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

export type RevisionScope = 'config' | 'realm';

/** How a change is confirmed. `none` is for actions the daemon cannot preview. */
export type PreviewMode = 'dry-run' | 'none';

export interface ScopeInput {
  scope: RevisionScope;
  /** The configuration revision the store holds. */
  storeRevision: number;
  /** The configuration revision the screen composed the change against. */
  scopeRevision: number | undefined;
}

/** The revision a check (or an unpreviewed apply) is sent with. */
export function requestRevision({ scope, storeRevision, scopeRevision }: ScopeInput): number {
  if (scope === 'realm') return storeRevision;
  return scopeRevision ?? storeRevision;
}

/**
 * Whether a passed check no longer matches what the panel holds. A
 * configuration write is stale once the store moved; a realm operation is
 * not bound to the configuration and never goes stale this way.
 */
export function checkIsStale(checkedAt: number, input: ScopeInput): boolean {
  if (input.scope === 'realm') return false;
  return checkedAt !== input.storeRevision;
}

/** Whether success lines name a revision at all. */
export function namesRevision(scope: RevisionScope): boolean {
  return scope === 'config';
}

/** The readable name of the counter, for success lines and toasts. */
export function revisionLabel(_scope: RevisionScope, t: Translate = english): string {
  return t('mut.revision.config');
}
