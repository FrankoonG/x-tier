/* Pure revision rules for the change dialog. No React, unit-tested.
 *
 * Most writes are checked and applied against the CONFIGURATION revision the
 * store holds. Address-book writes use the BOOKS inventory revision instead:
 * a separate counter the store never reads, so the screen that composed the
 * change supplies it and the dialog compares against that, never against the
 * configuration revision. */

import { translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

export type RevisionScope = 'config' | 'books';

/** How a change is confirmed. `none` is for actions the daemon cannot preview. */
export type PreviewMode = 'dry-run' | 'none';

export interface ScopeInput {
  scope: RevisionScope;
  /** The configuration revision the store holds. */
  storeRevision: number;
  /** The revision the screen composed the change against (required for books). */
  scopeRevision: number | undefined;
}

/** The revision a check (or an unpreviewed apply) is sent with. */
export function requestRevision({ scope, storeRevision, scopeRevision }: ScopeInput): number {
  if (scope === 'books') {
    if (scopeRevision === undefined || !Number.isSafeInteger(scopeRevision) || scopeRevision < 0) {
      throw new Error('panel.books_revision_missing: the address-book revision was not read');
    }
    return scopeRevision;
  }
  return scopeRevision ?? storeRevision;
}

/**
 * Whether a passed check no longer matches what the panel holds. The config
 * path compares with the store, which moves on every write. The books path
 * compares with the books revision the screen holds now.
 */
export function checkIsStale(checkedAt: number, input: ScopeInput): boolean {
  if (input.scope === 'books') return input.scopeRevision === undefined || checkedAt !== input.scopeRevision;
  return checkedAt !== input.storeRevision;
}

/** The readable name of the counter, for success lines and toasts. */
export function revisionLabel(scope: RevisionScope, t: Translate = english): string {
  return t(scope === 'books' ? 'mut.revision.books' : 'mut.revision.config');
}
