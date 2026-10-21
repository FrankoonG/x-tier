import { adviseCode, type FailureView } from '../api/errors.ts';
import type { SessionFailure } from '../api/session.ts';
import { translate } from '../i18n/core.ts';
import type { MessageKey } from '../i18n/en.ts';

type Translate = (key: MessageKey, vars?: Record<string, string | number>) => string;
const english: Translate = (key, vars) => translate('en', key, vars);

const ACCOUNT_FAILURES: Record<string, MessageKey> = {
  'webbridge.account_invalid': 'auth.fail.accountInvalid',
  'webbridge.account_exists': 'auth.fail.accountExists',
  'webbridge.setup_forbidden': 'auth.fail.setupForbidden',
  'webbridge.account_unavailable': 'auth.fail.accountUnavailable',
  'webbridge.credential_invalid': 'auth.fail.credentialInvalid',
  'webbridge.rate_limited': 'auth.fail.rateLimited',
  'webbridge.body_invalid': 'auth.fail.bodyInvalid',
};

/** Local, non-reflective messages: account responses must never echo a password. */
export function accountFailureMessage(failure: { code: string; detail: string }, t: Translate = english): string {
  const key = ACCOUNT_FAILURES[failure.code];
  return key ? t(key) : failure.detail;
}

/**
 * Presents a session failure the way every other failure in the panel is
 * presented.
 *
 * Sign-in has its own transport, but it has no business having its own idea of
 * what a failure looks like. Routing through the same catalogue means an
 * operator who has learned to read `control.unreachable` on the Overview reads
 * the identical banner, with the identical code, on the login screen.
 *
 * `applied: false` is always right here: none of these outcomes changed
 * anything on the node.
 */
export function describeSessionFailure(failure: SessionFailure): FailureView {
  return {
    ...adviseCode(failure.code),
    code: failure.code,
    detail: failure.detail,
    applied: false,
  };
}
