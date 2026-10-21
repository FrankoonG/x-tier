import { adviseCode, type FailureView } from '../api/errors.ts';
import type { SessionFailure } from '../api/session.ts';

/** Local, non-reflective messages: account responses must never echo a password. */
export function accountFailureMessage(failure: { code: string; detail: string }): string {
  const messages: Record<string, string> = {
    'webbridge.account_invalid': 'Check the username and password requirements.',
    'webbridge.account_exists': 'An administrator already exists. Sign in instead.',
    'webbridge.setup_forbidden': 'Create the administrator on the host running X-Tier.',
    'webbridge.account_unavailable': 'The account could not be read or saved. Check the host and try again.',
    'webbridge.credential_invalid': 'The username or password is incorrect.',
    'webbridge.rate_limited': 'Too many attempts. Wait before trying again.',
    'webbridge.body_invalid': 'The account request was not accepted. Check the fields and try again.',
  };
  return messages[failure.code] ?? failure.detail;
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
