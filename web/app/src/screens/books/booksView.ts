/* Pure helpers for the address-book screen: head health and the two actions it can send. */
import type { BookView, HeadView, InviteView, JoinRequestView, SyncPullInput } from '../../api/books.ts';
import { BOOK_ID_PATTERN, ID_PATTERN, NODE_ID_PATTERN, canonicalAddrPort } from '../network/address.ts';

export const PRESENCE_MIN = 1;
export const PRESENCE_MAX = 300;

export interface HeadFlags { total: number; stale: number; quarantined: number; fork: number }

export function headFlags(heads: readonly HeadView[]): HeadFlags {
  return {
    total: heads.length,
    stale: heads.filter((head) => head.stale).length,
    quarantined: heads.filter((head) => head.quarantined).length,
    fork: heads.filter((head) => head.fork).length,
  };
}

export type BookHealth = 'fork' | 'quarantined' | 'stale' | 'ok';

/** The worst thing about a book, in the order an operator must act on it. */
export function bookHealth(book: Pick<BookView, 'heads' | 'keyset_stale'>): BookHealth {
  const flags = headFlags(book.heads);
  if (flags.fork) return 'fork';
  if (flags.quarantined) return 'quarantined';
  if (flags.stale || book.keyset_stale) return 'stale';
  return 'ok';
}

const FINAL_JOIN_STATES = new Set(['completed', 'canceled', 'cancelled', 'expired', 'accepted']);

export function enrollmentCancellable(request: Pick<JoinRequestView, 'state'>): boolean {
  return !FINAL_JOIN_STATES.has(request.state);
}

export function inviteRevocable(invite: Pick<InviteView, 'state'>): boolean {
  return invite.state !== 'revoked' && invite.state !== 'consumed';
}

export interface SyncPullDraft { peerNodeId: string; target: string; inboundId: string }

/** Builds the pull request, or throws an operator-facing message. */
export function buildSyncPull(bookId: string, draft: SyncPullDraft): SyncPullInput {
  if (!BOOK_ID_PATTERN.test(bookId)) throw new Error('The book ID is invalid.');
  const peerNodeId = draft.peerNodeId.trim();
  if (!NODE_ID_PATTERN.test(peerNodeId)) throw new Error('Enter the peer’s node ID (xtier-v2-ed25519-…).');
  const target = canonicalAddrPort(draft.target);
  if (!target) throw new Error('The target must be the peer’s address-sync IP and port, for example 203.0.113.5:7443.');
  const inboundId = draft.inboundId.trim();
  if (!ID_PATTERN.test(inboundId)) throw new Error('Enter the inbound ID the peer serves address sync on.');
  return { bookId, peerNodeId, target: target.text, inboundId };
}

export function presenceLifetimeProblem(value: number | null): string | null {
  if (value === null || !Number.isInteger(value)) return 'Enter a whole number of seconds.';
  if (value < PRESENCE_MIN || value > PRESENCE_MAX) return `The lifetime is ${PRESENCE_MIN} to ${PRESENCE_MAX} seconds.`;
  return null;
}
