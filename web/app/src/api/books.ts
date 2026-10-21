/* Address books: signed membership and directory state held in the protected
 * store. Reads and the four safe actions; everything that moves protected
 * files (invites, enrollment acceptance) stays with the command line.
 *
 * Book mutations carry the BOOKS revision, never the configuration revision. */
import {
  domainMutation, postDomainRead, readDomain, registerBooksMutationPath, type DomainMutation,
} from './control';

const ROUTES = {
  books: '/v1/domain/books',
  show: '/v1/domain/books/show',
  governance: '/v1/domain/books/governance',
  directory: '/v1/domain/books/directory',
  enrollments: '/v1/domain/books/enrollments',
  enrollmentCancel: '/v1/domain/books/enrollments/cancel',
  invites: '/v1/domain/books/invites',
  inviteRevoke: '/v1/domain/books/invites/revoke',
  syncStatus: '/v1/domain/books/sync/status',
  syncPull: '/v1/domain/books/sync/pull',
  presencePublish: '/v1/domain/books/presence/publish',
} as const;

for (const path of [ROUTES.enrollmentCancel, ROUTES.inviteRevoke, ROUTES.syncPull, ROUTES.presencePublish]) {
  registerBooksMutationPath(path);
}

export const PRESENCE_LIFETIME = { min: 1, max: 300 } as const;

export interface HeadView {
  kind: string;
  stream_id: string;
  digest: string;
  key_epoch: number;
  per_epoch_sequence: number;
  /** Unix seconds. */
  issued_at: number;
  valid_until: number;
  stale: boolean;
  quarantined: boolean;
  fork: boolean;
  fork_evidence_sha256?: string[];
}

export interface BookView {
  book_id: string;
  name: string;
  inventory_revision: number;
  revision_scope: 'books';
  key_epoch: number;
  keyset_digest: string;
  /** Unix seconds. */
  keyset_expires_at: number;
  keyset_stale: boolean;
  profile: { display_name: string };
  record_revision: number;
  heads: HeadView[];
}

export interface BooksResponse {
  ok: true;
  revision_scope: 'books';
  revision: number;
  books: BookView[];
}

export interface GovernanceHead {
  stream_id: string;
  kind: string;
  logical_owner: string;
  resource_id: string;
  key_epoch: number;
  sequence: number;
  digest: string;
}

export interface GovernanceView {
  book_id: string;
  inventory_revision: number;
  initialized: boolean;
  state_revision: number;
  governance_policy?: {
    authority_lifetime_seconds: number;
    policy_lifetime_seconds: number;
    checkpoint_lifetime_seconds: number;
    grant_lifetime_seconds: number;
    session_lifetime_seconds: number;
  };
  heads: GovernanceHead[] | null;
  checkpoint?: GovernanceHead;
}

export interface PresenceInbound {
  id: string;
  protocol: string;
  locator: string;
  services: string[] | null;
  stream: boolean;
  packet: boolean;
  tls_name?: string;
}

export interface DirectoryRecordView {
  node_id: string;
  state: string;
  head: HeadView;
  tombstone: boolean;
  profile?: { display_name: string };
  inbound_advertisement?: {
    resource_id: string;
    enabled: boolean;
    principal_class: string;
    security: string;
    inbound: PresenceInbound;
  };
  presence?: { node_id: string; runtime_instance_id: string; inbounds: PresenceInbound[] | null };
  record: { kind: string; digest: string };
  fork_evidence?: { kind: string; digest: string }[];
}

export interface DirectoryView {
  book_id: string;
  inventory_revision: number;
  record_revision: number;
  records: DirectoryRecordView[];
}

export interface InviteView {
  invite_id: string;
  book_id: string;
  inventory_revision: number;
  request_id: string;
  intended_node_id: string;
  sponsor_node_id: string;
  helper: { node_id: string; inbound_id: string };
  group: string;
  state: string;
  expired: boolean;
  issued_at: number;
  expires_at: number;
  invite_digest: string;
  join_digest: string;
  grant_id: string;
}

export interface InvitesResponse {
  ok: true;
  revision: number;
  invitations: { book_id: string; revision: number; invites: InviteView[] };
}

export interface JoinRequestView {
  version: number;
  request_id: string;
  book_id: string;
  group: string;
  node_id: string;
  issued_at: number;
  expires_at: number;
  state: string;
  digest: string;
}

export interface EnrollmentsResponse {
  ok: true;
  revision_scope: 'books';
  revision: number;
  requests: JoinRequestView[];
}

export interface SyncStatus {
  addr?: string;
  book_id?: string;
  inbound_id?: string;
  paused: boolean;
  closed: boolean;
  server_in_use: number;
  client_in_use: number;
  max_sessions: number;
  last_error?: string;
}

export interface SyncStatusResponse {
  ok: true;
  observed_at: string;
  sync: SyncStatus;
}

export function getBooks(): Promise<BooksResponse> {
  return readDomain<BooksResponse>(ROUTES.books).then((read) => ({
    ...read, books: (read.books ?? []).map((book) => ({ ...book, heads: book.heads ?? [] })),
  }));
}

export function getBook(bookId: string): Promise<{ ok: true; revision: number; book: BookView }> {
  return postDomainRead<{ ok: true; revision: number; book: BookView }>(ROUTES.show, { book_id: bookId })
    .then((read) => ({ ...read, book: { ...read.book, heads: read.book.heads ?? [] } }));
}

export function getGovernance(bookId: string): Promise<{ ok: true; revision: number; governance: GovernanceView }> {
  return postDomainRead(ROUTES.governance, { book_id: bookId });
}

export function getDirectory(bookId: string): Promise<{ ok: true; revision: number; directory: DirectoryView }> {
  return postDomainRead<{ ok: true; revision: number; directory: DirectoryView }>(ROUTES.directory, { book_id: bookId })
    .then((read) => ({ ...read, directory: { ...read.directory, records: read.directory.records ?? [] } }));
}

export function getInvites(bookId: string): Promise<InvitesResponse> {
  return postDomainRead<InvitesResponse>(ROUTES.invites, { book_id: bookId }).then((read) => ({
    ...read, invitations: { ...read.invitations, invites: read.invitations?.invites ?? [] },
  }));
}

export function getEnrollments(): Promise<EnrollmentsResponse> {
  return readDomain<EnrollmentsResponse>(ROUTES.enrollments).then((read) => ({ ...read, requests: read.requests ?? [] }));
}

export function getSyncStatus(): Promise<SyncStatusResponse> {
  return postDomainRead<SyncStatusResponse>(ROUTES.syncStatus, {});
}

export interface SyncPullInput {
  bookId: string;
  peerNodeId: string;
  /** `IP:port` of the peer's address-sync listener. */
  target: string;
  inboundId: string;
}

export const bookMutations = {
  cancelEnrollment(joinRequestId: string): DomainMutation {
    return domainMutation(ROUTES.enrollmentCancel, 'POST', { join_request_id: joinRequestId });
  },
  revokeInvite(bookId: string, inviteId: string): DomainMutation {
    return domainMutation(ROUTES.inviteRevoke, 'POST', { book_id: bookId, invite_id: inviteId });
  },
  /** Cannot be dry-run: it is an authenticated fetch from the peer. */
  syncPull(input: SyncPullInput): DomainMutation {
    return domainMutation(ROUTES.syncPull, 'POST', {
      book_id: input.bookId, peer_node_id: input.peerNodeId, target: input.target, inbound_id: input.inboundId,
    });
  },
  publishPresence(bookId: string, lifetimeSeconds: number): DomainMutation {
    return domainMutation(ROUTES.presencePublish, 'POST', { book_id: bookId, lifetime_seconds: lifetimeSeconds });
  },
};
