/* ===========================================================================
 * REALMS
 *
 * The /v1/domain/realms* routes (14 §11.1), transcribed from
 * internal/configops/realm_views.go and realm_ops.go. Every view is the
 * daemon's: the tier of a realm or node comes from the daemon's one tier
 * decision and the panel never computes one (16 §1.4).
 *
 * THE TOKEN
 * ---------
 * A join token is the realm key in text form (11 §11.1). It crosses this
 * module in exactly two places: the token route's response, and the join
 * route's request body. It is never part of a URL, never journalled (the
 * journal records the path only), never kept in storage, and every failure
 * that passes through here is redacted against it. Callers hold it in
 * component state and drop it when their dialog closes.
 * ======================================================================== */
import {
  API_VERSION, CSRF_HEADER, CommandFailure, TransportFailure, currentControlSession, domainMutation,
  notifyControlSessionLost, controlSessionGeneration, controlSessionGenerationMatches, postDomainRead,
  readDomain, registerRuntimeActionPath, type DomainMutation,
} from './control.ts';

export const REALM_ROUTES = {
  list: '/v1/domain/realms',
  show: '/v1/domain/realms/show',
  members: '/v1/domain/realms/members',
  events: '/v1/domain/realms/events',
  credentials: '/v1/domain/realms/credentials',
  tree: '/v1/domain/realms/tree',
  create: '/v1/domain/realms/create',
  rename: '/v1/domain/realms/rename',
  token: '/v1/domain/realms/token',
  join: '/v1/domain/realms/join',
  leave: '/v1/domain/realms/leave',
  kick: '/v1/domain/realms/kick',
  rotate: '/v1/domain/realms/rotate',
  adopt: '/v1/domain/realms/adopt',
  release: '/v1/domain/realms/release',
  detach: '/v1/domain/realms/detach',
  lastLayer: '/v1/domain/realms/last-layer',
} as const;

export const REAUTH_ROUTE = '/v1/web/session/reauth';

// Realm operations change realm state, not the configuration: their answers
// carry the unchanged configuration revision on both sides.
for (const path of [REALM_ROUTES.create, REALM_ROUTES.rename, REALM_ROUTES.join, REALM_ROUTES.leave, REALM_ROUTES.kick, REALM_ROUTES.rotate,
  REALM_ROUTES.adopt, REALM_ROUTES.release, REALM_ROUTES.detach, REALM_ROUTES.lastLayer]) {
  registerRuntimeActionPath(path);
}

/** The tier the daemon reports (10 §4.1); `member` is a same-realm full control. */
export type Tier = 'member' | 'full_control' | 'direct_forward' | 'via_forward' | 'visible';

export interface TierReason {
  code: string;
  realm?: string;
}

/** The daemon's tier fields, flattened into a realm or node view. */
export interface TierFields {
  tier?: Tier;
  first_hop_realm?: string;
  tier_reasons?: TierReason[];
}

export type RealmStatus = 'current' | 'behind' | 'kicked' | 'left';
export type RealmRole = 'member' | 'ancestor';

export interface RotationSummary {
  cause: string;
  initiator: string;
  removed: string[];
  from_epoch: number;
  to_epoch: number;
}

export interface RealmEvent {
  at: string;
  kind: string;
  actor?: string;
  nodes?: string[];
  cause?: string;
  from_epoch?: number;
  to_epoch?: number;
  code?: string;
  /** The other realm of a tree event (adopted, released, released_from and detached: the parent left, position_changed: the new parent). */
  realm?: string;
  /** The mark a position_changed event reports. */
  last_layer?: boolean;
}

/** One side of a split realm (11 §10.5): who rotated, whom it removed. */
export interface SplitChain {
  initiator: string;
  removed: string[];
  from_epoch: number;
  to_epoch: number;
  digest: string;
  /** The chain this node is on. */
  adopted: boolean;
}

export interface RealmSummary extends TierFields {
  realm_id: string;
  tree: string;
  name: string;
  parent?: string;
  last_layer: boolean;
  /** This node holds the realm key; `role` and `status` are then present. */
  held: boolean;
  role?: RealmRole;
  status?: RealmStatus;
  epoch?: number;
  fingerprint?: string;
  members: number;
  /** null: no directory view, so online is not observed. */
  members_online: number | null;
  members_behind: number;
  leaving?: boolean;
  removed_by?: string[];
  last_rotation?: RotationSummary;
  latest_event?: RealmEvent;
  /** Both sides rotated during a partition; nothing merges by itself (11 §10.5). */
  split?: { detected_at: string; chains: SplitChain[] };
}

export interface RealmList {
  realms: RealmSummary[];
  trees: number;
}

export interface DirectoryStatus {
  available: boolean;
  realms_in_view: number;
  dropped?: string[];
}

export interface RealmDetail extends RealmSummary {
  children: RealmSummary[];
  directory: DirectoryStatus;
}

export interface AddressView {
  inbound_id: string;
  protocol: string;
  address: string;
  public: boolean;
}

export interface TransitOffer {
  serve: boolean;
  port_mapping: boolean;
}

/** `none`: there is no current link. `unobserved`: nobody has measured it yet. */
export type LinkShape = 'direct' | 'mapped' | 'nested' | 'handoff' | 'none' | 'unobserved';

export interface LinkView {
  shape: LinkShape | string;
  via?: string;
  port?: number;
  healthy?: boolean;
  latency_ms?: number;
  sampled_at?: string;
}

export interface MemberView {
  node_id: string;
  display_name?: string;
  self?: boolean;
  epoch?: number;
  behind: boolean;
  /** null: no directory view. */
  online: boolean | null;
  public_address: boolean | null;
  addresses: AddressView[];
  transit?: TransitOffer;
  routes_using: number;
  link: LinkView;
}

export interface MemberList {
  realm_id: string;
  members: MemberView[];
}

export interface EventList {
  realm_id: string;
  events: RealmEvent[];
  limit: number;
}

export type AccountState = 'active' | 'pending' | 'failed';
export type AccountClass = 'realm' | 'grant' | 'stale' | 'user';

export interface AccountView {
  inbound_id: string;
  protocol: string;
  class: AccountClass | string;
  realm_id: string;
  epoch: number;
  grantee?: string;
  state: AccountState | string;
  restarts_on_rotation: boolean;
}

export interface GrantView extends TierFields {
  ancestor: string;
  state: string;
}

export interface CredentialList {
  realm_id: string;
  accounts: AccountView[];
  forward_grants: GrantView[];
}

export interface TreeNodeView extends TierFields {
  node_id: string;
  display_name?: string;
  realm_id: string;
  self?: boolean;
  online: boolean;
  behind: boolean;
  public_address: boolean;
  transit: TransitOffer;
  addresses: AddressView[];
  link: LinkView;
}

export interface TreeView {
  tree: string;
  /** The top-level realm of the view, which names the tree (16 §2.2). */
  top?: string;
  self_realm: string;
  realms: RealmSummary[];
  nodes: TreeNodeView[];
  dropped?: string[];
}

export interface TreeList {
  trees: TreeView[];
}

/** The realm part of /v1/domain/local (16 §6.1). */
export interface LocalRealmSummary {
  available: boolean;
  trees: number;
  realms: number;
  members: number;
  members_online: number | null;
  members_behind: number;
  items: RealmSummary[];
}

/** One condition of an adoption (configops.RealmCheck, 16 §3.8). */
export type AdoptCheckName = 'not_held' | 'token_current' | 'top_level' | 'no_cycle' | 'one_realm_per_node' | 'tree_limit';
export interface RealmCheck {
  check: AdoptCheckName | string;
  /** `unchecked`: the daemon stopped at an earlier failure and did not run it. */
  state: 'pass' | 'blocked' | 'unchecked' | string;
  error_code?: string;
  /** For one_realm_per_node: the nodes that would be in two realms of the tree. */
  nodes?: string[];
}

/** The preview of an adoption: the realm the token names, under `parent`. */
export interface AdoptPreview {
  parent: string;
  realm_id: string;
  name: string;
  epoch: number;
  members: number;
  descendants: number;
}

/** Preview (dry run) or result of a realm operation (configops.RealmChange). */
export interface RealmChange {
  action: string;
  dry_run: boolean;
  realm_id?: string;
  name?: string;
  realm?: RealmSummary;
  join?: { realm_id: string; name: string; epoch: number; members: number; parent?: string; rejoin?: boolean };
  nodes?: string[];
  from_epoch?: number;
  to_epoch?: number;
  rotates?: string[];
  /** The parent of an adoption or a detach. */
  parent?: string;
  /** The children a release or a last-layer change acts on; `realm_id` is then their parent. */
  children?: string[];
  /** Children of a last-layer change already marked as asked. */
  unchanged?: string[];
  last_layer?: boolean;
  /** The ancestors that stop holding the realm's next key: the parent and above. */
  cut?: string[];
  /** Realms whose keys, records and grants this node deletes. */
  deletes?: string[];
  adopt?: AdoptPreview;
  checks?: RealmCheck[];
  /** A check failed: the preview answers instead of an error, and the apply would fail. */
  blocked?: boolean;
  leave?: 'remove_local_record' | 'dissolve' | 'local_only' | 'request_rotation' | string;
  delivered?: number;
  pending?: number;
  request_delivered?: boolean;
  effects?: string[];
}

/* -- validation --------------------------------------------------------- */

/** realm- and 26 lower-case base32 characters (11 §3.2). */
export const REALM_ID_PATTERN = /^realm-[a-z2-7]{26}$/;

const list = <T,>(value: unknown): T[] => (Array.isArray(value) ? value as T[] : []);

function invalid(what: string): never {
  throw new TransportFailure(`control.response_invalid: ${what} is invalid`);
}

function summary(value: unknown): RealmSummary {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) invalid('realm');
  const item = value as Record<string, unknown>;
  if (typeof item.realm_id !== 'string' || !REALM_ID_PATTERN.test(item.realm_id) || typeof item.tree !== 'string'
    || typeof item.name !== 'string' || typeof item.held !== 'boolean' || typeof item.members !== 'number') invalid('realm');
  const rotation = item.last_rotation as RotationSummary | undefined;
  return {
    ...(item as unknown as RealmSummary),
    last_layer: item.last_layer === true,
    members_online: typeof item.members_online === 'number' ? item.members_online : null,
    members_behind: typeof item.members_behind === 'number' ? item.members_behind : 0,
    removed_by: list<string>(item.removed_by),
    ...(rotation ? { last_rotation: { ...rotation, removed: list<string>(rotation.removed) } } : {}),
  };
}

function link(value: unknown): LinkView {
  const item = (value ?? {}) as Partial<LinkView>;
  return { ...item, shape: typeof item.shape === 'string' && item.shape ? item.shape : 'unobserved' };
}

/* -- reads -------------------------------------------------------------- */

export async function getRealms(): Promise<RealmList> {
  const read = await readDomain<RealmList>(REALM_ROUTES.list);
  return { realms: list(read.realms).map(summary), trees: typeof read.trees === 'number' ? read.trees : 0 };
}

export async function getRealm(realm: string): Promise<RealmDetail> {
  const read = await postDomainRead<RealmDetail>(REALM_ROUTES.show, { realm });
  return {
    ...summary(read),
    children: list(read.children).map(summary),
    directory: { available: read.directory?.available === true, realms_in_view: read.directory?.realms_in_view ?? 0, dropped: list<string>(read.directory?.dropped) },
  };
}

export async function getRealmMembers(realm: string): Promise<MemberList> {
  const read = await postDomainRead<MemberList>(REALM_ROUTES.members, { realm });
  return {
    realm_id: read.realm_id,
    members: list<MemberView>(read.members).map((member) => {
      if (typeof member?.node_id !== 'string') invalid('member');
      return {
        ...member,
        behind: member.behind === true,
        online: typeof member.online === 'boolean' ? member.online : null,
        public_address: typeof member.public_address === 'boolean' ? member.public_address : null,
        addresses: list<AddressView>(member.addresses),
        routes_using: typeof member.routes_using === 'number' ? member.routes_using : 0,
        link: link(member.link),
      };
    }),
  };
}

export async function getRealmEvents(realm: string): Promise<EventList> {
  const read = await postDomainRead<EventList>(REALM_ROUTES.events, { realm });
  return { realm_id: read.realm_id, events: list<RealmEvent>(read.events).map((event) => ({ ...event, nodes: list<string>(event.nodes) })), limit: read.limit ?? 64 };
}

export async function getRealmCredentials(realm: string, inboundId?: string): Promise<CredentialList> {
  const read = await postDomainRead<CredentialList>(REALM_ROUTES.credentials, { realm, ...(inboundId ? { inbound_id: inboundId } : {}) });
  return { realm_id: read.realm_id, accounts: list(read.accounts), forward_grants: list(read.forward_grants) };
}

export async function getRealmTrees(tree?: string): Promise<TreeList> {
  const read = await postDomainRead<TreeList>(REALM_ROUTES.tree, tree ? { tree } : {});
  return {
    trees: list<TreeView>(read.trees).map((view) => ({
      ...view,
      realms: list(view.realms).map(summary),
      nodes: list<TreeNodeView>(view.nodes).map((node) => ({ ...node, addresses: list<AddressView>(node.addresses), link: link(node.link),
        transit: { serve: node.transit?.serve === true, port_mapping: node.transit?.port_mapping === true } })),
      dropped: list<string>(view.dropped),
    })),
  };
}

/* -- writes ------------------------------------------------------------- */

/**
 * Removes whitespace a token picks up in transit (line wraps in a message)
 * and checks its shape. Only the daemon decides whether it is valid; this is
 * the local format check of 16 §3.8 step 1, so a typo is caught before the
 * text leaves the browser at all.
 */
export function normaliseToken(text: string): { token: string; ok: boolean } {
  const token = text.replace(/\s+/g, '');
  return { token, ok: token.length <= 16 << 10 && /^XTJ1-[A-Z2-7]{16,}$/.test(token) };
}

export const realmMutations = {
  create(name: string): DomainMutation {
    return domainMutation(REALM_ROUTES.create, 'POST', { name });
  },
  rename(realm: string, name: string): DomainMutation {
    return domainMutation(REALM_ROUTES.rename, 'POST', { realm, name });
  },
  leave(realm: string, force = false): DomainMutation {
    return domainMutation(REALM_ROUTES.leave, 'POST', force ? { realm, force } : { realm });
  },
  kick(realm: string, nodes: readonly string[]): DomainMutation {
    return domainMutation(REALM_ROUTES.kick, 'POST', { realm, nodes: [...nodes] });
  },
  rotate(realm: string): DomainMutation {
    return domainMutation(REALM_ROUTES.rotate, 'POST', { realm });
  },
  /** The token is a secret value: every failure is redacted against it. */
  join(token: string): DomainMutation {
    return domainMutation(REALM_ROUTES.join, 'POST', { token }, [token]);
  },
  /** Adopts the token's top realm under `parent`; the token is redacted like join's. */
  adopt(parent: string, token: string): DomainMutation {
    return domainMutation(REALM_ROUTES.adopt, 'POST', { parent, token }, [token]);
  },
  release(parent: string, child: string): DomainMutation {
    return domainMutation(REALM_ROUTES.release, 'POST', { parent, child });
  },
  detach(realm: string): DomainMutation {
    return domainMutation(REALM_ROUTES.detach, 'POST', { realm });
  },
  /** Marks (true) or unmarks children of `parent`; the mark is always sent, never implied. */
  lastLayer(parent: string, children: readonly string[], lastLayer: boolean): DomainMutation {
    return domainMutation(REALM_ROUTES.lastLayer, 'POST', { parent, children: [...children], last_layer: lastLayer });
  },
};

export interface ExportedToken {
  realm_id: string;
  name: string;
  epoch: number;
  token: string;
}

/**
 * Asks for the realm's join token. The route needs a recent password
 * (`webbridge.reauth_required` otherwise); the answer is never cached by the
 * daemon or the bridge, and the caller drops it when its dialog closes.
 */
export async function exportToken(realm: string): Promise<ExportedToken> {
  const read = await postDomainRead<ExportedToken>(REALM_ROUTES.token, { realm });
  if (typeof read.token !== 'string' || !normaliseToken(read.token).ok || typeof read.realm_id !== 'string') {
    throw new TransportFailure('control.response_invalid: token response is invalid');
  }
  return { realm_id: read.realm_id, name: read.name, epoch: read.epoch, token: read.token };
}

/**
 * Confirms the Web password again inside the live session. Routes that carry
 * a token (export and join) accept the session for five minutes afterwards.
 * The password is sent once and never kept.
 */
export async function confirmPassword(password: string): Promise<{ validUntil: string }> {
  const generation = controlSessionGeneration();
  const authority = currentControlSession();
  if (!authority) {
    notifyControlSessionLost(generation);
    throw new TransportFailure('control.session_proof_missing');
  }
  let response: Response;
  try {
    response = await fetch(REAUTH_ROUTE, {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: { accept: 'application/json', 'content-type': 'application/json', [CSRF_HEADER]: authority.proof },
      body: JSON.stringify({ password }),
    });
  } catch (error) {
    throw new TransportFailure(error instanceof Error ? error.message : String(error));
  }
  const text = await response.text().catch(() => '');
  if (!controlSessionGenerationMatches(generation)) throw new TransportFailure('control.session_changed');
  let body: Record<string, unknown> | null = null;
  try { body = JSON.parse(text) as Record<string, unknown>; } catch { body = null; }
  const code = typeof body?.error_code === 'string' ? body.error_code : '';
  if ((response.status === 401 && code === 'webbridge.session_invalid') || (response.status === 403 && code === 'webbridge.csrf_invalid')) {
    notifyControlSessionLost(generation);
  }
  if (!response.ok) {
    if (code) throw new CommandFailure(code, typeof body?.message === 'string' ? body.message : code);
    throw new TransportFailure(`control.response_invalid: HTTP ${response.status}`);
  }
  if (body?.api_version !== API_VERSION || body.ok !== true || typeof body.valid_until !== 'string') {
    throw new TransportFailure('control.response_invalid: reauth response is invalid');
  }
  return { validUntil: body.valid_until };
}
