/* Pure helpers for the realm pages: grouping realms into trees, which banner
 * a realm shows, and what an event says. No React, unit-tested. */
import type { MessageKey } from '../../i18n/en.ts';

const COUNTED: Record<'realms' | 'nodes' | 'trees', readonly [MessageKey, MessageKey]> = {
  realms: ['map.words.realms.one', 'map.words.realms.other'],
  nodes: ['map.words.nodes.one', 'map.words.nodes.other'],
  trees: ['realm.words.trees.one', 'realm.words.trees.other'],
};

/** "1 realm", "3 realms": a count with its noun in the right number. */
export function counted(t: (key: MessageKey, vars?: Record<string, string | number>) => string, noun: keyof typeof COUNTED, count: number): string {
  return t(COUNTED[noun][count === 1 ? 0 : 1], { count });
}
import type { RealmEvent, RealmSummary, TreeList } from '../../api/realms.ts';

/** `realm-` and the first 8 characters after it (16 §3.1, 11 §3.2). */
export function shortRealmId(id: string): string {
  return id.startsWith('realm-') ? id.slice(6, 14) : id.slice(0, 8);
}

/** The part of a NodeID after its scheme prefix, first 8 characters. */
export function shortNodeId(id: string): string {
  const body = id.replace(/^xtier-v\d+-[a-z0-9]+-/, '');
  return body.slice(0, 8);
}

export interface RealmTreeRow {
  realm: RealmSummary;
  children: RealmTreeRow[];
}

/**
 * Realms as trees: one root per tree, children under their parent. A realm
 * whose parent is not listed is a root of its tree, so nothing is ever
 * dropped from the table.
 */
export function realmTrees(realms: readonly RealmSummary[]): RealmTreeRow[] {
  const rows = new Map(realms.map((realm) => [realm.realm_id, { realm, children: [] as RealmTreeRow[] }]));
  const roots: RealmTreeRow[] = [];
  for (const row of rows.values()) {
    const parent = row.realm.parent ? rows.get(row.realm.parent) : undefined;
    if (parent && parent.realm.tree === row.realm.tree) parent.children.push(row);
    else roots.push(row);
  }
  const byName = (a: RealmTreeRow, b: RealmTreeRow) => a.realm.name.localeCompare(b.realm.name) || a.realm.realm_id.localeCompare(b.realm.realm_id);
  const sort = (list: RealmTreeRow[]) => { list.sort(byName); for (const row of list) sort(row.children); };
  sort(roots);
  return roots;
}

/** Whether this node is (still) a member of the realm, as the store says. */
export function isActiveMember(realm: RealmSummary): boolean {
  return realm.held && realm.role === 'member' && (realm.status === 'current' || realm.status === 'behind');
}

/**
 * The realms this node may adopt a top realm into (10 §3.2): ones it is a
 * current member of and is not leaving. The daemon checks again; this only
 * decides what the import dialog offers.
 */
export function adoptParents(realms: readonly RealmSummary[]): RealmSummary[] {
  return realms.filter((realm) => realm.held && realm.role === 'member' && realm.status === 'current' && !realm.leaving)
    .sort((a, b) => (a.name || a.realm_id).localeCompare(b.name || b.realm_id));
}

/** Removed from the realm: kicked, or left through another member's rotation. */
export function isRemoved(realm: RealmSummary): boolean {
  return realm.held && (realm.status === 'kicked' || realm.status === 'left');
}

export interface TreeEntry {
  /** The tree key: this node's realm in the tree. */
  tree: string;
  /** The realm this node is in; the tree's entry opens it. */
  realm: RealmSummary;
  /** Display name: the top realm of the tree as far as this node sees. */
  name: string;
  /** Something needs the operator: this node is behind, or a member is. */
  attention: 'behind' | 'members_behind' | null;
}

/** One navigation entry per tree this node is a member in (16 §2.2). */
export function treeEntries(realms: readonly RealmSummary[]): TreeEntry[] {
  const out: TreeEntry[] = [];
  for (const realm of realms) {
    if (!isActiveMember(realm)) continue;
    const inTree = realms.filter((item) => item.tree === realm.tree);
    let top = realm;
    for (let guard = 0; guard < 64 && top.parent; guard++) {
      const parent = inTree.find((item) => item.realm_id === top.parent);
      if (!parent) break;
      top = parent;
    }
    out.push({
      tree: realm.tree, realm, name: top.name,
      attention: realm.status === 'behind' ? 'behind' : realm.members_behind > 0 ? 'members_behind' : null,
    });
  }
  return out.sort((a, b) => a.name.localeCompare(b.name) || a.tree.localeCompare(b.tree));
}

export type RealmBannerKind = 'kicked' | 'split' | 'left' | 'behind' | 'leaving' | 'last_layer' | 'no_directory';

export interface RealmBanner {
  kind: RealmBannerKind;
  variant: 'danger' | 'warning' | 'info';
}

/**
 * The one banner a realm's page shows, the most severe first (16 §3.11).
 * A realm seen only in the directory has no store state and no banner.
 */
export function realmBanner(realm: RealmSummary, directoryAvailable: boolean): RealmBanner | null {
  if (realm.held && realm.status === 'kicked') return { kind: 'kicked', variant: 'danger' };
  if (realm.held && (realm.split?.chains.length ?? 0) > 1) return { kind: 'split', variant: 'danger' };
  if (realm.held && realm.status === 'left') return { kind: 'left', variant: 'info' };
  if (realm.held && realm.status === 'behind') return { kind: 'behind', variant: 'warning' };
  if (realm.leaving) return { kind: 'leaving', variant: 'info' };
  if (realm.last_layer) return { kind: 'last_layer', variant: 'info' };
  if (realm.held && !directoryAvailable) return { kind: 'no_directory', variant: 'info' };
  return null;
}

/** The epoch column: "consistent", "N behind" (16 §3.1). */
export function epochState(realm: RealmSummary): { key: MessageKey; vars?: Record<string, number> } | null {
  if (realm.epoch === undefined) return null;
  if (realm.members_behind > 0) return { key: 'realm.epoch.behind', vars: { count: realm.members_behind } };
  return { key: 'realm.epoch.consistent' };
}

const EVENT_KINDS = new Set([
  'created', 'joined', 'member_joined', 'kicked', 'left', 'reset', 'rotated', 'resolved', 'removed_self',
  'restored', 'behind', 'caught_up', 'leave_requested', 'security', 'removal_undone',
  'split', 'adopted', 'adopted_by', 'released', 'released_from', 'detached', 'handed_over', 'position_changed',
]);

/** The words for an event kind; an unknown kind keeps its token. */
export function eventKindKey(kind: string): MessageKey | null {
  return EVENT_KINDS.has(kind) ? `realm.event.${kind}` as MessageKey : null;
}

/** Who removed this node, for "You were removed by A" (16 §3.11). */
export function removedBy(realm: RealmSummary): string[] {
  if (realm.removed_by?.length) return realm.removed_by;
  if (realm.last_rotation?.initiator) return [realm.last_rotation.initiator];
  return [];
}

/** The newest event first, then by kind for a stable order. */
export function sortEvents(events: readonly RealmEvent[]): RealmEvent[] {
  return [...events].sort((a, b) => (Date.parse(b.at) || 0) - (Date.parse(a.at) || 0));
}

export interface ManageableNode {
  node_id: string;
  name: string;
  realm_id: string;
  realm_name: string;
}

/**
 * The nodes the bar's switch offers (16 §2.3): every node whose tier the
 * daemon reports as member or full control, once each, from this node's
 * tree views. This node itself is not one of them.
 */
export function manageableNodes(list: TreeList | null): ManageableNode[] {
  const out = new Map<string, ManageableNode>();
  for (const tree of list?.trees ?? []) {
    const realmName = new Map(tree.realms.map((realm) => [realm.realm_id, realm.name]));
    for (const node of tree.nodes) {
      if (node.self || out.has(node.node_id)) continue;
      if (node.tier !== 'member' && node.tier !== 'full_control') continue;
      out.set(node.node_id, {
        node_id: node.node_id, name: node.display_name || shortNodeId(node.node_id),
        realm_id: node.realm_id, realm_name: realmName.get(node.realm_id) || node.realm_id,
      });
    }
  }
  return [...out.values()];
}

