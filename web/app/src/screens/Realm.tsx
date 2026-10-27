/* ===========================================================================
 * A REALM (#/realm?id=…&tab=members|children|events|credentials)
 *
 * Layout (16 §3.2), top to bottom: the header with the tier, the selection's
 * actions, Invite and the ⋯ menu; one row of figures; at most one banner,
 * the most severe; the tabs. Every action on a realm has exactly one place:
 *
 *   Invite                 header, primary
 *   Kick                   members tab selection
 *   Mark / unmark last     children tab selection: tree operations are a
 *   layer, Release         member's of the parent, so only its page has them
 *   Rename, Reset key,     ⋯ menu
 *   Detach from parent,
 *   Leave / Remove record
 *
 * With a tier other than member or full control the page is read-only: no
 * selection, no Invite, no menu, and only the members and children tabs
 * (16 §3.2). Events exist only where this node holds the key; credentials
 * only for a realm this node is a member of.
 * ======================================================================== */
import { useMemo, useRef, useState } from 'react';
import {
  Badge, Banner, Button, Card, Code, DataTable, EmptyState, FacetMenu, IconMore, Menu, MenuItem, MenuSeparator, PageHeader,
  Screen, SearchInput, SelectionActions, Stat, StatGroup, Tab, TabList, TabPanel, Tabs, Tag, Timestamp, Tooltip,
} from '@stratum/ui';
import type { DataTableColumn } from '@stratum/ui';
import {
  getRealm, getRealmCredentials, getRealmEvents, getRealmMembers, getRealmTrees, getRealms, realmMutations, type TreeList,
  type AccountView, type CredentialList, type EventList, type MemberList, type MemberView, type RealmDetail, type RealmEvent, type RealmList,
  type RealmSummary,
} from '../api/realms';
import { getInbounds } from '../api/control';
import type { InboundsResponse } from '../api/types';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTablePrefs } from '../state/useTablePrefs';
import { FailureNotice } from '../components/FailureNotice';
import { Absent } from '../components/Absent';
import { TierBadge } from '../components/TierBadge';
import { canOperate } from '../components/tier';
import { MutationDialog, useMutationDialog } from '../components/MutationDialog';
import { replaceScreenQuery, useNavigate, useScreenQuery } from '../shell/view';
import { useT, type MessageKey } from '../i18n';
import {
  eventKindKey, isActiveMember, realmBanner, removedBy, shortNodeId, shortRealmId, sortEvents,
} from './realms/realmView';
import { EpochCell, LinkCell, OnlineCell, ReachCell, RealmEpochCell, RealmMembersCell } from './realms/memberCells';
import { NodeDrawer } from '../components/NodeDrawer';
import { RealmMap } from '../components/RealmMap';
import { useTarget } from '../state/target';
import { InviteDialog } from './realms/InviteDialog';
import { RenameRealmDialog } from './realms/RenameRealmDialog';
import { RealmChangeSummary } from './realms/RealmChangeSummary';

type TabKey = 'members' | 'children' | 'events' | 'credentials';

/** A key fingerprint in groups of four, to be read aloud (11 §3.4). */
function groupFingerprint(value: string): string {
  return value.match(/.{1,4}/g)?.join(' ') ?? value;
}
const TABS: readonly TabKey[] = ['members', 'children', 'events', 'credentials'];

export function Realm() {
  const { revision, epoch, refresh, local } = useControl();
  const { manage, target } = useTarget();
  const query = useScreenQuery();
  const navigate = useNavigate();
  const { t } = useT();
  const id = query.get('id') ?? '';
  const requestedTab = query.get('tab') as TabKey | null;
  const tabFor = (asked: TabKey | null): TabKey => asked && TABS.includes(asked) ? asked : 'members';
  const [tab, setTab] = useState<TabKey>(() => tabFor(requestedTab));
  // A link to another realm, or to a tab of this one, arrives while the page
  // stays mounted: the address decides the tab again. Switching tabs here
  // rewrites the address without a navigation, so it does not come back.
  const queryKey = query.toString();
  const [routedQuery, setRoutedQuery] = useState(queryKey);
  if (routedQuery !== queryKey) {
    setRoutedQuery(queryKey);
    setTab(tabFor(requestedTab));
  }
  const [reloads, setReloads] = useState(0);
  const deps = [id, revision, epoch, reloads];
  const read = useDomainRead<RealmDetail>(`realm:${id}`, () => getRealm(id), deps);
  const members = useDomainRead<MemberList>(`realm-members:${id}`, () => getRealmMembers(id), deps);
  // Names of the other realms in view, for the parent and first-hop realms.
  const realmList = useDomainRead<RealmList>('realm-names', getRealms, [revision, epoch, reloads]);
  const realmName = (other: string) => realmList.data?.realms.find((item) => item.realm_id === other)?.name || shortRealmId(other);
  const realm = read.data?.realm_id === id ? read.data : null;
  const trees = useDomainRead<TreeList | null>(`realm-tree:${id}`, () => read.data?.tree ? getRealmTrees(read.data.tree) : Promise.resolve(null), [read.data?.tree, revision, epoch]);
  const treeView = trees.data?.trees.find((view) => view.tree === realm?.tree && view.realms.some((item) => item.realm_id === id)) ?? null;
  const held = realm?.held === true;
  const memberHere = realm ? isActiveMember(realm) : false;
  // Realm actions need the current key: a node that is behind, or leaving,
  // waits (11 §10.6); the daemon would refuse them anyway.
  const operate = realm ? canOperate(realm) && realm.status === 'current' && !realm.leaving : false;
  const kicked = realm?.status === 'kicked' || realm?.status === 'left';
  // Tree operations act as a member of the parent (10 §6, D6); an ancestor
  // that holds the key acts from its own realm's page instead.
  const treeOps = operate && realm?.role === 'member';
  const showEvents = held;
  const showCredentials = memberHere;
  const events = useDomainRead<EventList | null>(`realm-events:${id}`, () => showEvents ? getRealmEvents(id) : Promise.resolve(null), [...deps, showEvents]);
  const credentials = useDomainRead<CredentialList | null>(`realm-credentials:${id}`, () => showCredentials ? getRealmCredentials(id) : Promise.resolve(null), [...deps, showCredentials]);
  // Inbound names come from the inbounds route, which goes to a managed
  // node; the realm pages are this node's, so they are named only here.
  const inbounds = useDomainRead<InboundsResponse | null>('realm-inbounds', () => showCredentials && !target ? getInbounds() : Promise.resolve(null), [revision, epoch, showCredentials, target?.node_id]);
  const mutation = useMutationDialog();
  const [checked, setChecked] = useState<Set<string>>(() => new Set());
  const [checkedChildren, setCheckedChildren] = useState<Set<string>>(() => new Set());
  const [drawer, setDrawer] = useState<string | null>(null);
  const [inviting, setInviting] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const [search, setSearch] = useState('');
  const [onlineFacets, setOnlineFacets] = useState<Set<string>>(new Set());
  const [eventFacets, setEventFacets] = useState<Set<string>>(new Set());
  const memberPrefs = useTablePrefs('realm-members');
  const eventPrefs = useTablePrefs('realm-events');
  const childPrefs = useTablePrefs('realm-children');

  const memberRows = members.data?.realm_id === id ? members.data.members : null;
  // Names seen on this page stay known after a member is kicked, so the
  // events still say who was removed rather than a bare NodeID.
  const seenNames = useRef(new Map<string, string>());
  const names = useMemo(() => {
    for (const member of memberRows ?? []) if (member.display_name) seenNames.current.set(member.node_id, member.display_name);
    return new Map(seenNames.current);
  }, [memberRows]);
  const nameOf = (node: string) => names.get(node) || undefined;
  // This node is named as such even where its realm roster is gone (removed).
  const selfId = local?.identity.node_id;
  const nodeLabel = (node: string) => nameOf(node) || (node === selfId ? t('realm.member.thisNode') : shortNodeId(node));
  // A realm this node was removed from keeps only its history: the roster it
  // last saw is stale and nothing on it can be acted on (16 §3.11).
  const visibleTabs = TABS.filter((key) => ((key === 'members' || key === 'children') && !kicked)
    || (key === 'events' && showEvents) || (key === 'credentials' && showCredentials));
  const activeTab = visibleTabs.includes(tab) ? tab : visibleTabs[0] ?? 'members';
  const changeTab = (next: string) => {
    setTab(next as TabKey);
    const params = new URLSearchParams(query);
    params.set('tab', next);
    replaceScreenQuery(params);
  };

  const reviewKick = () => {
    if (!realm || !operate) return;
    const targets = (memberRows ?? []).filter((member) => checked.has(member.node_id) && !member.self).map((member) => member.node_id);
    if (!targets.length) return;
    mutation.open({ revisionScope: 'realm',
      operation: realmMutations.kick(realm.realm_id, targets), destructive: true,
      title: targets.length === 1 ? t('realm.kickNamed', { name: nodeLabel(targets[0]!) }) : t('realm.kickCount', { count: targets.length }),
      description: t('realm.kickHelp'), confirmLabel: t('realm.kick'),
      summarise: (payload) => <RealmChangeSummary payload={payload} nameOf={nameOf} />,
    });
  };
  const reviewRotate = () => realm && mutation.open({ revisionScope: 'realm',
    operation: realmMutations.rotate(realm.realm_id), destructive: true,
    title: t('realm.rotateNamed', { name: realm.name }), description: t('realm.rotateHelp'), confirmLabel: t('realm.rotate'),
    summarise: (payload) => <RealmChangeSummary payload={payload} nameOf={nameOf} />,
  });
  const reviewLeave = (force: boolean) => realm && mutation.open({ revisionScope: 'realm',
    operation: realmMutations.leave(realm.realm_id, force), destructive: true,
    title: t(kicked ? 'realm.removeRecordNamed' : force ? 'realm.leaveLocalNamed' : 'realm.leaveNamed', { name: realm.name }),
    description: t(kicked ? 'realm.removeRecordHelp' : force ? 'realm.leaveLocalHelp' : 'realm.leaveHelp'),
    confirmLabel: t(kicked ? 'realm.removeRecord' : force ? 'realm.leaveLocal' : 'realm.leave'),
    summarise: (payload) => <RealmChangeSummary payload={payload} nameOf={nameOf} />,
  });

  /* -- tree operations: the children tab's selection, ⋯ detach ---------- */
  const childRows = read.data?.realm_id === id ? read.data.children : null;
  const checkedChildRows = (childRows ?? []).filter((child) => checkedChildren.has(child.realm_id));
  const childName = (child: RealmSummary) => child.name || shortRealmId(child.realm_id);
  const treeSummary = (payload: unknown) => <RealmChangeSummary payload={payload} nameOf={nameOf} realmNameOf={realmName} />;
  const reviewLastLayer = (mark: boolean) => {
    if (!realm || !treeOps) return;
    // Only the rows whose mark changes are sent; the daemon would report the rest as unchanged.
    const targets = checkedChildRows.filter((child) => child.last_layer !== mark);
    if (!targets.length) return;
    const one = targets.length === 1 ? childName(targets[0]!) : '';
    mutation.open({ revisionScope: 'realm',
      operation: realmMutations.lastLayer(realm.realm_id, targets.map((child) => child.realm_id), mark),
      destructive: mark,
      title: mark ? (one ? t('realm.markNamed', { name: one }) : t('realm.markCount', { count: targets.length }))
        : (one ? t('realm.unmarkNamed', { name: one }) : t('realm.unmarkCount', { count: targets.length })),
      description: t(mark ? 'realm.markHelp' : 'realm.unmarkHelp', { parent: realm.name }),
      confirmLabel: t(mark ? 'realm.mark' : 'realm.unmark'),
      summarise: treeSummary,
    });
  };
  const reviewRelease = () => {
    const child = checkedChildRows.length === 1 ? checkedChildRows[0]! : null;
    if (!realm || !treeOps || !child) return;
    mutation.open({ revisionScope: 'realm',
      operation: realmMutations.release(realm.realm_id, child.realm_id), destructive: true,
      title: t('realm.releaseNamed', { name: childName(child) }),
      description: t('realm.releaseHelp', { parent: realm.name, child: childName(child) }),
      confirmLabel: t('realm.release'),
      summarise: treeSummary,
    });
  };
  const reviewDetach = () => realm?.parent && mutation.open({ revisionScope: 'realm',
    operation: realmMutations.detach(realm.realm_id), destructive: true,
    title: t('realm.detachNamed', { name: realm.name, parent: realmName(realm.parent) }),
    description: t('realm.detachHelp', { parent: realmName(realm.parent) }),
    confirmLabel: t('realm.detach'),
    summarise: treeSummary,
  });

  // The ⋯ menu: every item exists only here.
  const othersOnline = realm?.members_online === null ? null : Math.max(0, (realm?.members_online ?? 0) - 1);
  const everyday = !realm || !operate ? [] : [
    <MenuItem key="rename" onSelect={() => setRenaming(true)}>{t('realm.rename')}</MenuItem>,
    <MenuItem key="rotate" onSelect={reviewRotate}>{t('realm.rotate')}</MenuItem>,
  ];
  // What takes this node or this realm out of the tree: below one rule.
  const leaving = !realm ? [] : [
    // Detaching is this realm's own act (10 §3.4), done by one of its members.
    ...(treeOps && realm.parent ? [
      <MenuItem key="detach" danger onSelect={reviewDetach}>{t('realm.detach')}</MenuItem>,
    ] : []),
    ...(held && realm.role === 'member' && (memberHere || kicked) ? [
      ...(kicked || (realm.status === 'current' && !realm.leaving) || realm.members === 1
        ? [<MenuItem key="leave" danger onSelect={() => reviewLeave(false)}>{t(kicked ? 'realm.removeRecord' : 'realm.leave')}</MenuItem>] : []),
      // Leaving needs a member that answers and the current key; with nobody
      // else online, or while behind, the local-only leave is offered (11 K5).
      ...(memberHere && realm.members > 1 && (othersOnline === 0 || realm.status === 'behind' || realm.leaving)
        ? [<MenuItem key="leave-local" danger onSelect={() => reviewLeave(true)}>{t('realm.leaveLocal')}</MenuItem>] : []),
    ] : []),
  ];
  const menuItems = [...everyday, ...(everyday.length && leaving.length ? [<MenuSeparator key="sep" />] : []), ...leaving];

  const banner = realm ? realmBanner(realm, read.data?.directory.available ?? false) : null;
  const bannerText = (): { title: string; body: string } | null => {
    if (!banner || !realm) return null;
    const by = removedBy(realm).map(nodeLabel).join(t('bulk.separator')) || t('realm.someone');
    const rotation = realm.last_rotation;
    switch (banner.kind) {
      case 'kicked': return { title: t('realm.banner.kickedTitle', { by, name: realm.name }),
        body: rotation ? t('realm.banner.kickedBody', { from: rotation.from_epoch, to: rotation.to_epoch }) : t('realm.banner.kickedBodyPlain') };
      case 'split': return { title: t('realm.banner.splitTitle'), body: [t('realm.banner.splitBody'),
        ...(realm.split?.chains ?? []).map((chain) => t(chain.adopted ? 'realm.banner.splitOurs' : 'realm.banner.splitTheirs', {
          by: nodeLabel(chain.initiator), from: chain.from_epoch, to: chain.to_epoch,
          removed: chain.removed.map(nodeLabel).join(t('bulk.separator')) || t('realm.banner.splitNobody') }))].join(' ') };
      case 'left': return { title: t('realm.banner.leftTitle'), body: t('realm.banner.leftBody') };
      case 'behind': return { title: t('realm.banner.behindTitle'), body: t('realm.banner.behindBody') };
      case 'leaving': return { title: t('realm.banner.leavingTitle'), body: t('realm.banner.leavingBody') };
      case 'last_layer': return { title: t('realm.banner.lastLayerTitle'), body: t('realm.banner.lastLayerBody') };
      case 'no_directory': return { title: t('realm.banner.noDirectoryTitle'), body: t('realm.banner.noDirectoryBody') };
    }
  };
  const bannerCopy = bannerText();

  /* -- members ---------------------------------------------------------- */
  const shownMembers = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (memberRows ?? []).filter((member) => {
      const online = member.self ? 'online' : member.online === null ? 'unobserved' : member.online ? 'online' : 'offline';
      if (onlineFacets.size && !onlineFacets.has(online)) return false;
      return !needle || [member.display_name, member.node_id, ...member.addresses.map((address) => address.address)]
        .some((value) => value?.toLowerCase().includes(needle));
    });
  }, [memberRows, search, onlineFacets]);
  const memberColumns: DataTableColumn<MemberView>[] = [
    { key: 'node', header: t('realm.col.node'), hideable: false, value: (member) => member.display_name || member.node_id, cell: (member) => (
      <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
        <span style={{ display: 'inline-flex', gap: 'var(--stratum-space-3)', alignItems: 'center', whiteSpace: 'nowrap', minInlineSize: 0 }}>
          <strong style={{ overflow: 'hidden', textOverflow: 'ellipsis' }}>{member.display_name || t('realm.member.unnamed')}</strong>
          {member.self && <Badge size="xs" variant="accent">{t('realm.member.thisNode')}</Badge>}
        </span>
        <Code variant="plain" style={{ color: 'var(--stratum-text-muted)' }}>{shortNodeId(member.node_id)}</Code>
      </div>
    ) },
    { key: 'online', header: t('realm.col.online'), width: 115, value: (member) => member.self || member.online ? 1 : 0, cell: (member) => <OnlineCell member={member} /> },
    { key: 'epoch', header: t('realm.col.epoch'), width: 115, value: (member) => member.behind ? 1 : 0, cell: (member) => <EpochCell member={member} /> },
    { key: 'reach', header: t('realm.col.reach'), width: 230, cell: (member) => member.self ? <Absent /> : <ReachCell member={member} /> },
    { key: 'link', header: t('realm.col.link'), width: 160, cell: (member) => <LinkCell link={member.link} self={member.self} offline={member.online === false} viaName={member.link.via ? nameOf(member.link.via) : undefined}
      handoffRealm={realm?.first_hop_realm ? realmName(realm.first_hop_realm) : undefined} /> },
    { key: 'routes', header: t('realm.col.routesUsing'), width: 90, align: 'end', value: (member) => member.routes_using, cell: (member) => member.self ? <Absent />
      : member.routes_using > 0
        ? <Button size="xs" variant="ghost" onClick={() => navigate('routes', null, `q=${encodeURIComponent(member.node_id)}`)}>{member.routes_using}</Button>
        : <span style={{ color: 'var(--stratum-text-muted)' }}>0</span> },
  ];
  const memberCount = (key: string) => (memberRows ?? []).filter((member) => (member.self ? 'online' : member.online === null ? 'unobserved' : member.online ? 'online' : 'offline') === key).length;
  const membersToolbar = <>
    <SearchInput size="sm" value={search} onChange={(event) => setSearch(event.currentTarget.value)} onSearch={setSearch}
      placeholder={t('realm.members.filterPlaceholder')} aria-label={t('realm.members.filter')} />
    <FacetMenu label={t('realm.col.online')} value={[...onlineFacets]} onChange={(next) => setOnlineFacets(new Set(next))} options={[
      { value: 'online', label: t('realm.online'), count: memberRows ? memberCount('online') : null },
      { value: 'offline', label: t('realm.offline'), count: memberRows ? memberCount('offline') : null },
      { value: 'unobserved', label: t('realm.notObserved'), count: memberRows ? memberCount('unobserved') : null },
    ]} />
  </>;

  /* -- children --------------------------------------------------------- */
  const childColumns: DataTableColumn<RealmSummary>[] = [
    { key: 'realm', header: t('realm.col.childRealm'), hideable: false, value: (child) => child.name || child.realm_id, cell: (child) => (
      <div style={{ display: 'grid', gap: 2, minInlineSize: 0 }}>
        <strong style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{childName(child)}</strong>
        <Code variant="plain" style={{ color: 'var(--stratum-text-muted)' }}>{shortRealmId(child.realm_id)}</Code>
      </div>
    ) },
    { key: 'members', header: t('realm.col.members'), width: 190, value: (child) => child.members_online ?? -1, cell: (child) => <RealmMembersCell realm={child} /> },
    { key: 'lastLayer', header: t('realm.col.lastLayer'), width: 120, value: (child) => child.last_layer ? 1 : 0,
      cell: (child) => child.last_layer ? <Tag size="sm" variant="warning">{t('realm.lastLayer')}</Tag> : <Absent /> },
    { key: 'tier', header: t('realm.col.tier'), width: 170, cell: (child) => child.tier
      ? <TierBadge fields={child} compact firstHopName={child.first_hop_realm ? realmName(child.first_hop_realm) : undefined} /> : <Absent /> },
    { key: 'epoch', header: t('realm.col.epochState'), width: 170, cell: (child) => <RealmEpochCell realm={child} /> },
  ];
  const marked = checkedChildRows.filter((child) => child.last_layer).length;
  const unmarked = checkedChildRows.length - marked;

  /* -- events ----------------------------------------------------------- */
  const eventRows = events.data?.realm_id === id ? sortEvents(events.data.events) : null;
  const shownEvents = (eventRows ?? []).filter((event) => !eventFacets.size || eventFacets.has(event.kind));
  const eventKey = (event: RealmEvent, index: number) => `${event.at}|${event.kind}|${index}`;
  const eventColumns: DataTableColumn<RealmEvent>[] = [
    { key: 'at', header: t('realm.col.time'), width: 170, value: (event) => Date.parse(event.at) || 0, cell: (event) => <Timestamp value={event.at} display="relative" size="sm" /> },
    { key: 'kind', header: t('realm.col.event'), width: 200, cell: (event) => {
      const kind = eventKindKey(event.kind);
      return <Badge size="sm" variant={event.kind === 'security' ? 'danger' : event.kind === 'kicked' || event.kind === 'removed_self' ? 'warning' : 'neutral'}>{kind ? t(kind) : event.kind}</Badge>;
    } },
    { key: 'actor', header: t('realm.col.actor'), width: 180, cell: (event) => event.actor ? nodeLabel(event.actor) : <Absent /> },
    { key: 'nodes', header: t('realm.col.subject'), cell: (event) => event.nodes?.length ? event.nodes.map(nodeLabel).join(t('bulk.separator'))
      : event.code ? <Code variant="plain">{event.code}</Code>
        // A tree event names the other realm; a position change its new parent and mark.
        : event.kind === 'position_changed' ? (event.realm ? t(event.last_layer ? 'realm.event.underLast' : 'realm.event.under', { realm: realmName(event.realm) })
          : t(event.last_layer ? 'realm.event.topLast' : 'realm.event.top'))
          : event.realm ? realmName(event.realm) : <Absent /> },
    { key: 'epoch', header: t('realm.col.epochChange'), width: 130, cell: (event) => event.from_epoch !== undefined && event.to_epoch !== undefined && event.from_epoch !== event.to_epoch
      ? <span style={{ fontVariantNumeric: 'tabular-nums' }}>{event.from_epoch} → {event.to_epoch}</span>
      : event.to_epoch !== undefined ? <span style={{ fontVariantNumeric: 'tabular-nums' }}>{event.to_epoch}</span> : <Absent /> },
  ];
  const kinds = [...new Set((eventRows ?? []).map((event) => event.kind))];

  /* -- credentials ------------------------------------------------------ */
  const inboundOf = (inboundId: string) => inbounds.data?.inbounds?.find((inbound) => (inbound.id ?? inbound.kind) === inboundId);
  const accountColumns: DataTableColumn<AccountView>[] = [
    { key: 'inbound', header: t('realm.col.inbound'), cell: (account) => {
      const inbound = inboundOf(account.inbound_id);
      return (
        <div style={{ display: 'grid', gap: 2 }}>
          <strong>{inbound?.name || account.inbound_id}</strong>
          <span style={{ color: 'var(--stratum-text-muted)', fontSize: 'var(--stratum-text-xs)' }}>
            {account.protocol}{inbound?.listen ? ` · ${inbound.listen}` : ''}
          </span>
        </div>
      );
    } },
    { key: 'class', header: t('realm.col.accountClass'), width: 230, cell: (account) => account.class === 'grant'
      ? t('realm.account.grant', { realm: account.grantee ? shortRealmId(account.grantee) : '' })
      : t(account.class === 'stale' ? 'realm.account.stale' : 'realm.account.realm') },
    { key: 'epoch', header: t('realm.col.epoch'), width: 90, cell: (account) => <span style={{ fontVariantNumeric: 'tabular-nums' }}>{account.epoch}</span> },
    { key: 'state', header: t('realm.col.state'), width: 200, cell: (account) => (
      <span style={{ display: 'inline-flex', gap: 'var(--stratum-space-3)', alignItems: 'center' }}>
        <Badge size="sm" variant={account.state === 'active' ? 'success' : account.state === 'pending' ? 'warning' : 'danger'}>
          {t(account.state === 'active' ? 'realm.account.active' : account.state === 'pending' ? 'realm.account.pending' : 'realm.account.failed')}
        </Badge>
        {account.restarts_on_rotation && <Tooltip trigger={<Tag size="sm">{t('realm.account.restarts')}</Tag>}>{t('realm.account.restartsHelp')}</Tooltip>}
      </span>
    ) },
  ];
  const grants = credentials.data?.realm_id === id ? credentials.data.forward_grants : null;
  const accounts = credentials.data?.realm_id === id ? credentials.data.accounts : null;

  /* -- page ------------------------------------------------------------- */
  if (!id) {
    return (
      <Screen header={<PageHeader title={t('nav.realm')} />}>
        <EmptyState headingLevel={2} title={t('realm.missingId')} description={t('realm.missingIdHelp')} />
      </Screen>
    );
  }

  const rotation = realm?.last_rotation;
  const description = realm ? <>
    <Code variant="plain">{shortRealmId(realm.realm_id)}</Code>
    {realm.parent && <> · {t('realm.parentNamed', { name: realmName(realm.parent) })}</>}
    {read.data && read.data.children.length > 0 && <> · {t('realm.childCount', { count: read.data.children.length })}</>}
  </> : undefined;

  return (
    <Screen header={<PageHeader title={realm?.name || shortRealmId(id)} description={description}
      meta={realm && <>
        {kicked
          ? <Badge size="sm" variant={realm.status === 'kicked' ? 'danger' : 'neutral'}>{t(realm.status === 'kicked' ? 'realm.status.kicked' : 'realm.status.left')}</Badge>
          : realm.tier && <TierBadge fields={realm} firstHopName={realm.first_hop_realm ? realmName(realm.first_hop_realm) : undefined} />}
        {realm.last_layer && <Tag size="sm" variant="warning">{t('realm.lastLayer')}</Tag>}
      </>}
      actions={realm && <>
        {operate && activeTab === 'members' && (
          <SelectionActions count={checked.size} onClear={() => setChecked(new Set())}>
            <Button size="sm" variant="danger-subtle" onClick={reviewKick}>{t('realm.kick')}</Button>
          </SelectionActions>
        )}
        {treeOps && activeTab === 'children' && (
          <SelectionActions count={checkedChildren.size} onClear={() => setCheckedChildren(new Set())}>
            <Button size="sm" variant="default" disabled={unmarked === 0} onClick={() => reviewLastLayer(true)}>{t('realm.mark')}</Button>
            <Button size="sm" variant="default" disabled={marked === 0} onClick={() => reviewLastLayer(false)}>{t('realm.unmark')}</Button>
            {/* The daemon releases one child per request. */}
            {checkedChildRows.length === 1
              ? <Button size="sm" variant="danger-subtle" onClick={reviewRelease}>{t('realm.release')}</Button>
              : <Tooltip trigger={<Button size="sm" variant="danger-subtle" disabled>{t('realm.release')}</Button>}>{t('realm.releaseOne')}</Tooltip>}
          </SelectionActions>
        )}
        {operate && realm.role === 'member' && <Button size="sm" variant="primary" onClick={() => setInviting(true)}>{t('realm.invite')}</Button>}
        {menuItems.length > 0 && (
          <Menu label={t('realm.more')} placement="bottom-end"
            trigger={<Button size="sm" variant="ghost" iconOnly icon={<IconMore />} aria-label={t('realm.more')} />}>
            {menuItems}
          </Menu>
        )}
      </>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button size="sm" variant="default" onClick={() => setReloads((n) => n + 1)}>{t('realm.tryAgain')}</Button>} />}

      {realm && !kicked && (
        <StatGroup label={t('realm.figures')} separators>
          {/* One size and weight for every value; the whole a count is part of is its unit. */}
          <Stat label={t('realm.col.members')} value={realm.members_online} unit={`/ ${realm.members}`}
            hint={realm.members_online === null ? t('realm.stat.membersUnobserved', { total: realm.members }) : t('realm.stat.online')} unobservedLabel={t('realm.notObserved')} />
          <Stat label={t('realm.col.epoch')} value={realm.epoch ?? null} unobservedLabel={t('realm.notObserved')}
            tone={realm.members_behind > 0 ? 'warn' : 'neutral'}
            hint={realm.members_behind > 0 ? t('realm.epoch.behind', { count: realm.members_behind }) : t('realm.epoch.consistent')} />
          <Stat label={t('realm.stat.fingerprint')} value={realm.fingerprint ? groupFingerprint(realm.fingerprint) : null}
            hint={t('realm.stat.fingerprintHelp')} unobservedLabel={t('realm.notHeld')} />
          {/* "Never" is a reading, not an absence: it is the value, not the unobserved mark.
            * Only a node holding the key reads the rotation chain (12 §2.1); for a
            * realm it does not hold, the last rotation is not known here. */}
          <Stat label={t('realm.stat.lastRotation')} value={rotation ? t(`realm.cause.${rotation.cause}` as MessageKey) : realm.held ? t('realm.stat.never') : null}
            unobservedLabel={t('realm.notHeld')}
            hint={rotation ? t('realm.stat.rotationBy', { by: nodeLabel(rotation.initiator), from: rotation.from_epoch, to: rotation.to_epoch }) : realm.held ? t('realm.stat.noRotation') : undefined} />
        </StatGroup>
      )}

      {realm && !kicked && treeView && (
        <Card variant="outlined" padding="sm" href={`#/map?tree=${encodeURIComponent(treeView.tree)}`} aria-label={t('realm.tile.open', { name: realm.name })}>
          <Card.Header divider={false} headingLevel={2} title={t('realm.section.map')} description={t('realm.section.mapHelp')} />
          <div style={{ blockSize: 200, padding: '0 var(--stratum-space-6) var(--stratum-space-6)' }}>
            <RealmMap view={treeView} interactive={false} label={t('map.label', { name: realm.name })} />
          </div>
        </Card>
      )}

      {banner && bannerCopy && <Banner variant={banner.variant} title={bannerCopy.title}>{bannerCopy.body}</Banner>}

      {realm && (
        <Tabs value={activeTab} onValueChange={changeTab}>
          <TabList aria-label={t('realm.tabs')}>
            {!kicked && <Tab value="members" badge={memberRows ? <Badge size="xs">{memberRows.length}</Badge> : undefined}>{t('realm.tab.members')}</Tab>}
            {!kicked && <Tab value="children" badge={childRows?.length ? <Badge size="xs">{childRows.length}</Badge> : undefined}>{t('realm.tab.children')}</Tab>}
            {showEvents && <Tab value="events">{t('realm.tab.events')}</Tab>}
            {showCredentials && <Tab value="credentials">{t('realm.tab.credentials')}</Tab>}
          </TabList>
          {!kicked && <TabPanel value="members">
            {members.failure && <FailureNotice failure={members.failure} />}
            <DataTable data={shownMembers} columns={memberColumns} rowKey={(member) => member.node_id} {...memberPrefs} stackBelow={720}
              toolbar={membersToolbar} resetPageKey={`${search}|${[...onlineFacets].join()}`}
              {...(operate ? {
                selected: checked, onSelectedChange: setChecked,
                rowSelectable: (member: MemberView) => !member.self,
                labelRowNotSelectable: () => t('realm.members.selfNotSelectable'),
                labelSelectRow: (member: MemberView) => t('realm.members.select', { name: member.display_name || shortNodeId(member.node_id) }),
              } : {})}
              onRowClick={(member) => setDrawer(member.node_id)} activeRowKey={drawer}
              loading={members.pristine && members.loading} aria-label={t('realm.members.caption')}
              emptyState={<EmptyState headingLevel={2} size="sm"
                title={memberRows === null ? t('realm.notRead') : memberRows.length ? t('realm.members.noMatch') : t('realm.members.none')}
                description={memberRows !== null && memberRows.length === 0 && operate ? t('realm.members.onlySelf') : undefined} />} />
          </TabPanel>}
          {!kicked && <TabPanel value="children">
            <DataTable data={childRows ?? []} columns={childColumns} rowKey={(child) => child.realm_id} {...childPrefs} stackBelow={720}
              {...(treeOps ? {
                selected: checkedChildren, onSelectedChange: setCheckedChildren,
                rowSelectable: (child: RealmSummary) => child.held,
                labelRowNotSelectable: () => t('realm.children.notHeld'),
                labelSelectRow: (child: RealmSummary) => t('realm.children.select', { name: childName(child) }),
              } : {})}
              onRowClick={(child) => navigate('realm', null, `id=${encodeURIComponent(child.realm_id)}`)}
              loading={read.pristine && read.loading} aria-label={t('realm.children.caption')}
              emptyState={<EmptyState headingLevel={2} size="sm" title={childRows === null ? t('realm.notRead') : t('realm.children.none')}
                description={childRows === null ? undefined : t(treeOps ? 'realm.children.adoptHelp' : 'realm.children.noneHelp')} />} />
          </TabPanel>}
          {showEvents && (
            <TabPanel value="events">
              {events.failure && <FailureNotice failure={events.failure} />}
              <DataTable data={shownEvents} columns={eventColumns} rowKey={eventKey} {...eventPrefs} stackBelow={720}
                toolbar={kinds.length > 1 ? <FacetMenu label={t('realm.col.event')} value={[...eventFacets]} onChange={(next) => setEventFacets(new Set(next))}
                  options={kinds.map((kind) => { const key = eventKindKey(kind); return { value: kind, label: key ? t(key) : kind, count: (eventRows ?? []).filter((event) => event.kind === kind).length }; })} /> : undefined}
                footerNote={t('realm.events.limit', { limit: events.data?.limit ?? 64 })}
                loading={events.pristine && events.loading} aria-label={t('realm.events.caption')}
                emptyState={<EmptyState headingLevel={2} size="sm" title={eventRows === null ? t('realm.notRead') : t('realm.events.none')}
                  description={t('realm.events.limit', { limit: events.data?.limit ?? 64 })} />} />
            </TabPanel>
          )}
          {showCredentials && (
            <TabPanel value="credentials">
              <div style={{ display: 'grid', gap: 'var(--stratum-space-8)' }}>
                <p style={{ margin: 0, color: 'var(--stratum-text-secondary)' }}>{t('realm.credentials.intro')}</p>
                {credentials.failure && <FailureNotice failure={credentials.failure} />}
                <PageHeader level={2} size="sm" title={t('realm.credentials.accounts')} description={t('realm.credentials.accountsHelp')} />
                <DataTable data={accounts ?? []} columns={accountColumns} rowKey={(account) => `${account.inbound_id}|${account.class}|${account.epoch}|${account.grantee ?? ''}`}
                  pagination={false} options={false} stackBelow={720} loading={credentials.pristine && credentials.loading} aria-label={t('realm.credentials.accounts')}
                  emptyState={<EmptyState headingLevel={3} size="sm" title={accounts === null ? t('realm.notRead') : t('realm.credentials.noAccounts')}
                    description={accounts === null ? undefined : t('realm.credentials.noAccountsHelp')} />} />
                {/* Grants come from ancestor realms: a top realm has none to show (M3). */}
                {(realm.parent || (grants?.length ?? 0) > 0) && <>
                <PageHeader level={2} size="sm" title={t('realm.credentials.grants')} description={t('realm.credentials.grantsHelp')} />
                <DataTable data={grants ?? []} rowKey={(grant) => grant.ancestor} pagination={false} options={false} stackBelow={720}
                  aria-label={t('realm.credentials.grants')}
                  columns={[
                    { key: 'ancestor', header: t('realm.col.ancestor'), cell: (grant) => <Code variant="plain">{shortRealmId(grant.ancestor)}</Code> },
                    { key: 'state', header: t('realm.col.state'), width: 200, cell: (grant) => <Badge size="sm" variant={grant.state === 'active' ? 'success' : 'warning'}>{t(grant.state === 'active' ? 'realm.grant.active' : 'realm.grant.stale')}</Badge> },
                    { key: 'tier', header: t('realm.col.tier'), width: 220, cell: (grant) => grant.tier ? <TierBadge fields={grant} compact /> : <Absent /> },
                  ]}
                  emptyState={<EmptyState headingLevel={3} size="sm" title={t('realm.credentials.noGrants')} description={t('realm.credentials.grantsPending')} />} />
                </>}
              </div>
            </TabPanel>
          )}
        </Tabs>
      )}

      {realm && <NodeDrawer node={(memberRows ?? []).find((member) => member.node_id === drawer) ?? null} realm={realm} modal
        nameOf={nameOf} firstHopName={realm.first_hop_realm ? realmName(realm.first_hop_realm) : undefined}
        onManage={(node) => {
          navigate('overview');
          manage({ node_id: node.node_id, name: node.display_name || shortNodeId(node.node_id), realm_name: realm.name });
        }}
        onClose={() => setDrawer(null)} />}
      {realm && <InviteDialog open={inviting} realmId={realm.realm_id} realmName={realm.name} onClose={() => setInviting(false)} />}
      {realm && <RenameRealmDialog open={renaming} realm={realm} onClose={() => setRenaming(false)} onRenamed={() => setReloads((n) => n + 1)} />}
      <MutationDialog spec={mutation.spec} onClose={() => mutation.close()} onApplied={(result) => {
        setChecked(new Set());
        setCheckedChildren(new Set());
        const gone = (result as { result?: { action?: string; realm?: unknown } } | null)?.result;
        if (gone?.action === 'realm-leave' && !gone.realm) {
          mutation.close();
          navigate('realms');
          return;
        }
        setReloads((n) => n + 1);
        void refresh();
      }} />
    </Screen>
  );
}
