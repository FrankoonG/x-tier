/* ===========================================================================
 * REALM MAP (16 §4)
 *
 * One tree as an organisation chart: every realm a framed group, its members
 * cards inside it, the top realm at the top. The framework's HierarchyMap
 * places and draws; this component only says what the realm words are: the
 * title bar of a realm (name, tier, online, epoch, last layer), the two
 * lines of a member card, and the line from this node to a chosen node.
 *
 * Every tier and every link is the daemon's (16 §1.4). Unobserved is never
 * drawn as idle: a node with no current link says "Not connected", one whose
 * link nobody has measured yet says "Not observed", and an offline node's
 * card is faded but still readable.
 *
 * `interactive={false}` gives the static miniature for the realm overview
 * and the overview page: the same tree, no controls, no tab stops.
 * ======================================================================== */
import { useMemo, type ReactNode, type Ref } from 'react';
import {
  Badge, HealthBar, HierarchyMap, HierarchyMapCard, HierarchyMapHeader, HierarchyMapLegend, HierarchyMapRouteSwatch,
  HierarchyMapTreeSwatch, IconClock, IconGlobe, IconRelay, StatusDot, StratumStringsProvider,
  type StratumStringsOverrides,
  type HierarchyMapApi, type HierarchyMapGroup, type HierarchyMapItem, type HierarchyMapOverlay,
} from '@stratum/ui';
import type { TreeNodeView, TreeView } from '../api/realms';
import { useT } from '../i18n';
import { TierBadge } from './TierBadge';
import { aboveCut, relayingNodes, type OverlaySpec } from './realmMapView';
import { shortNodeId, shortRealmId } from '../screens/realms/realmView';

interface RealmMapProps {
  view: TreeView;
  overlays?: readonly OverlaySpec[];
  selected?: string | null;
  onSelect?: (nodeId: string | null) => void;
  onOpenRealm?: (realmId: string) => void;
  expanded?: ReadonlySet<string>;
  onExpandedChange?: (expanded: Set<string>) => void;
  toolbar?: ReactNode;
  emptyOverlay?: ReactNode;
  loading?: boolean;
  apiRef?: Ref<HierarchyMapApi>;
  interactive?: boolean;
  label: string;
  className?: string;
}

/** Milliseconds as the drawer's Latency shows them: one decimal below 10. */
function formatMs(ms: number): string {
  return ms < 10 ? ms.toFixed(1) : String(Math.round(ms));
}

/** A small mark in a card's corner; its title is the tooltip, the card's name says it too. */
function Mark({ title, children }: { title: string; children: ReactNode }) {
  return <span title={title} style={{ display: 'inline-flex' }}>{children}</span>;
}

export function RealmMap(props: RealmMapProps) {
  const { view, overlays = [], selected = null, onSelect, onOpenRealm, interactive = true } = props;
  const { t } = useT();

  const realmName = useMemo(() => new Map(view.realms.map((realm) => [realm.realm_id, realm.name || shortRealmId(realm.realm_id)])), [view]);
  const nodeName = useMemo(() => new Map(view.nodes.map((node) => [node.node_id, node.display_name || shortNodeId(node.node_id)])), [view]);

  const groups = useMemo<HierarchyMapGroup[]>(() => {
    const dashed = aboveCut(view);
    const inView = new Set(view.realms.map((realm) => realm.realm_id));
    return view.realms.map((realm) => {
      const name = realmName.get(realm.realm_id)!;
      const online = realm.members_online;
      const total = realm.members;
      const firstHop = realm.first_hop_realm ? realmName.get(realm.first_hop_realm) : undefined;
      const epoch = realm.epoch === undefined ? null
        : realm.members_behind > 0 ? t('map.epochBehind', { epoch: realm.epoch, count: realm.members_behind })
          : t('map.epoch', { epoch: realm.epoch });
      return {
        id: realm.realm_id,
        parent: realm.parent && inView.has(realm.parent) ? realm.parent : null,
        label: name,
        emphasis: realm.realm_id === view.self_realm,
        muted: realm.tier === 'visible',
        boundaryAbove: realm.last_layer ? 'cut' as const : 'normal' as const,
        boundaryLabel: t('realm.lastLayer'),
        connector: realm.parent && dashed.has(realm.parent) ? 'dashed' as const : 'solid' as const,
        header: (
          <HierarchyMapHeader title={name}
            // The last-layer mark is the cut on the connector right above the
            // frame (16 §4.2); a tag here would say it twice and crowd out the
            // counts on a small frame.
            badges={realm.tier ? <TierBadge fields={realm} firstHopName={firstHop} compact size="xs" /> : undefined}
            meta={<>
              <span>{online === null ? t('map.membersUnobserved', { total }) : t('map.online', { online, total })}</span>
              {online !== null && total > 0 && (
                <span style={{ inlineSize: 44, display: 'inline-block' }}>
                  <HealthBar size="sm" showLegend={false} total={total} label={t('realm.membersOnline', { online, total })}
                    segments={[{ id: 'online', label: t('realm.online'), count: online, status: 'ok' },
                      { id: 'offline', label: t('realm.offline'), count: total - online, status: 'inactive' }]} />
                </span>
              )}
              {epoch && <span>{epoch}</span>}
            </>} />
        ),
      };
    });
  }, [view, realmName, t]);

  const items = useMemo<HierarchyMapItem[]>(() => {
    const relaying = relayingNodes(view);
    const linkText = (node: TreeNodeView): string => {
      if (node.self) return '';
      if (!node.online) return t('realm.offline');
      const via = node.link.via ? nodeName.get(node.link.via) ?? shortNodeId(node.link.via) : '';
      // Above a last layer this node reaches it only by a hand-off (16 §4.4);
      // the realm that carries it is the daemon's first_hop_realm.
      const firstHop = node.first_hop_realm ?? view.realms.find((realm) => realm.realm_id === node.realm_id)?.first_hop_realm;
      if (node.link.shape !== 'direct' && node.link.shape !== 'mapped' && node.link.shape !== 'nested'
        && (node.tier ?? view.realms.find((realm) => realm.realm_id === node.realm_id)?.tier) === 'via_forward' && firstHop) {
        return t('map.handoffAt', { realm: realmName.get(firstHop) ?? shortRealmId(firstHop) });
      }
      switch (node.link.shape) {
        case 'direct': return node.link.latency_ms !== undefined ? t('map.direct', { ms: formatMs(node.link.latency_ms) }) : t('realm.link.direct');
        case 'mapped': return t('realm.link.mapped', { via });
        case 'nested': return t('realm.link.nested', { via });
        case 'unobserved': return t('realm.notObserved');
        case 'handoff': return t('map.handoffAt', { realm: realmName.get(view.realms.find((realm) => realm.realm_id === node.realm_id)?.first_hop_realm ?? '') ?? via });
        default: return t('realm.link.none');
      }
    };
    // This node first, then the online ones, then by name: the eye lands on
    // "me" and the live part of each realm.
    const ordered = [...view.nodes].sort((a, b) => Number(!!b.self) - Number(!!a.self) || Number(b.online) - Number(a.online)
      || (nodeName.get(a.node_id) ?? '').localeCompare(nodeName.get(b.node_id) ?? ''));
    return ordered.map((node) => {
      const name = nodeName.get(node.node_id)!;
      const word = node.self ? t('realm.member.thisNode') : node.online ? t('realm.online') : t('realm.offline');
      const status = node.self ? 'ok' : !node.online ? 'inactive' : node.link.healthy === false ? 'degraded' : 'ok';
      const marks = [
        node.behind && t('map.mark.behind'),
        node.public_address && t('map.mark.public'),
        relaying.has(node.node_id) && t('map.mark.relaying'),
      ].filter(Boolean) as string[];
      return {
        id: node.node_id,
        group: node.realm_id,
        label: [name, word, ...marks].join(', '),
        muted: !node.self && !node.online,
        render: (density) => (
          <HierarchyMapCard density={density} status={status} statusLabel={word} title={name}
            tag={node.self ? <Badge size="xs" variant="accent">{t('realm.member.thisNode')}</Badge> : undefined}
            meta={linkText(node) || undefined}
            badges={marks.length ? <>
              {node.behind && <Mark title={t('map.mark.behind')}><IconClock /></Mark>}
              {node.public_address && <Mark title={t('map.mark.public')}><IconGlobe /></Mark>}
              {relaying.has(node.node_id) && <Mark title={t('map.mark.relaying')}><IconRelay /></Mark>}
            </> : undefined} />
        ),
      };
    });
  }, [view, nodeName, realmName, t]);

  const drawn = useMemo<HierarchyMapOverlay[]>(() => overlays.map((overlay) => ({
    id: overlay.id,
    through: overlay.through,
    ...(overlay.tag ? { tag: overlay.tag } : {}),
    // The relayed leg says how it is relayed; a direct leg its latency.
    segments: overlay.segments.map((segment) => ({
      status: segment.status,
      kind: segment.kind,
      label: segment.kind === 'mapped' ? (segment.port ? t('map.seg.mapped', { port: segment.port }) : t('map.seg.mappedPlain'))
        : segment.kind === 'nested' ? t('map.seg.nested')
          : segment.kind === 'none' ? t('realm.link.none')
            : segment.latency_ms !== undefined ? t('map.seg.ms', { ms: formatMs(segment.latency_ms) }) : undefined,
    })),
    ...(overlay.handoff ? {
      marker: 'handoff' as const, handoffGroup: overlay.handoff.group,
      handoffLabel: t('map.handoffTail', { realm: realmName.get(overlay.handoff.realm ?? '') ?? '' }),
    } : {}),
  })), [overlays, realmName, t]);

  const legend = interactive ? (
    <HierarchyMapLegend sections={[
      { key: 'nodes', title: t('map.legend.nodes'), entries: [
        { key: 'ok', symbol: <StatusDot status="ok" />, label: t('realm.online') },
        { key: 'degraded', symbol: <StatusDot status="degraded" />, label: t('map.legend.unhealthy') },
        { key: 'off', symbol: <StatusDot status="inactive" />, label: t('realm.offline') },
        { key: 'behind', symbol: <IconClock />, label: t('map.mark.behind') },
        { key: 'public', symbol: <IconGlobe />, label: t('map.mark.public') },
        { key: 'relay', symbol: <IconRelay />, label: t('map.mark.relaying') },
      ] },
      { key: 'paths', title: t('map.legend.paths'), entries: [
        { key: 'ok', symbol: <HierarchyMapRouteSwatch status="ok" />, label: t('map.legend.healthy') },
        { key: 'deg', symbol: <HierarchyMapRouteSwatch status="degraded" />, label: t('map.legend.unhealthy') },
        { key: 'unk', symbol: <HierarchyMapRouteSwatch status="unknown" />, label: t('realm.notObserved') },
        { key: 'hand', symbol: <HierarchyMapRouteSwatch status="unknown" handoff />, label: t('map.legend.handoff') },
      ] },
      { key: 'tree', title: t('map.legend.tree'), entries: [
        { key: 'line', symbol: <HierarchyMapTreeSwatch />, label: t('map.legend.parent') },
        { key: 'cut', symbol: <HierarchyMapTreeSwatch variant="cut" />, label: t('realm.lastLayer') },
        { key: 'dash', symbol: <HierarchyMapTreeSwatch variant="dashed" />, label: t('map.legend.beyondCut') },
      ] },
    ]} />
  ) : undefined;

  // The map's groups are realms and its items nodes: say so, here only.
  const words = useMemo<StratumStringsOverrides>(() => {
    const plural = (count: number, one: Parameters<typeof t>[0], other: Parameters<typeof t>[0], vars: Record<string, string | number> = {}) =>
      t(count === 1 ? one : other, { count, ...vars });
    return { hierarchyMap: {
      emptyGroup: t('map.words.emptyGroup'),
      moreItemsLabel: (count: number, group: string) => t('map.words.moreItemsLabel', { count, group }),
      showFewerLabel: (group: string) => t('map.words.showFewerLabel', { group }),
      subgroups: (count: number) => plural(count, 'map.words.childRealms.one', 'map.words.childRealms.other'),
      collapse: (count: number, group: string) => plural(count, 'map.words.collapse.one', 'map.words.collapse.other', { group }),
      collapsedSummary: (groups: number, items: number) => t('map.words.summary', {
        realms: plural(groups, 'map.words.realms.one', 'map.words.realms.other'),
        nodes: plural(items, 'map.words.nodes.one', 'map.words.nodes.other'),
      }),
    } };
  }, [t]);

  return (
    <StratumStringsProvider strings={words}>
    <HierarchyMap className={props.className} label={props.label} groups={groups} items={items} overlays={drawn}
      interactive={interactive}
      selectedItemId={selected}
      onItemClick={onSelect ? (item) => onSelect(item.id === selected ? null : item.id) : undefined}
      onClearSelection={onSelect ? () => onSelect(null) : undefined}
      onGroupHeaderClick={onOpenRealm ? (group) => onOpenRealm(group.id) : undefined}
      expanded={props.expanded} onExpandedChange={props.onExpandedChange}
      toolbar={props.toolbar} legend={legend} emptyOverlay={props.emptyOverlay} loading={props.loading} apiRef={props.apiRef} />
    </StratumStringsProvider>
  );
}
