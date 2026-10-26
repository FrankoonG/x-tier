/* ===========================================================================
 * A TREE'S MAP (#/map?tree=…&node=…)
 *
 * Layout (16 §4.2), top to bottom: the header naming the tree with its
 * counts, then the map filling the rest of the height, its one toolbar row
 * holding search, route highlight and Live. A clicked card opens the node
 * drawer docked beside the map, so the map stays usable and another card
 * can be clicked straight away (16 §4.6). On a narrow screen there is no
 * room beside the map and the drawer is a sheet over it.
 *
 * The map is read-only (R8). Its one data source is the tree view (16 §4.7);
 * a highlighted route adds the daemon's own explanation of that route.
 * Realm pages are always this node's view (16 §2.3), so while another node
 * is managed there is no route to highlight here: routes would be its.
 * ======================================================================== */
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Badge, Button, EmptyState, PageHeader, Screen, SearchInput, Select, Switch, useMeasure,
  type HierarchyMapApi,
} from '@stratum/ui';
import { getRealmTrees, type TreeList, type TreeView } from '../api/realms';
import { explainRoute, getRoutes, type RouteExplainResponse, type RoutesResponse } from '../api/routes';
import { useControl } from '../state/store';
import { useDomainRead } from '../state/useDomainRead';
import { useTarget } from '../state/target';
import { FailureNotice } from '../components/FailureNotice';
import { RealmMap } from '../components/RealmMap';
import { NodeDrawer, type NodeFacts } from '../components/NodeDrawer';
import {
  defaultExpanded, findNode, handoffMember, linkOverlay, revealRealm, routeOverlays, topRealm, treeCounts, type ExplainedPath,
} from '../components/realmMapView';
import { replaceScreenQuery, useNavigate, useScreenQuery } from '../shell/view';
import { useT } from '../i18n';
import { counted, shortNodeId, shortRealmId } from './realms/realmView';

/**
 * Below this frame width the drawer covers the map instead of docking beside
 * it. The docked drawer is 26rem; above this the map keeps at least ~400 px,
 * enough to read a realm frame and pan to the rest.
 */
const DOCK_MIN = 820;

/** A mapped port, from the `host:port` a mapping segment names. */
function portOf(listen: string | undefined): number | undefined {
  const port = Number(listen?.slice(listen.lastIndexOf(':') + 1));
  return Number.isInteger(port) && port > 0 && port < 65536 ? port : undefined;
}

function explainedPaths(explain: RouteExplainResponse | null): ExplainedPath[] {
  if (!explain) return [];
  const binding = explain.runtime?.published_bindings?.find((item) => item.plan?.paths?.length);
  // Each hop is drawn the way its derived segment carries it (13 §12.3).
  if (binding?.plan) {
    return binding.plan.paths.map((path) => ({
      id: path.id,
      hops: path.hops.map((hop) => {
        const segment = path.segments?.find((item) => item.to === hop.node_id && item.method !== 'handoff' && item.method !== 'onward');
        const port = segment?.method === 'mapping' ? portOf(segment.listen) : undefined;
        return { node_id: hop.node_id, online: hop.online, ...(segment ? { method: segment.method } : {}), ...(port ? { port } : {}) };
      }),
      ...(path.exit?.length ? { exit: path.exit } : {}),
    }));
  }
  // Not running yet: the configured hops, with nothing claimed about them.
  return explain.route_intent.paths.map((path) => ({
    id: path.id,
    hops: (path.hops.length ? path.hops : [{ node_id: explain.route_intent.terminal_node_id }]).map((hop) => ({ node_id: hop.node_id, online: true })),
  }));
}

/**
 * What stays in view when a node is chosen: its realm's whole frame and the
 * way to it from this node when they fit together, else the node (the map
 * centres them together when they fit at the zoom, else the last alone). The
 * frame comes first so the cards beside the chosen one are not left under
 * the docked drawer (16 §11 item 11).
 */
function keepInView(view: TreeView, node: string): string[] {
  const realm = view.nodes.find((n) => n.node_id === node)?.realm_id;
  const path = (linkOverlay(view, node)?.through ?? []).filter((id) => id !== node);
  return [...(realm ? [realm] : []), ...path, node];
}

export function RealmMapScreen() {
  const { revision, epoch } = useControl();
  const query = useScreenQuery();
  const navigate = useNavigate();
  const { t } = useT();
  const { manage, target } = useTarget();
  const tree = query.get('tree') ?? '';
  const [live, setLive] = useState(false);
  const [tick, setTick] = useState(0);
  const read = useDomainRead<TreeList>(`map:${tree}`, () => getRealmTrees(tree || undefined), [tree, revision, epoch, tick]);
  const view: TreeView | null = read.data?.trees.find((item) => !tree || item.tree === tree) ?? null;
  const [selected, setSelected] = useState<string | null>(() => query.get('node'));
  const [expanded, setExpanded] = useState<Set<string> | null>(null);
  const [search, setSearch] = useState('');
  const [notFound, setNotFound] = useState(false);
  const [route, setRoute] = useState<string | null>(null);
  const api = useRef<HierarchyMapApi | null>(null);
  const frame = useMeasure<HTMLDivElement>();
  const docked = (frame.size?.width ?? 1600) >= DOCK_MIN;
  const narrow = (frame.size?.width ?? 1600) < 640;

  // Live re-reads presence, links and rates every 5 s (16 §4.6); off by default.
  useEffect(() => {
    if (!live) return;
    const timer = window.setInterval(() => setTick((n) => n + 1), 5000);
    return () => window.clearInterval(timer);
  }, [live]);

  // The first answer for a tree opens its default subtrees, and reveals a
  // node named in the address.
  const openedFor = useRef<string | null>(null);
  useEffect(() => {
    if (!view || openedFor.current === view.tree) return;
    openedFor.current = view.tree;
    let open = defaultExpanded(view);
    const wanted = selected ? view.nodes.find((node) => node.node_id === selected) : undefined;
    if (wanted) open = revealRealm(view, wanted.realm_id, open);
    setExpanded(open);
    // A node named in the address is shown with the way to it from this node,
    // as a click on its card does, so a hand-off's member is in view too.
    if (wanted) {
      const keep = keepInView(view, wanted.node_id);
      window.setTimeout(() => api.current?.centerOn(keep), 60);
      // The docked drawer opens with it and narrows the map: centre again.
      window.setTimeout(() => api.current?.centerOn(keep), 260);
    }
  }, [view, selected]);

  const select = (node: string | null) => {
    setSelected(node);
    setRoute(null);
    const params = new URLSearchParams(query);
    if (node) params.set('node', node); else params.delete('node');
    replaceScreenQuery(params);
  };

  const routes = useDomainRead<RoutesResponse | null>('map-routes', () => target ? Promise.resolve(null) : getRoutes(), [revision, epoch, target?.node_id]);
  const explain = useDomainRead<RouteExplainResponse | null>(`map-explain:${route}`, () => route ? explainRoute(route) : Promise.resolve(null), [route, revision, tick]);

  const overlays = useMemo(() => {
    if (!view) return [];
    if (route) return routeOverlays(view, explainedPaths(explain.data?.route_intent.id === route ? explain.data : null));
    if (!selected) return [];
    const line = linkOverlay(view, selected);
    return line ? [line] : [];
  }, [view, route, explain.data, selected]);

  const nameOf = (id: string) => view?.nodes.find((node) => node.node_id === id)?.display_name || undefined;
  const chosen = view && selected ? view.nodes.find((node) => node.node_id === selected) ?? null : null;
  const chosenRealm = chosen && view ? view.realms.find((realm) => realm.realm_id === chosen.realm_id) ?? null : null;
  // A node above a last layer is reached by a hand-off at a member of the
  // first-hop realm; the drawer names the member the map draws through.
  // The daemon names no member for a hand-off (it picks one per session),
  // so the drawer names the one the map draws through.
  const handoffAt = chosen && view && (chosen.tier ?? chosenRealm?.tier) === 'via_forward'
    && !(chosen.link.shape === 'handoff' && chosen.link.via) ? handoffMember(view, chosen) : null;
  const facts: NodeFacts | null = chosen ? {
    node_id: chosen.node_id, display_name: chosen.display_name, self: chosen.self, online: chosen.online, behind: chosen.behind,
    epoch: chosenRealm?.epoch, public_address: chosen.public_address, addresses: chosen.addresses, transit: chosen.transit,
    link: handoffAt ? { shape: 'handoff', via: handoffAt.node_id } : chosen.link,
  } : null;

  const runSearch = (text: string) => {
    if (!view) return;
    const hit = findNode(view, text);
    setNotFound(!hit && text.trim() !== '');
    if (!hit) return;
    setExpanded((open) => revealRealm(view, hit.realm_id, open ?? defaultExpanded(view)));
    select(hit.node_id);
    window.setTimeout(() => api.current?.focusItem(hit.node_id), 60);
  };

  const top = view ? topRealm(view) : null;
  const counts = view ? treeCounts(view) : null;
  const realmNames = new Map((view?.realms ?? []).map((realm) => [realm.realm_id, realm.name]));
  const onlySelf = view !== null && view.realms.length === 1 && view.nodes.length <= 1;

  const toolbar = (
    <>
      <SearchInput size="sm" value={search} placeholder={t('map.search')} aria-label={t('map.search')}
        onChange={(event) => { setSearch(event.currentTarget.value); setNotFound(false); }}
        onKeyDown={(event) => { if (event.key === 'Enter') runSearch(search); }}
        invalid={notFound} style={{ inlineSize: narrow ? 136 : docked && selected && (frame.size?.width ?? 1600) < 1200 ? 170 : 220 }} />
      {/* A narrow map keeps one toolbar row: search and Live; routes are highlighted on a wider screen. */}
      {!target && !narrow && (routes.data?.route_intents.length ?? 0) > 0 && (
        <Select size="sm" placeholder={t('map.highlight')} aria-label={t('map.highlight')} value={route}
          onChange={(value) => { setRoute(value || null); if (value) setSelected(null); }}
          options={[...(route ? [{ value: '', label: t('map.highlightNone') }] : []),
            ...(routes.data?.route_intents ?? []).map((intent) => ({ value: intent.id, label: intent.name || intent.id,
              description: t('map.routeTo', { node: nameOf(intent.terminal_node_id) || shortNodeId(intent.terminal_node_id) }) }))]} />
      )}
      <Switch size="sm" checked={live} onCheckedChange={setLive}>{t('map.live')}</Switch>
    </>
  );

  return (
    <Screen fill header={<PageHeader title={top ? t('map.title', { name: top.name || shortRealmId(top.realm_id) }) : t('map.titlePlain')}
      meta={counts
        ? <Badge size="sm">{t('map.counts', { realms: counted(t, 'realms', counts.realms), nodes: counted(t, 'nodes', counts.nodes), online: counts.online })}</Badge>
        : <Badge size="sm" variant="unknown">{t('realm.notRead')}</Badge>} />}>
      {read.failure && <FailureNotice failure={read.failure} actions={<Button size="sm" variant="default" onClick={() => void read.reload()}>{t('realm.tryAgain')}</Button>} />}
      <div ref={frame.ref} style={{ flex: 1, minBlockSize: 420, display: 'flex', gap: 'var(--stratum-space-6)', minInlineSize: 0 }}>
        <div style={{ flex: 1, minInlineSize: 0, display: 'grid' }}>
          {view || read.loading ? (
            <RealmMap label={t('map.label', { name: top?.name ?? '' })} view={view ?? { tree, self_realm: '', realms: [], nodes: [] }}
              loading={!view && read.loading} overlays={overlays} selected={selected}
              onSelect={(node) => {
                // Opening the docked drawer narrows the map. Taking the view
                // over first keeps the zoom the operator was reading at, and
                // the chosen card is centred again once the map has narrowed:
                // with the path to it from this node when both fit.
                if (node && !selected && docked) {
                  const keep = view ? keepInView(view, node) : [node];
                  api.current?.centerOn(keep);
                  window.setTimeout(() => api.current?.centerOn(keep), 180);
                }
                select(node);
              }}
              onOpenRealm={(id) => navigate('realm', null, `id=${encodeURIComponent(id)}`)}
              expanded={expanded ?? undefined} onExpandedChange={setExpanded} apiRef={api} toolbar={toolbar}
              emptyOverlay={onlySelf ? t('map.onlySelf') : undefined} />
          ) : (
            <EmptyState headingLevel={2} title={t('map.noTree')} description={t('map.noTreeHelp')} />
          )}
        </div>
        <NodeDrawer node={facts} realm={chosenRealm} modal={!docked} nameOf={nameOf}
          firstHopName={chosenRealm?.first_hop_realm ? realmNames.get(chosenRealm.first_hop_realm) : undefined}
          onManage={(node) => {
            navigate('overview');
            manage({ node_id: node.node_id, name: node.display_name || shortNodeId(node.node_id), realm_name: chosenRealm?.name ?? '' });
          }}
          onClose={() => select(null)} />
      </div>
    </Screen>
  );
}
