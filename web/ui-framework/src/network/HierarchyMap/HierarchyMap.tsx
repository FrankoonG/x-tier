import {
  forwardRef,
  memo,
  useCallback,
  useEffect,
  useId,
  useImperativeHandle,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type FocusEvent as ReactFocusEvent,
  type HTMLAttributes,
  type KeyboardEvent as ReactKeyboardEvent,
  type MouseEvent as ReactMouseEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type Ref,
} from 'react';
import clsx from 'clsx';
import { Button } from '../../components/Button/Button';
import { Menu, MenuItem } from '../../components/Menu/Menu';
import { Skeleton } from '../../components/Skeleton/Skeleton';
import { useMeasure } from '../../hooks/useMeasure';
import { useStratumStrings } from '../../providers/StratumStringsProvider';
import {
  computeHierarchyLayout,
  DEFAULT_HIERARCHY_LAYOUT,
  placeAxis,
  placeholderKey,
  type HierarchyLayout,
  type HierarchyLayoutOptions,
  type PlacedGroup,
  type PlacedPlaceholder,
  type PlacedSlot,
  type Point,
  type Rect,
} from './layout';
import {
  labelAnchor, offsetRoute, routeBetween, roundedPath, spreadLabels, STEM_CLEAR, type LabelAnchor, type RouteEnd,
} from './route';
import './HierarchyMap.css';

/* -------------------------------------------------------------------------- */
/* Public types                                                                */

/** How much of a card the current zoom leaves room for. */
export type HierarchyDensity = 'full' | 'compact' | 'hidden';

export type HierarchyOverlayStatus = 'ok' | 'degraded' | 'broken' | 'unknown';

export interface HierarchyMapGroup {
  id: string;
  /** Parent group. Groups form a tree; an unknown parent makes a root. */
  parent?: string | null;
  /** Accessible name, and the title shown when zoomed out. */
  label: string;
  /**
   * Title bar content at full density. Defaults to `label`. Keep it free of
   * interactive controls: the title bar is itself a button when
   * `onGroupHeaderClick` is set.
   */
  header?: ReactNode;
  /** Marks the group the viewer belongs to: an accent rule on the title bar. */
  emphasis?: boolean;
  /** Fades the whole group, for groups that are only visible, not managed. */
  muted?: boolean;
  /** `cut` draws a double-bar boundary marker on the connector into this group. */
  boundaryAbove?: 'normal' | 'cut';
  /** Text beside a `cut` marker. Defaults to the strings' `boundary`. */
  boundaryLabel?: ReactNode;
  /** Line style of the connector from the parent. */
  connector?: 'solid' | 'dashed';
}

export interface HierarchyMapItem {
  id: string;
  /** Group the item belongs to. Items of unknown groups are not drawn. */
  group: string;
  /** Accessible name of the card. */
  label: string;
  /** Card content. `density` follows the zoom; `hidden` cards are not rendered. */
  render: (density: HierarchyDensity) => ReactNode;
  /** Fades the card, for something offline or out of reach. */
  muted?: boolean;
}

export interface HierarchyMapOverlaySegment {
  /** Short text on the segment, such as a port or a transport. */
  label?: ReactNode;
  status: HierarchyOverlayStatus;
  /** Free-form type passed back on click (direct, mapped, nested, ...). */
  kind?: string;
}

export interface HierarchyMapOverlay {
  id: string;
  /**
   * The cards the line passes through, in order. Group ids are accepted too.
   * An item hidden behind a "+N" slot or inside a collapsed subtree is drawn
   * to that slot or placeholder instead.
   */
  through: string[];
  /** One per consecutive pair of `through`. Missing segments are `unknown`. */
  segments?: HierarchyMapOverlaySegment[];
  /** Short name printed on the first segment, such as `p1`. */
  tag?: ReactNode;
  /** A standby path: drawn thinner and lighter than the one in use. */
  standby?: boolean;
  /** Ends in a handoff: a `⇒` at the last card and a dotted tail to `handoffGroup`. */
  marker?: 'handoff';
  handoffGroup?: string;
  handoffLabel?: ReactNode;
}

export interface HierarchyMapApi {
  /** Fits the whole tree in view, never zooming past 100 %. */
  fitToContent: () => void;
  /**
   * Centres an item, group or placeholder (by group id). Given several,
   * centres them all together when they fit in view at this zoom, or zoomed
   * out no further than the compact cards (a card, its group and the path
   * to it), else the last one alone at this zoom.
   */
  centerOn: (id: string | readonly string[]) => void;
  zoomBy: (factor: number) => void;
  zoomTo: (zoom: number) => void;
  getZoom: () => number;
  /** Centres an item and moves focus to its card. */
  focusItem: (id: string) => void;
}

export interface HierarchyMapProps extends Omit<HTMLAttributes<HTMLDivElement>, 'children'> {
  groups: readonly HierarchyMapGroup[];
  items: readonly HierarchyMapItem[];
  overlays?: readonly HierarchyMapOverlay[];
  /** Groups whose subtrees are shown. Uncontrolled default: every subtree. */
  expanded?: ReadonlySet<string>;
  defaultExpanded?: ReadonlySet<string>;
  onExpandedChange?: (expanded: Set<string>) => void;
  /** Groups with more items show `max - 1` and a "+N" slot. Default 12; 0 disables. */
  maxItemsPerGroup?: number;
  selectedItemId?: string | null;
  onItemClick?: (item: HierarchyMapItem, event: ReactMouseEvent<HTMLElement>) => void;
  /** Escape pressed inside the map: clear the selection (and close its inspector). */
  onClearSelection?: () => void;
  onGroupHeaderClick?: (group: HierarchyMapGroup, event: ReactMouseEvent<HTMLElement>) => void;
  onOverlaySegmentClick?: (overlay: HierarchyMapOverlay, segmentIndex: number) => void;
  /** Controls placed on the toolbar row, before the zoom controls. */
  toolbar?: ReactNode;
  /** Legend content, behind a toggle in the corner of the map. */
  legend?: ReactNode;
  legendDefaultOpen?: boolean;
  /** A line of text over the map. Shown alone when there are no groups. */
  emptyOverlay?: ReactNode;
  loading?: boolean;
  apiRef?: Ref<HierarchyMapApi>;
  /** `false` for a static miniature: no pan, zoom, controls or tab stops. */
  interactive?: boolean;
  /** Accessible name of the map. */
  label?: string;
  minZoom?: number;
  maxZoom?: number;
  /** Zoom below which cards drop to one line. Default 0.75. */
  compactBelow?: number;
  /** Zoom below which groups show only their title. Default 0.55. */
  hiddenBelow?: number;
  layoutOptions?: Partial<HierarchyLayoutOptions>;
}

/* -------------------------------------------------------------------------- */
/* Viewport maths                                                              */

interface View {
  x: number;
  y: number;
  zoom: number;
}

/** Text never renders below its nominal size, nor above this multiple of it. */
const MAX_TEXT_SCALE = 1.25;
const FIT_MARGIN = 32;
/** The on-screen gap between two levels that holds the cut's words. */
const CUT_LABEL_ROOM = 26;
/** Space kept between the bottom of a fitted tree and the legend's toggle. */
const LEGEND_CLEAR = 12;
/** Below this map width the zoom controls fold into a menu. */
const COMPACT_CONTROLS_BELOW = 480;
/** How long after a centring a resize centres the same things again. */
const RECENTRE_WINDOW_MS = 800;
/** A miniature's margin: it has no controls to keep clear of. */
const MINI_MARGIN = 12;
/** The title-only layout of a miniature (see `overview`). */
// An empty group still reserves one row of items: a short one here, so a
// title bar is 64 units tall in all.
const OVERVIEW_LAYOUT = { headerHeight: 40, padding: 4, itemHeight: 16, levelGap: 56, siblingGap: 24, margin: 8 };
const OVERVIEW_WIDTHS = [480, 400, 320, 240];
const DRAG_THRESHOLD = 4;

const clamp = (v: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, v));

/**
 * The counter-scale applied to text-bearing content. Below 100 % it undoes
 * the zoom entirely, so labels stay at their nominal size; above, it lets the
 * text grow only to `MAX_TEXT_SCALE`.
 */
export function contentScale(zoom: number): number {
  return clamp(zoom, 1, MAX_TEXT_SCALE) / zoom;
}

export function densityFor(zoom: number, compactBelow = 0.75, hiddenBelow = 0.55): HierarchyDensity {
  if (zoom >= compactBelow) return 'full';
  if (zoom >= hiddenBelow) return 'compact';
  return 'hidden';
}

/* -------------------------------------------------------------------------- */

const ChevronDown = () => (
  <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
    <path d="m4 6 4 4 4-4" />
  </svg>
);
const ChevronRight = () => (
  <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
    <path d="m6 4 4 4-4 4" />
  </svg>
);
const IconMinus = () => (
  <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true" focusable="false">
    <path d="M3.5 8h9" />
  </svg>
);
const IconPlus = () => (
  <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true" focusable="false">
    <path d="M8 3.5v9M3.5 8h9" />
  </svg>
);
const IconFit = () => (
  <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
    <path d="M2.5 6V3.5a1 1 0 0 1 1-1H6M10 2.5h2.5a1 1 0 0 1 1 1V6M13.5 10v2.5a1 1 0 0 1-1 1H10M6 13.5H3.5a1 1 0 0 1-1-1V10" />
  </svg>
);

/* -------------------------------------------------------------------------- */

/**
 * A tree of groups, each a framed box of cards, with optional lines drawn
 * over it from card to card.
 *
 * Built for "where does this sit and how do I reach it" views: an org chart
 * of network segments, a realm tree, a site hierarchy. The tree is laid out
 * deterministically (no physics, no dragging), every box and card is HTML so
 * text can never overlap, and the overlay lines are an optional layer rather
 * than the substance of the picture.
 *
 * ZOOM AND TEXT SIZE
 * ------------------
 * The plane is scaled as a whole, but text-bearing content is counter-scaled
 * so it never renders below its nominal size and never above 1.25 times it.
 * As the boxes shrink, cards drop to one line (`compact`) and then groups to
 * their title (`hidden`), rather than letting the text shrink to dust.
 *
 * ACCESSIBILITY
 * -------------
 * Groups are labelled `group`s; title bars and cards are real buttons, in
 * tree order (parents before children, cards left to right), so Tab walks the
 * tree. Arrow keys move between the cards of one group. Every state the
 * consumer conveys through a card must have a non-colour channel; the
 * framework's own marks (overlay status, boundary) do: dash pattern and a ×
 * on broken segments, a double bar on a cut boundary.
 */
export const HierarchyMap = forwardRef<HTMLDivElement, HierarchyMapProps>(function HierarchyMap(props, ref) {
  const strings = useStratumStrings().hierarchyMap;
  const {
    groups,
    items,
    overlays,
    expanded: expandedProp,
    defaultExpanded,
    onExpandedChange,
    maxItemsPerGroup = 12,
    selectedItemId = null,
    onItemClick,
    onClearSelection,
    onGroupHeaderClick,
    onOverlaySegmentClick,
    toolbar,
    legend,
    legendDefaultOpen = false,
    emptyOverlay,
    loading = false,
    apiRef,
    interactive = true,
    label = strings.label,
    minZoom = 0.2,
    maxZoom = 2,
    compactBelow = 0.75,
    hiddenBelow = 0.55,
    layoutOptions,
    className,
    ...rest
  } = props;

  const instructionsId = useId();

  /* -- Expansion ------------------------------------------------------------ */

  const [expandedState, setExpandedState] = useState<ReadonlySet<string> | null>(defaultExpanded ?? null);
  const expanded = expandedProp ?? expandedState;
  const [itemsExpanded, setItemsExpanded] = useState<ReadonlySet<string>>(() => new Set());

  const parentIds = useMemo(() => {
    const ids = new Set(groups.map((g) => g.id));
    const parents = new Set<string>();
    for (const g of groups) if (g.parent && ids.has(g.parent)) parents.add(g.parent);
    return parents;
  }, [groups]);

  const setGroupExpanded = useCallback(
    (id: string, open: boolean) => {
      const base = new Set(expanded ?? parentIds);
      if (open) base.add(id);
      else base.delete(id);
      if (expandedProp === undefined) setExpandedState(base);
      onExpandedChange?.(base);
    },
    [expanded, expandedProp, onExpandedChange, parentIds],
  );

  const toggleItems = useCallback((groupId: string, open: boolean) => {
    setItemsExpanded((prev) => {
      const next = new Set(prev);
      if (open) next.add(groupId);
      else next.delete(groupId);
      return next;
    });
  }, []);

  /* -- Indexes and layout --------------------------------------------------- */

  const groupById = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);

  const itemsByGroup = useMemo(() => {
    const map = new Map<string, HierarchyMapItem[]>();
    for (const item of items) {
      if (!groupById.has(item.group)) continue;
      const list = map.get(item.group);
      if (list) list.push(item);
      else map.set(item.group, [item]);
    }
    return map;
  }, [items, groupById]);

  const { ref: measureRef, size } = useMeasure<HTMLDivElement>();

  // On a narrow viewport a group takes fewer columns, so one group's row of
  // items is never wider than the viewport at the zoom the map opens at when
  // the whole tree cannot fit (hiddenBelow): the opening view then shows the
  // viewer's own group whole instead of clipping its first and last cards.
  const viewportWidth = size?.width ?? 0;
  const columns = useMemo(() => {
    const base = { ...DEFAULT_HIERARCHY_LAYOUT, ...layoutOptions };
    if (!interactive || viewportWidth <= 0 || hiddenBelow <= 0) return base.columns;
    const room = (viewportWidth - FIT_MARGIN * 2) / hiddenBelow - base.padding * 2 + base.itemGap;
    return Math.max(1, Math.min(base.columns, Math.floor(room / (base.itemWidth + base.itemGap))));
  }, [interactive, viewportWidth, hiddenBelow, layoutOptions]);

  const fullLayout = useMemo(
    () =>
      computeHierarchyLayout({
        groups: groups.map((g) => ({ id: g.id, parent: g.parent, itemCount: itemsByGroup.get(g.id)?.length ?? 0 })),
        expanded,
        itemsExpanded,
        options: { maxItemsPerGroup, ...layoutOptions, columns },
      }),
    [groups, itemsByGroup, expanded, itemsExpanded, maxItemsPerGroup, layoutOptions, columns],
  );

  // A miniature that cannot show its items legibly shows the tree of
  // titles instead: every group a title bar, the levels close together, so
  // the whole tree reads top-down in a small frame (16 §4.6: below 35% a
  // frame keeps only its title bar). Fitting the item layout would shrink
  // the title bars below their text, and centring on the viewer's group cut
  // off the top of a deep tree.
  const overview = useMemo(() => {
    if (interactive || !size || size.width <= 0 || size.height <= 0) return null;
    const c = fullLayout.content;
    if (c.width <= 0 || c.height <= 0) return null;
    const fits = Math.min((size.width - MINI_MARGIN * 2) / c.width, (size.height - MINI_MARGIN * 2) / c.height);
    if (fits >= hiddenBelow) return null;
    // The widest title bars whose tree is still bounded by the height, so
    // names truncate as little as the frame allows.
    let chosen = null;
    for (const minGroupWidth of OVERVIEW_WIDTHS) {
      chosen = computeHierarchyLayout({
        groups: groups.map((g) => ({ id: g.id, parent: g.parent, itemCount: 0 })),
        expanded,
        options: { maxItemsPerGroup, ...layoutOptions, columns, ...OVERVIEW_LAYOUT, minGroupWidth },
      });
      const o = chosen.content;
      if ((size.width - MINI_MARGIN * 2) / o.width >= (size.height - MINI_MARGIN * 2) / o.height) break;
    }
    return chosen;
  }, [interactive, size, fullLayout, hiddenBelow, groups, expanded, maxItemsPerGroup, layoutOptions, columns]);
  const layout = overview ?? fullLayout;

  /* -- Viewport ------------------------------------------------------------- */

  const viewportRef = useRef<HTMLDivElement | null>(null);
  const setViewportNode = useCallback(
    (node: HTMLDivElement | null) => {
      viewportRef.current = node;
      measureRef(node);
    },
    [measureRef],
  );

  const [view, setView] = useState<View | null>(null);
  const viewRef = useRef<View | null>(null);
  viewRef.current = view;
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const overviewRef = useRef(false);
  overviewRef.current = overview !== null;
  const sizeRef = useRef(size);
  sizeRef.current = size;
  /** Set once the user pans or zooms; until then a resize re-fits. */
  const userMovedRef = useRef(false);
  const [animating, setAnimating] = useState(false);
  const animTimer = useRef<number | undefined>(undefined);

  const animate = useCallback(() => {
    setAnimating(true);
    window.clearTimeout(animTimer.current);
    animTimer.current = window.setTimeout(() => setAnimating(false), 320);
  }, []);
  useEffect(() => () => window.clearTimeout(animTimer.current), []);

  const margin = interactive ? FIT_MARGIN : MINI_MARGIN;
  // The room kept clear at the bottom of the view: the margin, or more when
  // the legend's toggle sits in the bottom corner, so a fitted or centred
  // tree never ends under it (web/handoff-view: it covered E's title bar).
  const legendRef = useRef<HTMLDivElement | null>(null);
  const endRoom = useCallback((): number => {
    const toggle = legendRef.current?.querySelector<HTMLElement>('.stratum-hmap__legend-toggle');
    const vp = viewportRef.current;
    if (!toggle || !vp) return margin;
    const room = vp.getBoundingClientRect().bottom - toggle.getBoundingClientRect().top + LEGEND_CLEAR;
    return Math.max(margin, Math.round(room));
  }, [margin]);
  const fitView = useCallback((): View | null => {
    const s = sizeRef.current;
    const l = layoutRef.current;
    if (!s || s.width <= 0 || s.height <= 0) return null;
    const c = l.content;
    if (c.width <= 0 || c.height <= 0) return { x: 0, y: 0, zoom: 1 };
    const end = endRoom();
    const zoom = clamp(
      Math.min((s.width - margin * 2) / c.width, (s.height - margin - end) / c.height),
      minZoom,
      // Title bars stay title bars: never larger than the zoom at which the
      // item layout would have shown its cards.
      Math.min(overviewRef.current ? hiddenBelow : 1, maxZoom),
    );
    return {
      zoom,
      x: placeAxis(s.width, margin, margin, c.x, c.width, c.x + c.width / 2, zoom),
      y: placeAxis(s.height, margin, end, c.y, c.height, c.y + c.height / 2, zoom),
    };
  }, [minZoom, maxZoom, margin, hiddenBelow, endRoom]);

  // The opening view: the whole tree when it fits legibly. When fitting it
  // would shrink it to bare titles, open at the compact zoom instead, centred
  // on the viewer's own group: the neighbourhood first, the rest a pan away.
  // Fit (the button) always fits. Later resizes re-fit only while the user
  // has not moved the view themselves.
  const emphasisId = useMemo(() => groups.find((g) => g.emphasis)?.id ?? null, [groups]);
  const openingView = useCallback((): View | null => {
    const fitted = fitView();
    const s = sizeRef.current;
    if (!fitted || !s) return fitted;
    const l = layoutRef.current;
    if (!interactive) {
      // A miniature cannot be panned. On an axis where even its smallest
      // zoom cannot hold the tree, it centres the viewer's group instead of
      // the middle of the tree, but never pulls an edge of the tree in past
      // the margin: no empty band where more of the tree could show.
      const c = l.content;
      const zoom = fitted.zoom;
      const anchor = (emphasisId && l.byId.get(emphasisId)) || l.groups[0];
      if (!anchor) return fitted;
      return {
        zoom,
        x: placeAxis(s.width, margin, margin, c.x, c.width, anchor.x + anchor.width / 2, zoom),
        y: placeAxis(s.height, margin, margin, c.y, c.height, anchor.y + anchor.height / 2, zoom),
      };
    }
    if (fitted.zoom >= hiddenBelow) return fitted;
    const anchor = (emphasisId && l.byId.get(emphasisId)) || l.groups[0];
    if (!anchor) return fitted;
    const zoom = clamp(hiddenBelow, minZoom, maxZoom);
    const cx = anchor.x + anchor.width / 2;
    // Keep the top of the tree in view when the anchor is near it.
    const top = Math.max(l.content.y, anchor.y + anchor.height / 2 - (s.height / 2 - FIT_MARGIN) / zoom);
    return {
      zoom,
      x: Math.round(s.width / 2 - cx * zoom),
      y: Math.round(FIT_MARGIN - top * zoom),
    };
  }, [fitView, interactive, hiddenBelow, emphasisId, minZoom, maxZoom, margin]);

  // Whether the view, when it was set, showed the whole tree. centerOn keeps
  // a whole tree whole; it does not undo an operator's zooming in.
  const wholeRef = useRef(false);
  useEffect(() => {
    const s = sizeRef.current;
    const c = layoutRef.current.content;
    wholeRef.current = !!view && !!s && c.width > 0 && c.height > 0
      && view.x + c.x * view.zoom >= -1 && view.y + c.y * view.zoom >= -1
      && view.x + (c.x + c.width) * view.zoom <= s.width + 1 && view.y + (c.y + c.height) * view.zoom <= s.height + 1;
  }, [view]);

  // What centerOn centred last, and when: a resize right after it (a docked
  // drawer narrowing the map) centres the same things again in the new size.
  const centredRef = useRef<{ ids: readonly string[]; at: number } | null>(null);
  const recentreRef = useRef<((ids: readonly string[]) => void) | null>(null);
  useLayoutEffect(() => {
    if (!size) return;
    if (viewRef.current && userMovedRef.current && interactive) {
      const centred = centredRef.current;
      if (centred && performance.now() - centred.at < RECENTRE_WINDOW_MS) recentreRef.current?.(centred.ids);
      return;
    }
    const next = openingView();
    if (next) setView(next);
  }, [size, fitView, openingView, interactive, layout.content.width, layout.content.height]);

  const zoomAbout = useCallback(
    (factor: number, anchor: Point | null) => {
      setView((prev) => {
        if (!prev) return prev;
        const zoom = clamp(prev.zoom * factor, minZoom, maxZoom);
        if (zoom === prev.zoom) return prev;
        const s = sizeRef.current;
        const a = anchor ?? { x: (s?.width ?? 0) / 2, y: (s?.height ?? 0) / 2 };
        const wx = (a.x - prev.x) / prev.zoom;
        const wy = (a.y - prev.y) / prev.zoom;
        return { zoom, x: a.x - wx * zoom, y: a.y - wy * zoom };
      });
      userMovedRef.current = true;
    },
    [minZoom, maxZoom],
  );

  const zoomTo = useCallback(
    (zoom: number) => {
      const current = viewRef.current;
      if (!current) return;
      animate();
      zoomAbout(zoom / current.zoom, null);
    },
    [animate, zoomAbout],
  );

  const fit = useCallback(() => {
    const next = fitView();
    if (!next) return;
    animate();
    userMovedRef.current = false;
    setView(next);
  }, [fitView, animate]);

  const rectOfId = useCallback((id: string) => {
    const l = layoutRef.current;
    const node = l.byId.get(id) ?? l.byId.get(placeholderKey(id));
    if (node) return node;
    for (const g of l.groups) {
      const list = itemsRef.current.get(g.id);
      const index = list?.findIndex((i) => i.id === id) ?? -1;
      if (index < 0) continue;
      return g.slots.find((s) => s.index === index) ?? g.slots.find((s) => s.kind === 'more') ?? g;
    }
    return null;
  }, []);
  const itemsRef = useRef(itemsByGroup);
  itemsRef.current = itemsByGroup;

  const centerOn = useCallback(
    (id: string | readonly string[]) => {
      const ids = typeof id === 'string' ? [id] : id;
      centredRef.current = { ids, at: performance.now() };
      const rects = ids.map(rectOfId).filter((r): r is NonNullable<typeof r> => r !== null);
      const last = ids.length ? rectOfId(ids[ids.length - 1]!) : null;
      const s = sizeRef.current;
      if (!last || !s) return;
      const x0 = Math.min(...rects.map((r) => r.x));
      const y0 = Math.min(...rects.map((r) => r.y));
      const union = { x: x0, y: y0,
        width: Math.max(...rects.map((r) => r.x + r.width)) - x0,
        height: Math.max(...rects.map((r) => r.y + r.height)) - y0 };
      animate();
      userMovedRef.current = true;
      const end = endRoom();
      setView((prev) => {
        const current = prev?.zoom ?? 1;
        const roomX = s.width - FIT_MARGIN * 2;
        const roomY = s.height - FIT_MARGIN - end;
        // Zoom out as far as the cards stay cards (compact, not bare
        // titles) to hold them together: a docked drawer that narrowed the
        // map must not leave the rest of the chosen card's group under it.
        const fits = Math.min(roomX / union.width, roomY / union.height);
        const legible = Math.max(minZoom, hiddenBelow);
        const together = fits >= current || fits >= legible;
        let zoom = together ? Math.min(current, fits) : current;
        const r = together ? union : last;
        // No group cut in half at an edge when the tree fits: a docked
        // drawer that narrowed the map left the outer realms half under the
        // side edge (web/handoff-view, web/flow-on-map), and centring the
        // chosen cards down left the bottom realm under the bottom edge with
        // an empty band above the top one. A tree that was whole stays whole
        // when it fits at a zoom where the cards keep their detail; across,
        // it is centred when its width fits at a legible zoom. On an axis
        // where it still does not fit, the chosen cards are centred without
        // pulling an end of the tree in past the margin.
        const content = layoutRef.current.content;
        const across = content.width > 0 ? roomX / content.width : 0;
        const down = content.height > 0 ? roomY / content.height : 0;
        const whole = Math.min(across, down);
        const density = (z: number) => densityFor(z, compactBelow, hiddenBelow);
        if (wholeRef.current && whole >= minZoom && (whole >= zoom || density(whole) === density(zoom))) zoom = Math.min(zoom, whole);
        else if (across >= legible) zoom = Math.min(zoom, across);
        return {
          zoom,
          x: placeAxis(s.width, FIT_MARGIN, FIT_MARGIN, content.x, content.width, r.x + r.width / 2, zoom),
          y: placeAxis(s.height, FIT_MARGIN, end, content.y, content.height, r.y + r.height / 2, zoom),
        };
      });
    },
    [rectOfId, animate, minZoom, hiddenBelow, compactBelow, endRoom],
  );
  recentreRef.current = centerOn;

  // A focus request can arrive before the layout that contains the item (the
  // caller expanded its subtree in the same tick), so it waits for a layout
  // in which the card exists.
  const pendingFocus = useRef<string | null>(null);
  const planeRef = useRef<HTMLDivElement | null>(null);
  const tryFocus = useCallback(() => {
    const id = pendingFocus.current;
    if (!id) return;
    const el = planeRef.current?.querySelector<HTMLElement>(`[data-hmap-item="${cssEscape(id)}"]`);
    if (!el) return;
    pendingFocus.current = null;
    centerOn(id);
    el.focus({ preventScroll: true });
  }, [centerOn]);
  useEffect(() => {
    tryFocus();
  });

  useImperativeHandle(
    apiRef,
    () => ({
      fitToContent: fit,
      centerOn,
      zoomBy: (factor: number) => {
        animate();
        zoomAbout(factor, null);
      },
      zoomTo,
      getZoom: () => viewRef.current?.zoom ?? 1,
      focusItem: (id: string) => {
        pendingFocus.current = id;
        tryFocus();
      },
    }),
    [fit, centerOn, animate, zoomAbout, zoomTo, tryFocus],
  );

  /* -- Wheel, pointer, keyboard -------------------------------------------- */

  useEffect(() => {
    const el = viewportRef.current;
    if (!el || !interactive) return undefined;
    const onWheel = (event: WheelEvent) => {
      if ((event.target as Element | null)?.closest?.('[data-hmap-nopan]')) return;
      event.preventDefault();
      const unit = event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? 400 : 1;
      const factor = Math.exp((-event.deltaY * unit) / (event.ctrlKey ? 120 : 480));
      const box = el.getBoundingClientRect();
      zoomAbout(factor, { x: event.clientX - box.left, y: event.clientY - box.top });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [interactive, zoomAbout]);

  const gesture = useRef<
    | { kind: 'pan'; id: number; sx: number; sy: number; start: View; moved: boolean }
    | { kind: 'pinch'; a: number; b: number; d0: number; start: View; mid: Point }
    | null
  >(null);
  const pointers = useRef(new Map<number, Point>());
  const suppressClick = useRef(false);
  const [panning, setPanning] = useState(false);

  const localPoint = (clientX: number, clientY: number): Point => {
    const box = viewportRef.current?.getBoundingClientRect();
    return { x: clientX - (box?.left ?? 0), y: clientY - (box?.top ?? 0) };
  };

  const onPointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (!interactive || !view) return;
    if (event.button !== 0 && event.pointerType === 'mouse') return;
    if ((event.target as Element).closest('[data-hmap-nopan]')) return;
    pointers.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
    if (pointers.current.size === 2) {
      const [p, q] = [...pointers.current.entries()];
      const a = localPoint(p![1].x, p![1].y);
      const b = localPoint(q![1].x, q![1].y);
      gesture.current = {
        kind: 'pinch',
        a: p![0],
        b: q![0],
        d0: Math.max(1, Math.hypot(b.x - a.x, b.y - a.y)),
        start: view,
        mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 },
      };
      return;
    }
    gesture.current = { kind: 'pan', id: event.pointerId, sx: event.clientX, sy: event.clientY, start: view, moved: false };
  };

  const onPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const g = gesture.current;
    if (!g) return;
    if (pointers.current.has(event.pointerId)) {
      pointers.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
    }
    if (g.kind === 'pinch') {
      const pa = pointers.current.get(g.a);
      const pb = pointers.current.get(g.b);
      if (!pa || !pb) return;
      const a = localPoint(pa.x, pa.y);
      const b = localPoint(pb.x, pb.y);
      const zoom = clamp((g.start.zoom * Math.hypot(b.x - a.x, b.y - a.y)) / g.d0, minZoom, maxZoom);
      const wx = (g.mid.x - g.start.x) / g.start.zoom;
      const wy = (g.mid.y - g.start.y) / g.start.zoom;
      userMovedRef.current = true;
      setView({ zoom, x: g.mid.x - wx * zoom, y: g.mid.y - wy * zoom });
      return;
    }
    if (event.pointerId !== g.id) return;
    const dx = event.clientX - g.sx;
    const dy = event.clientY - g.sy;
    if (!g.moved) {
      if (Math.hypot(dx, dy) < DRAG_THRESHOLD) return;
      g.moved = true;
      setPanning(true);
      viewportRef.current?.setPointerCapture(event.pointerId);
    }
    userMovedRef.current = true;
    setView({ zoom: g.start.zoom, x: g.start.x + dx, y: g.start.y + dy });
  };

  const endPointer = (event: ReactPointerEvent<HTMLDivElement>) => {
    pointers.current.delete(event.pointerId);
    const g = gesture.current;
    if (g?.kind === 'pan' && g.id === event.pointerId) {
      if (g.moved) suppressClick.current = true;
      gesture.current = null;
      setPanning(false);
    } else if (g?.kind === 'pinch' && pointers.current.size < 2) {
      suppressClick.current = true;
      gesture.current = null;
    }
  };

  const onClickCapture = (event: ReactMouseEvent<HTMLDivElement>) => {
    if (!suppressClick.current) return;
    suppressClick.current = false;
    event.preventDefault();
    event.stopPropagation();
  };

  const onViewportKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (!interactive || event.altKey || event.ctrlKey || event.metaKey) return;
    const target = event.target as HTMLElement;
    if (target.closest('input, textarea, select, [contenteditable="true"]')) return;
    if (event.key === 'Escape' && onClearSelection && selectedItemId != null) {
      event.preventDefault();
      onClearSelection();
    } else if (event.key === '+' || event.key === '=') {
      event.preventDefault();
      animate();
      zoomAbout(1.25, null);
    } else if (event.key === '-' || event.key === '_') {
      event.preventDefault();
      animate();
      zoomAbout(0.8, null);
    } else if (event.key === '0') {
      event.preventDefault();
      fit();
    }
  };

  // Keep a focused control on screen: Tab may land on a card far outside the
  // current view, and a focus ring nobody can see is no focus indicator.
  const onPlaneFocus = (event: ReactFocusEvent<HTMLDivElement>) => {
    if (!interactive) return;
    const vp = viewportRef.current;
    const target = event.target as HTMLElement;
    if (!vp || !target.getBoundingClientRect) return;
    const box = vp.getBoundingClientRect();
    const r = target.getBoundingClientRect();
    const margin = 24;
    let dx = 0;
    let dy = 0;
    if (r.left < box.left + margin) dx = box.left + margin - r.left;
    else if (r.right > box.right - margin) dx = Math.max(box.right - margin - r.right, box.left + margin - r.left);
    if (r.top < box.top + margin) dy = box.top + margin - r.top;
    else if (r.bottom > box.bottom - margin) dy = Math.max(box.bottom - margin - r.bottom, box.top + margin - r.top);
    if (dx === 0 && dy === 0) return;
    animate();
    setView((prev) => (prev ? { ...prev, x: prev.x + dx, y: prev.y + dy } : prev));
  };

  /* -- Derived render state -------------------------------------------------- */

  const zoom = view?.zoom ?? 1;
  const density = overview ? 'hidden' : densityFor(zoom, compactBelow, hiddenBelow);
  // Title bars sit closer than cards do; the cut's words still go between
  // two levels when the gap holds them on screen.
  const cutLabels = density !== 'hidden' || layout.options.levelGap * zoom >= CUT_LABEL_ROOM;
  const k = contentScale(zoom);

  const routes = useMemo(
    () => buildRoutes(layout, overlays ?? [], itemsByGroup, groupById, density === 'hidden'),
    [layout, overlays, itemsByGroup, groupById, density],
  );

  const isEmpty = groups.length === 0;
  const showSkeleton = loading && isEmpty;
  const [legendOpen, setLegendOpen] = useState(legendDefaultOpen);

  // A narrow map keeps one toolbar row (16 §11 item 20): the zoom controls
  // fold into a menu behind the zoom readout.
  const compactControls = interactive && (size?.width ?? Infinity) < COMPACT_CONTROLS_BELOW;
  const zoomControls = !interactive ? null : compactControls ? (
    <div className="stratum-hmap__zoom" data-hmap-nopan="">
      <Menu placement="bottom-end" trigger={
        <Button variant="ghost" size="sm" className="stratum-hmap__zoom-value" iconEnd={<ChevronDown />} aria-label={strings.zoomMenu(Math.round(zoom * 100))}>
          {Math.round(zoom * 100)}%
        </Button>}>
        <MenuItem icon={<IconPlus />} disabled={zoom >= maxZoom - 1e-6} onSelect={() => { animate(); zoomAbout(1.25, null); }}>{strings.zoomIn}</MenuItem>
        <MenuItem icon={<IconMinus />} disabled={zoom <= minZoom + 1e-6} onSelect={() => { animate(); zoomAbout(0.8, null); }}>{strings.zoomOut}</MenuItem>
        <MenuItem onSelect={() => zoomTo(1)}>{strings.zoomReset(Math.round(zoom * 100))}</MenuItem>
        <MenuItem icon={<IconFit />} onSelect={fit}>{strings.fitLabel}</MenuItem>
      </Menu>
    </div>
  ) : (
    <div className="stratum-hmap__zoom" role="group" aria-label={label} data-hmap-nopan="">
      <Button variant="ghost" size="sm" iconOnly icon={<IconMinus />} aria-label={strings.zoomOut} title={strings.zoomOut} onClick={() => { animate(); zoomAbout(0.8, null); }} disabled={zoom <= minZoom + 1e-6} />
      <Button variant="ghost" size="sm" className="stratum-hmap__zoom-value" aria-label={strings.zoomReset(Math.round(zoom * 100))} onClick={() => zoomTo(1)}>
        {Math.round(zoom * 100)}%
      </Button>
      <Button variant="ghost" size="sm" iconOnly icon={<IconPlus />} aria-label={strings.zoomIn} title={strings.zoomIn} onClick={() => { animate(); zoomAbout(1.25, null); }} disabled={zoom >= maxZoom - 1e-6} />
      <span className="stratum-hmap__zoom-rule" aria-hidden="true" />
      <Button variant="ghost" size="sm" icon={<IconFit />} aria-label={strings.fitLabel} title={strings.fitLabel} onClick={fit}>
        {strings.fit}
      </Button>
    </div>
  );

  const planeStyle: CSSProperties & Record<`--${string}`, string | number> = {
    width: layout.width,
    height: layout.height,
    transform: view ? `translate(${view.x}px, ${view.y}px) scale(${view.zoom})` : undefined,
    visibility: view ? undefined : 'hidden',
    '--hm-k': k,
  };

  const contentRect = layout.content;

  return (
    <div
      {...rest}
      ref={ref}
      data-stratum="hierarchy-map"
      data-interactive={interactive || undefined}
      className={clsx('stratum-hmap', className)}
    >
      {toolbar != null && (
        <div className="stratum-hmap__toolbar" data-compact={compactControls || undefined}>
          <div className="stratum-hmap__tools">{toolbar}</div>
          {zoomControls}
        </div>
      )}

      <div
        ref={setViewportNode}
        className="stratum-hmap__viewport"
        role="region"
        aria-label={label}
        aria-roledescription={strings.roleDescription}
        aria-describedby={interactive ? instructionsId : undefined}
        aria-busy={loading || undefined}
        data-panning={panning || undefined}
        data-density={density}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endPointer}
        onPointerCancel={endPointer}
        onClickCapture={onClickCapture}
        onKeyDown={onViewportKeyDown}
      >
        {interactive && (
          <span id={instructionsId} className="stratum-visually-hidden">
            {strings.instructions}
          </span>
        )}

        {!isEmpty && (
          <div
            ref={planeRef}
            className="stratum-hmap__plane"
            style={planeStyle}
            data-animating={animating || undefined}
            onFocus={onPlaneFocus}
          >
            <MapScene
              layout={layout}
              groups={groupById}
              itemsByGroup={itemsByGroup}
              density={density}
              cutLabels={cutLabels}
              interactive={interactive}
              selectedItemId={selectedItemId}
              onItemClick={onItemClick}
              onGroupHeaderClick={onGroupHeaderClick}
              setGroupExpanded={setGroupExpanded}
              toggleItems={toggleItems}
            />
            {routes.length > 0 && (
              <OverlayLayer
                layout={layout}
                routes={routes}
                k={k}
                density={density}
                interactive={interactive}
                onSegmentClick={onOverlaySegmentClick}
              />
            )}
            {emptyOverlay != null && (
              <div
                className="stratum-hmap__caption stratum-hmap__scaled"
                style={{ left: contentRect.x + contentRect.width / 2, top: contentRect.y + contentRect.height + 40 }}
              >
                {emptyOverlay}
              </div>
            )}
          </div>
        )}

        {showSkeleton && <MapSkeleton label={strings.loading} />}

        {isEmpty && !loading && (
          <div className="stratum-hmap__empty">{emptyOverlay ?? strings.empty}</div>
        )}

        {toolbar == null && zoomControls && !isEmpty && (
          <div className="stratum-hmap__float-controls">{zoomControls}</div>
        )}

        {legend != null && !isEmpty && (
          <div ref={legendRef} className="stratum-hmap__legend" data-open={legendOpen || undefined} data-hmap-nopan="">
            {legendOpen && <div className="stratum-hmap__legend-body">{legend}</div>}
            <Button
              variant="ghost"
              size="sm"
              icon={legendOpen ? <ChevronDown /> : <ChevronRight />}
              aria-expanded={legendOpen}
              onClick={() => setLegendOpen((v) => !v)}
              className="stratum-hmap__legend-toggle"
            >
              {strings.legend}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
});

/* -------------------------------------------------------------------------- */
/* Scene: frames, cards, connectors. Memoised so pan and zoom skip it.         */

interface MapSceneProps {
  layout: HierarchyLayout;
  groups: Map<string, HierarchyMapGroup>;
  itemsByGroup: Map<string, HierarchyMapItem[]>;
  density: HierarchyDensity;
  interactive: boolean;
  selectedItemId: string | null;
  onItemClick?: HierarchyMapProps['onItemClick'];
  onGroupHeaderClick?: HierarchyMapProps['onGroupHeaderClick'];
  setGroupExpanded: (id: string, open: boolean) => void;
  toggleItems: (id: string, open: boolean) => void;
  /** Whether the last-layer cuts carry their words. */
  cutLabels: boolean;
}

const MapScene = memo(function MapScene(props: MapSceneProps) {
  const strings = useStratumStrings().hierarchyMap;
  const { layout, groups, itemsByGroup, density, interactive } = props;
  const o = layout.options;

  // Group ids by their connector target, for the boundary markers.
  const markers = layout.connectors
    .filter((c) => !c.toPlaceholder && groups.get(c.to)?.boundaryAbove === 'cut')
    .map((c) => {
      const last = c.points[c.points.length - 1]!;
      // The words go on the side away from the parent's stem: where the cut
      // sits on the bus (a miniature's close levels), the other side is the
      // bus running on to the parent, and the words hid it.
      const side = last.x < c.points[0]!.x - 1 ? 'before' : 'after';
      return { id: c.to, x: last.x, y: last.y - Math.min(24, o.levelGap / 2), side };
    });

  return (
    <>
      <svg
        className="stratum-hmap__links"
        width={layout.width}
        height={layout.height}
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        aria-hidden="true"
        focusable="false"
      >
        {layout.connectors.map((c) => {
          const dashed = c.toPlaceholder || groups.get(c.to)?.connector === 'dashed';
          return (
            <path
              key={c.id}
              d={roundedPath(c.points, 12)}
              className="stratum-hmap__link"
              data-dashed={dashed || undefined}
              vectorEffect="non-scaling-stroke"
            />
          );
        })}
      </svg>

      {/* The cut keeps its size at every zoom, like the text: drawn in the
          plane's units it shrank to a few pixels in a miniature. */}
      {markers.map((m) => (
        <span key={`cut-${m.id}`} className="stratum-hmap__cut stratum-hmap__scaled" style={{ left: m.x, top: m.y }} aria-hidden="true">
          <svg viewBox="0 0 24 12" width="24" height="12" focusable="false">
            <path d="M2 3h20M2 9h20" />
          </svg>
        </span>
      ))}

      {/* The words beside the cut, wherever the gap between the levels has
          room for them: a miniature's bare double bar said nothing to
          someone who had not opened the full map's legend. */}
      {props.cutLabels && markers.map((m) => {
        const g = groups.get(m.id);
        return (
          <div
            key={`cut-label-${m.id}`}
            className="stratum-hmap__cut-label stratum-hmap__scaled stratum-hmap__scaled--start"
            data-side={m.side}
            style={{ left: m.x, top: m.y }}
          >
            {g?.boundaryLabel ?? strings.boundary}
          </div>
        );
      })}

      {layout.groups.map((placed) => {
        const group = groups.get(placed.id);
        if (!group) return null;
        return (
          <GroupFrame
            key={placed.id}
            placed={placed}
            group={group}
            items={itemsByGroup.get(placed.id) ?? []}
            density={density}
            interactive={interactive}
            selectedItemId={props.selectedItemId}
            onItemClick={props.onItemClick}
            onGroupHeaderClick={props.onGroupHeaderClick}
            toggleItems={props.toggleItems}
            headerHeight={o.headerHeight}
          />
        );
      })}

      {layout.placeholders.map((ph) => (
        <Placeholder
          key={`ph-${ph.groupId}`}
          placeholder={ph}
          group={groups.get(ph.groupId)}
          density={density}
          interactive={interactive}
          onExpand={() => props.setGroupExpanded(ph.groupId, true)}
        />
      ))}

      {interactive &&
        density === 'full' &&
        layout.stems.map((stem) => {
          const g = groups.get(stem.groupId);
          if (!g) return null;
          return (
            <button
              key={`stem-${stem.groupId}`}
              type="button"
              className="stratum-hmap__stem stratum-hmap__scaled"
              style={{ left: stem.x, top: stem.y }}
              aria-label={strings.collapse(stem.childCount, g.label)}
              aria-expanded
              onClick={() => props.setGroupExpanded(stem.groupId, false)}
            >
              <ChevronDown />
              <span>{strings.subgroups(stem.childCount)}</span>
            </button>
          );
        })}
    </>
  );
});

interface GroupFrameProps {
  placed: PlacedGroup;
  group: HierarchyMapGroup;
  items: HierarchyMapItem[];
  density: HierarchyDensity;
  interactive: boolean;
  selectedItemId: string | null;
  onItemClick?: HierarchyMapProps['onItemClick'];
  onGroupHeaderClick?: HierarchyMapProps['onGroupHeaderClick'];
  toggleItems: (id: string, open: boolean) => void;
  headerHeight: number;
}

function GroupFrame(props: GroupFrameProps) {
  const strings = useStratumStrings().hierarchyMap;
  const { placed, group, items, density, interactive, selectedItemId, headerHeight } = props;
  const headerId = useId();
  const headerClickable = interactive && props.onGroupHeaderClick !== undefined;

  const frameStyle: CSSProperties = {
    left: placed.x,
    top: placed.y,
    width: placed.width,
    height: placed.height,
  };

  // A compact frame keeps its rich title bar: the text keeps its size, and
  // a bar too narrow for it drops the meta first (the header's container
  // queries), so a miniature at compact zoom still says its tier and how
  // many are online instead of a bare name beside a fuller neighbour.
  const headerContent = group.header ?? <span className="stratum-hmap__title">{group.label}</span>;

  const HeaderTag = headerClickable ? 'button' : 'div';
  const headerStyle = {
    height: density === 'hidden' ? placed.height : headerHeight,
    '--_w': `${placed.width}px`,
    '--_h': `${density === 'hidden' ? placed.height : headerHeight}px`,
  } as CSSProperties;

  // Arrow keys within the group: left/right by one, up/down by a row, Home and
  // End to the ends. Up from the first row lands on the title bar.
  const onKeyDown = (event: ReactKeyboardEvent<HTMLElement>) => {
    const target = event.target as HTMLElement;
    const section = target.closest('[data-hmap-group]');
    if (!section) return;
    const slotAttr = target.getAttribute('data-hmap-slot');
    const isHeader = target.hasAttribute('data-hmap-header');
    if (slotAttr === null && !isHeader) return;
    const count = placed.slots.length;
    const cols = placed.columns;
    const current = isHeader ? -1 : Number(slotAttr);
    let next: number | null = null;
    switch (event.key) {
      case 'ArrowRight':
        next = current + 1 < count ? current + 1 : null;
        break;
      case 'ArrowLeft':
        next = current - 1 >= 0 ? current - 1 : current === 0 ? -1 : null;
        break;
      case 'ArrowDown':
        next = isHeader ? (count > 0 ? 0 : null) : current + cols < count ? current + cols : null;
        break;
      case 'ArrowUp':
        next = isHeader ? null : current - cols >= 0 ? current - cols : -1;
        break;
      case 'Home':
        next = count > 0 ? 0 : null;
        break;
      case 'End':
        next = count > 0 ? count - 1 : null;
        break;
      default:
        return;
    }
    event.preventDefault();
    if (next === null) return;
    const el =
      next === -1
        ? section.querySelector<HTMLElement>('[data-hmap-header]')
        : section.querySelector<HTMLElement>(`[data-hmap-slot="${next}"]`);
    el?.focus();
  };

  return (
    <section
      className="stratum-hmap__group"
      style={frameStyle}
      aria-labelledby={headerId}
      data-hmap-group={group.id}
      data-emphasis={group.emphasis || undefined}
      data-muted={group.muted || undefined}
      data-density={density}
      onKeyDown={interactive ? onKeyDown : undefined}
    >
      <HeaderTag
        {...(headerClickable ? { type: 'button' as const } : {})}
        id={headerId}
        className="stratum-hmap__header"
        style={headerStyle}
        data-hmap-header=""
        data-clickable={headerClickable || undefined}
        aria-label={headerClickable ? group.label : undefined}
        onClick={headerClickable ? (event: ReactMouseEvent<HTMLElement>) => props.onGroupHeaderClick?.(group, event) : undefined}
      >
        <span className="stratum-hmap__fit" data-hidden-density={density === 'hidden' || undefined}>
          {density === 'hidden' ? <span className="stratum-hmap__overview-title">{group.label}</span> : headerContent}
        </span>
        {!headerClickable && <span className="stratum-visually-hidden">{group.label}</span>}
      </HeaderTag>

      {density !== 'hidden' &&
        placed.slots.map((slot, i) => (
          <Slot
            key={slot.kind === 'item' ? (items[slot.index]?.id ?? `i${i}`) : slot.kind}
            slot={slot}
            position={i}
            placed={placed}
            item={slot.kind === 'item' ? items[slot.index] : undefined}
            group={group}
            density={density}
            interactive={interactive}
            selected={slot.kind === 'item' && items[slot.index]?.id === selectedItemId}
            onItemClick={props.onItemClick}
            toggleItems={props.toggleItems}
          />
        ))}

      {density !== 'hidden' && placed.slots.length === 0 && (
        <div
          className="stratum-hmap__group-empty stratum-hmap__scaled stratum-hmap__scaled--start"
          style={{ left: placed.body.x - placed.x, top: placed.body.y - placed.y + placed.body.height / 2 }}
        >
          {strings.emptyGroup}
        </div>
      )}
    </section>
  );
}

interface SlotProps {
  slot: PlacedSlot;
  position: number;
  placed: PlacedGroup;
  item: HierarchyMapItem | undefined;
  group: HierarchyMapGroup;
  density: HierarchyDensity;
  interactive: boolean;
  selected: boolean;
  onItemClick?: HierarchyMapProps['onItemClick'];
  toggleItems: (id: string, open: boolean) => void;
}

function Slot({ slot, position, placed, item, group, density, interactive, selected, onItemClick, toggleItems }: SlotProps) {
  const strings = useStratumStrings().hierarchyMap;
  const style = {
    left: slot.x - placed.x,
    top: slot.y - placed.y,
    width: slot.width,
    height: slot.height,
    '--_w': `${slot.width}px`,
    '--_h': `${slot.height}px`,
  } as CSSProperties;

  if (slot.kind !== 'item') {
    const more = slot.kind === 'more';
    const text = more ? strings.moreItems(placed.hiddenItemCount) : strings.showFewer;
    const Tag = interactive ? 'button' : 'div';
    return (
      <Tag
        {...(interactive ? { type: 'button' as const } : {})}
        className="stratum-hmap__item stratum-hmap__overflow"
        style={style}
        data-hmap-slot={position}
        data-kind={slot.kind}
        aria-label={more ? strings.moreItemsLabel(placed.hiddenItemCount, group.label) : strings.showFewerLabel(group.label)}
        onClick={interactive ? () => toggleItems(placed.id, more) : undefined}
      >
        <span className="stratum-hmap__fit stratum-hmap__fit--centre">{text}</span>
      </Tag>
    );
  }

  if (!item) return null;
  const Tag = interactive ? 'button' : 'div';
  return (
    <Tag
      {...(interactive ? { type: 'button' as const, 'aria-pressed': onItemClick ? selected : undefined } : {})}
      className="stratum-hmap__item"
      style={style}
      data-hmap-slot={position}
      data-hmap-item={item.id}
      data-selected={selected || undefined}
      data-muted={item.muted || undefined}
      aria-label={item.label}
      onClick={interactive && onItemClick ? (event: ReactMouseEvent<HTMLElement>) => onItemClick(item, event) : undefined}
    >
      <span className="stratum-hmap__fit" data-density={density}>
        {item.render(density)}
      </span>
    </Tag>
  );
}

function Placeholder({
  placeholder,
  group,
  density,
  interactive,
  onExpand,
}: {
  placeholder: PlacedPlaceholder;
  group: HierarchyMapGroup | undefined;
  density: HierarchyDensity;
  interactive: boolean;
  onExpand: () => void;
}) {
  const strings = useStratumStrings().hierarchyMap;
  const summary = strings.collapsedSummary(placeholder.groupCount, placeholder.itemCount);
  const Tag = interactive ? 'button' : 'div';
  const style = {
    left: placeholder.x,
    top: placeholder.y,
    width: placeholder.width,
    height: placeholder.height,
    '--_w': `${placeholder.width}px`,
    '--_h': `${placeholder.height}px`,
  } as CSSProperties;
  return (
    <Tag
      {...(interactive ? { type: 'button' as const, 'aria-expanded': false } : {})}
      className="stratum-hmap__placeholder"
      style={style}
      aria-label={strings.expand(summary, group?.label ?? '')}
      onClick={interactive ? onExpand : undefined}
    >
      <span className="stratum-hmap__fit stratum-hmap__fit--centre">
        {density !== 'hidden' && <ChevronRight />}
        <span className="stratum-hmap__placeholder-text">
          {density === 'full' ? summary : strings.subgroups(placeholder.groupCount)}
        </span>
      </span>
    </Tag>
  );
}

/* -------------------------------------------------------------------------- */
/* Overlays                                                                     */

interface BuiltSegment {
  key: string;
  overlay: HierarchyMapOverlay;
  index: number;
  points: Point[];
  status: HierarchyOverlayStatus;
  label: ReactNode;
  anchor: LabelAnchor | null;
  handoff: boolean;
  fromLabel: string;
  toLabel: string;
}

function buildRoutes(
  layout: HierarchyLayout,
  overlays: readonly HierarchyMapOverlay[],
  itemsByGroup: Map<string, HierarchyMapItem[]>,
  groups: Map<string, HierarchyMapGroup>,
  /** At overview zoom cards are not drawn, so lines run between groups. */
  groupsOnly = false,
): BuiltSegment[] {
  if (overlays.length === 0) return [];
  const itemHome = new Map<string, { group: string; index: number; label: string }>();
  for (const [groupId, list] of itemsByGroup) {
    list.forEach((item, index) => itemHome.set(item.id, { group: groupId, index, label: item.label }));
  }

  const endFor = (id: string): { end: RouteEnd; label: string } | null => {
    const home = itemHome.get(id);
    const groupId = home ? home.group : groups.has(id) ? id : null;
    if (!groupId) return null;
    const placed = layout.byId.get(groupId);
    if (placed && placed.kind === 'group') {
      if (!home || groupsOnly) return { end: { kind: 'group', group: placed }, label: groups.get(id)?.label ?? id };
      const slot =
        placed.slots.find((s) => s.kind === 'item' && s.index === home.index) ??
        placed.slots.find((s) => s.kind === 'more');
      if (!slot) return { end: { kind: 'group', group: placed }, label: home.label };
      return { end: { kind: 'slot', group: placed, slot }, label: home.label };
    }
    // Not placed: inside a collapsed subtree. Walk up to the collapsed group.
    let cursor = groups.get(groupId)?.parent ?? null;
    const seen = new Set<string>();
    while (cursor && !seen.has(cursor)) {
      seen.add(cursor);
      const ph = layout.byId.get(placeholderKey(cursor));
      if (ph && ph.kind === 'placeholder') return { end: { kind: 'placeholder', node: ph }, label: home?.label ?? id };
      cursor = groups.get(cursor)?.parent ?? null;
    }
    return null;
  };

  const out: BuiltSegment[] = [];
  // A label keeps off the boxes and off the tree's own labels: the collapse
  // handle on each open stem and the last-layer mark beside a cut.
  const marks: Rect[] = [
    ...layout.stems.map((st) => ({ x: st.x - STEM_CLEAR + 8, y: st.y - 12, width: (STEM_CLEAR - 8) * 2, height: 24 })),
    ...layout.connectors
      .filter((c) => !c.toPlaceholder && groups.get(c.to)?.boundaryAbove === 'cut')
      .map((c) => {
        const last = c.points[c.points.length - 1]!;
        const y = last.y - Math.min(24, layout.options.levelGap / 4);
        return { x: last.x - 12, y: y - 12, width: 112, height: 24 };
      }),
  ];
  const boxes = [...layout.groups, ...layout.placeholders, ...marks];
  const lanes = overlays.length;
  overlays.forEach((overlay, overlayIndex) => {
    const lane = lanes > 1 ? overlayIndex - (lanes - 1) / 2 : 0;
    const ends = overlay.through.map(endFor);
    let tagPlaced = false;
    for (let i = 0; i + 1 < ends.length; i += 1) {
      const a = ends[i];
      const b = ends[i + 1];
      if (!a || !b) continue;
      if (groupsOnly && a.end.kind === 'group' && b.end.kind === 'group' && a.end.group === b.end.group) continue;
      const raw = routeBetween(layout, a.end, b.end);
      if (raw.length < 2) continue;
      const points = offsetRoute(raw, lane);
      const segment = overlay.segments?.[i];
      const text = segment?.label;
      const anchor = labelAnchor(points, boxes);
      // The tag rides on the first segment whose label sits in free space,
      // so a short first hop inside one group does not bury it among cards.
      const tagHere =
        overlay.tag != null && !tagPlaced && (anchor?.clear || i === ends.length - 2);
      if (tagHere) tagPlaced = true;
      const label =
        tagHere ? (
          <>
            <strong className="stratum-hmap__tag">{overlay.tag}</strong>
            {text != null && <span>{text}</span>}
          </>
        ) : (
          text
        );
      out.push({
        key: `${overlay.id}:${i}`,
        overlay,
        index: i,
        points,
        status: segment?.status ?? 'unknown',
        label,
        anchor,
        handoff: false,
        fromLabel: a.label,
        toLabel: b.label,
      });
    }
    if (overlay.marker === 'handoff' && overlay.handoffGroup) {
      const last = ends[ends.length - 1];
      const target = layout.byId.get(overlay.handoffGroup);
      if (last && target && target.kind === 'group') {
        const raw = routeBetween(layout, last.end, { kind: 'group', group: target });
        if (raw.length >= 2) {
          const points = offsetRoute(raw, lane);
          out.push({
            key: `${overlay.id}:handoff`,
            overlay,
            index: -1,
            points,
            status: 'unknown',
            label: overlay.handoffLabel,
            anchor: labelAnchor(points, boxes),
            handoff: true,
            fromLabel: last.label,
            toLabel: groups.get(target.id)?.label ?? target.id,
          });
        }
      }
    }
  });
  return out;
}

const OverlayLayer = memo(function OverlayLayer({
  layout,
  routes,
  k,
  density,
  interactive,
  onSegmentClick,
}: {
  layout: HierarchyLayout;
  routes: BuiltSegment[];
  k: number;
  density: HierarchyDensity;
  interactive: boolean;
  onSegmentClick?: HierarchyMapProps['onOverlaySegmentClick'];
}) {
  const strings = useStratumStrings().hierarchyMap;
  const statusWord: Record<HierarchyOverlayStatus, string> = {
    ok: strings.statusOk,
    degraded: strings.statusDegraded,
    broken: strings.statusBroken,
    unknown: strings.statusUnknown,
  };
  const clickable = interactive && onSegmentClick !== undefined;
  // Labels are about 104 by 22 screen pixels whatever the zoom, so their
  // world size grows as the map shrinks. Quantised so a smooth zoom does not
  // re-spread on every frame.
  const kq = Math.round(k * 4) / 4;
  const spots = useMemo(
    () => spreadLabels(routes.map((r) => (r.handoff || r.label != null || r.status === 'broken' ? r.anchor : null)), 104 * kq, 22 * kq),
    [routes, kq],
  );
  return (
    <>
      <svg
        className="stratum-hmap__overlays"
        width={layout.width}
        height={layout.height}
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        aria-hidden={clickable ? undefined : true}
        focusable="false"
      >
        {routes.map((r) => {
          const d = roundedPath(r.points, 16);
          const start = r.points[0]!;
          const end = r.points[r.points.length - 1]!;
          return (
            <g
              key={r.key}
              className="stratum-hmap__route"
              data-status={r.status}
              data-handoff={r.handoff || undefined}
              data-standby={r.overlay.standby || undefined}
            >
              <path d={d} className="stratum-hmap__route-halo" vectorEffect="non-scaling-stroke" />
              <path d={d} className="stratum-hmap__route-line" vectorEffect="non-scaling-stroke" />
              {!r.handoff && (r.status === 'ok' || r.status === 'degraded') && !r.overlay.standby && (
                <path d={d} className="stratum-hmap__route-flow" vectorEffect="non-scaling-stroke" />
              )}
              {!r.handoff && <circle cx={start.x} cy={start.y} r={3.5} className="stratum-hmap__route-end" />}
              <circle cx={end.x} cy={end.y} r={3.5} className="stratum-hmap__route-end" />
              {clickable && !r.handoff && (
                <path
                  d={d}
                  className="stratum-hmap__route-hit"
                  vectorEffect="non-scaling-stroke"
                  role="button"
                  tabIndex={0}
                  aria-label={strings.segment(r.fromLabel, r.toLabel, statusWord[r.status])}
                  onClick={() => onSegmentClick?.(r.overlay, r.index)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault();
                      onSegmentClick?.(r.overlay, r.index);
                    }
                  }}
                />
              )}
            </g>
          );
        })}
      </svg>
      {density !== 'hidden' &&
        routes.map((r, index) => {
          const spot = spots[index];
          if (!r.anchor || !spot) return null;
          const broken = r.status === 'broken';
          if (r.handoff) {
            const start = r.points[0]!;
            return (
              <div key={`${r.key}-label`}>
                <span
                  className="stratum-hmap__handoff-mark stratum-hmap__scaled"
                  style={{ left: start.x, top: start.y }}
                  aria-hidden="true"
                >
                  ⇒
                </span>
                <span
                  className="stratum-hmap__route-label stratum-hmap__scaled"
                  data-status="unknown"
                  data-handoff=""
                  style={{ left: spot.x, top: spot.y }}
                >
                  {r.label ?? strings.handoff}
                </span>
              </div>
            );
          }
          if (r.label == null && !broken) return null;
          return (
            <span
              key={`${r.key}-label`}
              className="stratum-hmap__route-label stratum-hmap__scaled"
              data-status={r.status}
              data-standby={r.overlay.standby || undefined}
              style={{ left: spot.x, top: spot.y }}
            >
              {broken && (
                <span className="stratum-hmap__route-x" aria-hidden="true">
                  ×
                </span>
              )}
              {r.label}
              <span className="stratum-visually-hidden">{statusWord[r.status]}</span>
            </span>
          );
        })}
    </>
  );
});

/* -------------------------------------------------------------------------- */

function MapSkeleton({ label }: { label: string }) {
  return (
    <div className="stratum-hmap__skeleton" aria-hidden="false">
      <span className="stratum-visually-hidden" role="status">
        {label}
      </span>
      <div className="stratum-hmap__skeleton-frame" data-root="">
        <Skeleton width="45%" height={12} />
        <div className="stratum-hmap__skeleton-cards">
          <Skeleton height={44} radius="md" />
          <Skeleton height={44} radius="md" />
          <Skeleton height={44} radius="md" />
        </div>
      </div>
      <div className="stratum-hmap__skeleton-stem" />
      <div className="stratum-hmap__skeleton-row">
        {[0, 1].map((i) => (
          <div key={i} className="stratum-hmap__skeleton-frame">
            <Skeleton width="55%" height={12} />
            <div className="stratum-hmap__skeleton-cards" data-two="">
              <Skeleton height={44} radius="md" />
              <Skeleton height={44} radius="md" />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function cssEscape(value: string): string {
  if (typeof CSS !== 'undefined' && typeof CSS.escape === 'function') return CSS.escape(value);
  return value.replace(/["\\]/g, '\\$&');
}
