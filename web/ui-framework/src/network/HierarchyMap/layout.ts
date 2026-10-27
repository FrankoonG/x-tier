/* ---------------------------------------------------------------------------
 * HierarchyMap layout — a tidy, layered tree of boxes.
 *
 * Pure and deterministic, with no React and no value imports, so it runs
 * under the Node test runner and the same input always produces the same
 * picture. One pass builds the visible tree, one post-order pass measures
 * every subtree, one pre-order pass places it: O(n) in groups plus items.
 *
 * THE SHAPE
 * ---------
 * - A group is a box: a header bar on top, then its items in a grid of at
 *   most `columns` per row (balanced: three in a row, then two rows). Its width follows the grid, never the text, so a
 *   long name can only truncate, never push a neighbour.
 * - Every depth is a LEVEL. All boxes at one depth share a top edge, and the
 *   next level starts `levelGap` below the tallest box of this one. Between
 *   two levels there is therefore a band that no box enters; the connectors
 *   and the overlay routes live in it. That property is what lets the
 *   connectors be drawn without ever crossing a box, and the tests check it.
 * - Siblings are packed left to right by their whole subtree's extent, then
 *   the parent is centred over its first and last child, so a parent with a
 *   wide first subtree still sits over its children rather than over the
 *   middle of the empty space.
 * - A collapsed group shows one placeholder box in place of its subtree. A
 *   group with more items than `maxItemsPerGroup` shows the first
 *   `maxItemsPerGroup - 1` and a "+N" slot, unless its items are expanded,
 *   in which case it shows all of them and a trailing "fewer" slot.
 * ------------------------------------------------------------------------- */

export interface HierarchyLayoutGroup {
  id: string;
  /** Parent group. Missing, unknown or cyclic parents make the group a root. */
  parent?: string | null;
  /** Number of items the group holds. */
  itemCount: number;
}

export interface HierarchyLayoutOptions {
  itemWidth: number;
  itemHeight: number;
  /** Gap between items, both axes. */
  itemGap: number;
  /** Most items in one row of a group. */
  columns: number;
  /** Inner padding of a group box around its item grid. */
  padding: number;
  headerHeight: number;
  /** Narrowest a group box may be, so its header has room. */
  minGroupWidth: number;
  /** Horizontal gap between neighbouring subtrees. */
  siblingGap: number;
  /** Vertical gap between the bottom of one level and the top of the next. */
  levelGap: number;
  /** Groups holding more items than this show a "+N" slot. 0 disables. */
  maxItemsPerGroup: number;
  placeholderWidth: number;
  placeholderHeight: number;
  /** Free space around the whole drawing, for routes that leave the tree. */
  margin: number;
}

export const DEFAULT_HIERARCHY_LAYOUT: HierarchyLayoutOptions = {
  itemWidth: 176,
  itemHeight: 64,
  itemGap: 12,
  columns: 6,
  padding: 16,
  headerHeight: 44,
  minGroupWidth: 288,
  siblingGap: 40,
  levelGap: 96,
  maxItemsPerGroup: 12,
  placeholderWidth: 232,
  placeholderHeight: 64,
  margin: 48,
};

export interface HierarchyLayoutInput {
  groups: readonly HierarchyLayoutGroup[];
  /**
   * Groups whose children are shown. `null` or `undefined` shows every
   * subtree. A group with children that is not in the set shows a
   * placeholder instead of its subtree.
   */
  expanded?: ReadonlySet<string> | null;
  /** Groups that show every item rather than a "+N" slot. */
  itemsExpanded?: ReadonlySet<string> | null;
  options?: Partial<HierarchyLayoutOptions>;
}

export interface Point {
  x: number;
  y: number;
}

export interface Rect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type SlotKind = 'item' | 'more' | 'fewer';

export interface PlacedSlot extends Rect {
  kind: SlotKind;
  /** Index into the group's items for `item`; -1 otherwise. */
  index: number;
  row: number;
  column: number;
}

export interface PlacedGroup extends Rect {
  kind: 'group';
  id: string;
  parentId: string | null;
  depth: number;
  /** Position in tree order (pre-order, children left to right). */
  order: number;
  itemCount: number;
  /** Items actually drawn as items (excludes the "+N" / "fewer" slot). */
  visibleItemCount: number;
  /** Items hidden behind the "+N" slot. */
  hiddenItemCount: number;
  columns: number;
  rows: number;
  slots: PlacedSlot[];
  /** Ids of all child groups, visible or not. */
  childIds: string[];
  hasChildren: boolean;
  expanded: boolean;
  /** Rect of the item grid area (below the header, inside the padding). */
  body: Rect;
}

export interface PlacedPlaceholder extends Rect {
  kind: 'placeholder';
  /** Same as `groupId`: one placeholder per collapsed group. */
  id: string;
  /** The collapsed group whose subtree this stands for. */
  groupId: string;
  depth: number;
  /** Groups in the hidden subtree. */
  groupCount: number;
  /** Items in the hidden subtree. */
  itemCount: number;
}

export type PlacedNode = PlacedGroup | PlacedPlaceholder;

export interface PlacedConnector {
  /** `${parentId}->${childId}`; a placeholder's child id is its group id. */
  id: string;
  from: string;
  to: string;
  toPlaceholder: boolean;
  /** Orthogonal polyline, parent bottom-centre to child top-centre. */
  points: Point[];
}

/** A collapse handle sits on the stem below an expanded parent. */
export interface PlacedStem {
  groupId: string;
  /** Centre of the free stretch of stem between the box and the bus. */
  x: number;
  y: number;
  /** Free length of the stem. */
  length: number;
  childCount: number;
}

export interface LevelBand {
  depth: number;
  top: number;
  bottom: number;
}

export interface HierarchyLayout {
  options: HierarchyLayoutOptions;
  groups: PlacedGroup[];
  placeholders: PlacedPlaceholder[];
  connectors: PlacedConnector[];
  stems: PlacedStem[];
  byId: Map<string, PlacedNode>;
  /** Where each depth's boxes live, top to bottom. */
  levels: LevelBand[];
  /** Placed nodes per depth, left to right. */
  rows: PlacedNode[][];
  width: number;
  height: number;
  /** Tight bounds of the boxes, without `margin`. */
  content: Rect;
}

/* -------------------------------------------------------------------------- */

interface Work {
  kind: 'group' | 'placeholder';
  id: string;
  group: HierarchyLayoutGroup | null;
  parentId: string | null;
  depth: number;
  width: number;
  height: number;
  children: Work[];
  /** Subtree extent relative to this node's centre. */
  left: number;
  right: number;
  /** Child centres relative to this node's centre. */
  offsets: number[];
  // group-only
  columns: number;
  rows: number;
  slotKinds: SlotKind[];
  visibleItems: number;
  hiddenItems: number;
  childIds: string[];
  expanded: boolean;
  // placeholder-only
  groupCount: number;
  itemCount: number;
}

export function resolveLayoutOptions(options?: Partial<HierarchyLayoutOptions>): HierarchyLayoutOptions {
  const o = { ...DEFAULT_HIERARCHY_LAYOUT };
  if (options) {
    for (const key of Object.keys(options) as (keyof HierarchyLayoutOptions)[]) {
      const value = options[key];
      if (typeof value === 'number' && Number.isFinite(value)) o[key] = value;
    }
  }
  o.columns = Math.max(1, Math.floor(o.columns));
  o.maxItemsPerGroup = Math.max(0, Math.floor(o.maxItemsPerGroup));
  return o;
}

/** Which slots a group draws, given its item count and the overflow rule. */
export function groupSlots(
  itemCount: number,
  maxItems: number,
  showAll: boolean,
): { kinds: SlotKind[]; visible: number; hidden: number } {
  const count = Math.max(0, Math.floor(itemCount));
  const kinds: SlotKind[] = [];
  if (maxItems > 0 && count > maxItems) {
    if (showAll) {
      for (let i = 0; i < count; i += 1) kinds.push('item');
      kinds.push('fewer');
      return { kinds, visible: count, hidden: 0 };
    }
    const visible = Math.max(0, maxItems - 1);
    for (let i = 0; i < visible; i += 1) kinds.push('item');
    kinds.push('more');
    return { kinds, visible, hidden: count - visible };
  }
  for (let i = 0; i < count; i += 1) kinds.push('item');
  return { kinds, visible: count, hidden: 0 };
}

/**
 * Columns for a grid of `count` slots: up to three in one row, then two
 * balanced rows until `max` columns are full. A tree spends its width on
 * siblings, so a group grows down before it grows wide.
 */
export function gridColumns(count: number, max: number): number {
  if (count <= 3) return Math.max(1, Math.min(max, count));
  return Math.max(1, Math.min(max, Math.ceil(count / 2)));
}

/** Width and height of a group box holding `slotCount` slots. */
export function groupSize(slotCount: number, o: HierarchyLayoutOptions) {
  const columns = gridColumns(slotCount, o.columns);
  const rows = Math.max(1, Math.ceil(slotCount / columns));
  const gridWidth = columns * o.itemWidth + (columns - 1) * o.itemGap;
  const gridHeight = rows * o.itemHeight + (rows - 1) * o.itemGap;
  return {
    columns,
    rows,
    width: Math.max(o.minGroupWidth, gridWidth + o.padding * 2),
    height: o.headerHeight + o.padding + gridHeight + o.padding,
  };
}

export function computeHierarchyLayout(input: HierarchyLayoutInput): HierarchyLayout {
  const o = resolveLayoutOptions(input.options);
  const expanded = input.expanded ?? null;
  const itemsExpanded = input.itemsExpanded ?? null;

  // -- Index ---------------------------------------------------------------
  const byGroupId = new Map<string, HierarchyLayoutGroup>();
  for (const g of input.groups) if (!byGroupId.has(g.id)) byGroupId.set(g.id, g);
  const unique = [...byGroupId.values()];

  const childrenOf = new Map<string, HierarchyLayoutGroup[]>();
  const roots: HierarchyLayoutGroup[] = [];
  for (const g of unique) {
    const p = g.parent;
    if (p == null || p === g.id || !byGroupId.has(p)) {
      roots.push(g);
      continue;
    }
    const list = childrenOf.get(p);
    if (list) list.push(g);
    else childrenOf.set(p, [g]);
  }

  // Groups caught in a parent cycle are reachable from no root. Promote the
  // first of each such cycle (input order) to a root, so every group appears
  // exactly once whatever the input.
  const reachable = new Set<string>();
  const mark = (start: HierarchyLayoutGroup) => {
    const stack = [start];
    while (stack.length) {
      const g = stack.pop()!;
      if (reachable.has(g.id)) continue;
      reachable.add(g.id);
      for (const c of childrenOf.get(g.id) ?? []) stack.push(c);
    }
  };
  roots.forEach(mark);
  for (const g of unique) {
    if (reachable.has(g.id)) continue;
    // Detach it from its parent's child list, then treat it as a root.
    const p = g.parent!;
    const siblings = childrenOf.get(p);
    if (siblings) childrenOf.set(p, siblings.filter((s) => s !== g));
    roots.push(g);
    mark(g);
  }

  // Subtree totals for placeholders, computed lazily and memoised.
  const totals = new Map<string, { groups: number; items: number }>();
  const subtreeTotals = (g: HierarchyLayoutGroup): { groups: number; items: number } => {
    const hit = totals.get(g.id);
    if (hit) return hit;
    // Iterative post-order: deep chains must not overflow the stack.
    const order: HierarchyLayoutGroup[] = [];
    const stack = [g];
    while (stack.length) {
      const n = stack.pop()!;
      order.push(n);
      for (const c of childrenOf.get(n.id) ?? []) stack.push(c);
    }
    for (let i = order.length - 1; i >= 0; i -= 1) {
      const n = order[i]!;
      let groups = 1;
      let items = Math.max(0, n.itemCount);
      for (const c of childrenOf.get(n.id) ?? []) {
        const t = totals.get(c.id)!;
        groups += t.groups;
        items += t.items;
      }
      totals.set(n.id, { groups, items });
    }
    return totals.get(g.id)!;
  };

  // -- Build the visible tree ----------------------------------------------
  const makeGroup = (g: HierarchyLayoutGroup, depth: number, parentId: string | null): Work => {
    const slots = groupSlots(g.itemCount, o.maxItemsPerGroup, itemsExpanded?.has(g.id) ?? false);
    const size = groupSize(slots.kinds.length, o);
    const kids = childrenOf.get(g.id) ?? [];
    return {
      kind: 'group',
      id: g.id,
      group: g,
      parentId,
      depth,
      width: size.width,
      height: size.height,
      children: [],
      left: 0,
      right: 0,
      offsets: [],
      columns: size.columns,
      rows: size.rows,
      slotKinds: slots.kinds,
      visibleItems: slots.visible,
      hiddenItems: slots.hidden,
      childIds: kids.map((k) => k.id),
      expanded: kids.length > 0 && (expanded === null || expanded.has(g.id)),
      groupCount: 0,
      itemCount: 0,
    };
  };

  const workRoots: Work[] = [];
  const all: Work[] = [];
  {
    const stack: Array<{ g: HierarchyLayoutGroup; depth: number; parent: Work | null }> = [];
    for (let i = roots.length - 1; i >= 0; i -= 1) stack.push({ g: roots[i]!, depth: 0, parent: null });
    while (stack.length) {
      const { g, depth, parent } = stack.pop()!;
      const w = makeGroup(g, depth, parent?.id ?? null);
      all.push(w);
      if (parent) parent.children.push(w);
      else workRoots.push(w);
      const kids = childrenOf.get(g.id) ?? [];
      if (kids.length === 0) continue;
      if (w.expanded) {
        for (let i = kids.length - 1; i >= 0; i -= 1) stack.push({ g: kids[i]!, depth: depth + 1, parent: w });
      } else {
        let groupCount = 0;
        let itemCount = 0;
        for (const k of kids) {
          const t = subtreeTotals(k);
          groupCount += t.groups;
          itemCount += t.items;
        }
        const ph: Work = {
          kind: 'placeholder',
          id: g.id,
          group: null,
          parentId: g.id,
          depth: depth + 1,
          width: o.placeholderWidth,
          height: o.placeholderHeight,
          children: [],
          left: 0,
          right: 0,
          offsets: [],
          columns: 0,
          rows: 0,
          slotKinds: [],
          visibleItems: 0,
          hiddenItems: 0,
          childIds: [],
          expanded: false,
          groupCount,
          itemCount,
        };
        all.push(ph);
        w.children.push(ph);
      }
    }
  }

  // -- Measure (post-order) -------------------------------------------------
  // `all` is in pre-order, so walking it backwards visits children first.
  for (let i = all.length - 1; i >= 0; i -= 1) {
    const n = all[i]!;
    const half = n.width / 2;
    if (n.children.length === 0) {
      n.left = -half;
      n.right = half;
      continue;
    }
    const offsets: number[] = [];
    let cursor = 0;
    n.children.forEach((c, index) => {
      const centre = index === 0 ? 0 : cursor - c.left;
      offsets.push(centre);
      cursor = centre + c.right + o.siblingGap;
    });
    const first = offsets[0]!;
    const last = offsets[offsets.length - 1]!;
    const mid = (first + last) / 2;
    n.offsets = offsets.map((v) => v - mid);
    const c0 = n.children[0]!;
    const cn = n.children[n.children.length - 1]!;
    n.left = Math.min(-half, n.offsets[0]! + c0.left);
    n.right = Math.max(half, n.offsets[n.offsets.length - 1]! + cn.right);
  }

  // -- Levels ---------------------------------------------------------------
  const levelHeights: number[] = [];
  for (const n of all) levelHeights[n.depth] = Math.max(levelHeights[n.depth] ?? 0, n.height);
  const levelTops: number[] = [];
  let y = o.margin;
  for (let d = 0; d < levelHeights.length; d += 1) {
    levelTops[d] = y;
    y += (levelHeights[d] ?? 0) + o.levelGap;
  }

  // -- Place (pre-order) ----------------------------------------------------
  const centres = new Map<Work, number>();
  {
    // Roots are packed like the children of an invisible super-root.
    let cursor = o.margin;
    for (const r of workRoots) {
      const centre = cursor - r.left;
      centres.set(r, centre);
      cursor = centre + r.right + o.siblingGap;
    }
    for (const n of all) {
      const c = centres.get(n)!;
      n.children.forEach((child, i) => centres.set(child, c + n.offsets[i]!));
    }
  }

  const round = (v: number) => Math.round(v * 100) / 100;

  const groups: PlacedGroup[] = [];
  const placeholders: PlacedPlaceholder[] = [];
  const byId = new Map<string, PlacedNode>();
  const placedOf = new Map<Work, PlacedNode>();
  const rows: PlacedNode[][] = levelHeights.map(() => []);
  let order = 0;

  for (const n of all) {
    const x = round(centres.get(n)! - n.width / 2);
    const top = levelTops[n.depth]!;
    if (n.kind === 'placeholder') {
      const p: PlacedPlaceholder = {
        kind: 'placeholder',
        id: n.id,
        groupId: n.id,
        depth: n.depth,
        x,
        y: top,
        width: n.width,
        height: n.height,
        groupCount: n.groupCount,
        itemCount: n.itemCount,
      };
      placeholders.push(p);
      placedOf.set(n, p);
      rows[n.depth]!.push(p);
      continue;
    }
    const bodyX = x + o.padding;
    const bodyY = top + o.headerHeight + o.padding;
    const slots: PlacedSlot[] = n.slotKinds.map((kind, i) => {
      const row = Math.floor(i / n.columns);
      const column = i % n.columns;
      return {
        kind,
        index: kind === 'item' ? i : -1,
        row,
        column,
        x: round(bodyX + column * (o.itemWidth + o.itemGap)),
        y: round(bodyY + row * (o.itemHeight + o.itemGap)),
        width: o.itemWidth,
        height: o.itemHeight,
      };
    });
    const g: PlacedGroup = {
      kind: 'group',
      id: n.id,
      parentId: n.parentId,
      depth: n.depth,
      order: order++,
      x,
      y: top,
      width: n.width,
      height: n.height,
      itemCount: Math.max(0, Math.floor(n.group!.itemCount)),
      visibleItemCount: n.visibleItems,
      hiddenItemCount: n.hiddenItems,
      columns: n.columns,
      rows: n.rows,
      slots,
      childIds: n.childIds,
      hasChildren: n.childIds.length > 0,
      expanded: n.expanded,
      body: {
        x: bodyX,
        y: bodyY,
        width: n.width - o.padding * 2,
        height: n.height - o.headerHeight - o.padding * 2,
      },
    };
    groups.push(g);
    byId.set(g.id, g);
    placedOf.set(n, g);
    rows[n.depth]!.push(g);
  }
  // Placeholders share their group's id; the group wins the plain lookup and
  // the placeholder is reachable under a prefixed key.
  for (const p of placeholders) byId.set(placeholderKey(p.groupId), p);
  for (const row of rows) row.sort((a, b) => a.x - b.x);

  // -- Connectors -----------------------------------------------------------
  const connectors: PlacedConnector[] = [];
  const stems: PlacedStem[] = [];
  for (const n of all) {
    if (n.children.length === 0) continue;
    const parent = placedOf.get(n)!;
    const px = round(parent.x + parent.width / 2);
    const pb = parent.y + parent.height;
    const childTop = levelTops[n.depth + 1]!;
    const busY = round(childTop - o.levelGap / 2);
    for (const child of n.children) {
      const c = placedOf.get(child)!;
      const cx = round(c.x + c.width / 2);
      const points: Point[] =
        cx === px
          ? [{ x: px, y: pb }, { x: cx, y: c.y }]
          : [
              { x: px, y: pb },
              { x: px, y: busY },
              { x: cx, y: busY },
              { x: cx, y: c.y },
            ];
      const isPlaceholder = child.kind === 'placeholder';
      connectors.push({
        id: `${n.id}->${isPlaceholder ? placeholderKey(child.id) : child.id}`,
        from: n.id,
        to: child.id,
        toPlaceholder: isPlaceholder,
        points,
      });
    }
    if (n.kind === 'group' && n.expanded) {
      stems.push({
        groupId: n.id,
        x: px,
        y: round((pb + busY) / 2),
        length: round(busY - pb),
        childCount: n.children.length,
      });
    }
  }

  // -- Bounds ---------------------------------------------------------------
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const node of placedOf.values()) {
    minX = Math.min(minX, node.x);
    maxX = Math.max(maxX, node.x + node.width);
    minY = Math.min(minY, node.y);
    maxY = Math.max(maxY, node.y + node.height);
  }
  const empty = !Number.isFinite(minX);
  const content: Rect = empty
    ? { x: o.margin, y: o.margin, width: 0, height: 0 }
    : { x: minX, y: minY, width: round(maxX - minX), height: round(maxY - minY) };

  const levels: LevelBand[] = levelHeights.map((h, d) => ({
    depth: d,
    top: levelTops[d]!,
    bottom: levelTops[d]! + (h ?? 0),
  }));

  return {
    options: o,
    groups,
    placeholders,
    connectors,
    stems,
    byId,
    levels,
    rows,
    width: round((empty ? o.margin : maxX) + o.margin),
    height: round((empty ? o.margin : maxY) + o.margin),
    content,
  };
}

/** Key under which a collapsed group's placeholder is stored in `byId`. */
export function placeholderKey(groupId: string): string {
  return `\u0000placeholder:${groupId}`;
}

/* -------------------------------------------------------------------------- */
/* Geometry helpers, shared by the routes and by the tests.                    */

export function rectsIntersect(a: Rect, b: Rect, inset = 0): boolean {
  return (
    a.x + inset < b.x + b.width &&
    b.x + inset < a.x + a.width &&
    a.y + inset < b.y + b.height &&
    b.y + inset < a.y + a.height
  );
}

/**
 * Whether an axis-aligned segment passes through the INTERIOR of a rect.
 * Touching an edge is not crossing, which is what lets a connector end on a
 * box's border.
 */
export function segmentCrossesRect(a: Point, b: Point, r: Rect): boolean {
  const x1 = Math.min(a.x, b.x);
  const x2 = Math.max(a.x, b.x);
  const y1 = Math.min(a.y, b.y);
  const y2 = Math.max(a.y, b.y);
  const eps = 0.01;
  if (x1 === x2) {
    return x1 > r.x + eps && x1 < r.x + r.width - eps && y2 > r.y + eps && y1 < r.y + r.height - eps;
  }
  if (y1 === y2) {
    return y1 > r.y + eps && y1 < r.y + r.height - eps && x2 > r.x + eps && x1 < r.x + r.width - eps;
  }
  // Diagonal segments are not produced by this module; treat bounding boxes.
  return x2 > r.x && x1 < r.x + r.width && y2 > r.y && y1 < r.y + r.height;
}

/**
 * Where the plane's origin goes on one viewport axis at `zoom`, in screen
 * pixels. The viewport is `size` long with `before` and `after` kept clear
 * at its ends (a margin, or a control sitting in a corner). Content that
 * fits between them is centred there. Content that does not is placed with
 * `centre` (a world coordinate inside it) in the middle of that room, but
 * never so far that an end of the content comes in past its margin: no
 * empty band where more of the content could show.
 */
export function placeAxis(
  size: number,
  before: number,
  after: number,
  start: number,
  length: number,
  centre: number,
  zoom: number,
): number {
  const room = size - before - after;
  if (length * zoom <= room + 1) return Math.round(before + (room - length * zoom) / 2 - start * zoom);
  const at = before + room / 2 - centre * zoom;
  return Math.round(Math.min(before - start * zoom, Math.max(size - after - (start + length) * zoom, at)));
}
