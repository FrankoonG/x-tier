/* ---------------------------------------------------------------------------
 * HierarchyMap overlay routes.
 *
 * An overlay runs from card to card. It never cuts through a third box: it
 * leaves its own box by a gutter, travels in the free bands between levels,
 * crosses a level only through the gap between two boxes, and enters the
 * target box by a gutter again. Corners are rounded when drawn, so the result
 * reads as a smooth line rather than a circuit trace.
 *
 * Pure, with type-only imports, so it runs under the Node test runner.
 * ------------------------------------------------------------------------- */
import type {
  HierarchyLayout,
  PlacedGroup,
  PlacedNode,
  PlacedPlaceholder,
  PlacedSlot,
  Point,
  Rect,
} from './layout';

export type RouteEnd =
  | { kind: 'slot'; group: PlacedGroup; slot: PlacedSlot }
  | { kind: 'placeholder'; node: PlacedPlaceholder }
  /** A whole group, entered at the middle of its edge. Handoff targets. */
  | { kind: 'group'; group: PlacedGroup };

/** Overlays run a little below the tree's bus line, so the two never merge. */
const BAND_OFFSET = 14;

function depthOf(end: RouteEnd): number {
  return end.kind === 'placeholder' ? end.node.depth : end.group.depth;
}

function rectOf(end: RouteEnd): Rect {
  if (end.kind === 'slot') return end.slot;
  if (end.kind === 'placeholder') return end.node;
  return end.group;
}

function centreX(r: Rect): number {
  return r.x + r.width / 2;
}

/** The y an overlay travels at in the band BELOW level `depth` (-1: above the roots). */
export function bandY(layout: HierarchyLayout, depth: number): number {
  const { levels, options } = layout;
  if (depth < 0) {
    const top = levels[0]?.top ?? options.margin;
    return top - options.margin / 2;
  }
  const here = levels[depth];
  if (!here) return options.margin;
  const next = levels[depth + 1];
  const mid = next ? (here.bottom + next.top) / 2 : here.bottom + options.levelGap / 2;
  return mid + BAND_OFFSET;
}

/**
 * An x at which a vertical line can cross level `depth` without entering a
 * box: the middle of a gap between two boxes, or beyond either end of the
 * row. The candidate nearest `desired` wins.
 */
export function corridorX(layout: HierarchyLayout, depth: number, desired: number): number {
  const row = layout.rows[depth] ?? [];
  if (row.length === 0) return desired;
  const half = layout.options.siblingGap / 2;
  let best = Math.min(desired, row[0]!.x - half);
  let bestDistance = Math.abs(best - desired);
  const consider = (x: number) => {
    const d = Math.abs(x - desired);
    if (d < bestDistance) {
      best = x;
      bestDistance = d;
    }
  };
  for (let i = 0; i + 1 < row.length; i += 1) {
    const a = row[i]!;
    const b = row[i + 1]!;
    consider((a.x + a.width + b.x) / 2);
  }
  const last = row[row.length - 1]!;
  consider(Math.max(desired, last.x + last.width + half));
  return best;
}

function slotBelow(group: PlacedGroup, slot: PlacedSlot): boolean {
  return group.slots.some((s) => s.column === slot.column && s.row === slot.row + 1);
}

/**
 * How far a line leaving a group downward keeps from the stem below it. The
 * stem carries the collapse handle ("2 subgroups"), a pill about 100 world
 * pixels wide; a line dropped through it would strike its text.
 */
export const STEM_CLEAR = 72;

/** From the end's box down into the band below its level. */
function exitDown(layout: HierarchyLayout, end: RouteEnd, towardX: number): Point[] {
  const r = rectOf(end);
  const cx = centreX(r);
  const by = bandY(layout, depthOf(end));
  const bottom = r.y + r.height;
  let points: Point[];
  if (end.kind !== 'slot' || !slotBelow(end.group, end.slot)) {
    points = [{ x: cx, y: bottom }, { x: cx, y: by }];
  } else {
    const { itemGap } = layout.options;
    const gy = bottom + itemGap / 2;
    const gx = towardX >= cx ? r.x + r.width + itemGap / 2 : r.x - itemGap / 2;
    points = [
      { x: cx, y: bottom },
      { x: cx, y: gy },
      { x: gx, y: gy },
      { x: gx, y: by },
    ];
  }
  if (end.kind !== 'slot') return points;
  // A card's group with an open subtree has its stem, and the handle on it,
  // right below: drop beside the stem instead, running along the group's
  // bottom padding to get there.
  const stem = layout.stems.find((s) => s.groupId === end.group.id);
  const dropX = points[points.length - 1]!.x;
  if (!stem || Math.abs(dropX - stem.x) >= STEM_CLEAR) return points;
  const g = end.group;
  const { padding } = layout.options;
  const side = towardX < stem.x ? -1 : towardX > stem.x ? 1 : dropX <= stem.x ? -1 : 1;
  const x = Math.min(g.x + g.width - padding / 2, Math.max(g.x + padding / 2, stem.x + side * STEM_CLEAR));
  const gy = g.y + g.height - padding / 2;
  return [...points.slice(0, -1), { x: dropX, y: gy }, { x, y: gy }, { x, y: by }];
}

/**
 * From the end's box up into the band above its level. A card cannot go
 * straight up — its group's header is in the way — so it leaves by the
 * gutter above its row and the gap beside its group.
 */
function exitUp(layout: HierarchyLayout, end: RouteEnd, towardX: number): Point[] {
  const r = rectOf(end);
  const cx = centreX(r);
  const by = bandY(layout, depthOf(end) - 1);
  if (end.kind !== 'slot') return [{ x: cx, y: r.y }, { x: cx, y: by }];
  const { itemGap, padding, siblingGap } = layout.options;
  const g = end.group;
  const gy = end.slot.row === 0 ? r.y - padding / 2 : r.y - itemGap / 2;
  const leftX = g.x - siblingGap / 2;
  const rightX = g.x + g.width + siblingGap / 2;
  const sx = Math.abs(towardX - leftX) <= Math.abs(towardX - rightX) ? leftX : rightX;
  return [
    { x: cx, y: r.y },
    { x: cx, y: gy },
    { x: sx, y: gy },
    { x: sx, y: by },
  ];
}

/**
 * Into a group's edge (handoff target): bottom from below, top from above.
 * It lands off-centre, toward where it comes from, so it never runs down the
 * tree connector that leaves the same edge at its middle.
 */
function groupEdge(
  end: Extract<RouteEnd, { kind: 'group' }>,
  fromBelow: boolean,
  layout: HierarchyLayout,
  fromX: number,
): Point[] {
  const g = end.group;
  const middle = centreX(g);
  const inset = Math.min(32, g.width / 4);
  let cx = Math.min(g.x + g.width - inset, Math.max(g.x + inset, fromX));
  // From below, an open subtree's stem leaves this edge at its middle with
  // the collapse handle on it: land clear of the handle, not on it.
  const clear = fromBelow && layout.stems.some((s) => s.groupId === g.id) ? STEM_CLEAR : 24;
  if (Math.abs(cx - middle) < clear) {
    const side = fromX <= middle ? -1 : 1;
    cx = Math.min(g.x + g.width - inset, Math.max(g.x + inset, middle + side * Math.max(40, clear)));
  }
  if (fromBelow) return [{ x: cx, y: g.y + g.height }, { x: cx, y: bandY(layout, g.depth) }];
  return [{ x: cx, y: g.y }, { x: cx, y: bandY(layout, g.depth - 1) }];
}

/** Route within one group: a bracket through the gutter below the upper card. */
function withinGroup(layout: HierarchyLayout, group: PlacedGroup, a: PlacedSlot, b: PlacedSlot): Point[] {
  const { itemGap, padding } = layout.options;
  const upper = a.row <= b.row ? a : b;
  const lower = upper === a ? b : a;
  const ax = centreX(a);
  const bx = centreX(b);
  if (upper.row === lower.row) {
    const lastRow = upper.row === group.rows - 1;
    const gy = upper.y + upper.height + (lastRow ? padding / 2 : itemGap / 2);
    return [
      { x: ax, y: a.y + a.height },
      { x: ax, y: gy },
      { x: bx, y: gy },
      { x: bx, y: b.y + b.height },
    ];
  }
  const gy = upper.y + upper.height + itemGap / 2;
  const points = [
    { x: centreX(upper), y: upper.y + upper.height },
    { x: centreX(upper), y: gy },
    { x: centreX(lower), y: gy },
    { x: centreX(lower), y: lower.y },
  ];
  return upper === a ? points : points.reverse();
}

/**
 * The polyline from one end to the other. Every run is axis-aligned; the
 * renderer rounds the corners.
 */
export function routeBetween(layout: HierarchyLayout, from: RouteEnd, to: RouteEnd): Point[] {
  if (from.kind === 'slot' && to.kind === 'slot' && from.group.id === to.group.id) {
    if (from.slot === to.slot) return [];
    return simplify(withinGroup(layout, from.group, from.slot, to.slot));
  }

  if (from.kind === 'group' && to.kind === 'group' && from.group.id === to.group.id) return [];

  const a = depthOf(from);
  const b = depthOf(to);
  const targetX = centreX(rectOf(to));
  const sourceX = centreX(rectOf(from));
  const points: Point[] = [];

  if (b > a) {
    points.push(...exitDown(layout, from, targetX));
    for (let level = a + 1; level < b; level += 1) {
      const x = corridorX(layout, level, targetX);
      points.push({ x, y: bandY(layout, level - 1) }, { x, y: bandY(layout, level) });
    }
    const entry =
      to.kind === 'group'
        ? groupEdge(to, false, layout, points[points.length - 1]!.x)
        : exitUp(layout, to, points[points.length - 1]!.x);
    points.push(...entry.reverse());
  } else if (b < a) {
    points.push(...exitUp(layout, from, targetX));
    for (let level = a - 1; level > b; level -= 1) {
      const x = corridorX(layout, level, targetX);
      points.push({ x, y: bandY(layout, level) }, { x, y: bandY(layout, level - 1) });
    }
    const entry =
      to.kind === 'group'
        ? groupEdge(to, true, layout, points[points.length - 1]!.x)
        : exitDown(layout, to, points[points.length - 1]!.x);
    points.push(...entry.reverse());
  } else {
    points.push(...exitDown(layout, from, targetX));
    const entry =
      to.kind === 'group' ? groupEdge(to, true, layout, sourceX) : exitDown(layout, to, sourceX);
    points.push(...entry.reverse());
  }
  return simplify(points);
}

/** Drops repeated points and the middle of straight runs. */
export function simplify(points: Point[]): Point[] {
  const out: Point[] = [];
  for (const p of points) {
    const q = { x: round(p.x), y: round(p.y) };
    const last = out[out.length - 1];
    if (last && last.x === q.x && last.y === q.y) continue;
    out.push(q);
  }
  for (let i = out.length - 2; i >= 1; i -= 1) {
    const a = out[i - 1]!;
    const b = out[i]!;
    const c = out[i + 1]!;
    if ((a.x === b.x && b.x === c.x) || (a.y === b.y && b.y === c.y)) out.splice(i, 1);
  }
  return out;
}

/**
 * Shifts the interior of a route sideways so parallel overlays sharing a
 * corridor stay distinguishable. The end points slide along their box edge.
 */
export function offsetRoute(points: Point[], lane: number, step = 5): Point[] {
  if (lane === 0 || points.length < 2) return points;
  const d = lane * step;
  return points.map((p, i) => {
    if (i === 0 || i === points.length - 1) {
      // Ends sit on a horizontal box edge; move along it only.
      return { x: p.x + d, y: p.y };
    }
    return { x: p.x + d, y: p.y + d };
  });
}

/**
 * SVG path data for a polyline with its corners rounded to `radius`, clipped
 * so two corners never overlap on a short run.
 */
export function roundedPath(points: Point[], radius = 12): string {
  if (points.length === 0) return '';
  const f = (v: number) => String(Math.round(v * 100) / 100);
  const first = points[0]!;
  let d = `M${f(first.x)} ${f(first.y)}`;
  for (let i = 1; i < points.length; i += 1) {
    const p = points[i]!;
    const next = points[i + 1];
    if (!next) {
      d += `L${f(p.x)} ${f(p.y)}`;
      break;
    }
    const prev = points[i - 1]!;
    const inLen = Math.hypot(p.x - prev.x, p.y - prev.y);
    const outLen = Math.hypot(next.x - p.x, next.y - p.y);
    const r = Math.min(radius, inLen / 2, outLen / 2);
    if (r <= 0.5) {
      d += `L${f(p.x)} ${f(p.y)}`;
      continue;
    }
    const ax = p.x - ((p.x - prev.x) / inLen) * r;
    const ay = p.y - ((p.y - prev.y) / inLen) * r;
    const bx = p.x + ((next.x - p.x) / outLen) * r;
    const by = p.y + ((next.y - p.y) / outLen) * r;
    d += `L${f(ax)} ${f(ay)}Q${f(p.x)} ${f(p.y)} ${f(bx)} ${f(by)}`;
  }
  return d;
}

/**
 * Where a segment's label goes: the middle of its longest horizontal run,
 * which sits in a band between levels and so in free space. Falls back to the
 * longest run of any direction.
 */
/** How far a pill set beside a vertical run sits from the line. */
const LABEL_BESIDE = 62;

export interface LabelAnchor extends Point {
  /** The pill sits clear of every box. */
  clear: boolean;
  /** The run the label sits on, so it can slide along it. */
  run: [Point, Point];
}

export function labelAnchor(points: Point[], boxes: readonly Rect[] = []): LabelAnchor | null {
  if (points.length === 0) return null;
  if (points.length === 1) return { ...points[0]!, clear: false, run: [points[0]!, points[0]!] };
  // Rank: a spot clear of every box beats one inside a box; then horizontal
  // (room for a pill) beats vertical; then longer beats shorter, and on a
  // vertical run the pill on the line beats one beside it.
  let best: { a: Point; b: Point; spot: Point; score: number } | null = null;
  for (let i = 1; i < points.length; i += 1) {
    const a = points[i - 1]!;
    const b = points[i]!;
    const len = Math.hypot(b.x - a.x, b.y - a.y);
    const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
    const horizontal = a.y === b.y && len >= 48;
    // A vertical run can also carry its pill beside the line, clear of a
    // handle or a mark that sits on the line itself.
    const spots = a.x === b.x && a.y !== b.y
      ? [mid, { x: mid.x - LABEL_BESIDE, y: mid.y }, { x: mid.x + LABEL_BESIDE, y: mid.y }]
      : [mid];
    spots.forEach((spot, k) => {
      // The label is a pill centred on the spot; it is clear when that pill
      // (about 88 by 24 world pixels) touches no box.
      const clear = !boxes.some(
        (r) => spot.x + 44 > r.x && spot.x - 44 < r.x + r.width && spot.y + 12 > r.y && spot.y - 12 < r.y + r.height,
      );
      const score = (clear ? 2e6 : 0) + (horizontal ? 1e6 : 0) + len - (k > 0 ? 0.5 : 0);
      if (!best || score > best.score) best = { a, b, spot, score };
    });
  }
  const chosen = best!;
  return {
    x: chosen.spot.x,
    y: chosen.spot.y,
    clear: chosen.score >= 2e6,
    run: [chosen.a, chosen.b],
  };
}

/**
 * Slides labels along their runs so no two overlap. Greedy, in order: each
 * label tries its own anchor, then steps of one label length either way along
 * its run, and keeps the first spot that is free. `width` and `height` are the
 * label's size in world units. Returns the new centres, in input order.
 */
export function spreadLabels(anchors: readonly (LabelAnchor | null)[], width: number, height: number): (Point | null)[] {
  const placed: Point[] = [];
  const overlaps = (p: Point) =>
    placed.some((q) => Math.abs(p.x - q.x) < width + 4 && Math.abs(p.y - q.y) < height + 2);
  return anchors.map((anchor) => {
    if (!anchor) return null;
    const [a, b] = anchor.run;
    const horizontal = a.y === b.y;
    const lo = horizontal ? Math.min(a.x, b.x) : Math.min(a.y, b.y);
    const hi = horizontal ? Math.max(a.x, b.x) : Math.max(a.y, b.y);
    const step = (horizontal ? width : height) + 6;
    const candidates: Point[] = [{ x: anchor.x, y: anchor.y }];
    for (let i = 1; i <= 4; i += 1) {
      for (const sign of [1, -1]) {
        const offset = sign * i * step;
        const v = (horizontal ? anchor.x : anchor.y) + offset;
        if (v < lo || v > hi) continue;
        candidates.push(horizontal ? { x: v, y: anchor.y } : { x: anchor.x, y: v });
      }
    }
    const spot = candidates.find((c) => !overlaps(c)) ?? candidates[0]!;
    placed.push(spot);
    return spot;
  });
}

/** Total length of a polyline. */
export function routeLength(points: Point[]): number {
  let total = 0;
  for (let i = 1; i < points.length; i += 1) {
    total += Math.hypot(points[i]!.x - points[i - 1]!.x, points[i]!.y - points[i - 1]!.y);
  }
  return total;
}

function round(v: number): number {
  return Math.round(v * 100) / 100;
}

/** Resolves an id to a route end: an item's slot, a placeholder, or a group. */
export function nodeEnd(node: PlacedNode | undefined): RouteEnd | null {
  if (!node) return null;
  if (node.kind === 'placeholder') return { kind: 'placeholder', node };
  return { kind: 'group', group: node };
}
