import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeHierarchyLayout,
  gridColumns,
  groupSlots,
  placeAxis,
  placeholderKey,
  rectsIntersect,
  segmentCrossesRect,
} from './layout.ts';
import { routeBetween, roundedPath, labelAnchor, spreadLabels, STEM_CLEAR } from './route.ts';

/* Seeded PRNG so a failing property names a reproducible tree. */
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randomTree(seed, size, maxItems = 14) {
  const r = rng(seed);
  const groups = [];
  for (let i = 0; i < size; i += 1) {
    const roots = r() < 0.06;
    const parent = i === 0 || roots ? undefined : `g${Math.floor(r() * i)}`;
    groups.push({ id: `g${i}`, parent, itemCount: Math.floor(r() * maxItems) });
  }
  return groups;
}

function boxes(layout) {
  return [...layout.groups, ...layout.placeholders];
}

function assertNoOverlap(layout, label) {
  const all = boxes(layout);
  for (let i = 0; i < all.length; i += 1) {
    for (let j = i + 1; j < all.length; j += 1) {
      assert.ok(!rectsIntersect(all[i], all[j]), `${label}: ${all[i].id} overlaps ${all[j].id}`);
    }
  }
}

function assertConnectorsClear(layout, label) {
  const all = boxes(layout);
  for (const c of layout.connectors) {
    for (let k = 1; k < c.points.length; k += 1) {
      const a = c.points[k - 1];
      const b = c.points[k];
      assert.ok(a.x === b.x || a.y === b.y, `${label}: ${c.id} has a diagonal run`);
      for (const box of all) {
        assert.ok(!segmentCrossesRect(a, b, box), `${label}: ${c.id} crosses ${box.kind} ${box.id}`);
      }
    }
  }
}

test('random trees: boxes never overlap and connectors never cross a box', () => {
  for (let seed = 1; seed <= 60; seed += 1) {
    const groups = randomTree(seed, 2 + (seed % 40));
    const layout = computeHierarchyLayout({ groups });
    assertNoOverlap(layout, `seed ${seed}`);
    assertConnectorsClear(layout, `seed ${seed}`);
  }
});

test('random trees with collapsed subtrees keep the same guarantees', () => {
  for (let seed = 100; seed < 140; seed += 1) {
    const groups = randomTree(seed, 30);
    const r = rng(seed * 7);
    const expanded = new Set(groups.filter(() => r() < 0.6).map((g) => g.id));
    const layout = computeHierarchyLayout({ groups, expanded });
    assertNoOverlap(layout, `seed ${seed}`);
    assertConnectorsClear(layout, `seed ${seed}`);
    for (const p of layout.placeholders) {
      assert.ok(!expanded.has(p.groupId), 'only collapsed groups get a placeholder');
      assert.ok(p.groupCount > 0);
    }
  }
});

test('the same input always produces the same layout', () => {
  const groups = randomTree(7, 25);
  const a = computeHierarchyLayout({ groups });
  const b = computeHierarchyLayout({ groups: groups.map((g) => ({ ...g })) });
  assert.deepEqual(
    { groups: a.groups, placeholders: a.placeholders, connectors: a.connectors, width: a.width, height: a.height },
    { groups: b.groups, placeholders: b.placeholders, connectors: b.connectors, width: b.width, height: b.height },
  );
});

test('every group appears exactly once, children sit a level below their parent', () => {
  const groups = randomTree(11, 40);
  const layout = computeHierarchyLayout({ groups });
  assert.equal(layout.groups.length, groups.length);
  assert.equal(new Set(layout.groups.map((g) => g.id)).size, groups.length);
  for (const g of layout.groups) {
    if (!g.parentId) continue;
    const parent = layout.byId.get(g.parentId);
    assert.equal(g.depth, parent.depth + 1);
    assert.ok(g.y >= parent.y + parent.height + layout.options.levelGap - 0.01);
  }
});

test('tree order is pre-order: a parent comes before its children, siblings left to right', () => {
  const layout = computeHierarchyLayout({
    groups: [
      { id: 'p', itemCount: 3 },
      { id: 'a', parent: 'p', itemCount: 2 },
      { id: 'b', parent: 'p', itemCount: 1 },
      { id: 'a1', parent: 'a', itemCount: 1 },
    ],
  });
  assert.deepEqual(layout.groups.map((g) => g.id), ['p', 'a', 'a1', 'b']);
  const a = layout.byId.get('a');
  const b = layout.byId.get('b');
  assert.ok(a.x + a.width <= b.x - layout.options.siblingGap + 0.01);
});

test('a parent is centred over its first and last child', () => {
  const layout = computeHierarchyLayout({
    groups: [
      { id: 'p', itemCount: 1 },
      { id: 'a', parent: 'p', itemCount: 6 },
      { id: 'b', parent: 'p', itemCount: 1 },
      { id: 'c', parent: 'p', itemCount: 1 },
    ],
  });
  const centre = (id) => {
    const n = layout.byId.get(id);
    return n.x + n.width / 2;
  };
  assert.ok(Math.abs(centre('p') - (centre('a') + centre('c')) / 2) < 0.02);
});

test('a group box grows with its grid: balanced, at most six per row, never narrower than the header minimum', () => {
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 9, 12, 13, 30].map((n) => gridColumns(n, 6)), [1, 2, 3, 2, 3, 3, 4, 5, 6, 6, 6]);
  const layout = computeHierarchyLayout({
    groups: [
      { id: 'one', itemCount: 1 },
      { id: 'three', itemCount: 3 },
      { id: 'seven', itemCount: 7 },
      { id: 'none', itemCount: 0 },
    ],
  });
  const o = layout.options;
  const one = layout.byId.get('one');
  const three = layout.byId.get('three');
  const seven = layout.byId.get('seven');
  const none = layout.byId.get('none');
  assert.equal(one.width, o.minGroupWidth);
  assert.equal(three.width, 3 * o.itemWidth + 2 * o.itemGap + 2 * o.padding);
  assert.equal(seven.columns, 4);
  assert.equal(seven.rows, 2);
  assert.equal(none.rows, 1, 'an empty group keeps one row of room for its note');
  for (const g of layout.groups) {
    for (const s of g.slots) {
      assert.ok(s.x >= g.body.x && s.x + s.width <= g.body.x + g.body.width + 0.01);
      assert.ok(s.y >= g.body.y && s.y + s.height <= g.body.y + g.body.height + 0.01);
    }
  }
});

test('more items than the cap show cap-1 items and a +N slot; expanding shows all and a fewer slot', () => {
  assert.deepEqual(groupSlots(12, 12, false).kinds.filter((k) => k !== 'item'), []);
  const capped = groupSlots(20, 12, false);
  assert.equal(capped.kinds.length, 12);
  assert.equal(capped.visible, 11);
  assert.equal(capped.hidden, 9);
  assert.equal(capped.kinds[11], 'more');
  const all = groupSlots(20, 12, true);
  assert.equal(all.visible, 20);
  assert.equal(all.kinds.at(-1), 'fewer');
  const layout = computeHierarchyLayout({
    groups: [{ id: 'big', itemCount: 20 }],
    itemsExpanded: new Set(['big']),
  });
  assert.equal(layout.byId.get('big').slots.length, 21);
});

test('a collapsed group shows one placeholder that counts the whole hidden subtree', () => {
  const groups = [
    { id: 'p', itemCount: 2 },
    { id: 'c', parent: 'p', itemCount: 3 },
    { id: 'd', parent: 'c', itemCount: 4 },
    { id: 'e', parent: 'p', itemCount: 1 },
  ];
  const layout = computeHierarchyLayout({ groups, expanded: new Set() });
  assert.deepEqual(layout.groups.map((g) => g.id), ['p']);
  assert.equal(layout.placeholders.length, 1);
  const ph = layout.byId.get(placeholderKey('p'));
  assert.equal(ph.groupCount, 3);
  assert.equal(ph.itemCount, 8);
  assert.equal(layout.connectors.length, 1);
  assert.equal(layout.connectors[0].toPlaceholder, true);
  assert.equal(layout.stems.length, 0, 'a collapsed parent has no collapse handle');
});

test('unknown parents, self-parents and cycles still place every group once', () => {
  const layout = computeHierarchyLayout({
    groups: [
      { id: 'orphan', parent: 'missing', itemCount: 1 },
      { id: 'self', parent: 'self', itemCount: 1 },
      { id: 'x', parent: 'y', itemCount: 1 },
      { id: 'y', parent: 'x', itemCount: 1 },
      { id: 'dup', itemCount: 1 },
      { id: 'dup', itemCount: 9 },
    ],
  });
  assert.deepEqual(layout.groups.map((g) => g.id).sort(), ['dup', 'orphan', 'self', 'x', 'y']);
  assertNoOverlap(layout, 'degenerate');
});

test('an empty input lays out to an empty, finite plane', () => {
  const layout = computeHierarchyLayout({ groups: [] });
  assert.equal(layout.groups.length, 0);
  assert.ok(Number.isFinite(layout.width) && Number.isFinite(layout.height));
});

test('overlay routes between cards in different groups never enter a third box', () => {
  for (let seed = 200; seed < 230; seed += 1) {
    const groups = randomTree(seed, 24, 9);
    const layout = computeHierarchyLayout({ groups });
    const slots = layout.groups.flatMap((g) => g.slots.map((slot) => ({ group: g, slot })));
    const r = rng(seed);
    for (let k = 0; k < 40 && slots.length > 1; k += 1) {
      const a = slots[Math.floor(r() * slots.length)];
      const b = slots[Math.floor(r() * slots.length)];
      if (a.group.id === b.group.id) continue;
      const points = routeBetween(layout, { kind: 'slot', ...a }, { kind: 'slot', ...b });
      assert.ok(points.length >= 2);
      assert.deepEqual(points[0].x, a.slot.x + a.slot.width / 2);
      for (let i = 1; i < points.length; i += 1) {
        const p = points[i - 1];
        const q = points[i];
        assert.ok(p.x === q.x || p.y === q.y, 'routes are orthogonal before rounding');
        for (const box of boxes(layout)) {
          if (box.id === a.group.id || box.id === b.group.id) continue;
          assert.ok(!segmentCrossesRect(p, q, box), `seed ${seed}: route ${a.group.id}->${b.group.id} crosses ${box.id}`);
        }
        for (const other of slots) {
          if (other.slot === a.slot || other.slot === b.slot) continue;
          assert.ok(!segmentCrossesRect(p, q, other.slot), `seed ${seed}: route crosses a card of ${other.group.id}`);
        }
      }
      assert.ok(roundedPath(points).startsWith('M'));
      assert.ok(labelAnchor(points));
    }
  }
});

test('an overlay leaving a group keeps clear of the collapse handle on its stem', () => {
  for (const [parentItems, childItems] of [[1, 1], [2, 1], [3, 2], [1, 4], [7, 1]]) {
    const layout = computeHierarchyLayout({ groups: [
      { id: 'p', itemCount: parentItems },
      { id: 'c', parent: 'p', itemCount: childItems },
      { id: 'd', parent: 'p', itemCount: 1 },
    ] });
    const p = layout.groups.find((g) => g.id === 'p');
    const c = layout.groups.find((g) => g.id === 'c');
    const stem = layout.stems.find((s) => s.groupId === 'p');
    assert.ok(stem);
    for (const slot of p.slots) {
      const points = routeBetween(layout, { kind: 'slot', group: p, slot }, { kind: 'slot', group: c, slot: c.slots[0] });
      for (let i = 1; i < points.length; i += 1) {
        const a = points[i - 1];
        const b = points[i];
        if (a.x !== b.x) continue;
        const crossesHandle = Math.min(a.y, b.y) < stem.y + 12 && Math.max(a.y, b.y) > stem.y - 12;
        if (crossesHandle) assert.ok(Math.abs(a.x - stem.x) >= STEM_CLEAR, `${parentItems}/${childItems}: drops ${Math.abs(a.x - stem.x)} from the stem`);
      }
    }
    // A hand-off tail from a child card up into the parent's edge.
    for (const slot of c.slots) {
      const points = routeBetween(layout, { kind: 'slot', group: c, slot }, { kind: 'group', group: p });
      for (let i = 1; i < points.length; i += 1) {
        const a = points[i - 1];
        const b = points[i];
        if (a.x !== b.x) continue;
        const crossesHandle = Math.min(a.y, b.y) < stem.y + 12 && Math.max(a.y, b.y) > stem.y - 12;
        if (crossesHandle) assert.ok(Math.abs(a.x - stem.x) >= STEM_CLEAR, `${parentItems}/${childItems}: hand-off lands ${Math.abs(a.x - stem.x)} from the stem`);
      }
    }
  }
});

test('benchmark: 64 groups and 256 items lay out in well under 50 ms', () => {
  const r = rng(64);
  const groups = [];
  let items = 0;
  for (let i = 0; i < 64; i += 1) {
    const count = i === 63 ? 256 - items : Math.min(256 - items, Math.floor(r() * 8));
    items += count;
    groups.push({ id: `g${i}`, parent: i === 0 ? undefined : `g${Math.floor(r() * i)}`, itemCount: count });
  }
  assert.equal(items, 256);
  for (let i = 0; i < 5; i += 1) computeHierarchyLayout({ groups });
  const runs = 20;
  const start = performance.now();
  let layout;
  for (let i = 0; i < runs; i += 1) layout = computeHierarchyLayout({ groups, options: { maxItemsPerGroup: 0 } });
  const perRun = (performance.now() - start) / runs;
  assert.equal(layout.groups.length, 64);
  assert.equal(layout.groups.reduce((s, g) => s + g.slots.length, 0), 256);
  assert.ok(perRun < 50, `layout took ${perRun.toFixed(2)} ms`);
  console.log(`# hierarchy layout 64 groups / 256 items: ${perRun.toFixed(3)} ms per run`);
});

test('labels on shared runs are spread apart along them', () => {
  const run = [{ x: 0, y: 100 }, { x: 600, y: 100 }];
  const a = { x: 300, y: 100, clear: true, run };
  const b = { x: 310, y: 100, clear: true, run };
  const [pa, pb] = spreadLabels([a, b], 100, 22);
  assert.deepEqual(pa, { x: 300, y: 100 });
  assert.ok(Math.abs(pb.x - pa.x) >= 104, 'the second label moved clear of the first');
  assert.equal(pb.y, 100, 'and stayed on its run');
  assert.deepEqual(spreadLabels([null, a], 100, 22), [null, { x: 300, y: 100 }]);
});

test('a view axis centres what fits and never leaves an empty band beside what does not', () => {
  // 1000 px with 32 kept at the start and 56 at the end (a legend toggle).
  // Content 0..800 at zoom 1 fits the 912 px of room: centred in the room,
  // not in the viewport, so its end stays clear of the toggle.
  assert.equal(placeAxis(1000, 32, 56, 0, 800, 100, 1), 32 + 56);
  // Content 0..1200 does not fit. Centring a card near its start would
  // leave a band before it: the start is held at the margin instead.
  assert.equal(placeAxis(1000, 32, 56, 0, 1200, 100, 1), 32);
  // Near its end, the end is held at the end's room.
  assert.equal(placeAxis(1000, 32, 56, 0, 1200, 1150, 1), 1000 - 56 - 1200);
  // In the middle, the card is centred in the room.
  assert.equal(placeAxis(1000, 32, 56, 0, 1200, 600, 1), 32 + 456 - 600);
  // Zoom and an offset start: content 100..1300 at 0.5 is 600 px and fits.
  assert.equal(placeAxis(1000, 32, 32, 100, 1200, 0, 0.5), 32 + 168 - 50);
  for (const centre of [0, 300, 900, 1500]) {
    const at = placeAxis(800, 24, 48, 0, 1500, centre, 0.9);
    assert.ok(at <= 24 && at + 1500 * 0.9 >= 800 - 48, `no empty band for centre ${centre}`);
  }
});
