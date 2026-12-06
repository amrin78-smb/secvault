// components/topology/fleetMapLayout.js
//
// The Fleet Map's geometry: where a node sits, where its label sits, and what a
// zoom/pan gesture does. Pure — no React, no DOM, no clock — so every one of
// these can be exercised by `tests/fleetMap.test.js` by CALLING it rather than
// by reading the renderer's source text.
//
// ⛔ THAT SPLIT IS THE POINT, NOT TIDINESS. The one property roadmap 89g asks
// for here that can actually be stated as an invariant is NON-COLLIDING LABELS,
// and "no two label boxes overlap" is not a thing any source scan can see. This
// repo has twice watched a source-shape assertion pass over an inverted guard,
// so the decision lives where a test can call it — the rule
// `lib/syslog/spoolFile.js` already follows.

'use strict';

// ⛔ VIEWBOX UNITS, NOT PIXELS. The <svg> is width:100%, so these are the
// internal coordinate system and the two LABEL GUTTERS are carved out of it:
// nodes live on a circle of RADIUS about (CENTER_X, CENTER_Y), and every label
// is placed OUTSIDE that circle in the left or right gutter. See placeLabels().
const VIEW_W = 900;
const VIEW_H = 760;
const CENTER_X = VIEW_W / 2;
const CENTER_Y = VIEW_H / 2;
const RADIUS = 230;
const NODE_R = 11;

// Label block metrics. TWO lines per node — the device name, then the vendor
// word plus the collection-health word when there is one to say.
const LINE_H = 13;
const BLOCK_H = 2 * LINE_H;
const LABEL_GAP = 5;            // minimum clear space between two blocks
const LABEL_STEP = BLOCK_H + LABEL_GAP;
const GUTTER_PAD = 26;          // clear space between the circle and a label
const TOP_MARGIN = 20;
const BOTTOM_MARGIN = 20;

const LEFT_ANCHOR_X = CENTER_X - RADIUS - GUTTER_PAD;
const RIGHT_ANCHOR_X = CENTER_X + RADIUS + GUTTER_PAD;

/**
 * Nodes evenly around a circle, sorted by name.
 *
 * ⛔ NAME ORDER, PRESERVED FROM THE MAP THIS REPLACED. The layout must be
 * deterministic: a map that reshuffles on every render cannot be compared with
 * the one somebody screenshotted an hour ago, and there is no force-directed
 * simulation here to converge on anything stable.
 */
function layoutNodes(nodes) {
  const sorted = (Array.isArray(nodes) ? nodes.slice() : []).sort((a, b) =>
    String(a.name).localeCompare(String(b.name))
  );
  const n = sorted.length;
  return sorted.map((node, i) => {
    if (n <= 1) return { ...node, x: CENTER_X, y: CENTER_Y, angle: -Math.PI / 2 };
    const angle = (2 * Math.PI * i) / n - Math.PI / 2;
    return {
      ...node,
      x: CENTER_X + RADIUS * Math.cos(angle),
      y: CENTER_Y + RADIUS * Math.sin(angle),
      angle,
    };
  });
}

/**
 * Label placement, and the one invariant this module exists to guarantee:
 * ⛔ NO TWO LABEL BLOCKS OVERLAP, AT ANY DEVICE COUNT.
 *
 * ⛔ TWO FIXED GUTTERS, NOT LABELS FOLLOWING THEIR NODE'S ANGLE. The obvious
 * radial placement — each label just outside its own node, anchored by angle —
 * collides as soon as two nodes sit at similar y on the same side, which at 17
 * devices is most of them, and a nudge pass over 2-D positions can only ever
 * reduce collisions rather than eliminate them. Assigning every label to the
 * LEFT or RIGHT gutter by the sign of cos(angle) makes the two columns'
 * x-ranges disjoint by construction, so the whole problem reduces to stacking
 * within one column — which is exactly solvable. A short leader line keeps each
 * label tied to its node.
 *
 * ⛔ NOTHING IS EVER DROPPED OR HIDDEN TO MAKE ROOM. When a column needs more
 * vertical space than the viewBox has, `height` GROWS. A map that silently
 * stopped labelling some firewalls past a device count would be a shorter list
 * that looks complete — the `PER_SOURCE_CAP` failure, drawn.
 */
function placeLabels(positioned) {
  const columns = { left: [], right: [] };
  for (const node of Array.isArray(positioned) ? positioned : []) {
    // cos(angle) >= 0 is the right half. A node exactly at 12 or 6 o'clock has
    // cos 0 and goes RIGHT — an arbitrary but FIXED tie-break, so a fleet of
    // two devices does not swap sides between renders.
    const side = Math.cos(node.angle) >= 0 ? 'right' : 'left';
    columns[side].push(node);
  }

  const labels = [];
  let maxBottom = 0;

  for (const side of ['left', 'right']) {
    const column = columns[side].slice().sort((a, b) => a.y - b.y || String(a.name).localeCompare(String(b.name)));
    const anchorX = side === 'left' ? LEFT_ANCHOR_X : RIGHT_ANCHOR_X;

    // Greedy top-down stack: take each label's natural y, never let it start
    // above the previous block's bottom plus the gap.
    let cursor = TOP_MARGIN;
    const placed = column.map((node) => {
      const top = Math.max(node.y - BLOCK_H / 2, cursor);
      cursor = top + LABEL_STEP;
      return { node, top };
    });

    // ⛔ THE DOWN-PASS BIASES EVERYTHING DOWNWARD, so recentre the column on
    // the space it actually needs. Without this a 30-device fleet has its whole
    // left column pushed off the bottom while the top of the viewBox is empty.
    if (placed.length > 0) {
      const first = placed[0].top;
      const last = placed[placed.length - 1].top + BLOCK_H;
      const overflow = last - (VIEW_H - BOTTOM_MARGIN);
      if (overflow > 0) {
        const liftable = Math.min(overflow, first - TOP_MARGIN);
        if (liftable > 0) for (const p of placed) p.top -= liftable;
      }
    }

    for (const { node, top } of placed) {
      labels.push({
        id: node.id,
        anchor: side === 'left' ? 'end' : 'start',
        side,
        x: anchorX,
        // The text baseline of line 1. A 13px line sits with its baseline about
        // 10px below the block top.
        y: top + 10,
        top,
        bottom: top + BLOCK_H,
        lineHeight: LINE_H,
        // Leader line: from the node's edge to the gutter, at the label's own
        // vertical middle so it reads as belonging to that block.
        leader: {
          x1: node.x + (side === 'left' ? -NODE_R - 2 : NODE_R + 2),
          y1: node.y,
          x2: anchorX + (side === 'left' ? 6 : -6),
          y2: top + BLOCK_H / 2,
        },
      });
      maxBottom = Math.max(maxBottom, top + BLOCK_H);
    }
  }

  return {
    labels,
    byId: new Map(labels.map((l) => [l.id, l])),
    width: VIEW_W,
    height: Math.max(VIEW_H, maxBottom + BOTTOM_MARGIN),
  };
}

const MIN_SCALE = 0.6;
const MAX_SCALE = 4;

function clampScale(s) {
  if (!Number.isFinite(s)) return 1;
  return Math.min(MAX_SCALE, Math.max(MIN_SCALE, s));
}

/**
 * Pan clamp.
 *
 * ⛔ CLAMPED RATHER THAN FREE, because a map panned off its own viewport is an
 * EMPTY PANEL — and an empty panel on this diagram is the one statement
 * `FleetMap` already refuses to make by accident ("it looks like a measured
 * finding that nothing in the fleet is connected"). The content must always
 * overlap the viewport, so a lost reader can see where to pan back to; the
 * Reset button is the fast way, not the only way.
 */
function clampPan(tx, ty, scale, width = VIEW_W, height = VIEW_H) {
  const s = clampScale(scale);
  const keep = 0.25;           // at least a quarter of the viewport stays covered
  const minX = width * keep - width * s;
  const maxX = width * (1 - keep);
  const minY = height * keep - height * s;
  const maxY = height * (1 - keep);
  return {
    tx: Math.min(maxX, Math.max(minX, Number.isFinite(tx) ? tx : 0)),
    ty: Math.min(maxY, Math.max(minY, Number.isFinite(ty) ? ty : 0)),
  };
}

/**
 * Zoom keeping one point of the viewBox fixed under the gesture.
 *
 * ⛔ FIXED POINT, NOT A BARE SCALE CHANGE. Scaling about the origin walks the
 * fleet off the top-left corner on the second click of a + button, so the
 * reader has to pan back after every zoom and quickly stops using either.
 */
function zoomTo(view, nextScale, focusX = CENTER_X, focusY = CENTER_Y, width = VIEW_W, height = VIEW_H) {
  const from = clampScale(view && view.scale);
  const to = clampScale(nextScale);
  const tx0 = Number.isFinite(view && view.tx) ? view.tx : 0;
  const ty0 = Number.isFinite(view && view.ty) ? view.ty : 0;
  // The map point currently under (focusX, focusY) must stay there.
  const mx = (focusX - tx0) / from;
  const my = (focusY - ty0) / from;
  const panned = clampPan(focusX - mx * to, focusY - my * to, to, width, height);
  return { scale: to, tx: panned.tx, ty: panned.ty };
}

const IDENTITY_VIEW = { scale: 1, tx: 0, ty: 0 };

/**
 * Does one node match the search box?
 *
 * ⛔ MATCHES THE WORDS THE MAP ACTUALLY PRINTS — the device name, the vendor
 * word in its label, and the collection-health word — so a reader who types
 * what they can see on screen gets a hit. Searching the raw `vendor` slug as
 * well is deliberate: `cisco_asa` is a dispatch key, and somebody who knows the
 * product types "Cisco".
 */
function matchesQuery(node, query) {
  const q = typeof query === 'string' ? query.trim().toLowerCase() : '';
  if (q === '') return true;
  const haystack = [node && node.name, node && node.vendorLabel, node && node.vendor, node && node.bandLabel]
    .filter((s) => typeof s === 'string')
    .join(' ')
    .toLowerCase();
  return haystack.includes(q);
}

/**
 * The whole search outcome, as data.
 *
 * ⛔ IT RETURNS A SET OF MATCHING IDS AND NEVER A FILTERED NODE LIST, and that
 * signature IS the safety property. A search that returned the matching nodes
 * would let the renderer draw a SMALLER FLEET than exists — a filter reading as
 * a measurement, which is the rule `/work`'s summary already follows ("a filter
 * must never become an all-clear"). On a topology map it is worse than on a
 * list: a firewall removed from the picture reads as one with no links.
 *
 * ⛔ AND THE ZERO-MATCH SENTENCE IS THE ONE THAT MATTERS. "No firewalls" over a
 * 17-firewall fleet is the shape this product refuses everywhere else, so the
 * sentence names the full total and says they are all still drawn.
 */
function searchVerdict(nodes, query) {
  const list = Array.isArray(nodes) ? nodes : [];
  const q = typeof query === 'string' ? query.trim() : '';
  const total = list.length;
  if (q === '') {
    return { searching: false, matched: new Set(list.map((n) => n.id)), count: total, total, sentence: null };
  }
  const matched = new Set(list.filter((n) => matchesQuery(n, q)).map((n) => n.id));
  const count = matched.size;
  const rest = total - count;
  const sentence = count > 0
    ? `${count} of ${total} firewalls match “${q}” — `
      + (rest === 0
        ? 'every firewall on the map matches.'
        : `the other ${rest} ${rest === 1 ? 'is' : 'are'} dimmed, not removed.`)
    : `No firewall name, vendor or state matches “${q}”. `
      + `All ${total} ${total === 1 ? 'is' : 'are'} still drawn.`;
  return { searching: true, matched, count, total, sentence };
}

module.exports = {
  VIEW_W,
  VIEW_H,
  CENTER_X,
  CENTER_Y,
  RADIUS,
  NODE_R,
  LINE_H,
  BLOCK_H,
  LABEL_GAP,
  LEFT_ANCHOR_X,
  RIGHT_ANCHOR_X,
  MIN_SCALE,
  MAX_SCALE,
  IDENTITY_VIEW,
  layoutNodes,
  placeLabels,
  clampScale,
  clampPan,
  zoomTo,
  matchesQuery,
  searchVerdict,
};
