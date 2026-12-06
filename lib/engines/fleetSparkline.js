'use strict';

// 30-DAY SPARKLINES FOR THE OVERVIEW'S HEADLINE FIGURES (roadmap 89g).
//
// PURE. Takes raw `fleet_dashboard_snapshots` rows and returns a drawable
// series, or an explicit refusal to draw one.
//
// ⛔ ═══ WHY THIS IS WORTH DOING, AND WHY THE ROADMAP'S PREMISE WAS HALF STALE
// 89g asks for "30-day sparklines in place of the repeated no-change strings".
// Those strings are already gone — v2.215.0 replaced "No change since
// yesterday" with a `▬ 0` glyph, keeping the phrase for screen readers. What
// survives is the real point: a DAY-OVER-DAY delta hides a MONTH. Measured on
// production 2026-12-06 over the last 30 snapshots, `security_score` moved
// **33 → 55** and `patch_now_count` **6 → 18**, while the day-over-day badge on
// either can legitimately read `▬ 0`. The sparkline is the only thing on that
// page that would show it.
//
// ⛔ ═══ IT COSTS ONE QUERY, WHICH IS WHY IT IS AFFORDABLE AT ALL ═══════════
// Every headline figure lives in ONE row per day of `fleet_dashboard_snapshots`,
// so all of them come from a single `ORDER BY snapshot_date DESC LIMIT 30` —
// measured at **27ms for 14 metrics × 30 rows**. An earlier reading of this
// item assumed six per-tile reads and nearly refused it on a cost that does not
// exist. ⛔ The Overview's load time and vertical budget are BOTH recorded
// problems (v2.224.0 cut its headline from 504px to ~137px after the user
// reported they could not see their own dashboard), so a second query here
// would have been the wrong trade. One is not.

// ⛔ A TREND NEEDS ENOUGH POINTS TO BE A TREND. Two snapshots is a delta, which
// the page already shows; drawing a two-point line invites a reader to see a
// direction in what is one measurement plus one.
const MIN_POINTS = 7;

// ⛔ METRICS ON A 0-100 SCALE ARE PINNED TO IT, AND THIS IS THE WHOLE REASON
// THE SCALE IS A DECISION RATHER THAN A DEFAULT. `complianceTrend.js` records
// it: "The Y axis is pinned [0,100], never auto-fit, which would draw a 71→73
// fortnight as a dramatic climb." Live: `compliance_overall_score` ranges
// 47..48 across the whole 30 days — auto-fitted, that flat month draws as a
// full-height ascent.
const BOUNDED_0_100 = new Set(['security_score', 'compliance_overall_score']);

/**
 * 'YYYY-MM-DD' for a pg DATE.
 *
 * ⛔ THE ONE SHARED READER, IMPORTED NEVER REIMPLEMENTED — `pg` parses a `date`
 * into a JS Date at LOCAL midnight, so `toISOString()` hands back the previous
 * day east of UTC. That exact mistake mislabelled all 100 compliance snapshots
 * before v2.228.2, and this file reads the same column.
 */
const { isoDay } = require('./complianceTrend');

/**
 * A number, or null when the stored value is not one.
 *
 * ⛔ `Number(null)` IS 0 AND IS FINITE, so a bare coercion turns "this day was
 * not recorded" into "this day was zero" — on a `patch_now_count` sparkline
 * that draws a reassuring dip to the floor on a day nothing ran. The column is
 * nullable by design: rows written before v2.53.0 carry no headline values.
 */
function readPoint(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/**
 * Build one metric's series from newest-first snapshot rows.
 *
 * @param {Array} rows   newest-first, as the query returns them
 * @param {string} key   the column
 * @returns {{
 *   ok:boolean, reason:string|null,
 *   points:Array<{day:string, value:number|null}>,
 *   min:number, max:number, floor:number, ceiling:number,
 *   bounded:boolean, flat:boolean, gaps:number, measured:number,
 *   first:number|null, last:number|null
 * }}
 */
function buildSparkline(rows, key) {
  const none = (reason) => ({
    ok: false, reason, points: [], min: 0, max: 0, floor: 0, ceiling: 0,
    bounded: false, flat: true, gaps: 0, measured: 0, first: null, last: null,
  });
  if (!Array.isArray(rows) || rows.length === 0) return none('no_snapshots');

  // Oldest first, for drawing left to right.
  const ordered = [...rows].reverse();
  const points = ordered.map((r) => ({
    day: isoDay(r && r.snapshot_date),
    value: readPoint(r && r[key]),
  })).filter((p) => p.day);

  if (points.length < MIN_POINTS) return none('too_few_points');

  const measured = points.filter((p) => p.value !== null);
  // ⛔ A HOLE IS COUNTED AND REPORTED, NEVER INTERPOLATED AND NEVER ZEROED.
  // `complianceTrend.js`'s `connectNulls={false}` rule: a straight line across
  // a hole reads as "no change over those days" on exactly the days nothing
  // was recorded.
  const gaps = points.length - measured.length;
  if (measured.length < MIN_POINTS) return none('too_few_measured');

  const values = measured.map((p) => p.value);
  const min = Math.min(...values);
  const max = Math.max(...values);
  const bounded = BOUNDED_0_100.has(key);

  // ⛔ A COUNT ANCHORS AT ZERO rather than at its own minimum. Anchoring at the
  // minimum makes 6→18 fill the whole height, which is the same amplified-noise
  // lie the pinned 0-100 scale exists to prevent, one metric type over.
  const floor = bounded ? 0 : 0;
  const ceiling = bounded ? 100 : Math.max(max, 1);

  return {
    ok: true,
    reason: null,
    points,
    min,
    max,
    floor,
    ceiling,
    bounded,
    // ⛔ A FLAT SERIES SAYS SO. Drawing a dead-level line and leaving the reader
    // to notice is how `devices_online` (14..14 for 30 days, measured) would
    // read as a trend.
    flat: min === max,
    gaps,
    measured: measured.length,
    first: values[0],
    last: values[values.length - 1],
  };
}

/**
 * The polyline points for an SVG of the given box, or null.
 *
 * ⛔ A HOLE BREAKS THE LINE — it returns SEGMENTS, not one path, so nothing can
 * be drawn across a day that was not recorded.
 */
function sparklinePath(series, width, height) {
  if (!series || !series.ok) return null;
  const { points, floor, ceiling } = series;
  const span = ceiling - floor || 1;
  const n = points.length;
  const x = (i) => (n === 1 ? 0 : (i / (n - 1)) * width);
  const y = (v) => height - ((v - floor) / span) * height;

  const segments = [];
  let current = [];
  points.forEach((p, i) => {
    if (p.value === null) {
      if (current.length) segments.push(current);
      current = [];
      return;
    }
    current.push(`${x(i).toFixed(2)},${y(p.value).toFixed(2)}`);
  });
  if (current.length) segments.push(current);
  // A lone point cannot be a polyline; keep it so it can be drawn as a dot.
  return segments.map((s) => s.join(' '));
}

module.exports = {
  MIN_POINTS,
  BOUNDED_0_100,
  readPoint,
  buildSparkline,
  sparklinePath,
};
