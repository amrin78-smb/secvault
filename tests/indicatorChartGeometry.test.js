// tests/indicatorChartGeometry.test.js
//
// DOES THE MARK REFLECT THE DATUM? — the two indicator charts, measured as
// GEOMETRY rather than as prose.
//
// ⛔ WHY THIS FILE EXISTS SEPARATELY FROM tests/indicatorCharts.test.js, WHICH
// ALREADY MOUNTS BOTH COMPONENTS AND HAS 213 PASSING TESTS. That file asserts
// the SENTENCES — which day states are named, which caveat is outside a
// <details>, which zero is marked as measured — and it asserts the two pure
// width functions IN ISOLATION. Both of those are right and neither of them
// looks at the rectangle a person actually reads. Measured, not asserted: with
// the whole of that file green,
//
//   * `barWidth(item.share)` in IndicatorMatchBreakdown's `Bar` could be
//     replaced by a CONSTANT and every bar would render full width while the
//     percentages printed beside them stayed correct — a chart disagreeing with
//     its own labels; and
//   * `barHeight(row.matches, max)` in IndicatorMatchTrend's `DayColumn` could
//     be replaced by a constant and every column would be the same height, on
//     the one chart whose entire subject is match volume.
//
// That is the `getThreatCoverage()` shape CLAUDE.md records: a value computed
// correctly, awaited into a variable, and never referenced by the thing that
// renders. A unit test of the function cannot see it, because the function was
// never wrong. ONLY A TEST THAT READS THE EMITTED RECTANGLE CAN.
//
// ⛔ AND THIS IS ONLY POSSIBLE BECAUSE THE CHARTS ARE NOT recharts. recharts
// renders 127 bytes of empty <div> under renderToStaticMarkup — it computes its
// geometry in a layout effect — so every assertion below would have had to be a
// scan of the component's source text, which this repo has twice watched pass
// over an inverted guard. The geometry here is real CSS in the emitted markup,
// so it is really readable. That is the whole argument for drawing by hand, and
// this file is where the argument is cashed.
//
// ⛔ WHAT THIS FILE CANNOT DO IS LAY OUT A FLEX LINE. `renderToStaticMarkup`
// produces no layout, so the PIXEL figures quoted in the comments below came
// from Chromium against the real app/globals.css and the real IBM Plex faces,
// and cannot be reproduced here. What IS reproducible is the declared geometry
// — which percentage, which pixel height, which flex basis — and that is what
// every assertion reads.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');

// ─────────────────────────────────────────────────────────────────────────────
// Harness — the same compile hook tests/indicatorCharts.test.js installs.
// ─────────────────────────────────────────────────────────────────────────────
function installCompileHook() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: {
        parser: { syntax: 'ecmascript', jsx: true },
        target: 'es2020',
        transform: { react: { runtime: 'automatic' } },
      },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}

let React = null;
let renderToStaticMarkup = null;
let ENGINE = null;
let Trend = null;
let TrendMod = null;
let Breakdown = null;
let BreakdownMod = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  ENGINE = require('../lib/engines/indicatorWatchlist');
  TrendMod = require('../components/indicators/IndicatorMatchTrend');
  Trend = TrendMod.default;
  BreakdownMod = require('../components/indicators/IndicatorMatchBreakdown');
  Breakdown = BreakdownMod.default;
} catch (err) {
  // ⛔ A FAILURE, NEVER A SKIP. A suite that quietly stops checking is the same
  // shape of problem as the bugs it covers.
  loadError = err;
}

function ok(what) {
  assert.ok(what, 'could not load the indicator chart surface: '
    + (loadError ? `${loadError.message}\n${loadError.stack}` : 'unknown'));
}

const render = (el) => renderToStaticMarkup(el);

const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—').replace(/&#8212;/g, '—')
  .replace(/&middot;/g, '·').replace(/&#183;/g, '·')
  .replace(/\s+/g, ' ')
  .trim();

// ─────────────────────────────────────────────────────────────────────────────
// Readers of the emitted geometry.
//
// ⛔ EACH ONE IS ASSERTED NON-EMPTY BY ITS CALLERS. A regex that silently
// matches nothing turns every assertion built on it into a vacuous pass, which
// is the guard-that-cannot-fire pattern aimed at the file written to catch it.
// ─────────────────────────────────────────────────────────────────────────────

// One entry per BAR ROW of a breakdown, in document order: the cell the bar's
// track lives in, and the fill's declared width (null when no fill is drawn at
// all, which is what a measured zero and an unreadable count must both do).
function breakdownRows(markup) {
  const src = String(markup);
  const out = [];
  // The row is the only element carrying this exact border, so splitting on it
  // bounds each row without a nesting-aware parser.
  const parts = src.split('border-bottom:1px solid var(--border-light)">').slice(1);
  for (const part of parts) {
    const row = part.split('</div>')[0];
    const cell = /<span style="(flex:[^"]*)"><span style="display:block;width:100%;height:8px/.exec(row);
    const hatch = /<span[^>]*background:var\(--hatch\)/.test(row);
    const fill = /<span aria-hidden="true" style="display:block;width:(\d+)%;height:100%;background:var\(--primary\)/
      .exec(row);
    const printed = /(\d+)% of (?:this breakdown|the matches recorded)/.exec(row);
    out.push({
      label: textOf(row.split('</span>')[0]),
      barCellStyle: cell === null ? null : cell[1],
      hatched: hatch,
      fillPct: fill === null ? null : Number(fill[1]),
      printedPct: printed === null ? null : Number(printed[1]),
      raw: row,
    });
  }
  return out;
}

// One entry per DAY COLUMN of the trend, in document order. `<div title="` is
// unique to DayColumn — the ribbon's cells are `<span title="` — so this
// cannot confuse a column with the coverage cell beneath it.
//
// ⛔ `height:(\d+)(?:px)?`, AND THE OPTIONAL UNIT IS NOT PEDANTRY — IT IS THE
// WHOLE TEST. **React emits a zero-valued length WITHOUT A UNIT**: `height: 0`
// serialises as `height:0`, not `height:0px`. The first draft of this reader
// required `px`, so a span of height ZERO matched nothing and was reported as
// NO SPAN AT ALL — and a zero-height bar is precisely the defect this chart
// exists to prevent (a day nobody watched drawn as a zero). Measured: with the
// `row.matches === null` guard deleted, all 30 columns rendered
// `height:0;background:var(--primary)` and this file stayed GREEN. A reader
// that cannot see the failure mode is a guard that cannot fire.
//
// ⛔ SO `drawn` AND `height` ARE SEPARATE ANSWERS. "No mark at all" and "a mark
// of zero height" are the two things that must never be confused here, which is
// the same distinction the component itself is about.
function trendColumns(markup) {
  const parts = String(markup).split('<div title="').slice(1);
  return parts.map((part) => {
    const title = part.slice(0, part.indexOf('"'));
    const body = part.split('</div>')[0];
    const bar = /max-width:24px;height:(\d+)(?:px)?;background:var\(--primary\)/.exec(body);
    return {
      day: (/^(\d{4}-\d{2}-\d{2})/.exec(title) || [null, null])[1],
      title,
      drawn: bar !== null,
      height: bar === null ? null : Number(bar[1]),
    };
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures — PRODUCTION AS MEASURED 2026-12-02, the same numbers
// tests/indicatorCharts.test.js uses, so the two files cannot describe
// different fleets.
//
// src_ip 14 over 8 rows · url_hostname 1 over 1 row · dst_ip a hard ZERO,
// three firewalls, nothing unattributed, two days of history.
// ─────────────────────────────────────────────────────────────────────────────
const NOW = new Date(2026, 11, 2, 14, 30);
const WATCHED_SINCE = '2026-12-01';
const DAYS = 30;

const HIT_DAYS = [
  { day: '2026-12-01', matches: 14, hitRows: 8 },
  { day: '2026-12-02', matches: 1, hitRows: 1 },
];

function armedCounts(days = DAYS, size = 1266) {
  const rows = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(NOW.getFullYear(), NOW.getMonth(), NOW.getDate() - i);
    const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    rows.push({ day: key, armed: key >= WATCHED_SINCE ? size : 0 });
  }
  return rows;
}

function series(over = {}) {
  return ENGINE.buildMatchSeries({
    rows: HIT_DAYS,
    watchedSince: WATCHED_SINCE,
    armedCounts: armedCounts(),
    days: DAYS,
    now: NOW,
    ...over,
  });
}

const FIELD_ROWS = [
  { matchedField: 'src_ip', matches: 14, hitRows: 8 },
  { matchedField: 'url_hostname', matches: 1, hitRows: 1 },
];

const FIREWALL_ROWS = [
  { deviceId: 'd1', deviceName: 'TSR_EKM', matches: 7, hitRows: 4 },
  { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
  { deviceId: 'd3', deviceName: 'OKF(F2)', matches: 1, hitRows: 1 },
];

const byField = (rows = FIELD_ROWS) => ENGINE.summariseMatchAxis(rows, { axis: 'field' });
const byFirewall = (rows = FIREWALL_ROWS) => ENGINE.summariseMatchAxis(rows, { axis: 'firewall' });

// ─────────────────────────────────────────────────────────────────────────────
// 1. ONE TRACK PER AXIS — the v2.244.2 defect (roadmap row 86h).
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ every bar in a breakdown sits on the SAME track', () => {
  // ⛔ MEASURED IN CHROMIUM, against the real app/globals.css and the real IBM
  // Plex faces (document.fonts.check passed — a measurement taken in a fallback
  // font is a measurement of something else), production's own rows, at a
  // 1,152px card. The field axis:
  //
  //                      before                 after
  //     tracks      295.3 / 143.8 / 295.3   535 / 535 / 535
  //     left edges   0 / 151.5 / 0            0 / 0 / 0
  //     bars drawn   272.8px vs 9.9px        495.7px vs 37.3px
  //     drawn ratio      27.6 : 1               13.3 : 1
  //     true ratio       14   : 1               14   : 1
  //
  // The cause: the figure cell's basis was `0 1 auto` — ITS OWN TEXT — so a row
  // whose figure ran long wrapped it onto a second line and handed its bar the
  // whole first line, while a row whose figure fitted left its bar a narrow
  // remainder. The bars did not even share a LEFT EDGE, so no two of them could
  // be compared at all.
  //
  // ⛔ AND THE FIREWALL AXIS WAS EVEN AT THAT SAME WIDTH (295.3 x 3), so one of
  // the two breakdowns on one screen was honest and the other was not — and
  // which one moved with the container. Swept at ten card widths: unequal at
  // 620, 760, 1152, 1400 and 1540; even at 340, 390, 420, 520, 880 and 1000.
  // After the fix: equal, and sharing a left edge, at all eleven.
  //
  // ⛔ WHAT IS ASSERTED HERE IS THE DECLARED BASIS, NOT THE PIXELS, and that is
  // said plainly because this repo distrusts a mechanism check for good reason.
  // It is kept because `flex-basis: 100%` is not a tuned number whose rightness
  // has to be re-measured — it is the statement "this cell is a whole line", and
  // a cell that is a whole line cannot be shortened by text on a line it is not
  // on. The browser figures above are what justify it; the assertions below are
  // what stop it being undone.

  it('every bar cell declares the identical flex, and it is a WHOLE LINE', () => {
    ok(BreakdownMod);
    for (const axis of [byField(), byFirewall()]) {
      const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
      assert.ok(rows.length >= 3, `expected at least 3 bar rows, read ${rows.length}`);
      const styles = new Set();
      for (const r of rows) {
        assert.notEqual(r.barCellStyle, null,
          `a row rendered no bar track at all: ${r.label}`);
        styles.add(r.barCellStyle);
      }
      assert.equal(styles.size, 1,
        'the bars of one axis sit on tracks declared differently, so their lengths are '
        + `drawn against different scales and cannot be compared: ${[...styles].join(' | ')}`);
      const [only] = [...styles];
      assert.match(only, /flex:1 1 100%/,
        'the bar track must be a WHOLE LINE (flex-basis 100%). Any smaller basis shares its '
        + 'line with the name and the figure, and the width left over then depends on how '
        + 'long those happen to be — which is the v2.244.2 defect: a true 14:1 drawn as '
        + '27.6:1 at a 1,152px card.');
      assert.equal(/auto/.test(only), false,
        'a content-derived basis on the bar cell makes the track a function of text');
    }
  });

  it('⛔ no DECLARED length anywhere in the row is derived from the row\'s text', () => {
    // ⛔ WHAT THIS CAN AND CANNOT SEE, SAID PLAINLY, BECAUSE ITS NAME WOULD
    // OTHERWISE PROMISE THE WHOLE PROPERTY. The same three counts are rendered
    // twice — once under short names, once under names long enough to wrap
    // several times with a recorded-row count wide enough to blow out the
    // figure cell — and every declared length is compared.
    //
    // It catches a length COMPUTED from the data or the text (an inline
    // `width: ${label.length}ch`, a basis picked per row), which is a plausible
    // future regression and is invisible to the test above.
    //
    // ⛔ IT DOES NOT CATCH THE v2.244.2 DEFECT, AND THAT IS MEASURED RATHER
    // THAN SUPPOSED: under the old row every bar cell declared the SAME string
    // (`flex:2 1 140px`) and the tracks still came out 295.3 / 143.8 / 295.3,
    // because the divergence happened when the browser assigned flex LINES —
    // which renderToStaticMarkup never does. Reverting the fix leaves this
    // test green and the one above red. The whole-line basis is the guard; this
    // is its companion.
    ok(BreakdownMod);
    const short = byFirewall([
      { deviceId: 'd1', deviceName: 'FW1', matches: 14, hitRows: 1 },
      { deviceId: 'd2', deviceName: 'FW2', matches: 1, hitRows: 1 },
      { deviceId: 'd3', deviceName: 'FW3', matches: 0, hitRows: 0 },
    ]);
    const long = byFirewall([
      {
        deviceId: 'd1',
        deviceName: 'TSR-EKM-datacentre-perimeter-cluster-node-01.thaiunion.co.th',
        matches: 14,
        hitRows: 987654321,
      },
      { deviceId: 'd2', deviceName: 'FW2', matches: 1, hitRows: 1 },
      { deviceId: 'd3', deviceName: 'FW3', matches: 0, hitRows: 0 },
    ]);

    const a = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis: short })));
    const b = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis: long })));
    assert.equal(a.length, 3);
    assert.equal(b.length, 3);
    // The text really did change, or this test proves nothing.
    assert.notEqual(a[0].label, b[0].label, 'the fixture failed to change the label');

    assert.deepEqual(
      b.map((r) => r.barCellStyle),
      a.map((r) => r.barCellStyle),
      'a longer name or a wider figure changed the track the bar is drawn on'
    );
    assert.deepEqual(
      b.map((r) => r.fillPct),
      a.map((r) => r.fillPct),
      'a longer name or a wider figure changed the bar'
    );
  });

  it('⛔ the figure may still size itself to its text — it no longer shares the bar\'s line', () => {
    // Stated rather than left implicit: `0 1 auto` was not wrong in itself, it
    // was wrong NEXT TO THE BAR. The name and the figure may still take their
    // own widths, because the worst they can now do is wrap under each other.
    ok(BreakdownMod);
    const markup = render(React.createElement(BreakdownMod.MatchAxis, { axis: byField() }));
    const rows = breakdownRows(markup);
    assert.ok(rows.length >= 3);
    for (const r of rows) {
      assert.equal(/flex:(?:2 1 140px|0 1 auto)[^"]*"><span style="display:block;width:100%;height:8px/.test(r.raw), false,
        'the bar is back on a shared line, where its width is whatever the name and the '
        + 'figure leave over');
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. THE BAR REFLECTS THE DATUM — IndicatorMatchBreakdown (roadmap row 86g).
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a breakdown bar is drawn from its own row\'s share', () => {
  it('each bar\'s width is that row\'s share — read off the markup, checked against the engine', () => {
    ok(BreakdownMod);
    const axis = byField();
    const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
    assert.equal(rows.length, axis.items.length,
      'a row was dropped between the engine and the render');

    let drawn = 0;
    for (let i = 0; i < rows.length; i += 1) {
      const item = axis.items[i];
      const expected = BreakdownMod.barWidth(item.share);
      if (expected === null || expected === 0) {
        assert.equal(rows[i].fillPct, null,
          `${item.label}: a zero or unread share must draw NO fill, not a fill of 0%`);
        continue;
      }
      drawn += 1;
      assert.equal(rows[i].fillPct, expected,
        `${item.label}: ${item.matches} of ${axis.total} is ${expected}% but the bar was drawn `
        + `at ${rows[i].fillPct}%`);
    }
    assert.ok(drawn >= 2,
      `only ${drawn} bar(s) were actually drawn — this test would pass vacuously`);
  });

  it('⛔ and it AGREES WITH THE PERCENTAGE PRINTED BESIDE IT', () => {
    // The named failure, in the words of the thing a person sees: a chart that
    // disagrees with its own labels. `Bar` and `shareNote` both resolve through
    // `barWidth`, so only the CALL in `Bar` can make the two diverge — which is
    // exactly the mutation this pins.
    ok(BreakdownMod);
    for (const axis of [byField(), byFirewall()]) {
      const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
      let compared = 0;
      for (const r of rows) {
        if (r.fillPct === null) continue;
        assert.notEqual(r.printedPct, null,
          `${r.label}: a bar was drawn with no percentage printed beside it`);
        compared += 1;
        assert.equal(r.fillPct, r.printedPct,
          `${r.label}: the bar is ${r.fillPct}% wide and the label beside it says `
          + `${r.printedPct}%`);
      }
      assert.ok(compared >= 2, `only ${compared} row(s) had a bar to compare`);
    }
  });

  it('⛔ production\'s own 14 : 1 : 0 is drawn as 93% : 7% : nothing', () => {
    // The concrete figures, so a mutation INSIDE `barWidth` that kept the bar
    // and the label agreeing still goes red.
    ok(BreakdownMod);
    const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis: byField() })));
    const byLabel = Object.fromEntries(rows.map((r) => [r.label.split('not in')[0].trim(), r]));
    assert.equal(byLabel['Source address'].fillPct, 93);
    assert.equal(byLabel['Hostname in a URL'].fillPct, 7);
    assert.equal(byLabel['Destination address'].fillPct, null,
      'the dst_ip measured zero must draw an EMPTY TRACK, never a fill');
    // Ordered, and genuinely different from each other — a constant width would
    // satisfy neither.
    assert.ok(byLabel['Source address'].fillPct > byLabel['Hostname in a URL'].fillPct);
  });

  it('⛔ a tiny real share is a sliver and a measured zero is nothing — as RENDERED', () => {
    ok(BreakdownMod);
    // 1 in 1,000: barWidth floors a non-zero share at 1%, so the smallest real
    // group on a large fleet is still drawn.
    const axis = byFirewall([
      { deviceId: 'd1', deviceName: 'BUSY', matches: 999, hitRows: 999 },
      { deviceId: 'd2', deviceName: 'QUIET', matches: 1, hitRows: 1 },
      { deviceId: 'd3', deviceName: 'SILENT', matches: 0, hitRows: 0 },
    ]);
    const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
    const got = Object.fromEntries(rows.map((r) => [r.label.trim(), r.fillPct]));
    assert.equal(got.BUSY, 100);
    assert.equal(got.QUIET, 1, 'a real share rounding below 1% must still draw a sliver');
    assert.equal(got.SILENT, null, 'a measured zero draws an empty track, never a 0%-wide fill');
  });

  it('⛔ an UNREADABLE count is hatched, and draws no bar at any width', () => {
    ok(BreakdownMod);
    const axis = byFirewall([
      { deviceId: 'd1', deviceName: 'UNREAD', matches: null, hitRows: null },
      { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
    ]);
    const rows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
    const unread = rows.find((r) => r.label.includes('UNREAD'));
    assert.ok(unread, 'the unreadable member did not render');
    assert.equal(unread.fillPct, null, 'an unread count must not be drawn as a bar of any length');
    assert.equal(unread.hatched, true, 'an unread count is HATCHED, not an empty track');
    // …and the empty track and the hatch stay distinguishable: the measured
    // zero in the other fixture is NOT hatched.
    const zeroRows = breakdownRows(render(React.createElement(BreakdownMod.MatchAxis, { axis: byField() })));
    const zero = zeroRows.find((r) => r.label.includes('Destination address'));
    assert.equal(zero.hatched, false,
      'a measured zero drawn with the not-measured texture would claim we could not read a '
      + 'number we did read');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. THE COLUMN REFLECTS THE DATUM — IndicatorMatchTrend (roadmap row 86g).
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a trend column is drawn from its own day\'s count', () => {
  it('each column\'s height is that day\'s matches — read off the markup', () => {
    ok(TrendMod);
    const s = series({
      rows: [
        { day: '2026-11-29', matches: 20, hitRows: 9 },
        { day: '2026-11-30', matches: 5, hitRows: 3 },
        { day: '2026-12-01', matches: 14, hitRows: 8 },
        { day: '2026-12-02', matches: 1, hitRows: 1 },
      ],
      watchedSince: '2026-11-29',
    });
    const rows = TrendMod.trendData(s);
    const max = TrendMod.plotMax(rows);
    assert.equal(max, 20);

    const cols = trendColumns(render(React.createElement(Trend, { series: s })));
    assert.equal(cols.length, rows.length,
      `expected one column per day of the window, read ${cols.length} for ${rows.length} days`);

    let drawn = 0;
    for (let i = 0; i < rows.length; i += 1) {
      assert.equal(cols[i].day, rows[i].day, 'the columns are not in day order');
      if (rows[i].matches === null) {
        assert.equal(cols[i].drawn, false,
          `${rows[i].day}: a day with no measurement drew a mark — even a mark of zero `
          + 'height is a mark, and the one this chart must never make');
        continue;
      }
      drawn += 1;
      assert.equal(cols[i].height, TrendMod.barHeight(rows[i].matches, max),
        `${rows[i].day}: ${rows[i].matches} matches of a ${max} peak should draw `
        + `${TrendMod.barHeight(rows[i].matches, max)}px and drew ${cols[i].height}px`);
    }
    assert.equal(drawn, 4, `only ${drawn} column(s) were drawn — the rest would pass vacuously`);
  });

  it('⛔ the heights are ORDERED like the counts, and the peak fills the track', () => {
    // A constant height passes "every column has a height" and fails this.
    ok(TrendMod);
    const s = series({
      rows: [
        { day: '2026-11-29', matches: 20, hitRows: 9 },
        { day: '2026-11-30', matches: 5, hitRows: 3 },
        { day: '2026-12-01', matches: 14, hitRows: 8 },
        { day: '2026-12-02', matches: 1, hitRows: 1 },
      ],
      watchedSince: '2026-11-29',
    });
    const drawn = trendColumns(render(React.createElement(Trend, { series: s })))
      .filter((c) => c.drawn);
    const byDay = Object.fromEntries(drawn.map((c) => [c.day, c.height]));

    assert.equal(byDay['2026-11-29'], 96, 'the peak day must reach the full track height');
    assert.ok(byDay['2026-11-29'] > byDay['2026-12-01'], '20 must draw taller than 14');
    assert.ok(byDay['2026-12-01'] > byDay['2026-11-30'], '14 must draw taller than 5');
    assert.ok(byDay['2026-11-30'] > byDay['2026-12-02'], '5 must draw taller than 1');
    assert.equal(new Set(Object.values(byDay)).size, 4,
      'four different counts drew fewer than four different heights — the columns are not '
      + 'reading their own day');
    // And the scale is the real one, not an ordering the eye invents: 14 of a
    // 20 peak sits where (14/20) of the usable track puts it.
    assert.equal(byDay['2026-12-01'], 3 + Math.round((14 / 20) * (96 - 3)));
  });

  it('⛔ a day NOBODY WATCHED draws no column, and a measured zero draws the tick', () => {
    // The property this chart exists for, asserted as geometry rather than as a
    // sentence: the 28 pre-boundary days must not become 28 zero-height bars,
    // and the matcher running and finding nothing must still leave a mark.
    ok(TrendMod);
    const cols = trendColumns(render(React.createElement(Trend, { series: series() })));
    assert.equal(cols.length, 30);
    const withBar = cols.filter((c) => c.drawn);
    assert.equal(withBar.length, 2,
      'only the two MEASURED days may carry a mark; 30 would mean the days before the '
      + 'watchlist existed were drawn as zeroes — and a zero-height span still counts as '
      + 'drawn here, because that is exactly what that defect looks like');
    for (const c of cols) {
      if (!c.drawn) {
        assert.match(c.title, /Not watched/,
          'a day with no column must say in its own title which kind of absence it is');
      }
    }

    // Every day measured, every day empty: a visible tick on each, never nothing.
    const quiet = trendColumns(render(React.createElement(Trend, { series: series({ rows: [] }) })));
    const ticks = quiet.filter((c) => c.drawn);
    assert.equal(ticks.length, 2, 'the two measured days must still be marked');
    for (const t of ticks) {
      assert.equal(t.height, 3, 'a measured zero is the 3px tick — visible, and not a bar');
    }
  });

  it('⛔ the column heights do not move when the day STATES\' prose does', () => {
    // The trend's columns are flex:1 1 0 cells, so unlike the breakdown they
    // were never text-derived. Pinned anyway, because the fix one component
    // over is a whole-line basis and the obvious "tidy-up" is to make these two
    // layouts resemble each other.
    ok(TrendMod);
    const a = trendColumns(render(React.createElement(Trend, { series: series() })));
    const b = trendColumns(render(React.createElement(Trend, {
      series: { ...series(), claim: 'A MUCH LONGER CLAIM PARAGRAPH '.repeat(40) },
    })));
    assert.deepEqual(b.map((c) => c.height), a.map((c) => c.height));
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. THE HONESTY MARKERS SURVIVED THE LAYOUT CHANGE.
//
// ⛔ A layout fix that silently dropped one of these would have traded a
// drawing defect for the defect this whole surface exists to prevent.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ nothing that says "we did not measure this" was lost', () => {
  it('the measured zero, its reason, and the unattributed marker all still render', () => {
    ok(BreakdownMod);
    const markup = render(React.createElement(Breakdown, {
      byField: byField(),
      byFirewall: byFirewall([
        ...FIREWALL_ROWS,
        { deviceId: null, deviceName: null, matches: 3, hitRows: 2 },
      ]),
    }));
    const t = textOf(markup);
    assert.match(t, /Destination address/);
    assert.match(t, /0 matches/);
    assert.match(t, /measured zero/);
    assert.match(markup, /That is a measured zero for this axis/);
    assert.match(t, /not in the inventory/);
    assert.match(markup, /inventory row to attribute them to/);

    // ⛔ OUTSIDE ANY <details>: these change how the numbers beside them must be
    // read, so a reader who never opens anything must still meet them.
    //
    // ⛔ THE MARKER ELEMENT, NOT THE WORDS — AND THE FIRST DRAFT OF THIS
    // ASSERTION FAILED ON CORRECT CODE FOR EXACTLY THE REASON CLAUDE.md
    // RECORDS. `MATCH_AXIS_CLAIM` is prose about this very subject and contains
    // the sentence "Matches recorded against a firewall that is not in the
    // inventory are counted here and never dropped", so a bare /not in the
    // inventory/ over the collapsed region matched the ENGINE'S EXPLANATION and
    // reported the marker as hidden. A test that cannot tell a label from a
    // paragraph about the label is the device-scope check believing
    // notificationChannels.js holds no device data because a comment said so.
    // `>phrase<` is the element's own text content and cannot match prose.
    const hidden = (String(markup).match(/<details\b[^>]*>[\s\S]*?<\/details>/g) || []).join(' ');
    assert.ok(hidden.length > 0, 'no <details> rendered — this assertion would be vacuous');
    assert.match(markup, />measured zero</, 'the measured-zero marker is not an element');
    assert.match(markup, />not in the inventory</, 'the unattributed marker is not an element');
    assert.equal(/>measured zero</.test(hidden), false,
      'the measured-zero marker was collapsed behind a toggle');
    assert.equal(/>not in the inventory</.test(hidden), false,
      'the unattributed marker was collapsed behind a toggle');
  });

  it('a share with no denominator still says so beside its bar', () => {
    ok(BreakdownMod);
    const axis = byFirewall([
      { deviceId: 'd1', deviceName: 'UNREAD', matches: null, hitRows: null },
      { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
    ]);
    const t = textOf(render(React.createElement(BreakdownMod.MatchAxis, { axis })));
    assert.match(t, /share not measured/);
    assert.match(t, /Total not measured/);
    assert.match(t, /At least one figure in this breakdown could not be read/);
  });

  it('the three day states still name themselves in the trend', () => {
    ok(TrendMod);
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.match(t, /Measured — an indicator existed/);
    assert.match(t, /Not watched — nothing was on the watchlist yet/);
    assert.match(t, /Could not be read — SecVault failed to read this day/);
  });
});
