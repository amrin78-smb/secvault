// tests/indicatorCharts.test.js
//
// The three surfaces wave 2 adds to the indicator watchlist: the match trend,
// the two breakdowns, and the per-indicator detail body.
//
// ⛔ RENDERED, NOT SOURCE-SCANNED. Project memory
// (feedback_verify_outcome_not_mechanism) records a source scan and an
// attribute check shipping three broken features on this surface in ONE DAY,
// and CLAUDE.md records two separate occasions where an assertion about a
// guard's SOURCE TEXT stayed green over an inverted guard. Every claim these
// components make — that a day nobody watched draws no column, that an
// unreadable day is not a zero, that an unattributed match is counted even
// when it is zero, that a bounded list says it is bounded — is a claim about
// what a person SEES, and the wrong answer for all of them is an EMPTY OR A
// PLAUSIBLE render: invisible in source, obvious in markup. So the components
// are mounted with react-dom/server and their words and their marks are read.
//
// ⛔ AND recharts COULD NOT HAVE BEEN TESTED THIS WAY, WHICH IS WHY THESE
// CHARTS ARE NOT recharts. Measured on this repo's own copy: a
// <ResponsiveContainer> around a two-point <BarChart> renders 139 bytes of
// empty <div> under react-dom/server, and a fixed-size chart renders 127 with
// no <rect> and no tick text — it needs a layout effect before it draws
// anything. Every honesty property above would have been assertable only as
// source text. The measurement is reproduced as the first test in this file,
// so the reason the charts are hand-drawn cannot quietly stop being true.
//
// ⛔ EVERY GROUP INCLUDES THE "COULD NOT MEASURE" CASE. On this surface that is
// the case that regresses silently: a day before the watchlist existed drawn as
// a zero column, an unreadable day drawn as a measured zero, and a bounded list
// drawn as a complete one are each a confident, plausible, WRONG answer rather
// than a crash.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');

// ─────────────────────────────────────────────────────────────────────────────
// Harness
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

// ⛔ STUBS GO IN THE MODULE CACHE, NOT A TMPDIR. A stub written to /tmp cannot
// resolve its own `require('react')`, because node resolves from the REQUIRING
// file's directory — the first draft of tests/discoveredDeviceNotes.test.js
// lost all 26 of its tests that way and said nothing about the component.
const PUSHES = [];
function installStubs(React) {
  const R = React.createElement;
  const fake = (id, exports) => {
    const m = new Module(id, null);
    m.filename = id;
    m.loaded = true;
    m.exports = exports;
    Module._cache[id] = m;
    return id;
  };
  const map = {
    'next/navigation': fake(path.join(REPO, '.stub.charts.nav.js'), {
      useRouter: () => ({ refresh() {}, push(href) { PUSHES.push(href); } }),
      useSearchParams: () => new URLSearchParams(''),
    }),
    'next/link': fake(path.join(REPO, '.stub.charts.link.js'), {
      __esModule: true,
      default: ({ href, children }) => R('a', { href }, children),
    }),
  };
  const origResolve = Module._resolveFilename;
  Module._resolveFilename = function (req, ...rest) {
    if (map[req]) return map[req];
    return origResolve.call(this, req, ...rest);
  };
}

let React = null;
let renderToStaticMarkup = null;
let ENGINE = null;
let Trend = null;
let TrendMod = null;
let Breakdown = null;
let BreakdownMod = null;
let Detail = null;
// ⛔ THE OTHER THREE WIDGETS ON THIS SURFACE ARE MOUNTED HERE TOO (wave 3),
// because the question "which sentences may be collapsed" is a property of the
// WHOLE surface rather than of the trend. tests/indicatorSurface.test.js mounts
// these against the page and pins their figures; what this file adds is the
// visible-vs-behind-a-toggle split, which only a reader of the markup can make.
let CoverageNote = null;
let Sources = null;
let HitList = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  installStubs(React);
  ENGINE = require('../lib/engines/indicatorWatchlist');
  TrendMod = require('../components/indicators/IndicatorMatchTrend');
  Trend = TrendMod.default;
  BreakdownMod = require('../components/indicators/IndicatorMatchBreakdown');
  Breakdown = BreakdownMod.default;
  Detail = require('../components/indicators/IndicatorDetail').default;
  CoverageNote = require('../components/indicators/IndicatorCoverageNote').default;
  Sources = require('../components/indicators/IndicatorSources').default;
  HitList = require('../components/indicators/IndicatorHitList').default;
} catch (err) {
  // ⛔ A FAILURE, NEVER A SKIP. A suite that quietly stops checking is the same
  // shape of problem as the bugs it covers.
  loadError = err;
}

function ok(what) {
  assert.ok(what, 'could not load the indicator chart surface: '
    + (loadError ? `${loadError.message}\n${loadError.stack}` : 'unknown'));
}

// ⛔ ONE RENDER AT A TIME. node:test runs the async subtests of different
// suites CONCURRENTLY, so a module-scoped fixture (PUSHES here) leaks between
// them — the gate tests/indicatorSurface.test.js carries for the same reason,
// after a shared session object made one of its groups report "expected four
// tiles, found 0".
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

const render = (el) => renderToStaticMarkup(el);

// ⛔ A TRAILING UNTERMINATED TAG IS STRIPPED TOO. These assertions slice markup
// at tag boundaries, so the usual `<[^>]+>` pass can leave an opening fragment
// behind and report MARKUP AS TEXT — exactly the kind of reader that goes green
// over a broken render.
const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—').replace(/&#8212;/g, '—')
  .replace(/&middot;/g, '·').replace(/&#183;/g, '·')
  .replace(/\s+/g, ' ')
  .trim();

// Every `title`/`aria-label` in the markup — the hover and accessible-name
// layer, read as text so a state carried there can be asserted as an OUTCOME.
const titlesOf = (markup) => {
  const out = [];
  const re = /(?:title|aria-label)="([^"]*)"/g;
  let m;
  while ((m = re.exec(String(markup))) !== null) {
    out.push(m[1].replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&'));
  }
  return out;
};

// ⛔ THE DAY TABLE'S OWN TEXT, AND THIS IS NOT FUSSINESS. The first draft
// asserted `/2026-12-02 Measured/` was absent from the WHOLE render — and the
// x-axis end label sits immediately before the legend, so the page text really
// does read "2026-12-02 Measured — an indicator existed…". The assertion
// failed on correct code, which is the same defect as one that passes on
// broken code: a reader that cannot say WHERE it looked is not a measurement.
const tbodyTextOf = (markup) => {
  const m = /<tbody>([\s\S]*)<\/tbody>/.exec(String(markup));
  return m === null ? '' : textOf(m[1]);
};

// ── What a reader who never opens a disclosure actually sees ────────────────
//
// ⛔ A <summary> IS VISIBLE WHILE ITS <details> IS SHUT, so "inside a details"
// is not the same question as "hidden". These two helpers split the render the
// way a reader experiences it: `collapsedTextOf` is everything on screen before
// anything is opened (including every summary label), and `hiddenTextOf` is
// only what a click reveals. Getting that distinction wrong would have let a
// load-bearing sentence pass as "outside" merely because it had been promoted
// into a summary, or failed as "hidden" because it WAS the summary.
const DETAILS_RE = /<details\b[^>]*>([\s\S]*?)<\/details>/g;
const SUMMARY_RE = /<summary\b[^>]*>[\s\S]*?<\/summary>/;

function assertNoNestedDetails(markup) {
  // The split above is non-greedy and therefore only correct while no <details>
  // contains another. Asserted rather than assumed, because a nested one would
  // make both readers silently wrong.
  let depth = 0;
  for (const m of String(markup).matchAll(/<(\/?)details\b/g)) {
    depth += m[1] === '/' ? -1 : 1;
    assert.ok(depth <= 1, 'a nested <details> would make these readers wrong');
  }
  assert.equal(depth, 0, 'unbalanced <details>');
}

// Everything visible before anything is opened: the page outside every
// <details>, plus each <details>' own <summary>.
const collapsedTextOf = (markup) => {
  assertNoNestedDetails(markup);
  const src = String(markup);
  let out = '';
  let last = 0;
  DETAILS_RE.lastIndex = 0;
  let m;
  while ((m = DETAILS_RE.exec(src)) !== null) {
    out += ` ${src.slice(last, m.index)} `;
    const sum = SUMMARY_RE.exec(m[1]);
    if (sum !== null) out += ` ${sum[0]} `;
    last = m.index + m[0].length;
  }
  out += ` ${src.slice(last)} `;
  return textOf(out);
};

// Only what a click reveals.
const hiddenTextOf = (markup) => {
  assertNoNestedDetails(markup);
  const src = String(markup);
  let out = '';
  DETAILS_RE.lastIndex = 0;
  let m;
  while ((m = DETAILS_RE.exec(src)) !== null) out += ` ${m[1].replace(SUMMARY_RE, ' ')} `;
  return textOf(out);
};

// How many COLUMNS were actually drawn. The bar is the only mark in the trend
// painted with `background:var(--primary)`; the ribbon's measured cell uses a
// border-bottom in the same token, so the two cannot be confused.
const barsIn = (markup) => (String(markup).match(/background:var\(--primary\)/g) || []).length;
const hatchedIn = (markup) => (String(markup).match(/background:var\(--hatch\)/g) || []).length;

// ─────────────────────────────────────────────────────────────────────────────
// Fixtures — PRODUCTION AS MEASURED 2026-12-02, and nothing bigger.
//
// ⛔ THE VOLUME IS THE POINT, NOT AN OBSTACLE. The watchlist was created
// 2026-12-01 15:28 +07 and the first hit landed at 17:39, so the whole history
// is TWO DAYS and FIFTEEN MATCHES: src_ip 14 over 8 rows, url_hostname 1 over
// 1 row, dst_ip a hard ZERO, three firewalls, nothing unattributed. A chart
// that needs volume to look deliberate will look BROKEN for weeks and the
// operator will conclude the feature is broken, so these are the numbers every
// assertion below is made at.
// ─────────────────────────────────────────────────────────────────────────────
const NOW = new Date(2026, 11, 2, 14, 30); // 2026-12-02, local — isoDay's zone
const WATCHED_SINCE = '2026-12-01';
const DAYS = 30;

const HIT_DAYS = [
  { day: '2026-12-01', matches: 14, hitRows: 8 },
  { day: '2026-12-02', matches: 1, hitRows: 1 },
];

// One row per day of the window, as the data layer emits: 0 before the first
// indicator was created, then the whole surviving list.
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

const INDICATOR = Object.freeze({
  id: '11111111-2222-3333-4444-555555555555',
  indicator_type: 'ip',
  value: '192.42.116.143',
  value_normalised: '192.42.116.143',
  label: 'Tor exit node',
  source: 'Tor Project bulk exit list',
  reference: 'https://check.torproject.org/torbulkexitlist',
  severity: null,
  is_enabled: true,
  expires_at: '2027-03-01T00:00:00.000Z',
  created_by: 'amrin',
  created_at: '2026-12-01T08:28:00.000Z',
  hitRows: 2,
  hit_count: 4,
  distinctFirewalls: 2,
  unattributedRows: 0,
  last_seen_at: '2026-12-02T03:00:00.000Z',
  expiry: { expires: true, expired: false, readable: true },
  deleteVerdict: { allowed: false, reason: 'This indicator has 4 recorded matches, and those rows are evidence that cannot be rebuilt.', offer: 'disable' },
});

const OBSERVED = Object.freeze({
  ok: true,
  error: null,
  truncated: false,
  limit: 50,
  rows: [
    {
      observedValue: '192.42.116.143', matchedField: 'src_ip', matches: 4, hitRows: 2,
      distinctFirewalls: 2, unattributedRows: 0,
      firstSeenAt: '2026-12-01T10:39:00.000Z', lastSeenAt: '2026-12-02T03:00:00.000Z',
    },
  ],
});

const ABSENCE_BANNED = [
  'no threats', 'clean', 'all clear', 'secure', 'none found', 'not present', 'safe',
];

// ─────────────────────────────────────────────────────────────────────────────
describe('the chart surface and the real engine both loaded', () => {
  it('all three components and the engine are mounted', () => {
    ok(Trend && Breakdown && Detail && ENGINE);
    assert.equal(typeof ENGINE.buildMatchSeries, 'function');
    assert.equal(typeof ENGINE.summariseMatchAxis, 'function');
  });

  it('⛔ recharts renders NOTHING on the server — the measurement these charts rest on', () => {
    ok(React);
    const rc = require('recharts');
    const e = React.createElement;
    const data = [{ day: '2026-12-01', matches: 14 }, { day: '2026-12-02', matches: 1 }];
    const fixed = render(e(rc.BarChart, { data, width: 600, height: 200 },
      e(rc.XAxis, { dataKey: 'day' }),
      e(rc.YAxis, null),
      e(rc.Bar, { dataKey: 'matches' })));
    // No mark and no value. If this ever stops being true, recharts became
    // server-renderable and the choice in IndicatorMatchTrend.js's header is
    // worth revisiting — which is why the claim is a test and not a comment.
    assert.equal(/<rect/.test(fixed), false, 'recharts drew a mark on the server');
    assert.equal(/>14</.test(fixed), false, 'recharts drew a value on the server');
    assert.equal(textOf(fixed), '', 'recharts produced readable text on the server');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 1. THE ZERO TRAP, AT THE DATA BOUNDARY.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a day nobody watched carries NO VALUE — never a zero', () => {
  it('trendData gives matches null for every state but `watched`', () => {
    ok(TrendMod);
    const rows = TrendMod.trendData(series());
    assert.equal(rows.length, DAYS);
    const notWatched = rows.filter((r) => r.state === 'not_watched');
    assert.equal(notWatched.length, 28, 'two days of history inside a 30-day window');
    for (const r of notWatched) {
      assert.equal(r.matches, null, `${r.day} must carry no value, not a zero`);
      assert.notEqual(r.matches, 0);
    }
    const watched = rows.filter((r) => r.state === 'watched');
    assert.deepEqual(watched.map((r) => r.matches), [14, 1]);
  });

  it('an UNREADABLE day carries no value either, and is not a measured zero', () => {
    const s = series({ rows: null });
    const rows = TrendMod.trendData(s);
    assert.equal(rows.length, DAYS);
    for (const r of rows) {
      assert.equal(r.state, 'unreadable');
      assert.equal(r.matches, null);
    }
  });

  it('a WATCHED day whose count did not parse is null, not Number(null) === 0', () => {
    const s = series({ rows: [{ day: '2026-12-02', matches: 'nonsense', hitRows: 1 }] });
    const cell = s.cells[s.cells.length - 1];
    assert.equal(cell.state, 'unreadable', 'the engine refuses the day');
    assert.equal(TrendMod.trendData(s)[DAYS - 1].matches, null);
  });

  it('⛔ an unreadable cell CARRYING a number is still not plotted', () => {
    // ⛔ FOUND BY MUTATION TESTING, AND IT WAS A REAL GAP. Flipping
    // `state === 'watched'` to `state === 'watched' || state === 'unreadable'`
    // left every test GREEN, because `buildMatchSeries` never emits a number on
    // a non-watched cell — so trendData's own check was relying on the engine
    // and nothing pinned it independently. The component's contract is a SERIES
    // SHAPE, not "whatever this engine happens to emit": a hand-built series
    // reaches it from a page, and a future engine change would reach it too.
    const hand = {
      ...series({ rows: [] }),
      cells: [
        { day: '2026-12-01', state: 'unreadable', matches: 7, hitRows: 3, armedOnDay: 1266 },
        { day: '2026-12-02', state: 'not_watched', matches: 9, hitRows: 4, armedOnDay: 1266 },
      ],
      watchedDays: 1,
      notWatchedDays: 1,
      unreadableDays: 1,
      measuredZeroDays: 0,
      totalMatches: 0,
    };
    const rows = TrendMod.trendData(hand);
    assert.equal(rows[0].matches, null, 'an unreadable day may not be plotted, whatever it carries');
    assert.equal(rows[1].matches, null, 'a not-watched day may not be plotted either');
    const markup = render(React.createElement(Trend, { series: hand }));
    assert.equal(barsIn(markup), 0, 'neither day may draw a column');
    const t = tbodyTextOf(markup);
    assert.match(t, /2026-12-01 Could not be read — —/);
    assert.match(t, /2026-12-02 Not watched — —/);
    assert.equal(/7/.test(t), false, 'the number on an unreadable cell must not reach the table');
    assert.equal(/9/.test(t), false);
    // ⛔ AND NEITHER MAY ITS ROW COUNT. `hitRows` used to pass straight through,
    // so a day that was not measured could print a confident recorded-row
    // figure — the same defect one column to the right.
    assert.equal(rows[0].hitRows, null);
    assert.equal(rows[1].hitRows, null);
    assert.equal(/ 3 /.test(t), false);
    assert.equal(/ 4 /.test(t), false);
  });

  it('a MEASURED day with an unreadable row count keeps the count null and the match', () => {
    // The other direction: `measured` gates hitRows, so a watched day whose
    // ROW count did not read must keep its match figure and lose only that one.
    const s = series({ rows: [{ day: '2026-12-02', matches: 3, hitRows: null }] });
    const row = TrendMod.trendData(s)[DAYS - 1];
    assert.equal(row.matches, 3);
    assert.equal(row.hitRows, null);
    assert.match(tbodyTextOf(render(React.createElement(Trend, { series: s }))),
      /2026-12-02 Measured 3 —/);
  });

  it('a measured zero IS a value, and keeps its zero', () => {
    const s = series({ rows: [] });
    const rows = TrendMod.trendData(s);
    const watched = rows.filter((r) => r.state === 'watched');
    assert.equal(watched.length, 2);
    for (const r of watched) assert.equal(r.matches, 0);
  });

  it('barHeight: a measured zero is a VISIBLE tick, an absent value is nothing', () => {
    assert.equal(TrendMod.barHeight(null, 14), 0, 'no value draws no mark at all');
    assert.ok(TrendMod.barHeight(0, 14) > 0, 'a measured zero must be visible');
    assert.ok(
      TrendMod.barHeight(1, 14) > TrendMod.barHeight(0, 14),
      'one match must be taller than none'
    );
    assert.ok(TrendMod.barHeight(14, 14) > TrendMod.barHeight(1, 14));
    // All-zero window: nothing to scale against, and the tick still shows.
    assert.ok(TrendMod.barHeight(0, 0) > 0);
    assert.ok(TrendMod.barHeight(0, null) > 0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. WHAT IS ACTUALLY DRAWN, AT PRODUCTION VOLUME.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the rendered trend at two days and fifteen matches', () => {
  it('draws exactly ONE column per measured day, and none for the other 28', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    assert.equal(barsIn(markup), 2,
      'a column per MEASURED day. 30 would mean the 28 unwatched days were drawn as zeroes');
    // And the 28 are visibly accounted for rather than simply absent.
    assert.equal(hatchedIn(markup), 29,
      '28 ribbon cells plus the one legend swatch carry the not-watched texture');
  });

  // ⛔ THE AXIS MUST LINE UP WITH ITS OWN MARKS, AND THIS GUARD IS NARROWER
  // THAN THE DEFECT — SAID PLAINLY RATHER THAN IMPLIED.
  //
  // Shipped broken in v2.243.0: `DayColumn` and `RibbonCell` each carried
  // `maxWidth: BAR_MAX + gap * 2`, which capped not the BAR (its inner span
  // already does that, and `alignItems: center` centres it) but THE WHOLE
  // TRACK — 30 cells could not exceed 30*(24+2*gap) + 29*gap = 898px, while
  // the date labels beneath them are laid out `space-between` across the full
  // container. MEASURED IN CHROMIUM against the real markup and the real
  // globals.css at a 1,575px container, with the production series (2 watched
  // days of 30):
  //
  //                        before        after
  //     cells span          898px       1541px   (track is 1543px)
  //     last cell right      955         1598
  //     "2026-12-02" right  1599         1599
  //     bars at          x 905-955   x 1511-1586
  //
  // So the right-hand label sat 581px past the day it names and a reader placed
  // the 2026-12-01 column around 2026-11-21 — the chart lying about WHEN, on
  // the one chart whose entire subject is which days were watched.
  //
  // ⛔ WHAT THIS TEST CANNOT DO: measure geometry. `renderToStaticMarkup`
  // produces no layout, so the figures above came from a browser and cannot be
  // reproduced here. What IS checkable is the property whose presence caused
  // it, so this asserts no cell carries an inline max-width and that the strip
  // still has one cell per day. It is a MECHANISM check, which this repo
  // distrusts for good reason; it is kept because the alternative for a CSS
  // property only a browser can evaluate is no guard at all, and because the
  // measurement is recorded above for whoever next changes this layout.
  it('neither the columns nor the ribbon cells cap their own width', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    const cells = markup.match(/flex:1 1 0[^"]*/g) || [];
    assert.ok(cells.length >= 60,
      `expected at least 60 flexed cells (30 columns + 30 ribbon cells), got ${cells.length}`);
    for (const style of cells) {
      assert.equal(/max-width/.test(style), false,
        'a day column or ribbon cell caps its own width, which caps the whole track '
        + 'while the date labels span the full container — the axis then does not line '
        + 'up with its own marks. Cap the BAR (its inner span) or the plot wrapper, '
        + 'never the cell.');
    }
  });

  it('the caption counts the two kinds of quiet day SEPARATELY and never sums them', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.match(t, /2 days measured/);
    assert.match(t, /28 days not watched/);
    // ⛔ 30 would be notWatchedDays + watchedDays; 28 + any measured-zero count
    // would be the "quiet days" figure the engine carries a test against. No
    // combined total may appear.
    assert.equal(/\b30 (?:quiet|empty|days with no match)/.test(t), false);
    assert.equal(/quiet days/.test(t), false, 'no combined quiet-day figure');
  });

  it('states the window, the total and the peak — the three things a 30-day and a 3-day chart cannot otherwise be told apart by', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.match(t, /30 days, 2026-11-03 to 2026-12-02/);
    assert.match(t, /15 matches recorded in this window/);
    assert.match(t, /Most in one day: 14 matches on 2026-12-01/);
  });

  it('names where watching began, so the hatched run is explained rather than merely drawn', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.match(t, /Watching began on 2026-12-01/);
    assert.match(t, /marked as not watched and carries no value at all/);
  });

  it('⛔ the three day states each have their own WORDS in the legend', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.match(t, /Measured — an indicator existed/);
    assert.match(t, /Not watched — nothing was on the watchlist yet/);
    assert.match(t, /Could not be read — SecVault failed to read this day/);
  });

  it('⛔ the day table prints a not-watched day as NOT WATCHED and prints no figure for it', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    const t = tbodyTextOf(markup);
    assert.ok(t.length > 0, 'the day table must render');
    // The two measured days carry their numbers…
    assert.match(t, /2026-12-01 Measured 14 8/);
    assert.match(t, /2026-12-02 Measured 1 1/);
    // …and a pre-boundary day is named and carries em-dashes, never 0.
    assert.match(t, /2026-11-03 Not watched — —/);
    assert.equal(/2026-11-03 Not watched 0/.test(t), false,
      'a not-watched day must never print a zero');
    assert.equal(/2026-11-03 Measured/.test(t), false);
  });

  it('⛔ an all-zero window draws ONE axis zero, not a 0-to-0 scale', () => {
    // Found by looking at the rendered page: with `max` at 0 the top label
    // printed `0` as well, so the axis read "0 … 0" and looked like a
    // rendering fault rather than an empty window.
    assert.deepEqual(TrendMod.axisLabels(0), ['', '0'], 'no scale, so no top label');
    assert.deepEqual(TrendMod.axisLabels(null), ['', '0']);
    assert.deepEqual(TrendMod.axisLabels(undefined), ['', '0']);
    // …and a window that DOES have a scale labels its top.
    assert.deepEqual(TrendMod.axisLabels(14), ['14', '0']);
    assert.deepEqual(TrendMod.axisLabels(1266), ['1,266', '0']);
    // And it reaches the page both ways round.
    assert.match(textOf(render(React.createElement(Trend, { series: series() }))), / 14 0 2026-11-03 /);
    assert.equal(/ 0 0 2026-11-03 /.test(
      textOf(render(React.createElement(Trend, { series: series({ rows: [] }) })))
    ), false, 'an axis reading 0 to 0 looks like a rendering fault');
  });

  it('⛔ every day carries its state on hover too, with the reason', () => {
    const titles = titlesOf(render(React.createElement(Trend, { series: series() })));
    assert.ok(titles.some((x) => /^2026-11-03 — Not watched\./.test(x)));
    assert.ok(titles.some((x) => /SecVault was not looking/.test(x)));
    assert.ok(titles.some((x) => /^2026-12-01 — 14 matches recorded\./.test(x)));
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. THREE STATES, THREE APPEARANCES. The measured zero and the unreadable day
//    are the pair that gets confused, and confusing them is the signature bug.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an unreadable day is not a measured zero', () => {
  // A window with BOTH: 2026-12-01 reads, 2026-12-02 does not.
  const mixed = () => series({
    rows: [
      { day: '2026-12-01', matches: 0, hitRows: 0 },
      { day: '2026-12-02', matches: null, hitRows: null },
    ],
  });

  it('the engine separates them, and the view keeps them apart in the table', () => {
    const s = mixed();
    assert.equal(s.cells[DAYS - 2].state, 'watched');
    assert.equal(s.cells[DAYS - 1].state, 'unreadable');
    const t = tbodyTextOf(render(React.createElement(Trend, { series: s })));
    assert.match(t, /2026-12-01 Measured 0 0/, 'the measured zero keeps its zero');
    assert.match(t, /2026-12-02 Could not be read — —/, 'the unreadable day prints no figure');
    assert.equal(/2026-12-02 Could not be read 0/.test(t), false,
      'an unreadable day must never print a zero');
    assert.equal(/2026-12-02 Measured/.test(t), false);
  });

  it('⛔ one unreadable day withholds the TOTAL rather than summing the rest short', () => {
    const s = mixed();
    assert.equal(s.totalMatches, null);
    const t = textOf(render(React.createElement(Trend, { series: s })));
    assert.match(t, /The total for this window could not be computed/);
    assert.match(t, /is not zero and is not a short sum/);
    assert.equal(/matches recorded in this window/.test(t), false);
  });

  it('the measured-zero day still draws its tick, so "we looked" is visible', () => {
    assert.equal(barsIn(render(React.createElement(Trend, { series: mixed() }))), 1);
  });

  it('⛔ an unrecognised state is its own answer, never given the benefit of the doubt', () => {
    assert.equal(TrendMod.dayStateMeta('something_new').label, 'Unrecognised');
    assert.notEqual(TrendMod.dayStateMeta('something_new').label, 'Measured');
    // And every state the engine declares has words.
    for (const state of ENGINE.DAY_STATES) {
      assert.notEqual(TrendMod.dayStateMeta(state).label, 'Unrecognised',
        `${state} is a shipped day state with no operator-facing words`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. THE WATCHLIST-SIZE SENTENCE. The one figure on this chart that is neither
//    an upper nor a lower bound on anything.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the watchlist-size line never says "armed", and never claims a past size', () => {
  it('the word "armed" appears NOWHERE in anything this chart renders', () => {
    for (const s of [series(), series({ rows: null }), series({ rows: [] }),
      series({ days: 400 }), series({ armedCounts: null })]) {
      const t = textOf(render(React.createElement(Trend, { series: s }))).toLowerCase();
      assert.equal(t.includes('armed'), false,
        'everywhere else in this product "armed" means the collector is matching against it '
        + 'RIGHT NOW. This series cannot answer that for any past day, so reusing the word '
        + `would be a measured overclaim: ${t.slice(0, 200)}`);
      for (const x of titlesOf(render(React.createElement(Trend, { series: s })))) {
        assert.equal(x.toLowerCase().includes('armed'), false);
      }
      // ⛔ AND THE COLLAPSED HALF TOO. `textOf` already reads inside a
      // <details>, so this is belt-and-braces on the function directly — the
      // word must not reappear in the half a reader has to click for.
      assert.equal(String(TrendMod.watchlistLimits(s) || '').toLowerCase().includes('armed'),
        false, 'the mechanism paragraph may not say "armed" either');
    }
  });

  it('⛔ it is worded as a property of TODAY\'s list projected backwards', () => {
    const sentence = TrendMod.watchlistSentence(series());
    assert.ok(sentence, 'the figure must be stated, not merely carried');
    // The number may only appear inside the clause that qualifies it.
    assert.match(sentence, /1,266 of the indicators on today's watchlist had been added by/);
    // ⛔ THE REFUSAL TRAVELS WITH THE FIGURE AND IS NEVER COLLAPSED. A reader
    // who opens nothing must not be able to take 1,266 as a measurement of
    // 1 December, so both of these stay in the VISIBLE sentence; only the
    // mechanism below them moved behind a toggle (wave 3).
    assert.match(sentence, /as it stands today/);
    assert.match(sentence, /not what was on it then/);
  });

  it('⛔ the two directions of error are still NAMED, in watchlistLimits', () => {
    // ⛔ WHY THIS IS A SECOND FUNCTION RATHER THAN A SHORTER PARAGRAPH. The
    // figure is neither an upper nor a lower bound, and both reasons are real
    // (measured: the Phase 3 plant was created 2026-12-01 and removed
    // 2026-12-02, so 2026-12-01 reports 1,266 where 1,267 were genuinely on the
    // list). Dropping them would be shortening a measurement away; they are
    // MECHANISM, so they are collapsed rather than deleted.
    const limits = TrendMod.watchlistLimits(series());
    assert.ok(limits, 'the mechanism must still be stated somewhere');
    assert.match(limits, /deleted since leaves no trace/, 'the under-count direction');
    assert.match(limits, /switched on or had lapsed on a past day is recorded nowhere/,
      'the over-count direction');
    assert.match(limits, /neither an upper nor a lower bound/);
  });

  it('⛔ there is no mechanism paragraph when there is no figure to qualify', () => {
    // An unreadable ramp makes `watchlistSentence` itself the disclosure, and it
    // renders in FULL and VISIBLE because it is a failed read. A mechanism
    // paragraph beside it would describe a figure that is not on screen.
    assert.equal(TrendMod.watchlistLimits(series({ armedCounts: null })), null);
  });

  it('⛔ no past-tense claim about the SIZE of the list on a day — in EITHER half', () => {
    // ⛔ THE GUARD WALKS BOTH FUNCTIONS. Splitting the statement in two would
    // otherwise have halved this check's reach without failing it, which is the
    // shape of regression this file exists to catch.
    for (const s of [series(), series({ rows: [] }), series({ days: 400 }),
      series({ armedCounts: null })]) {
      for (const sentence of [TrendMod.watchlistSentence(s) || '',
        TrendMod.watchlistLimits(s) || '']) {
        // "1,266 were on the watchlist", "1,266 indicators were watched", etc.
        assert.equal(/[\d,]+\s+(?:indicators?\s+)?(?:were|was)\b/.test(sentence), false,
          `a size in the past tense claims a measurement nobody has: ${sentence}`);
        assert.equal(/on the watchlist (?:on|that) (?:that )?day/.test(sentence), false, sentence);
      }
    }
  });

  it('a range is stated as a range when the list grew inside the window', () => {
    // Two different sizes across the two measured days.
    const grew = series({
      armedCounts: armedCounts().map((r) => (
        r.day === '2026-12-02' ? { ...r, armed: 1266 } : (r.day === '2026-12-01' ? { ...r, armed: 1200 } : r)
      )),
    });
    assert.match(TrendMod.watchlistSentence(grew),
      /between 1,200 and 1,266 of the indicators on today's watchlist had been added by/);
  });

  it('⛔ an unreadable ramp says the coverage figure is missing — it never implies a flat list', () => {
    const s = series({ armedCounts: null });
    assert.equal(s.armedMin, null);
    assert.equal(s.armedMax, null);
    const sentence = TrendMod.watchlistSentence(s);
    assert.match(sentence, /could not be placed against these days/);
    assert.match(sentence, /could be a rise in what is being watched rather than a rise in activity/);
    assert.equal(/\b0\b/.test(sentence), false, 'an unread ramp is not a list of zero');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 5. THE THREE ABSENCES, WORDED APART.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ three absences, three wordings, three first steps', () => {
  it('a failed read says the read failed, and nothing about what matched', () => {
    const t = textOf(render(React.createElement(Trend, { series: series({ rows: null }) })));
    assert.match(t, /No day in this window could be read/);
    assert.match(t, /not a statement that nothing matched/);
    assert.equal(/No match has been recorded in this window/.test(t), false);
    assert.equal(barsIn(render(React.createElement(Trend, { series: series({ rows: null }) }))), 0);
  });

  it('a measured empty window says so, is still drawn, and is not an all-clear', () => {
    const s = series({ rows: [] });
    assert.equal(s.totalMatches, 0);
    const markup = render(React.createElement(Trend, { series: s }));
    const t = textOf(markup);
    assert.match(t, /No match has been recorded in this window/);
    assert.match(t, /measured absence of recorded matches on those days/);
    // ⛔ THE REFUSAL STAYS; THE COVERAGE FIGURES MOVED TO THEIR ONE HOME.
    // "it is not a statement about what reached the fleet" is what stops this
    // sentence reading as an all-clear, and it is a REFUSAL — it needs no
    // figure to be true, so it stays here. The measured reason WHY (how many
    // firewalls forward a hostname) is `IndicatorCoverageNote`'s, and the next
    // assertion is what stops a fourth wording of it growing back here.
    assert.match(t, /not a statement about what reached the fleet/);
    // ⛔ STILL DRAWN: the ticks are the evidence that the matcher ran.
    assert.equal(barsIn(markup), 2);
  });

  it('⛔ the trend states the coverage caveat NOWHERE — it has exactly one home', () => {
    // Wave 3: the same measured fact was worded three different ways on this
    // page (here, in the breakdown's claim, and in the coverage panel), so a
    // reader met three versions of one sentence and none of them carried the
    // figures. `IndicatorCoverageNote` is the single home. This asserts the
    // OUTCOME — that no copy renders from this component in any branch — rather
    // than that a particular string was deleted from a particular line.
    for (const s of [series(), series({ rows: [] }), series({ rows: null }),
      series({ days: 400 }), series({ armedCounts: null })]) {
      const markup = render(React.createElement(Trend, { series: s }));
      const hay = `${textOf(markup)} ${titlesOf(markup).join(' ')}`.toLowerCase();
      for (const copy of ['hostname-bearing', 'plain-allow', 'of 17 firewalls',
        'forward url logs', 'every traffic row carries']) {
        assert.equal(hay.includes(copy), false,
          `the trend grew a copy of the coverage caveat ("${copy}"). It belongs in `
          + 'IndicatorCoverageNote, where the two figures are stated separately and '
          + 'never averaged — three wordings of one fact is what wave 3 removed');
      }
    }
  });

  it('a request fault is the engine\'s own sentence, not a chart of nothing', () => {
    const s = series({ days: 'nonsense' });
    assert.ok(s.unavailableReason);
    const t = textOf(render(React.createElement(Trend, { series: s })));
    assert.match(t, /The match history could not be built/);
    assert.match(t, /fault in the request rather than an empty history/);
  });

  it('a missing series is a wiring fault, never an empty chart', () => {
    for (const bad of [null, undefined, {}, 'x', 42]) {
      const t = textOf(render(React.createElement(Trend, { series: bad })));
      assert.match(t, /The match history was not read/);
      assert.match(t, /fault to investigate rather than a statement that no match has been recorded/);
    }
  });

  it('⛔ the all-not-watched branch is reachable only from outside the engine, and is tested directly', () => {
    // buildMatchSeries cannot produce it: a boundary after `now` is refused as
    // a clock disagreement, and a boundary at or before `now` makes the last
    // day of the window WATCHED. So this arm is defensive — recorded as such
    // rather than presented as a live guard, the way isInRange's min-side
    // equivalent mutant is — and it is exercised by handing the component the
    // shape directly, which is the component's actual contract.
    const hand = {
      ...series({ rows: [] }),
      cells: [{ day: '2026-11-03', state: 'not_watched', matches: null, hitRows: null, armedOnDay: 0 }],
      watchedDays: 0,
      notWatchedDays: 1,
      unreadableDays: 0,
      measuredZeroDays: 0,
      totalMatches: 0,
    };
    const t = textOf(render(React.createElement(Trend, { series: hand })));
    assert.match(t, /Nothing was being watched in this window/);
    assert.match(t, /carry no value rather than a zero/);
    assert.equal(barsIn(render(React.createElement(Trend, { series: hand }))), 0);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 6. RETENTION TRUNCATION.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a window wider than retention is DISCLOSED', () => {
  it('says the window stops where the evidence stops, and why', () => {
    const s = series({ days: 400 });
    assert.equal(s.truncatedToRetention, true);
    assert.equal(s.windowDays, ENGINE.MATCH_SERIES_MAX_DAYS);
    const t = textOf(render(React.createElement(Trend, { series: s })));
    assert.match(t, /A longer window was asked for \(400 days\)/);
    assert.match(t, /only the newest row for each indicator and firewall pair survives/);
    assert.match(t, /under-report while looking like a measurement/);
  });

  it('and says nothing of the sort when the window fits', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.equal(/A longer window was asked for/.test(t), false);
    assert.equal(/under-report/.test(t), false);
  });

  it('⛔ a day that could not be placed, and older history outside the window, are both reported', () => {
    const s = series({
      rows: [...HIT_DAYS, { day: 'not-a-day', matches: 5 }, { day: '2026-01-01', matches: 9 }],
    });
    assert.equal(s.unreadableRows, 1);
    assert.equal(s.outOfWindowRows, 1);
    const t = textOf(render(React.createElement(Trend, { series: s })));
    assert.match(t, /1 recorded day could not be placed on the calendar/);
    assert.match(t, /there is older history than is shown/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 7. THE BREAKDOWNS.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the by-field breakdown is the honesty view, and its zero is kept', () => {
  it('renders all three fields, including dst_ip at a measured zero', () => {
    const t = textOf(render(React.createElement(Breakdown, {
      byField: byField(), byFirewall: byFirewall(),
    })));
    assert.match(t, /Matches by matched field/);
    assert.match(t, /Source address/);
    assert.match(t, /Hostname in a URL/);
    assert.match(t, /Destination address/);
    assert.match(t, /0 matches/, 'the dst_ip zero is the most informative number here');
    assert.match(t, /measured zero/);
  });

  it('the zero row is a MEASURED zero and says what it is not a statement about', () => {
    const titles = titlesOf(render(React.createElement(Breakdown, { byField: byField() })));
    assert.ok(titles.some((x) => /No match has been recorded on this axis in this window/.test(x)));
    assert.ok(titles.some((x) => /rather than a statement about what reached the fleet/.test(x)));
  });

  it('⛔ no blended figure: the hostname and address coverage are never averaged', () => {
    const t = textOf(render(React.createElement(Breakdown, {
      byField: byField(), byFirewall: byFirewall(),
    })));
    // ⛔ THE WORD IS NOT THE TEST, THE CLAIM IS — and the first draft of this
    // assertion banned "average" and FAILED on correct code, because the
    // engine's own claim says the two figures are "reported separately and
    // never averaged into one". Banning a word that appears inside the
    // disclaimer against it is the prose-read-as-code trap this repo records
    // from notificationChannels.js.
    const low = t.toLowerCase();
    for (const word of ['blended', 'combined coverage', 'overall coverage', 'average coverage']) {
      assert.equal(low.includes(word), false, `"${word}" in the breakdown`);
    }
    assert.match(t, /reported separately and never averaged into one/);
  });

  it('shares are a share of this breakdown\'s own total, and the field axis has no firewall grain', () => {
    const t = textOf(render(React.createElement(Breakdown, { byField: byField() })));
    assert.match(t, /93% of this breakdown/);
    assert.match(t, /7% of this breakdown/);
    assert.match(t, /cannot say how many matches belong to a firewall outside the inventory/);
  });
});

describe('⛔ an unattributed match is rendered, counted, and never dropped', () => {
  it('the SUMMARY field renders even when it is zero — today it IS zero', () => {
    const axis = byFirewall();
    assert.equal(axis.unattributed, 0);
    const t = textOf(render(React.createElement(Breakdown, { byFirewall: axis })));
    assert.match(t, /Matches not attributed to a managed firewall: 0/);
    assert.match(t, /every recorded match belongs to a firewall in the inventory/);
  });

  it('the ITEMS row renders when there is one, and is never given an invented name', () => {
    const axis = byFirewall([
      ...FIREWALL_ROWS,
      { deviceId: null, deviceName: null, matches: 3, hitRows: 2 },
    ]);
    assert.ok(axis.items.some((i) => i.key === null));
    const markup = render(React.createElement(Breakdown, { byFirewall: axis }));
    const t = textOf(markup);
    assert.match(t, new RegExp(ENGINE.UNATTRIBUTED_LABEL.replace(/[()]/g, '\\$&')));
    assert.match(t, /not in the inventory/);
    assert.match(t, /Matches not attributed to a managed firewall: 3/);
    assert.ok(titlesOf(markup).some((x) => /Firewalls → Discovered/.test(x)));
    assert.ok(titlesOf(markup).some((x) => /is a finding, not noise/.test(x)));
  });

  it('⛔ an UNREADABLE unattributed count is not zero', () => {
    const axis = { ...byFirewall(), unattributed: null, unattributedRows: null };
    const t = textOf(render(React.createElement(Breakdown, { byFirewall: axis })));
    assert.match(t, /Matches not attributed to a managed firewall: not measured/);
    assert.equal(/not attributed to a managed firewall: 0/.test(t), false);
  });
});

describe('⛔ the breakdown degrades toward "we cannot tell", never toward a result', () => {
  it('an unreadable axis renders the engine\'s refusal, not an empty list', () => {
    const axis = ENGINE.summariseMatchAxis(null, { axis: 'firewall' });
    assert.equal(axis.unreadable, true);
    const t = textOf(render(React.createElement(Breakdown, { byFirewall: axis })));
    assert.match(t, /This breakdown could not be computed/);
    assert.match(t, /fault to investigate rather than a statement that nothing matched/);
  });

  it('an unrecognised grain takes the same path rather than rendering zero rows', () => {
    const axis = ENGINE.summariseMatchAxis(FIELD_ROWS, { axis: 'nonsense' });
    assert.equal(axis.unreadable, true);
    const t = textOf(render(React.createElement(Breakdown, { byFirewall: axis })));
    assert.match(t, /This breakdown could not be computed/);
    assert.match(t, /grain SecVault cannot read/);
  });

  it('⛔ a null share has THREE sentences and the measured-zero one is not a failed read', () => {
    ok(BreakdownMod);
    const unreadableTotal = BreakdownMod.shareNote({ matches: 5, share: null }, null);
    assert.equal(unreadableTotal.measured, false);
    assert.match(unreadableTotal.reason, /total for this breakdown could not be read/);

    const unreadableMember = BreakdownMod.shareNote({ matches: null, share: null }, 15);
    assert.equal(unreadableMember.measured, false);
    assert.match(unreadableMember.reason, /could not read this count/i);

    const zeroTotal = BreakdownMod.shareNote({ matches: 0, share: null }, 0);
    assert.equal(zeroTotal.measured, false);
    assert.equal(zeroTotal.text, 'no share');
    assert.match(zeroTotal.reason, /The zero beside it was measured/);
    assert.equal(/could not be read/.test(zeroTotal.reason), false,
      'a measured zero must not be reported as a failed read');

    const real = BreakdownMod.shareNote({ matches: 14, share: 14 / 15 }, 15);
    assert.equal(real.measured, true);
    assert.equal(real.text, '93%');
  });

  it('⛔ a tiny real share is drawn as a sliver, never as nothing', () => {
    assert.equal(BreakdownMod.barWidth(0.0001), 1);
    assert.equal(BreakdownMod.barWidth(0), 0);
    assert.equal(BreakdownMod.barWidth(null), null, 'an unread share is not a width of 0');
    assert.equal(BreakdownMod.barWidth(1), 100);
  });

  it('an unreadable MEMBER is hatched and counted, and withholds the total', () => {
    const axis = byFirewall([
      { deviceId: 'd1', deviceName: 'TSR_EKM', matches: null, hitRows: null },
      { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
    ]);
    assert.equal(axis.total, null);
    assert.equal(axis.partial, true);
    const markup = render(React.createElement(Breakdown, { byFirewall: axis }));
    const t = textOf(markup);
    assert.match(t, /Total not measured/);
    assert.match(t, /At least one figure in this breakdown could not be read/);
    assert.ok(hatchedIn(markup) >= 1, 'the unreadable member is hatched, not an empty track');
  });

  it('an unidentifiable group is reported rather than silently uncounted', () => {
    const axis = byFirewall([...FIREWALL_ROWS, { matches: 4, hitRows: 2 }]);
    assert.ok(axis.unreadableItems > 0);
    const t = textOf(render(React.createElement(Breakdown, { byFirewall: axis })));
    assert.match(t, /could not be identified/);
    assert.match(t, /withheld rather than summed short/);
  });

  it('a field the matcher writes but the engine has no words for is NAMED, never dropped', () => {
    const axis = byField([...FIELD_ROWS, { matchedField: 'dns_qname', matches: 2, hitRows: 1 }]);
    assert.deepEqual([...axis.unrecognisedKeys], ['dns_qname']);
    const t = textOf(render(React.createElement(Breakdown, { byField: axis })));
    assert.match(t, /Shown under its raw name/);
    assert.match(t, /dns_qname/);
  });

  it('⛔ the identical claim is printed ONCE per card, not once per axis', () => {
    const markup = render(React.createElement(Breakdown, {
      byField: byField(), byFirewall: byFirewall(),
    }));
    const needle = ENGINE.MATCH_AXIS_CLAIM.slice(0, 60);
    const t = textOf(markup);
    let count = 0;
    let i = t.indexOf(needle);
    while (i !== -1) { count += 1; i = t.indexOf(needle, i + 1); }
    assert.equal(count, 1,
      'identical prose repeated per axis stops being a statement and becomes texture — the '
      + 'defect v2.222.0 records from OverviewExposureCard');
  });

  it('⛔ but if the two claims ever diverge, BOTH are printed', () => {
    const t = textOf(render(React.createElement(Breakdown, {
      byField: { ...byField(), claim: 'FIELD CLAIM ONLY.' },
      byFirewall: { ...byFirewall(), claim: 'FIREWALL CLAIM ONLY.' },
    })));
    assert.match(t, /FIELD CLAIM ONLY\./);
    assert.match(t, /FIREWALL CLAIM ONLY\./);
  });

  it('⛔ MatchAxis on its own still carries the claim — the default loses no disclosure', () => {
    const t = textOf(render(React.createElement(BreakdownMod.MatchAxis, { axis: byField() })));
    assert.ok(t.includes(ENGINE.MATCH_AXIS_CLAIM.slice(0, 60)));
    // …including on its refusal path.
    const bad = textOf(render(React.createElement(BreakdownMod.MatchAxis, {
      axis: ENGINE.summariseMatchAxis(null, { axis: 'field' }),
    })));
    assert.ok(bad.includes(ENGINE.MATCH_AXIS_CLAIM.slice(0, 60)));
  });

  it('a missing breakdown is a wiring fault, and one supplied grain still renders', () => {
    assert.match(
      textOf(render(React.createElement(Breakdown, { byField: null, byFirewall: null }))),
      /No breakdown was read/
    );
    const one = textOf(render(React.createElement(Breakdown, { byField: byField() })));
    assert.match(one, /Matches by matched field/);
    assert.equal(/Matches by firewall/.test(one), false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 8. THE DETAIL BODY.
// ─────────────────────────────────────────────────────────────────────────────
function detail(over = {}) {
  return serialised(async () => render(React.createElement(Detail, {
    indicator: INDICATOR,
    series: series(),
    byField: byField(),
    byFirewall: byFirewall(),
    observed: OBSERVED,
    hits: [],
    hitSummary: null,
    absenceClaim: ENGINE.ABSENCE_CLAIM,
    canWrite: true,
    ...over,
  })));
}

describe('⛔ the detail body states what the indicator is and what it found', () => {
  it('renders the identity, the state and the figures', async () => {
    const t = textOf(await detail());
    assert.match(t, /192\.42\.116\.143/);
    assert.match(t, /Tor exit node/);
    assert.match(t, /Tor Project bulk exit list/);
    assert.match(t, /Armed/, 'the CURRENT state may say armed — it is the current state');
    assert.match(t, /Unrated/, 'a null severity is unrated, never inferred');
    assert.match(t, /Matches recorded/);
    assert.match(t, /Recorded rows/);
    assert.match(t, /Firewalls/);
    assert.match(t, /Last match/);
  });

  it('⛔ mounts the trend and both breakdowns rather than describing them', async () => {
    const t = textOf(await detail());
    assert.match(t, /Matches per day/);
    assert.match(t, /Watching began on 2026-12-01/);
    assert.match(t, /Matches by matched field/);
    assert.match(t, /Matches by firewall/);
    assert.equal(barsIn(await detail()) >= 2, true);
  });

  it('⛔ every headline figure is tri-state: an unread count is an em-dash with a reason', async () => {
    const markup = await detail({
      indicator: {
        ...INDICATOR, hit_count: null, hitRows: null, distinctFirewalls: null, last_seen_at: null,
      },
    });
    const t = textOf(markup);
    // ⛔ THE VALUE PRECEDES THE LABEL in StatCard's stack layout, which is what
    // the first draft of these three got backwards — it asserted "Matches
    // recorded 0" was absent and would have stayed green over a tile printing
    // a fabricated zero.
    assert.equal(/\b0 Matches recorded/.test(t), false, 'an unread count must never print 0');
    assert.equal(/\b0 Recorded rows/.test(t), false);
    assert.equal(/\b0 Firewalls/.test(t), false);
    assert.match(t, /— Matches recorded/, 'it is an em-dash instead');
    // ⛔ STATED, not inferred from a colour: the dashed "not measured" border.
    // ⛔ MEASURED, NOT ASSUMED: React serialises `data-unmeasured={true}` as the
    // EMPTY attribute `data-unmeasured=""` and omits it entirely for false, so
    // an assertion looking for `="true"` would have passed over every arm.
    assert.ok((markup.match(/data-unmeasured=""/g) || []).length >= 4,
      'each unread tile must be MARKED unmeasured, not merely grey');
    assert.ok(titlesOf(markup).some((x) => /could not read this count/i.test(x)));
  });

  it('a measured zero keeps its zero and is NOT marked unmeasured', async () => {
    const markup = await detail({
      indicator: {
        ...INDICATOR, hit_count: 0, hitRows: 0, distinctFirewalls: 0,
        deleteVerdict: { allowed: true, reason: null, offer: null },
      },
    });
    assert.match(textOf(markup), /\b0 Matches recorded/);
    assert.ok((markup.match(/data-unmeasured=""/g) || []).length <= 1,
      'only the never-matched timestamp may be unmeasured here');
  });

  it('⛔ an expiry prints its DATE, because a date is the whole content of an expiry', async () => {
    const t = textOf(await detail());
    assert.match(t, /2027-03-01 00:00 UTC/,
      'TimeAgo alone renders a future date as the bare words "in the future"');
  });

  it('an expiry stored but unreadable is an em-dash with a reason, never a blank', async () => {
    const markup = await detail({
      indicator: { ...INDICATOR, expires_at: 'nonsense', expiry: { expires: true, expired: true, readable: false } },
    });
    assert.ok(titlesOf(markup).some((x) => /could not be read as a date/.test(x)));
  });

  it('⛔ a NULL expiry is "No expiry" — a real setting, never unknown', async () => {
    const t = textOf(await detail({ indicator: { ...INDICATOR, expires_at: null, expiry: { expires: false, expired: false, readable: true } } }));
    assert.match(t, /No expiry/);
  });

  it('⛔ an UNREADABLE expiry says the matcher is treating it as expired', async () => {
    const t = textOf(await detail({
      indicator: { ...INDICATOR, expires_at: 'nonsense', expiry: { expires: true, expired: true, readable: false } },
    }));
    assert.match(t, /This expiry date could not be read/);
    assert.match(t, /matching nothing/);
  });

  it('a NULL source is "Added by hand" — the state production\'s one hand-added row is in', async () => {
    const t = textOf(await detail({ indicator: { ...INDICATOR, source: null } }));
    assert.match(t, /Added by hand/);
  });

  it('a missing indicator is a wiring fault, not a claim that it is off the watchlist', async () => {
    const t = textOf(await detail({ indicator: null }));
    assert.match(t, /This indicator was not read/);
    assert.match(t, /rather than a statement that the indicator is not on the watchlist/);
  });
});

describe('⛔ the detail body\'s delete refusal and disable offer', () => {
  it('DELETE IS DISABLED AND THE REASON IS ON SCREEN, never hidden', async () => {
    const markup = await detail();
    const t = textOf(markup);
    assert.match(t, /Delete/, 'the control is present — a missing button reads as a broken product');
    assert.match(t, /recorded matches, and those rows are evidence that cannot be rebuilt/);
    assert.match(markup, /disabled=""/);
  });

  it('with NO verdict the button stays ENABLED — the API is still the boundary', async () => {
    const markup = await detail({ indicator: { ...INDICATOR, deleteVerdict: null } });
    assert.match(textOf(markup), /Delete/);
    // Nothing on this render is disabled: the toggle is enabled too.
    assert.equal(/disabled=""/.test(markup), false);
  });

  it('⛔ the refusal decision is the pure module\'s, 409 offers DISABLE and nothing else', () => {
    const rows = require('../components/indicators/indicatorRows');
    const refusal = rows.deleteFailureRefusal(409, {});
    assert.equal(refusal.offerDisable, true);
    assert.match(refusal.message, /disable it instead/i);
    // ⛔ A NON-409 IS A DIFFERENT FAULT AND MUST NOT OFFER DISABLE.
    assert.equal(rows.deleteFailureRefusal(403, {}).offerDisable, false);
  });

  it('⛔ a read-only operator gets NO write controls and still gets every figure', async () => {
    const t = textOf(await detail({ canWrite: false }));
    assert.equal(/Delete/.test(t), false);
    assert.equal(/Disable/.test(t), false);
    assert.match(t, /192\.42\.116\.143/);
    assert.match(t, /Matches by matched field/);
    assert.match(t, /Watching began on/);
  });

  it('the toggle offers Enable for a disabled indicator, and the one key the route accepts', async () => {
    const t = textOf(await detail({ indicator: { ...INDICATOR, is_enabled: false } }));
    assert.match(t, /Enable/);
    const rows = require('../components/indicators/indicatorRows');
    assert.deepEqual(rows.disablePatch(), { [rows.PATCH_ENABLED_KEY]: false });
    assert.deepEqual(rows.togglePatchFor({ enabled: false }), { [rows.PATCH_ENABLED_KEY]: true });
  });
});

describe('⛔ the observed values are bounded, and the bound is disclosed', () => {
  it('lists the values with their field, because the field is part of the grain', async () => {
    const t = textOf(await detail());
    assert.match(t, /Values this indicator matched/);
    assert.match(t, /Observed value/);
    assert.match(t, /Matched field/);
    assert.match(t, /src_ip/);
  });

  it('⛔ a TRUNCATED list says so — a bounded list that looks complete is the worse failure', async () => {
    const t = textOf(await detail({ observed: { ...OBSERVED, truncated: true } }));
    assert.match(t, /One indicator can match many distinct values/);
    assert.match(t, /More values were matched than are shown/);
  });

  it('and says nothing of the sort when the list is complete', async () => {
    const t = textOf(await detail());
    assert.equal(/More values were matched than are shown/.test(t), false);
  });

  it('a failed read is not an empty list', async () => {
    const t = textOf(await detail({ observed: { ok: false, rows: [], error: 'connection reset', truncated: false, limit: 50 } }));
    assert.match(t, /could not be read/);
    assert.match(t, /connection reset/);
    assert.equal(/No value has been recorded against this indicator/.test(t), false);
  });

  it('an empty list is a measured absence worded as one', async () => {
    const t = textOf(await detail({ observed: { ...OBSERVED, rows: [] } }));
    assert.match(t, /No value has been recorded against this indicator/);
    assert.match(t, /not a statement about what reached the fleet/);
  });

  it('⛔ an unattributed row rides BESIDE the firewall count, never folded into it', async () => {
    const markup = await detail({
      observed: { ...OBSERVED, rows: [{ ...OBSERVED.rows[0], distinctFirewalls: 2, unattributedRows: 3 }] },
    });
    assert.match(textOf(markup), /\+ 3 rows not in the inventory/);
    assert.ok(titlesOf(markup).some((x) => /cannot be counted as a firewall/.test(x)));
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9. THE VOCABULARY, OVER EVERYTHING THESE THREE COMPONENTS CAN RENDER.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ nothing these surfaces render may read as an all-clear', () => {
  const EVERY_RENDER = () => {
    const out = [];
    for (const s of [series(), series({ rows: null }), series({ rows: [] }), series({ days: 400 }),
      series({ days: 'x' }), series({ armedCounts: null }), series({ watchedSince: null }),
      series({ watchedSince: '2027-01-01' }), null]) {
      out.push(render(React.createElement(Trend, { series: s })));
    }
    for (const a of [byField(), byField([]), byFirewall(), byFirewall([]),
      ENGINE.summariseMatchAxis(null, { axis: 'field' })]) {
      out.push(render(React.createElement(Breakdown, { byField: a, byFirewall: a })));
    }
    // ⛔ AND THE THREE WIDGETS WAVE 3 SHORTENED. Trimming prose is exactly when
    // a reassuring word gets written by accident — a shorter sentence is easier
    // to make sound calm — so the ban sweeps the rewritten surfaces too, in
    // every state they have, including their collapsed halves (`textOf` reads
    // inside a <details>) and their hover text.
    for (const coverage of [COVERAGE_FIXTURE(), undefined, null,
      ENGINE.coverageNote({ hostnameDevices: null, ipDevices: null, totalDevices: null }),
      ENGINE.coverageNote({ hostnameDevices: 0, ipDevices: 0, totalDevices: 17 })]) {
      out.push(render(React.createElement(CoverageNote, {
        coverage, claim: ENGINE.WATCHLIST_CLAIM,
      })));
    }
    for (const summary of [SOURCES_FIXTURE(), SOURCES_FIXTURE({ partial: true }),
      SOURCES_FIXTURE({ sources: [] }), SOURCES_FIXTURE({ unreadable: true }), null]) {
      out.push(render(React.createElement(Sources, { summary, claim: ENGINE.WATCHLIST_CLAIM })));
    }
    const hitRows = HITS_FIXTURE();
    for (const [hits, summary] of [[hitRows, ENGINE.summariseHits(hitRows)],
      [hitRows, { ...ENGINE.summariseHits(hitRows), truncated: true }],
      [hitRows, { ...ENGINE.summariseHits(hitRows), unattributed: null }],
      [[], ENGINE.summariseHits([])], [null, null]]) {
      out.push(render(React.createElement(HitList, {
        hits, summary, absenceClaim: ENGINE.ABSENCE_CLAIM,
      })));
    }
    return out;
  };

  for (const word of ABSENCE_BANNED) {
    it(`⛔ no rendered word or hover sentence contains "${word}"`, () => {
      for (const markup of EVERY_RENDER()) {
        const hay = `${textOf(markup)} ${titlesOf(markup).join(' ')}`.toLowerCase();
        assert.equal(hay.includes(word), false,
          `may not read as an all-clear: "${word}" in ${hay.slice(0, 200)}`);
      }
    });
  }

  it('an empty chart says "no match has been recorded", in those terms', () => {
    const t = textOf(render(React.createElement(Trend, { series: series({ rows: [] }) })));
    assert.match(t, /No match has been recorded in this window/);
  });

  it('the engine\'s own claim travels with every chart it is rendered from', () => {
    const t = textOf(render(React.createElement(Trend, { series: series() })));
    assert.ok(t.includes(ENGINE.MATCH_SERIES_CLAIM.slice(0, 60)),
      'the series claim must be on screen, not only in the engine');
    const b = textOf(render(React.createElement(Breakdown, { byField: byField() })));
    assert.ok(b.includes(ENGINE.MATCH_AXIS_CLAIM.slice(0, 60)));
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9b. WHAT MAY BE COLLAPSED. Measured off the rendered card at 1100px, the plot
//     was ~110px of a ~580px card: the card was mostly prose, on the surface
//     whose complaint was "now i cant really see anything". Exactly ONE
//     paragraph moved behind a Disclosure, and this group is what stops the
//     next tidy-up taking the sentences that do the work with it.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ only the MECHANISM is collapsed — every load-bearing sentence stays on screen', () => {
  // The helpers model what a reader who never opens anything SEES: the page
  // outside every <details>, plus each <details>' own always-visible <summary>.
  const LOAD_BEARING = [
    // the summary line — the only thing telling a 30-day window from a 3-day one
    [/2 days measured/, 'the measured-day count'],
    [/28 days not watched/, 'the not-watched count, which is never summed with the other'],
    [/15 matches recorded in this window/, 'the window total'],
    [/Most in one day: 14 matches on 2026-12-01/, 'the peak day'],
    // where watching began — the sentence that explains the hatched run
    [/Watching began on 2026-12-01/, 'the boundary'],
    // ⛔ ANCHORED ON THE CLAUSE THAT IS UNIQUE TO THE BOUNDARY SENTENCE. The
    // first draft matched "marked as not watched and carries no value at all",
    // which the engine's own claim paragraph ALSO contains — so the
    // not-behind-a-disclosure half failed on correct code. A phrase shared by
    // the sentence that stays and the paragraph that moves cannot tell the two
    // apart, and a guard that cries wolf gets waived.
    [/Every earlier day in this window is marked as not watched/, 'what a pre-boundary day carries'],
    // the watchlist-size FIGURE and its refusal — the ONLY thing stopping a
    // reader taking 1,266 as what was being matched on 1 December
    [/1,266 of the indicators on today's watchlist had been added by/, 'the watchlist size'],
    [/as it stands today/, 'that it is today\u2019s list'],
    [/not what was on it then/, 'that it is not a past measurement'],
    // the three-state legend
    [/Measured — an indicator existed/, 'the measured legend entry'],
    [/Not watched — nothing was on the watchlist yet/, 'the not-watched legend entry'],
    [/Could not be read — SecVault failed to read this day/, 'the unreadable legend entry'],
  ];

  // ⛔ THE OTHER SIDE OF THE SAME RULE (wave 3). A sentence that is MECHANISM
  // must be collapsed rather than DELETED, and a test that only asserted "this
  // is visible" would stay green if the tidy-up had thrown the mechanism away
  // instead of moving it. Both halves, or the guard only covers one direction.
  const COLLAPSED = [
    [/deleted since leaves no trace/, 'the watchlist under-count direction'],
    [/switched on or had lapsed on a past day is recorded nowhere/,
      'the watchlist over-count direction'],
    [/neither an upper nor a lower bound/, 'that the figure bounds nothing'],
  ];

  it('every load-bearing sentence renders where a reader cannot miss it', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    const visible = collapsedTextOf(markup);
    const hidden = hiddenTextOf(markup);
    for (const [re, what] of LOAD_BEARING) {
      assert.match(visible, re, `${what} must be visible without opening anything`);
      assert.equal(re.test(hidden), false,
        `${what} is behind a disclosure — a reader who never opens it would draw a wrong `
        + 'conclusion from the numbers on screen');
    }
  });

  it('⛔ and every collapsed sentence is STILL THERE, one click away', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    const visible = collapsedTextOf(markup);
    const hidden = hiddenTextOf(markup);
    for (const [re, what] of COLLAPSED) {
      assert.match(hidden, re, `${what} was shortened AWAY rather than collapsed`);
      assert.equal(re.test(visible), false,
        `${what} is still on screen — it is mechanism, and the card was mostly prose`);
    }
  });

  it('the measured-absence sentence is never collapsed', () => {
    // ⛔ THE ONE SENTENCE AN ALL-ZERO WINDOW TURNS ON. Collapsed, the card would
    // show two bare ticks and a zero total with nothing saying what that is and
    // is not a statement about.
    const markup = render(React.createElement(Trend, { series: series({ rows: [] }) }));
    assert.match(collapsedTextOf(markup), /No match has been recorded in this window/);
    assert.match(collapsedTextOf(markup), /measured absence of recorded matches on those days/);
    assert.equal(/No match has been recorded in this window/.test(hiddenTextOf(markup)), false);
  });

  it('the retention-truncation disclosure is never collapsed', () => {
    const markup = render(React.createElement(Trend, { series: series({ days: 400 }) }));
    assert.match(collapsedTextOf(markup), /A longer window was asked for \(400 days\)/);
    assert.match(collapsedTextOf(markup), /under-report while looking like a measurement/);
    assert.equal(/A longer window was asked for/.test(hiddenTextOf(markup)), false);
  });

  it('the unreadable-total warning is never collapsed', () => {
    const markup = render(React.createElement(Trend, {
      series: series({ rows: [{ day: '2026-12-01', matches: 0 }, { day: '2026-12-02', matches: null }] }),
    }));
    assert.match(collapsedTextOf(markup), /The total for this window could not be computed/);
    assert.equal(/could not be computed/.test(hiddenTextOf(markup)), false);
  });

  it('⛔ and the MECHANISM paragraph IS collapsed, in every branch that renders it', () => {
    const gist = /A gap in this series is not a quiet day/;
    for (const s of [series(), series({ rows: null }), series({ rows: [] }),
      series({ days: 400 }), series({ days: 'x' })]) {
      const markup = render(React.createElement(Trend, { series: s }));
      assert.match(hiddenTextOf(markup), gist, 'the mechanism paragraph belongs behind a toggle');
      assert.equal(gist.test(collapsedTextOf(markup)), false,
        'it is the one paragraph that restates the mechanism rather than qualifying a number');
      // ⛔ AND ITS SUMMARY STATES THE CONCLUSION, so a reader who never opens it
      // has already been told the thing the paragraph argues.
      assert.match(collapsedTextOf(markup), /Why a gap in this series is not a quiet day/);
    }
  });

  it('the day table stays behind its own toggle, and the chart does not', () => {
    const markup = render(React.createElement(Trend, { series: series() }));
    assert.match(hiddenTextOf(markup), /2026-11-03 Not watched/, 'the per-day table is the detail view');
    assert.match(collapsedTextOf(markup), /Day by day/);
    // The marks themselves are never inside a disclosure.
    assert.equal(barsIn(hiddenTextOf(markup)), 0);
    assert.equal(barsIn(markup), 2);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9c. THE SAME RULE ACROSS THE OTHER FOUR WIDGETS (wave 3).
//
// The page measured 6,167px with 21 paragraphs and 75% of its text was prose;
// the user's words were "Too much text. Too much scrolling down." So one short
// sentence stays visible per widget and the longer justification moved behind a
// <details>. ⛔ THE DANGEROUS WAY TO DO THAT IS TO TAKE A CAVEAT WITH IT, which
// is why this group exists: every sentence that changes how a number above it
// must be READ is asserted to render where a reader who opens nothing still
// meets it, and the sentences that merely explain WHY are asserted to still be
// there, one click away, rather than deleted.
//
// ⛔ NOT A `title`, EVER. CLAUDE.md: "a coverage caveat behind a hover is one
// most readers never meet", and a `title` is unreachable by touch and invisible
// to a keyboard. `collapsedTextOf` reads rendered TEXT and never an attribute,
// so a caveat demoted to a tooltip fails these assertions rather than passing
// them — which is the outcome, not the mechanism.
// ─────────────────────────────────────────────────────────────────────────────
const COVERAGE_FIXTURE = () => ENGINE.coverageNote({
  hostnameDevices: 7, ipDevices: 16, totalDevices: 17,
});

// Production as measured 2026-12-02: 1,266 indicators in two reachable groups —
// the Tor bulk list, which has matched, and the one row a person typed in,
// which has not. The second is the dangerous row: a chip reading "No match
// recorded" beside a 0, which is the shape that reads as an all-clear.
const SOURCE_ROWS = [
  {
    source: 'Tor Project bulk exit list', indicators: 1265, armed: 1265, expired: 0,
    matchedIndicators: 5, hitRows: 9, totalMatches: 15, bulk: true, bulkUnknown: false,
    matched: true, matchedUnknown: false, lastSeenAt: '2026-12-02T03:00:00.000Z',
  },
  {
    source: null, indicators: 1, armed: 1, expired: 0, matchedIndicators: 0, hitRows: 0,
    totalMatches: 0, bulk: false, bulkUnknown: false, matched: false, matchedUnknown: false,
    lastSeenAt: null,
  },
];
const SOURCES_FIXTURE = (over = {}) => ({
  unreadable: false, partial: false, sourceCount: 2, indicators: 1266, armed: 1266,
  sources: SOURCE_ROWS, ...over,
});

const HIT_ROW = (i) => ({
  id: `h${i}`, indicator_id: 'i1', indicator_value: 'c2.example.com', device_id: 'd1',
  device_name: 'TSR-TL', matched_field: 'url_hostname',
  observed_value: `news${i}.c2.example.com`, hit_count: 3,
  last_seen_at: '2026-11-30T00:00:00.000Z',
});
const HITS_FIXTURE = () => [HIT_ROW(1), HIT_ROW(2), HIT_ROW(3)];

describe('⛔ the breakdown keeps every caveat on screen and collapses only the claim', () => {
  it('⛔ the MEASURED ZERO keeps its figure and its marker visible', () => {
    // dst_ip is a hard zero on this estate with no rows at all behind it, and
    // it is the most informative number on the surface. Collapsed, it would be
    // indistinguishable from a field nobody looked at.
    const visible = collapsedTextOf(render(React.createElement(Breakdown, {
      byField: byField(), byFirewall: byFirewall(),
    })));
    assert.match(visible, /Destination address/);
    assert.match(visible, /0 matches/, 'the measured zero must be on screen, not behind a toggle');
    assert.match(visible, /measured zero/, 'and it must say the zero was MEASURED');
  });

  it('⛔ every "could not be read" line is visible', () => {
    const unreadMember = byFirewall([
      { deviceId: 'd1', deviceName: 'TSR_EKM', matches: null, hitRows: null },
      { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
    ]);
    const v1 = collapsedTextOf(render(React.createElement(Breakdown, { byFirewall: unreadMember })));
    assert.match(v1, /Total not measured/);
    assert.match(v1, /At least one figure in this breakdown could not be read/);

    const unreadTotal = { ...byFirewall(), unattributed: null, unattributedRows: null };
    assert.match(
      collapsedTextOf(render(React.createElement(Breakdown, { byFirewall: unreadTotal }))),
      /Matches not attributed to a managed firewall: not measured/
    );

    const refused = ENGINE.summariseMatchAxis(null, { axis: 'firewall' });
    assert.match(
      collapsedTextOf(render(React.createElement(Breakdown, { byFirewall: refused }))),
      /This breakdown could not be computed/
    );

    const unnamed = byFirewall([...FIREWALL_ROWS, { matches: 4, hitRows: 2 }]);
    assert.match(
      collapsedTextOf(render(React.createElement(Breakdown, { byFirewall: unnamed }))),
      /could not be identified/
    );

    const odd = byField([...FIELD_ROWS, { matchedField: 'dns_qname', matches: 2, hitRows: 1 }]);
    assert.match(
      collapsedTextOf(render(React.createElement(Breakdown, { byField: odd }))),
      /Shown under its raw name/
    );
  });

  it('⛔ the unattributed figure is visible even at zero', () => {
    // Today it IS zero, which is exactly why collapsing it would never be
    // noticed until the day it was not — a NULL device_id is an unmanaged
    // firewall whose traffic matched an indicator, which is a finding.
    assert.match(
      collapsedTextOf(render(React.createElement(Breakdown, { byFirewall: byFirewall() }))),
      /Matches not attributed to a managed firewall: 0/
    );
  });

  it('⛔ the CLAIM is behind a toggle whose summary states its conclusion', () => {
    const markup = render(React.createElement(Breakdown, {
      byField: byField(), byFirewall: byFirewall(),
    }));
    const needle = ENGINE.MATCH_AXIS_CLAIM.slice(0, 60);
    assert.ok(hiddenTextOf(markup).includes(needle),
      'the claim was shortened AWAY rather than collapsed');
    assert.equal(collapsedTextOf(markup).includes(needle), false,
      'three of its four clauses are the coverage mechanism, whose one home is the '
      + 'coverage panel — repeating the reasoning here made the card mostly prose');
    assert.match(collapsedTextOf(markup),
      /Why a group with no matches is not a measurement that nothing reached the fleet/,
      'a reader who never opens it must already have been told what it argues');
  });

  it('⛔ and the claim survives on the refusal path too', () => {
    const markup = render(React.createElement(BreakdownMod.MatchAxis, {
      axis: ENGINE.summariseMatchAxis(null, { axis: 'field' }),
    }));
    assert.ok(hiddenTextOf(markup).includes(ENGINE.MATCH_AXIS_CLAIM.slice(0, 60)));
    assert.match(collapsedTextOf(markup), /This breakdown could not be computed/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9d. THE TWO AXES STAND ABREAST, AND THE WHOLE RISK IS ARITHMETIC.
//
// Measured in Chromium against the real globals.css at a 1,200px page: the
// breakdown section went 864px -> 529px and the Overview tab 2,316px -> 1,867px
// (2.57 -> 2.07 screens). That saving is only acceptable because the two columns
// cannot start reading as comparable or additive, and THAT is what this group
// pins — not the layout.
//
// ⛔ THE HAZARD IS MEASURED, NOT HYPOTHETICAL. Every `indicator_hits` row
// carries both a `device_id` and a `matched_field`, so the same hit is counted
// once on each axis: on the production fixtures BOTH AXES TOTAL 15. Adding them
// gives 30, which is twice the truth, and lining `src_ip` (93% of its own total)
// up against `TSR_EKM` (47% of the same 15) compares two different questions.
// Stacked, nothing invited either error; abreast, both are one glance away.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ abreast, the two axes may not read as comparable or additive', () => {
  const pair = () => render(React.createElement(Breakdown, {
    byField: byField(), byFirewall: byFirewall(),
  }));

  it('⛔ the two axes really do count the SAME matches — the premise, measured', () => {
    // If this ever stops being true the refusal below is over-cautious rather
    // than wrong, but it is the reason the refusal exists, so it is asserted
    // rather than asserted about.
    assert.equal(byField().total, 15);
    assert.equal(byFirewall().total, 15);
  });

  it('⛔ the refusal is VISIBLE, never behind a toggle', () => {
    const markup = pair();
    const visible = collapsedTextOf(markup);
    assert.match(visible, /The same recorded matches, grouped two ways/);
    assert.match(visible, /may not be added/,
      'a reader seeing two bar groups abreast will try to add them unless told not to');
    assert.match(visible, /compared row by row/,
      'and will try to line them up, which compares two different questions');
    assert.match(visible, /every match carries both a firewall and a matched field/,
      'the CAUSE has to be stated, or the refusal reads as arbitrary caution');
    assert.equal(/The same recorded matches/.test(hiddenTextOf(markup)), false,
      'it changes how the numbers beside it must be read, so it may never need a click');
  });

  it('⛔ and it is NOT rendered when only one axis is on screen', () => {
    // With one grouping there is nothing to add it to or line it up against, and
    // a refusal of an error nobody can make is noise that teaches a reader to
    // skip the ones that matter.
    for (const props of [{ byField: byField() }, { byFirewall: byFirewall() }]) {
      const t = textOf(render(React.createElement(Breakdown, props)));
      assert.equal(/The same recorded matches, grouped two ways/.test(t), false);
    }
    assert.ok(BreakdownMod.PARTITION_NOTE.length > 40, 'the note is suspiciously short');
  });

  it('⛔ each column keeps its OWN title and its OWN stated total', () => {
    // These are what tell a reader the two columns have different subjects and
    // no shared denominator. Abreast, they are the only thing doing that job
    // besides the refusal above.
    const visible = collapsedTextOf(pair());
    assert.match(visible, /Matches by matched field/);
    assert.match(visible, /Matches by firewall/);
    assert.match(visible, /15 matches across 3 fields/);
    assert.match(visible, /15 matches across 3 firewalls/);
  });

  it('⛔ NO SUMMED FIGURE APPEARS ANYWHERE — the arithmetic error itself', () => {
    // The outcome, not the mechanism: 15 + 15 = 30 is the number a reader might
    // arrive at, and no sentence, hover or figure this component renders may
    // state it. Also checked at the one-axis and empty shapes, since a future
    // pair-level total would most likely be added beside the refusal.
    for (const markup of [pair(),
      render(React.createElement(Breakdown, { byField: byField(), byFirewall: byFirewall([]) })),
      render(React.createElement(Breakdown, { byField: byField() }))]) {
      const hay = `${textOf(markup)} ${titlesOf(markup).join(' ')}`;
      assert.equal(/\b30 matches\b/.test(hay), false,
        'the two axes were summed: they partition ONE set of hits, so a total '
        + 'across both is twice the truth');
      assert.equal(/across both|combined total|in total across/i.test(hay), false,
        'a pair-level total has no denominator — the two groupings share none');
    }
  });

  it('⛔ nothing FRAMES the pair, because a frame implies a shared scale', () => {
    // ⛔ A MECHANISM CHECK, SAID PLAINLY — `renderToStaticMarkup` produces no
    // layout, so a browser is the only place the geometry above could be
    // measured and it cannot be reproduced here. What IS checkable is the
    // property whose ABSENCE the safety rests on: the container holding the two
    // columns carries no border, no background and no shared axis, so the pair
    // cannot render as one chart in two halves. Kept for the same reason the
    // maxWidth guard above is kept — the alternative for a CSS property only a
    // browser can evaluate is no guard at all.
    const markup = pair();
    const cols = markup.match(/flex:1 1 380px[^"]*/g) || [];
    assert.equal(cols.length, 2, `expected exactly two axis columns, got ${cols.length}`);
    for (const style of cols) {
      assert.equal(/max-width/.test(style), false,
        'a column capping its own width caps the track while its labels span the '
        + 'container — the v2.243.1 defect, one layout over');
    }
    const row = /style="display:flex;flex-wrap:wrap;align-items:flex-start;gap:var\(--s6\)"/;
    assert.match(markup, row,
      'the pair must wrap on its own basis (no breakpoint to fork lib/navLayout.js\'s '
      + '1024/1280), start-aligned so the bottom edge stays ragged, and gapped wider '
      + 'than the rhythm inside either column');
    // ⛔ AND IT DECLARES NO BREAKPOINT OF ITS OWN. A media query here would be a
    // second copy of a width in a second language; a flex basis is a threshold
    // the browser derives.
    assert.equal(/@media/.test(markup), false);
  });

  it('⛔ the measured zero and every ⚠ line survive the new layout', () => {
    // The layout change must not have cost anything on the "stays visible" list,
    // and the dst_ip zero is the figure this surface exists to carry.
    const visible = collapsedTextOf(pair());
    assert.match(visible, /Destination address/);
    assert.match(visible, /0 matches/);
    assert.match(visible, /measured zero/);
    assert.match(visible, /Matches not attributed to a managed firewall: 0/);
    const partial = collapsedTextOf(render(React.createElement(Breakdown, {
      byField: byField(),
      byFirewall: byFirewall([
        { deviceId: 'd1', deviceName: 'TSR_EKM', matches: null, hitRows: null },
        { deviceId: 'd2', deviceName: 'TSR-TL', matches: 7, hitRows: 4 },
      ]),
    })));
    assert.match(partial, /Total not measured/);
    assert.match(partial, /At least one figure in this breakdown could not be read/);
  });
});

describe('⛔ the coverage panel is the ONE home: figures outside, mechanism inside', () => {
  // ⛔ THE PAGE DOES NOT WRAP THIS PANEL IN A DISCLOSURE OF ITS OWN, and that is
  // a refusal recorded in app/(dashboard)/indicators/page.js: the two figures
  // bound every number on the screen above them, so wrapping the panel would
  // have hidden the visible half too. The compression therefore happens IN HERE,
  // and this group is the line between the two halves.
  it('⛔ both figures and the never-averaged line are VISIBLE', () => {
    const visible = collapsedTextOf(render(React.createElement(CoverageNote, {
      coverage: COVERAGE_FIXTURE(), claim: ENGINE.WATCHLIST_CLAIM,
    })));
    assert.match(visible, /Hostname indicators/);
    assert.match(visible, /reaches 7 of 17 firewalls/);
    assert.match(visible, /IP indicators/);
    assert.match(visible, /reaches 16 of 17 firewalls/);
    // ⛔ STATED SEPARATELY, AND THE SENTENCE SAYING SO IS NEVER COLLAPSED. A
    // reader who sees two coverage figures will try to combine them unless told
    // not to, and `coverageNote().blended` is always null precisely so that no
    // combined figure exists to print.
    assert.match(visible, /never averaged/);
  });

  it('⛔ and so is every way of NOT having measured it — a failed read never needs a click', () => {
    for (const [coverage, re] of [
      [undefined, /Coverage could not be measured/],
      [null, /Coverage could not be measured/],
      ['nonsense', /Coverage could not be measured/],
      [ENGINE.coverageNote({ hostnameDevices: null, ipDevices: 16, totalDevices: 17 }),
        /coverage not measured/],
      [ENGINE.coverageNote({ hostnameDevices: null, ipDevices: null, totalDevices: null }),
        /coverage not measured/],
    ]) {
      const markup = render(React.createElement(CoverageNote, {
        coverage, claim: ENGINE.WATCHLIST_CLAIM,
      }));
      assert.match(collapsedTextOf(markup), re,
        'a sentence saying SecVault could not read a figure may never be behind a toggle');
      assert.equal(re.test(hiddenTextOf(markup)), false);
    }
  });

  it('⛔ a MEASURED ZERO stays visible and is never reported as unmeasured', () => {
    // `none` is a real and important finding — this axis reaches NO firewall —
    // and it is the one state most easily lost to a tidy-up, because it looks
    // like an absence of data and is not.
    const visible = collapsedTextOf(render(React.createElement(CoverageNote, {
      coverage: ENGINE.coverageNote({ hostnameDevices: 0, ipDevices: 0, totalDevices: 17 }),
      claim: ENGINE.WATCHLIST_CLAIM,
    })));
    assert.match(visible, /reaches 0 of 17 firewalls/);
    assert.equal(/coverage not measured/.test(visible), false);
  });

  it('⛔ the MECHANISM is collapsed, still there, and its summary states both conclusions', () => {
    const markup = render(React.createElement(CoverageNote, {
      coverage: COVERAGE_FIXTURE(), claim: ENGINE.WATCHLIST_CLAIM,
    }));
    const hidden = hiddenTextOf(markup);
    const visible = collapsedTextOf(markup);
    // ⛔ THE THREE MEASURED FACTS THE OTHER THREE WIDGETS DROPPED THEIR COPIES
    // OF. They render HERE and nowhere else on the page, so these assertions are
    // what stop the caveat vanishing from the product rather than merely from one
    // widget — "shortened away" is the failure this half guards against.
    for (const re of [/plain-allow/, /not all web traffic/, /every traffic row carries/]) {
      assert.match(hidden, re, 'the measured caveat was deleted rather than collapsed, and '
        + 'this panel is its only home');
      assert.equal(re.test(visible), false,
        'it is the mechanism behind a figure that is already on screen');
    }
    // The engine's claim travels with it, verbatim, in the same block.
    assert.ok(hidden.includes(textOf(ENGINE.WATCHLIST_CLAIM)));
    assert.match(visible, /Why the two figures differ, and what a recorded match proves/,
      'a reader who never opens it must already have been told what it argues');
    // ⛔ HEADED WITH THE SAME WORDS AS THE FIGURES, so the two can be matched up
    // across the toggle rather than the reader guessing which caveat is whose.
    assert.match(hidden, /Hostname indicators:.*plain-allow/);
    assert.match(hidden, /IP indicators:.*every traffic row carries/);
  });

  it('⛔ no caveat explains a figure that is not on screen', () => {
    // On the caller-forgot-the-read branch there is no `7 of 17`, so a paragraph
    // about why the hostname axis is the narrower one would describe a figure
    // nobody can see. The CLAIM still travels — what a match proves does not
    // depend on the figures.
    const markup = render(React.createElement(CoverageNote, {
      coverage: undefined, claim: ENGINE.WATCHLIST_CLAIM,
    }));
    const hidden = hiddenTextOf(markup);
    assert.equal(/plain-allow/.test(hidden), false);
    assert.equal(/every traffic row carries/.test(hidden), false);
    assert.ok(hidden.includes(textOf(ENGINE.WATCHLIST_CLAIM)));
  });

  it('⛔ no toggle at all when there is nothing to put in one', () => {
    const markup = render(React.createElement(CoverageNote, { coverage: undefined, claim: null }));
    assert.equal(/<details/.test(markup), false,
      'an empty disclosure is a control that does nothing');
    assert.match(collapsedTextOf(markup), /Coverage could not be measured/);
  });
});

describe('⛔ the sources panel keeps its per-row sentence and collapses only the claim', () => {
  it('⛔ the headline figures and every per-row sentence are visible', () => {
    const visible = collapsedTextOf(render(React.createElement(Sources, {
      summary: SOURCES_FIXTURE(), claim: ENGINE.WATCHLIST_CLAIM,
    })));
    assert.match(visible, /being matched at ingest/);
    // ⛔ THE ROW SENTENCE IS WHAT STOPS A 0 IN THE MATCHES COLUMN READING AS AN
    // ALL-CLEAR, and the hand-added row is the one in that state today. It is
    // the engine's wording, rendered verbatim, and it may not be collapsed.
    assert.match(visible, /None of them has appeared in a log line SecVault read/);
    assert.match(visible, /not as a measurement of absence/);
  });

  it('⛔ the CLAIM is behind a toggle whose summary states its conclusion', () => {
    const markup = render(React.createElement(Sources, {
      summary: SOURCES_FIXTURE(), claim: ENGINE.WATCHLIST_CLAIM,
    }));
    const needle = textOf(ENGINE.WATCHLIST_CLAIM).slice(0, 60);
    assert.ok(hiddenTextOf(markup).includes(needle), 'the claim was deleted, not collapsed');
    assert.equal(collapsedTextOf(markup).includes(needle), false);
    assert.match(collapsedTextOf(markup),
      /Why a recorded match is not proof a connection succeeded/);
  });

  it('⛔ the ⚠ partial line and all three refusals stay visible', () => {
    assert.match(
      collapsedTextOf(render(React.createElement(Sources, { summary: SOURCES_FIXTURE({ partial: true }) }))),
      /At least one figure in this table could not be read/
    );
    assert.match(
      collapsedTextOf(render(React.createElement(Sources, { summary: null }))),
      /The indicator sources did not reach this panel/
    );
    assert.match(
      collapsedTextOf(render(React.createElement(Sources, { summary: SOURCES_FIXTURE({ unreadable: true }) }))),
      /The indicator sources could not be read/
    );
    assert.match(
      collapsedTextOf(render(React.createElement(Sources, { summary: SOURCES_FIXTURE({ sources: [] }) }))),
      /No indicator is on the watchlist/
    );
  });
});

describe('⛔ the hit list keeps its scope line and collapses only the count caveat', () => {
  it('⛔ the scope line still names the rows and points at the tiles', () => {
    const hits = HITS_FIXTURE();
    const visible = collapsedTextOf(render(React.createElement(HitList, {
      hits, summary: ENGINE.summariseHits(hits), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(visible, /The 3 most recent recorded matches/);
    assert.match(visible, /describes these 3 rows and nothing more/);
    assert.match(visible, /totals at the top of the page are counted over every recorded match/,
      'without this a reader meeting two different numbers for "matches" has no way '
      + 'to tell which one is the whole table');
  });

  it('⛔ the truncation disclosure and the unmeasured-completeness line stay visible', () => {
    const hits = HITS_FIXTURE();
    assert.match(
      collapsedTextOf(render(React.createElement(HitList, {
        hits, summary: { ...ENGINE.summariseHits(hits), truncated: true },
        absenceClaim: ENGINE.ABSENCE_CLAIM,
      }))),
      /cut short at 3 rows/
    );
    assert.match(
      collapsedTextOf(render(React.createElement(HitList, {
        hits, summary: { ...ENGINE.summariseHits(hits), truncated: null },
        absenceClaim: ENGINE.ABSENCE_CLAIM,
      }))),
      /Completeness not measured/
    );
  });

  it('⛔ both absence panels and the unattributed lines stay visible', () => {
    assert.ok(collapsedTextOf(render(React.createElement(HitList, {
      hits: [], summary: ENGINE.summariseHits([]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    }))).includes(textOf(ENGINE.ABSENCE_CLAIM)), 'ABSENCE_CLAIM may never need a click');
    assert.match(
      collapsedTextOf(render(React.createElement(HitList, {
        hits: null, summary: null, absenceClaim: ENGINE.ABSENCE_CLAIM,
      }))),
      /The recorded matches could not be read/
    );
    const hits = HITS_FIXTURE();
    assert.match(
      collapsedTextOf(render(React.createElement(HitList, {
        hits, summary: { ...ENGINE.summariseHits(hits), unattributed: null },
        absenceClaim: ENGINE.ABSENCE_CLAIM,
      }))),
      /Unattributed matches not counted/
    );
  });

  it('⛔ the count caveat is collapsed, and its summary states the conclusion', () => {
    const hits = HITS_FIXTURE();
    const markup = render(React.createElement(HitList, {
      hits, summary: ENGINE.summariseHits(hits), absenceClaim: ENGINE.ABSENCE_CLAIM,
    }));
    const needle = 'Read them as a floor on activity, not as an exact total';
    assert.ok(hiddenTextOf(markup).includes(needle), 'the caveat was deleted, not collapsed');
    assert.equal(collapsedTextOf(markup).includes(needle), false);
    assert.match(collapsedTextOf(markup), /Why a match count is a floor, not an exact total/,
      'the summary is the conclusion itself, so a reader who never opens it has '
      + 'already been told how to read the column');
    // ⛔ AND IT IS STILL ON THE CELL'S OWN `title` — belt and braces, never the
    // only carrier. A hover is unreachable by touch and invisible to a keyboard,
    // which is why the <details> above is what this assertion is paired with.
    assert.ok(titlesOf(markup).some((x) => x.includes(needle)));
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 10. THE DESIGN RULES THAT ARE ALSO HONESTY RULES.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ colour means risk, so none of this wears a severity', () => {
  const { stripComments } = require('./stripComments');
  const FILES = [
    'components/indicators/IndicatorMatchTrend.js',
    'components/indicators/IndicatorMatchBreakdown.js',
    'components/indicators/IndicatorDetail.js',
  ];

  it('no severity-ramp hue is used as a MARK anywhere on these surfaces', () => {
    // A recorded match is not a severity: an indicator's own severity is a
    // separate and frequently UNRATED field, so --sev-crit on a match count
    // would assert a rating nobody published. (The severity CHIP is exempt —
    // it renders the indicator's own published severity, through the shared
    // ramp module, which is the one place a severity belongs.)
    for (const rel of FILES) {
      const code = stripComments(fs.readFileSync(path.join(REPO, rel), 'utf8'), { keepLines: true });
      for (const token of ['--sev-crit', '--sev-high', '--sev-med', '--red', '--orange', '--yellow', '--green']) {
        assert.equal(code.includes(`var(${token})`), false, `${rel} paints with ${token}`);
      }
    }
  });

  it('the hueless not-measured vocabulary is what carries a gap', () => {
    // ⛔ ON THE EM-DASH, which is where this product's not-measured vocabulary
    // lives (components/ui/NotMeasured.js). The titled absence PANELS are
    // EmptyState, whose dashed border and muted type already say "not a
    // result" and which takes no colour prop; asserting --unmeasured on that
    // branch was asserting a token the shared panel does not use.
    const markup = render(React.createElement(Trend, {
      series: series({ rows: [{ day: '2026-12-02', matches: null, hitRows: null }] }),
    }));
    assert.match(markup, /var\(--unmeasured\)/);
    assert.match(tbodyTextOf(markup), /Could not be read — —/);
  });

  it('⛔ no component is defined inside another — the first React Critical Rule', () => {
    for (const rel of FILES) {
      const code = stripComments(fs.readFileSync(path.join(REPO, rel), 'utf8'), { keepLines: true });
      // Every `function X(` that starts with a capital letter must sit at
      // column 0, i.e. at module top level.
      // ⛔ `[ \t]+`, NEVER `\s+`: \s matches a NEWLINE, so the first draft read
      // a blank line followed by a column-0 declaration as an indented one and
      // failed on correct code. A guard that cries wolf gets waived, and then
      // the check stops happening.
      const re = /^[ \t]+(?:export[ \t]+)?function[ \t]+([A-Z]\w*)[ \t]*\(/gm;
      let m;
      while ((m = re.exec(code)) !== null) {
        assert.fail(`${rel}: component ${m[1]} is defined inside another function`);
      }
    }
  });

  it('⛔ no fourth chart grammar: the canonical module is imported, never respelt', () => {
    for (const rel of ['components/indicators/IndicatorMatchTrend.js',
      'components/indicators/IndicatorMatchBreakdown.js']) {
      const code = fs.readFileSync(path.join(REPO, rel), 'utf8');
      assert.match(code, /from '\.\.\/ui\/chartGrammar'/, `${rel} must use the canonical grammar`);
    }
    assert.equal(fs.existsSync(path.join(REPO, 'components/indicators/chartGrammar.js')), false,
      'a fourth chart grammar would be the drift components/ui/chartGrammar.js exists to end');
  });

  it('⛔ EmptyState is given only the props it destructures', () => {
    // The panel silently swallowed `title` for its whole life and four call
    // sites were passing one. tests/emptyState.test.js is the repo-wide guard;
    // this asserts these three files render a title that actually appears.
    const t = textOf(render(React.createElement(Trend, { series: null })));
    assert.match(t, /The match history was not read/);
  });
});
