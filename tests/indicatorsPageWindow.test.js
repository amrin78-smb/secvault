'use strict';

// tests/indicatorsPageWindow.test.js
//
// ⛔ THE ONLY TEST IN THIS REPOSITORY THAT RENDERS `/indicators` WITH A QUERY
// STRING, AND IT EXISTS BECAUSE A MUTATION SURVIVED WITHOUT IT.
//
// `tests/indicatorWindow.test.js` proves the window RESOLVER: a bookmarked page
// past the end of the set comes back with the last page's rows and a stale
// note, and every one of five mutations to that logic goes red. It cannot see
// whether the PAGE renders the note. Measured 2026-12-02 on this tree: wrapping
// the paragraph in `{false && staleNote && …}` — the sentence computed, the
// render deleted — left the resolver suite AND the surface suite completely
// GREEN, 193 of 193.
//
// That is this codebase's most-recorded defect shape, not a hypothetical one:
// `getThreatCoverage()` awaited into a variable a widget never referenced,
// `getDeviceThreatSummary()` delegating its no-coverage case to a caller that
// never implemented it, and `EmptyState` silently swallowing a `title` four
// call sites passed — including "Remediation velocity could not be measured",
// a statement that SecVault FAILED TO READ something, which vanished and left a
// grey paragraph reading as "nothing to report".
//
// ⛔ A SOURCE SCAN WAS CONSIDERED AND REFUSED. `assert.match(src, /{staleNote/)`
// is satisfied by the exact mutation above, because the identifier is still
// there — the trap CLAUDE.md records three times over (a `useFocusTrap` check
// passing on a file that imports it and never calls it, a device-scope check
// believing a comment, a `RISK_MARK[tier]` check matching the marker's own
// text). So this renders the component tree and reads the OUTCOME.
//
// ⛔ EVERY RENDER BELOW THAT IS ABOUT THE WATCHLIST TABLE NAMES `tab:
// 'watchlist'`, AND THAT IS NOT BOILERPLATE. /indicators became three tabs in
// v2.244.0 (lib/indicatorTabs.js) and the paged table, its filters, its
// stale-page sentence and the sources panel all live on the second one; Overview
// is the default. A render that did not name the tab would assert
// `doesNotMatch(/No indicator has been added/)` over a page that never rendered
// the table at all — vacuously green, which is the shape of guard this whole
// file exists to refuse. The headline tiles and the error banner are NOT
// tab-local and are asserted without a tab, deliberately.
//
// ⛔ WHY ITS OWN FILE RATHER THAN tests/indicatorSurface.test.js'S HARNESS.
// That harness calls `Page()` with no arguments and its `listIndicators` stub
// returns one fixed result whatever window is asked for, so a stale page cannot
// be produced inside it at all. `node --test` runs each file in its own
// process, so the compile hook and module stubs here cannot reach that one.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');
const PAGE_REL = 'app/(dashboard)/indicators/page.js';

// ── Harness ─────────────────────────────────────────────────────────────────
//
// ⛔ `lib/rbac`, `lib/pagination`, `lib/engines/indicatorWatchlist` AND
// `lib/engines/indicatorWindow` ARE ALL REAL. Only what cannot run in a test is
// substituted: the session, the pool, and the DATA LAYER — whose
// `listIndicators` stub here HONOURS the limit and offset it is handed, which is
// the whole point of the file.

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

const ADMIN = { user: { id: 'u1', name: 'amrin', role: 'admin', provider: 'local' } };
const NOW_ROWS = [];

let SESSION = ADMIN;
let CORPUS = [];
let FAIL_READS = false;
const WINDOWS = [];

// ⛔ THE ARMED RAMP IS SWITCHABLE, because the page has THREE arms over it and
// only one of them draws a chart: the ramp read fine and something was on the
// list (chart), the ramp read fine and NOTHING ever was (a sentence, because
// every cell would otherwise be `unreadable` — claiming SecVault failed to read
// thirty days when the truth is there was nothing to match against), and the
// ramp could not be read at all (chart, every day honestly unreadable).
let ARMED_OK = true;
let ARMED_EVER = true;
// ⛔ THE SERIES READ IS SWITCHABLE ON ITS OWN, SEPARATELY FROM `FAIL_READS`,
// because the mutation this file has to catch is NOT "the page errored" — it is
// `buildMatchSeries({rows: read.rows, …})` instead of the whole object. A failed
// read carries `rows: []`, so the bare array over a window that WAS watched
// yields MEASURED ZEROS: columns standing on the axis on days nobody read.
let SERIES_OK = true;

/** 'YYYY-MM-DD' for `now - n` days, from LOCAL parts — never `toISOString()`. */
function dayKey(offsetDays) {
  const d = new Date();
  d.setDate(d.getDate() - offsetDays);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
    + `-${String(d.getDate()).padStart(2, '0')}`;
}

// Production's own shape: TWO days of history, the older one carrying the IP
// matches and today carrying the single hostname match.
const SERIES_DAYS = [dayKey(1), dayKey(0)];

/**
 * A 30-day ramp that is 0 until the day the watchlist was created and 1,266
 * thereafter — which is what production looks like: 1,265 Tor exit addresses
 * and one hand-added indicator, all created inside two hours on one day.
 */
function ARMED_ROWS() {
  const rows = [];
  for (let i = 29; i >= 0; i -= 1) {
    const day = dayKey(i);
    rows.push({ day, armed: ARMED_EVER && i <= 1 ? CORPUS.length : 0 });
  }
  return rows;
}

/**
 * The five indicators that have matched, in `shapeIndicatorRow`'s shape.
 *
 * ⛔ THE DRILL-DOWN LIST IS THE ONLY ROUTE INTO /indicators/[id], so a stub that
 * returned nothing here would leave the one assertion that matters — that a
 * link to the detail page is on screen — vacuously green.
 */
function matchedRow(i, overrides) {
  return {
    ...row(i),
    id: `matched-${i}`,
    value: `192.42.116.${i}`,
    type: 'ip',
    hitRows: 2,
    hitCount: 4,
    distinctFirewalls: 2,
    unattributedRows: 0,
    lastSeenAt: new Date().toISOString(),
    ...(overrides || {}),
  };
}
let MATCHED = [];
let MATCHED_TRUNCATED = false;

/** A watchlist row in the shape `shapeIndicatorRow` produces. */
function row(i) {
  return {
    id: `id-${i}`,
    type: 'domain',
    value: `host-${i}.example.test`,
    valueNormalised: `host-${i}.example.test`,
    label: null,
    source: 'Tor Project bulk exit list',
    reference: null,
    severity: null,
    isEnabled: true,
    expiresAt: null,
    createdBy: null,
    createdAt: null,
    isArmed: true,
    isExpired: false,
    hitRows: 0,
    hitCount: 0,
    distinctFirewalls: 0,
    unattributedRows: 0,
    lastSeenAt: null,
  };
}

/**
 * ⛔ THE STUB REPRODUCES THE ONE BEHAVIOUR THE FIX TURNS ON: `total` rides on a
 * row, so a window past the end carries NO count. A stub that answered with a
 * total regardless would make the stale-page branch unreachable and this file
 * would report on a page it never exercised.
 */
function dataStub() {
  return {
    listIndicators: async (pool, opts = {}) => {
      const limit = Number(opts.limit) || 25;
      const offset = Number(opts.offset) || 0;
      // ⛔ THE `matched` FILTER IS RECORDED, BECAUSE SINCE v2.243.0 THIS PAGE
      // CALLS `listIndicators` TWICE AND THE TWO CALLS ANSWER DIFFERENT
      // QUESTIONS. The window read is the paged watchlist; the second is the
      // bounded "has matched" drill-down list, which is the only route into
      // /indicators/[id]. A bare call count can no longer tell them apart, so
      // the window assertions below filter on this field rather than counting
      // every call — which is a STRICTER assertion, not a relaxed one: it pins
      // that the ordinary render costs ONE WINDOW read and would still fail if
      // the resolver started probing when it had no need to.
      WINDOWS.push({ limit, offset, matched: opts.matched === undefined ? null : opts.matched });
      if (FAIL_READS) {
        return { ok: false, rows: [], error: 'stub: unreadable', truncated: false, limit, offset, total: null };
      }
      if (opts.matched === 'matched') {
        return {
          ok: true,
          rows: MATCHED.slice(0, limit),
          error: null,
          truncated: MATCHED_TRUNCATED,
          limit,
          offset,
          total: MATCHED.length,
        };
      }
      const slice = CORPUS.slice(offset, offset + limit);
      return {
        ok: true,
        rows: slice,
        error: null,
        truncated: offset + slice.length < CORPUS.length,
        limit,
        offset,
        total: slice.length ? CORPUS.length : (offset === 0 ? 0 : null),
      };
    },
    listIndicatorSources: async () => ({
      ok: true,
      rows: [{
        source: 'Tor Project bulk exit list',
        indicators: CORPUS.length,
        armed: CORPUS.length,
        disabled: 0,
        expired: 0,
        matchedIndicators: 0,
        hitRows: 0,
        totalMatches: 0,
        distinctFirewalls: 0,
        lastSeenAt: null,
      }],
      error: null,
    }),
    listRecentHits: async () => ({ ok: true, rows: NOW_ROWS, error: null, truncated: false }),
    getIndicatorCounts: async () => ({
      total: CORPUS.length, enabled: CORPUS.length, expired: 0, armed: CORPUS.length,
    }),
    getHitTotals: async () => ({
      hitRows: 9, totalMatches: 15, distinctIndicators: 5,
      distinctFirewalls: 3, unattributed: 0, error: null,
    }),
    getHitCoverage: async () => ({ hostnameDevices: 7, ipDevices: 16, totalDevices: 17 }),

    // ── the four visualisation reads (v2.243.0) ───────────────────────────
    //
    // ⛔ THEY ANSWER WITH PRODUCTION'S OWN SHAPE: two days of history, fifteen
    // matches, src_ip 14 / url_hostname 1 / dst_ip absent (a measured zero the
    // pure engine zero-fills), and a watchlist that was created on the first of
    // those two days. A chart that needs volume to look right would look broken
    // for weeks on this fleet, which is why the fixtures are this small.
    getMatchSeries: async () => ({
      ok: SERIES_OK,
      rows: (!SERIES_OK || FAIL_READS) ? [] : [
        { day: SERIES_DAYS[0], matches: 14, hitRows: 8 },
        { day: SERIES_DAYS[1], matches: 1, hitRows: 1 },
      ],
      error: SERIES_OK ? null : 'stub: the daily match history could not be read',
      days: 30,
      truncatedToRetention: false,
    }),
    // ⛔ ONE ROW PER DAY OF THE WINDOW, which is the contract `buildArmedSeries`
    // fulfils — and the first non-zero day is what the page reads as the fleet
    // boundary. Every day before it is 0, so the chart marks them `not_watched`
    // rather than plotting a match count of zero.
    getArmedCounts: async () => ({
      ok: ARMED_OK,
      rows: ARMED_OK ? ARMED_ROWS() : [],
      error: ARMED_OK ? null : 'stub: the armed ramp could not be read',
      days: 30,
      truncatedToRetention: false,
    }),
    getMatchesByFirewall: async () => ({
      ok: true,
      rows: [
        { deviceId: 'dev-1', deviceName: 'TFM-MH', matches: 9, hitRows: 5 },
        { deviceId: 'dev-2', deviceName: 'ITC-SLY', matches: 6, hitRows: 4 },
      ],
      error: null,
    }),
    getMatchesByField: async () => ({
      ok: true,
      rows: [
        { matchedField: 'src_ip', matches: 14, hitRows: 8, indicators: 4 },
        { matchedField: 'url_hostname', matches: 1, hitRows: 1, indicators: 1 },
      ],
      error: null,
    }),
  };
}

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
    'next/navigation': fake(path.join(REPO, '.w.nav.js'), {
      useRouter: () => ({ refresh() {}, push() {} }),
      useSearchParams: () => new URLSearchParams(''),
    }),
    'next/link': fake(path.join(REPO, '.w.link.js'), {
      __esModule: true,
      default: ({ href, children }) => R('a', { href }, children),
    }),
    'next-auth': fake(path.join(REPO, '.w.nextauth.js'), { getServerSession: async () => SESSION }),
    '../../api/auth/[...nextauth]/route': fake(path.join(REPO, '.w.auth.js'), { authOptions: {} }),
    '../../../lib/db': fake(path.join(REPO, '.w.db.js'), {
      pool: { query: async () => { throw new Error('the page must not query the pool directly'); } },
    }),
    '../../../lib/engines/indicatorWatchlistData': fake(
      path.join(REPO, '.w.data.js'), dataStub()
    ),
  };
  const origResolve = Module._resolveFilename;
  Module._resolveFilename = function (req, ...rest) {
    if (map[req]) return map[req];
    return origResolve.call(this, req, ...rest);
  };
}

let React = null;
let renderToStaticMarkup = null;
let Page = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  installStubs(React);
  Page = require(`../${PAGE_REL}`).default;
} catch (err) {
  loadError = err;
}

const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—').replace(/&#8212;/g, '—').replace(/&#x2014;/g, '—')
  .replace(/\s+/g, ' ')
  .trim();

// ⛔ ONE RENDER AT A TIME. The session and the corpus live in module scope, and
// node:test runs the async subtests of different suites CONCURRENTLY — which
// the surface suite records as the first thing it got wrong, producing a
// confident, plausible, wrong failure.
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

async function renderWith(searchParams, {
  rows = 1266,
  fail = false,
  armedOk = true,
  armedEver = true,
  seriesOk = true,
  matched = 5,
  matchedTruncated = false,
} = {}) {
  assert.equal(loadError, null, `the page did not load: ${loadError && loadError.message}`);
  return serialised(async () => {
    SESSION = ADMIN;
    FAIL_READS = fail;
    ARMED_OK = armedOk;
    ARMED_EVER = armedEver;
    SERIES_OK = seriesOk;
    MATCHED_TRUNCATED = matchedTruncated;
    CORPUS = [];
    for (let i = 0; i < rows; i += 1) CORPUS.push(row(i));
    MATCHED = [];
    for (let i = 0; i < matched; i += 1) MATCHED.push(matchedRow(i));
    WINDOWS.length = 0;
    const markup = renderToStaticMarkup(await Page({ searchParams }));
    return {
      markup,
      text: textOf(markup),
      windows: WINDOWS.slice(),
      // ⛔ THE WINDOW READS ONLY. The drill-down read goes through the same
      // function with a `matched` filter, so a bare count would no longer say
      // anything about the resolver.
      pageWindows: WINDOWS.filter((w) => w.matched === null),
    };
  });
}

describe('the harness loaded the real page', () => {
  it('it renders at all', async () => {
    const { text } = await renderWith(undefined);
    assert.match(text, /Indicators/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE INVARIANT, ON SCREEN.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a bookmarked page past the end never renders as an empty watchlist', () => {
  it('⛔ ?page=60 over 1,266 indicators renders ROWS and SAYS the page is gone', async () => {
    const { text } = await renderWith({ page: '60', tab: 'watchlist' });

    // ⛔ THE SENTENCE. Without it the mutation that computes the note and never
    // renders it is invisible — measured: 193 of 193 tests stayed green.
    assert.match(text, /Page 60 was requested/,
      'the page number the operator asked for is not on screen, so a stale bookmark '
      + 'renders as though nothing had happened');
    assert.match(text, /Page 51 is the last page/,
      'the page being shown instead is not named');

    // ⛔ AND THE OUTCOME IT EXISTS TO PREVENT: the empty-watchlist panel.
    assert.doesNotMatch(text, /No indicator has been added/,
      'the watchlist holds 1,266 indicators and the page said it was empty — the '
      + 'exact defect: an empty window past the end read as an empty list');
    assert.doesNotMatch(text, /nothing is being matched at ingest/,
      'the page claimed nothing is being matched over a fully armed watchlist');

    // Real rows reached the table.
    assert.match(text, /host-1265\.example\.test/,
      'the last page of the set was not rendered');
  });

  it('⛔ the exact total is still printed, so the pager cannot imply 16 rows are all of it', async () => {
    const { text } = await renderWith({ page: '60', tab: 'watchlist' });
    assert.match(text, /1–25 of 1,266|1-25 of 1,266|of 1,266/,
      'the exact total is missing from the range label');
    assert.doesNotMatch(text, /could not be counted/,
      'the count was read perfectly on the re-read and must not be reported unreadable');
  });

  it('⛔ an ordinary first page says NOTHING about a stale page', async () => {
    const { text, pageWindows } = await renderWith({ tab: 'watchlist' });
    assert.doesNotMatch(text, /was requested and there is no page/,
      'a page that exists must not carry a notice about one that does not — a warning '
      + 'that fires when nothing is wrong is one an operator learns to ignore');
    assert.equal(pageWindows.length, 1,
      'the ordinary render must cost ONE WINDOW read — the drill-down list is a separate '
      + 'question and is filtered out of this count rather than inflating it');
  });

  it('⛔ a page that exists renders it, rather than being clamped to the first', async () => {
    const { text, pageWindows } = await renderWith({ page: '3', tab: 'watchlist' });
    assert.deepEqual(pageWindows, [{ limit: 25, offset: 50, matched: null }],
      'page 3 at 25 a page is offset 50; routing the first read through pageWindow '
      + 'before a total is known would have served offset 0 and called it page 3');
    assert.match(text, /host-50\.example\.test/);
    assert.doesNotMatch(text, /was requested and there is no page/);
  });

  it('⛔ the page size the operator chose survives the clamp', async () => {
    const { text, pageWindows } = await renderWith({ page: '60', limit: '100', tab: 'watchlist' });
    assert.equal(pageWindows[0].limit, 100, 'the requested page size must reach the read');
    assert.match(text, /Page 13 is the last page/,
      '1,266 rows at 100 a page is 13 pages — clamping against the default page size '
      + 'would name a page of a different list');
  });

  it('⛔ a FAILED read is still a failed read, with no stale sentence invented', async () => {
    const { text } = await renderWith({ page: '60', tab: 'watchlist' }, { fail: true });
    assert.match(text, /could not be read|unreadable/i,
      'the failure must be bannered');
    assert.doesNotMatch(text, /was requested and there is no page/,
      'nothing is known about the size of the set, so nothing may be claimed about '
      + 'which page is the last one');
    assert.doesNotMatch(text, /No indicator has been added/,
      'a failed read must never render as an empty watchlist');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE FILTER NOTE AND THE TWO FIXED DEFECTS, ON SCREEN.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the page discloses what its figures are computed over', () => {
  it('⛔ a filtered table says the figures above it are NOT narrowed', async () => {
    const { text } = await renderWith({ state: 'armed', tab: 'watchlist' });
    assert.match(text, /narrowing this table/,
      'a reader comparing the headline count with a short table has nothing telling '
      + 'them the two are over different sets');
    assert.match(text, /computed over the whole watchlist/);
  });

  it('⛔ an UNFILTERED table carries no such note', async () => {
    const { text } = await renderWith({ tab: 'watchlist' });
    assert.doesNotMatch(text, /narrowing this table/);
  });

  it('⛔ DEFECT 1: the range is stated, so 25 rows can never read as 1,266', async () => {
    const { text } = await renderWith({ tab: 'watchlist' });
    assert.match(text, /1–25 of 1,266|1-25 of 1,266/,
      'the pager range is missing — this is the silent-truncation defect, which on '
      + 'production showed 500 of 1,267 rows with nothing saying so');
  });

  it('⛔ DEFECT 2: the hit tiles print getHitTotals\' figures, not the listed rows', async () => {
    // The hit LIST stub returns zero rows; the AGGREGATE returns 9/15/5/3. If a
    // tile ever goes back to summarising the list, these figures disappear.
    const { text } = await renderWith(undefined);
    for (const n of ['5', '3', '15']) {
      assert.ok(text.includes(n),
        `the exact whole-table figure ${n} is not on the page — the tiles are back to `
        + 'summarising the rows they were handed');
    }
  });

  it('⛔ the sources panel renders ABOVE the table, which is the collapse', async () => {
    const { markup } = await renderWith({ tab: 'watchlist' });
    const sources = markup.indexOf('Where these indicators came from');
    const table = markup.indexOf('The watchlist');
    assert.ok(sources > -1, 'the sources section is missing');
    assert.ok(table > -1, 'the watchlist section is missing');
    assert.ok(sources < table,
      'the sources panel must come first: 1,266 indicators in two sources is the '
      + 'answer to "this is a long never ending list", and below the table it is one '
      + 'more thing to scroll past');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE VISUALISATION, ON SCREEN (v2.243.0).
//
// Every assertion below reads the RENDERED OUTCOME. The pure engine's own suite
// proves what `buildMatchSeries` and `summariseMatchAxis` decide; the chart
// components' suite proves what they draw from a given result. Neither can see
// whether this page HANDS them the right thing — and the one mutation that
// matters most (a bare `.rows` instead of the whole read) produces a perfectly
// drawn chart of fabricated zeros, which no test of either half can fail on.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the fleet trend is on the page, and its boundary is visible', () => {
  it('⛔ the chart renders with the pre-watchlist run counted, not plotted as zero', async () => {
    const { text } = await renderWith(undefined);
    assert.match(text, /Matches per day/, 'the trend section is not on the page');
    assert.match(text, /2 days measured/,
      'the measured-day count is missing — the caption is the only thing that tells a '
      + '3-day window from a 365-day one');
    assert.match(text, /28 days not watched/,
      'the pre-boundary run is not counted on screen. A day before the watchlist existed '
      + 'is NOT a quiet day, and this count is what says so');
    assert.match(text, /15 matches recorded in this window/,
      "the window's own total is missing");
  });

  it('⛔ the two kinds of quiet day are NEVER summed into one figure', async () => {
    const { text } = await renderWith(undefined);
    assert.doesNotMatch(text, /30 quiet days|quiet days/i,
      'a single figure covering both a measured zero and a day nobody was watching '
      + 'destroys exactly the distinction this chart exists to draw');
  });

  it('⛔ A FAILED SERIES READ RENDERS AS UNREADABLE DAYS, NEVER AS MEASURED ZEROS', async () => {
    // ⛔ THIS IS THE `.rows` MUTATION, FROM THE OUTCOME SIDE. `{ok:false,
    // rows:[]}` handed over whole makes every day `unreadable`; handed over as
    // `.rows` it makes every day from the boundary onward a MEASURED ZERO, and
    // the chart then draws baseline ticks asserting the matcher ran and found
    // nothing on days nobody could read.
    const { text } = await renderWith(undefined, { seriesOk: false });
    assert.match(text, /No day in this window could be read/,
      'a failed series read must say so — the trend component has its own wording for '
      + '"every day unreadable", distinct from "nothing was being watched"');
    assert.match(text, /no figure was measured at all/);
    assert.doesNotMatch(text, /days measured · |with no match recorded/,
      'the page reported MEASURED days over a read that failed — this is the bare-.rows '
      + 'defect: a confident zero drawn from an absent answer');
    assert.match(text, /could not be read/,
      'the failure must be bannered as well as charted');
  });

  it('⛔ an unreadable armed ramp still draws the chart and invents no boundary', async () => {
    const { text } = await renderWith(undefined, { armedOk: false });
    assert.match(text, /Matches per day/);
    assert.doesNotMatch(text, /days not watched/,
      'with no boundary nothing may be declared not-watched — the honest answer is that '
      + 'those days cannot be told apart from measured ones');
  });

  it('⛔ a watchlist that never existed in the window is a SENTENCE, not a chart of nothing', async () => {
    const { text } = await renderWith(undefined, { armedEver: false });
    assert.match(text, /Nothing was on the watchlist on any day of this window/,
      'the ramp read fine and nothing was ever on the list; drawing the chart would mark '
      + 'all thirty days unreadable, which claims SecVault FAILED to read them');
    assert.match(text, /SecVault was not looking/);
    assert.doesNotMatch(text, /No day in this window could be read/,
      'nothing failed to be read here — there was nothing to match against');
  });
});

describe('⛔ the breakdowns are on the page, and dst_ip\'s zero is visible', () => {
  it('⛔ both axes render, and the field axis shows a measured zero', async () => {
    const { text } = await renderWith(undefined);
    assert.match(text, /Where these matches were recorded/);
    assert.match(text, /Source address/, 'the src_ip row is missing');
    assert.match(text, /Hostname in a URL/, 'the url_hostname row is missing');
    assert.match(text, /Destination address/,
      'dst_ip is absent from the read and must still appear as a MEASURED ZERO — the '
      + 'field vocabulary is closed, so an absent field genuinely had no matches, and '
      + 'that zero is the most informative figure on this surface');
    assert.match(text, /measured zero/);
  });

  it('⛔ the by-firewall axis renders and states the unattributed figure', async () => {
    const { text } = await renderWith(undefined);
    assert.match(text, /TFM-MH/, 'the by-firewall breakdown did not render its rows');
    assert.match(text, /not in the inventory/i,
      'the unattributed figure is 0 today, which is exactly why a renderer that dropped '
      + 'it would never be caught until the day it was not');
  });

  it('⛔ no blended coverage figure is printed anywhere on the page', async () => {
    const { text } = await renderWith(undefined);
    assert.doesNotMatch(text, /blended/i,
      'the hostname and address coverage figures are reported separately and never '
      + 'averaged — coverageNote().blended is permanently null and a test pins it');
  });
});

describe('⛔ /indicators/[id] is REACHABLE, which is the whole drill-down', () => {
  it('⛔ each matched indicator links to its own page', async () => {
    const { markup, text } = await renderWith(undefined);
    assert.match(text, /Indicators that have matched/);
    assert.match(markup, /href="\/indicators\/matched-0"/,
      'the drill-down link is missing. IndicatorTable\'s rows do not link, so this list '
      + 'is the ONLY route into the detail page — without it that page is a capability '
      + 'nobody can reach, which is the exact defect /indicators was built to fix');
    assert.match(markup, /href="\/indicators\/matched-4"/,
      'only some of the matched indicators are linked');
  });

  it('⛔ a truncated drill-down list SAYS it is truncated', async () => {
    const { text } = await renderWith(undefined, { matched: 25, matchedTruncated: true });
    assert.match(text, /More indicators have matched than are listed here/,
      'a truncated list that looks complete is the more insidious failure: the operator '
      + 'works to the bottom and believes they are finished');
  });

  it('⛔ an untruncated list carries no such warning', async () => {
    const { text } = await renderWith(undefined);
    assert.doesNotMatch(text, /More indicators have matched than are listed/);
  });

  it('⛔ nothing matched is NOT an all-clear', async () => {
    const { text } = await renderWith(undefined, { matched: 0 });
    assert.match(text, /No indicator on the watchlist has recorded a match/);
    for (const banned of ['clean', 'no threats', 'all clear', 'secure', 'none found', 'not present', 'safe']) {
      assert.ok(!text.toLowerCase().includes(banned),
        `the empty drill-down list used the banned word "${banned}" — an absence of recorded `
        + 'matches is not a statement about what reached the fleet');
    }
  });

  it('⛔ a FAILED drill-down read is not an empty list', async () => {
    const { text } = await renderWith(undefined, { fail: true });
    assert.doesNotMatch(text, /No indicator on the watchlist has recorded a match/,
      '"nothing has matched" is the reassuring reading and the one an operator acts on by '
      + 'doing nothing — a failed read must never produce it');
  });
});
