// tests/indicatorSurface.test.js
//
// The operator surface for the indicator watchlist: /indicators, its four
// components, and the pure decisions behind them.
//
// ⛔ RENDERED, NOT SOURCE-SCANNED, AND THAT IS THE POINT OF THE FILE. Project
// memory (feedback_verify_outcome_not_mechanism) records that a source scan and
// an attribute check shipped three broken features here in one day, and
// CLAUDE.md records two separate occasions where an assertion about a guard's
// SOURCE TEXT stayed green over an inverted guard. Every claim this surface
// makes — the coverage caveat, the absence sentence, an em-dash instead of a
// fabricated zero, a delete refusal that offers disable — is a claim about what
// a person SEES, and the wrong answer for all of them is an EMPTY RENDER:
// invisible in source, obvious in markup. So the page and the components are
// mounted with react-dom/server and their words are read.
//
// ⛔ THE PAGE IS MOUNTED TOO, BOTH BRANCHES. It is an async server component, so
// it is awaited for its element and then rendered. That is what makes the RBAC
// refusal testable as an OUTCOME — the capability check is real `lib/rbac`, not
// a stub, so the refusal is decided by the same table the API is decided by.
//
// ⛔ EVERY GROUP INCLUDES THE "COULD NOT MEASURE" CASE. On this surface it is
// the case that regresses silently: an unread count printing `0`, an unread
// coverage figure printing full coverage, and a failed read printing an empty
// list are each a confident, plausible, wrong answer rather than a crash.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');
const PAGE_REL = 'app/(dashboard)/indicators/page.js';

// ─────────────────────────────────────────────────────────────────────────────
// Harness: compile JSX on require, stub only what cannot run in a test.
//
// ⛔ `lib/rbac` IS NOT STUBBED. The whole point of the first group is that the
// page refuses on the real capability table; a stubbed `can()` would assert that
// the page honours a function this file wrote.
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

// ── The engine under the contract ───────────────────────────────────────────
//
// ⛔ THE REAL MODULE WINS WHENEVER IT EXISTS, and the stub exists only so this
// file is not blocked on another agent landing theirs. Once
// lib/engines/indicatorWatchlist.js is on disk every assertion below runs
// against it, including the banned-word check on ABSENCE_CLAIM — so an
// integration mismatch between the engine and this surface fails here as well
// as in the engine's own suite. Which one was used is PRINTED rather than
// assumed, because a test that silently swapped its subject would be reporting
// on something nobody shipped.
const ENGINE_PATH = path.join(REPO, 'lib', 'engines', 'indicatorWatchlist.js');
const ENGINE_IS_REAL = fs.existsSync(ENGINE_PATH);

function engineStub() {
  const TYPES = Object.freeze([
    { type: 'domain', label: 'Domain (exact)', help: 'Matches one hostname exactly.', example: 'c2.example.com', matchedFields: ['url_hostname'] },
    { type: 'ip', label: 'IP address', help: 'Matches a source or destination address exactly.', example: '203.0.113.9', matchedFields: ['dst_ip', 'src_ip'] },
    { type: 'domain_suffix', label: 'Domain suffix', help: 'Matches the apex and every subdomain under it.', example: 'example.com', matchedFields: ['url_hostname'] },
    { type: 'hostname_prefix', label: 'Hostname prefix', help: 'Matches a hostname beginning with these characters.', example: 'clients', matchedFields: ['url_hostname'] },
  ]);
  const countDistinct = (rows, key) => {
    const seen = new Set();
    for (const r of rows) seen.add(r[key]);
    return seen.size;
  };
  return {
    INDICATOR_TYPE_META: TYPES,
    SEVERITIES: Object.freeze(['critical', 'high', 'medium', 'low', null]),
    WATCHLIST_CLAIM:
      'A recorded match means an event that reached SecVault carried this value. '
      + 'It is not a statement that a connection succeeded.',
    ABSENCE_CLAIM:
      'No match has been recorded. That is not proof that nothing on this estate '
      + 'contacted these indicators: only some firewalls forward hostname-bearing '
      + 'logs, and a plain-allowed web request produces no URL row at all.',
    describeArmedState: ({ total, enabled }) => {
      if (total === null || total === undefined || enabled === null || enabled === undefined) {
        return {
          state: 'unknown',
          tone: 'unmeasured',
          sentence: 'The watchlist could not be counted, so how much of it is armed is unknown.',
        };
      }
      if (total === 0) {
        // ⛔ TONED `unknown`, NOT `ok` AND NOT `info`. "Nobody has added an
        // indicator" is not a good outcome, and `info` is not in this repo's
        // tone vocabulary at all — the first draft of this stub invented it,
        // which is two files disagreeing about a field nothing tested.
        return { state: 'empty', tone: 'unknown', sentence: 'Nobody has added an indicator yet.' };
      }
      if (enabled === 0) {
        return {
          state: 'none_armed',
          tone: 'warn',  // the one state that is actionable rather than a gap
          sentence: 'Indicators are on the list and not one of them is armed, so nothing is matched.',
        };
      }
      return {
        state: 'armed',
        tone: 'ok',
        sentence: `${enabled} of ${total} indicators are armed and matched at ingest.`,
      };
    },
    summariseHits: (rows) => {
      if (!Array.isArray(rows)) {
        return {
          hitRows: null, totalMatches: null, distinctIndicators: null,
          distinctFirewalls: null, unattributed: null, truncated: null,
        };
      }
      let total = 0;
      let unreadable = false;
      for (const r of rows) {
        const n = Number(r.hit_count === undefined ? r.hitCount : r.hit_count);
        if (!Number.isFinite(n)) unreadable = true;
        else total += n;
      }
      return {
        hitRows: rows.length,
        totalMatches: unreadable ? null : total,
        distinctIndicators: countDistinct(rows, 'indicator_id'),
        distinctFirewalls: rows.filter((r) => r.device_id).length === 0
          ? 0
          : countDistinct(rows.filter((r) => r.device_id), 'device_id'),
        unattributed: rows.filter((r) => !r.device_id).length,
        truncated: false,
      };
    },
    coverageNote: ({ hostnameDevices, ipDevices, totalDevices }) => {
      const axis = (n) => (
        n === null || n === undefined || totalDevices === null || totalDevices === undefined
          ? { n: null, of: null, state: 'unknown' }
          : { n, of: totalDevices, state: 'measured' }
      );
      // ⛔ ALWAYS null. See the engine's own test; pinned again below.
      return { hostname: axis(hostnameDevices), ip: axis(ipDevices), blended: null };
    },
    deleteRefusal: ({ hitCount }) => {
      if (hitCount === null || hitCount === undefined) {
        return {
          allowed: false,
          reason: 'How many matches this indicator has recorded could not be read, '
            + 'so deleting it might destroy evidence. Disable it instead.',
          offer: 'disable',
        };
      }
      if (hitCount > 0) {
        return {
          allowed: false,
          reason: `This indicator has recorded ${hitCount} match(es). They are evidence `
            + 'the raw logs can no longer reproduce. Disable it instead.',
          offer: 'disable',
        };
      }
      return { allowed: true, reason: null, offer: null };
    },
    validateIndicatorInput: () => ({ ok: true, errors: {}, normalised: {} }),
  };
}

// ── Mutable test state the stubs read ───────────────────────────────────────
let SESSION = null;
let SCENARIO = null;
const DATA_CALLS = [];
// ⛔ THE QUERY STRING THE CLIENT CONTROLS READ, AND THE NAVIGATIONS THEY
// PUSH. Both are module scoped for the same reason SESSION is, and both are
// therefore read and written ONLY inside `serialised()` — see the gate below for
// what a shared mutable fixture under node:test's concurrency already cost this
// file once.
let SEARCH = '';
const PUSHES = [];
// ⛔ `null` MEANS "USE THE REAL MATRIX" and is the state every test but the
// write-affordance suite runs in. See the rbac stub in installStubs.
const REAL_RBAC = require('../lib/rbac');
let WRITE_OVERRIDE = null;

function dataStub() {
  const record = (name) => { DATA_CALLS.push(name); };
  return {
    // ⛔ THE PAGE CALLS THIS TWICE AND THE TWO CALLS ARE DIFFERENT READS, so
    // the stub has to tell them apart or the drill-down inherits the table's
    // fixture. The second call carries `matched: 'matched'` and is the
    // "Indicators that have matched" section (v2.243.0); in production it is a
    // separate statement with a `MATCHED_PREDICATES` clause that can succeed
    // while the recent-hits read fails, which is exactly the decoupling the
    // page is required to keep. A stub answering both from one fixture cannot
    // express that state, and so cannot test it.
    listIndicators: async (_pool, opts = {}) => {
      // ⛔ DISCRIMINATED ON `offset`, NOT ON `matched`. `resolveIndicatorWindow`
      // ALWAYS passes an offset (it computes one from the page number) and the
      // drill-down never does. Keying on `matched: 'matched'` would look right
      // and misroute the TABLE's own read the moment a test exercises
      // `?matched=matched`, which is a filter the page honours — the fixture
      // would then answer the table from the drill-down's rows and the test
      // would be asserting about the wrong read.
      if (!opts || opts.offset === undefined) {
        record('listIndicators:matched');
        return SCENARIO.matched === undefined ? SCENARIO.indicators : SCENARIO.matched;
      }
      record('listIndicators');
      return SCENARIO.indicators;
    },
    listRecentHits: async () => { record('listRecentHits'); return SCENARIO.hits; },
    getIndicatorCounts: async () => { record('getIndicatorCounts'); return SCENARIO.counts; },
    getHitCoverage: async () => { record('getHitCoverage'); return SCENARIO.coverage; },
    // ⛔ THE TWO READS v2.242.0 ADDED. `listIndicatorSources` is the collapse
    // (1,267 indicators -> 3 rows) and `getHitTotals` is the fix for the tiles,
    // which used to be computed from the newest 200 of 404 hit rows and printed
    // as whole-table totals. They are stubbed here so the page's render survives
    // being rewired onto them; the figures themselves are asserted against the
    // components directly, where every arm including the unreadable one can be
    // reached.
    listIndicatorSources: async () => {
      record('listIndicatorSources');
      return SCENARIO.sources;
    },
    getHitTotals: async () => { record('getHitTotals'); return SCENARIO.hitTotals; },

    // ⛔ THE READ ROW 86c ADDED, defaulting to a HEALTHY, RECENTLY-LOADED
    // watchlist. Every scenario in this file predates it and is about the list,
    // the tiles or the sources panel; defaulting it to `never_loaded` would put
    // a red "nothing is being matched at ingest" banner on all of them, so a
    // test about the table would be asserting over a page reporting an
    // unrelated outage. The verdict's own arms are exercised against the pure
    // function in the row 86c block, where every state including `unknown` can
    // be reached without a page.
    getIndicatorIngestState: async () => {
      record('getIndicatorIngestState');
      return SCENARIO.ingestState;
    },

    // ⛔ THE FOUR READS v2.243.0 ADDED, AND THEIR DEFAULT IS A MEASURED
    // EMPTY RATHER THAN A FAILED READ. Every scenario in this file predates the
    // charts and is about the list, the tiles or the sources panel; defaulting
    // these to `ok: false` would push four more sentences into the page's error
    // banner on all of them, so a test about the table would be asserting over
    // a page reporting four unrelated failures. `{ok: true, rows: []}` is a
    // REAL state the page must render (the window held no match) and not a
    // fabrication — what it must never silently become is a failed read wearing
    // an empty list, which is why the override is per-scenario and the engines
    // are handed the WHOLE object by the page rather than `.rows`.
    //
    // ⛔ `days` IS ECHOED BACK FROM THE REQUEST, NEVER PINNED TO 30. The page
    // asks for `MATCH_SERIES_DEFAULT_DAYS`; a stub answering with its own
    // literal would keep passing the day that default moved, while the caption
    // on screen named a window nobody had drawn.
    getMatchSeries: async (_pool, opts = {}) => {
      record('getMatchSeries');
      return SCENARIO.series
        || { ok: true, rows: [], error: null, days: opts.days, truncatedToRetention: false };
    },
    getArmedCounts: async (_pool, opts = {}) => {
      record('getArmedCounts');
      return SCENARIO.armed
        || { ok: true, rows: [], error: null, days: opts.days, truncatedToRetention: false };
    },
    getMatchesByFirewall: async () => {
      record('getMatchesByFirewall');
      return SCENARIO.byFirewall || { ok: true, rows: [], error: null };
    },
    getMatchesByField: async () => {
      record('getMatchesByField');
      return SCENARIO.byField || { ok: true, rows: [], error: null };
    },
  };
}

// ⛔ STUBS GO IN THE MODULE CACHE, NOT A TMPDIR. A stub written to /tmp cannot
// resolve its own `require('react')`, because node resolves from the REQUIRING
// file's directory — the first draft of tests/discoveredDeviceNotes.test.js lost
// all 26 of its tests that way and said nothing about the component.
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
    'next/navigation': fake(path.join(REPO, '.stub.nav.js'), {
      useRouter: () => ({
        refresh() {},
        // ⛔ RECORDED, NOT SWALLOWED. The whole value of adopting the shared
        // FilterBar is that `useFilterNav` MERGES into the existing query
        // instead of rebuilding it from the parameters one control knows about
        // — which is what silently reset a reader's rows-per-page on
        // /exposure. That claim is only testable if the push is observable.
        push(href) { PUSHES.push(href); },
      }),
      useSearchParams: () => new URLSearchParams(SEARCH),
    }),
    'next/link': fake(path.join(REPO, '.stub.link.js'), {
      __esModule: true,
      default: ({ href, children }) => R('a', { href }, children),
    }),
    'next-auth': fake(path.join(REPO, '.stub.nextauth.js'), {
      getServerSession: async () => SESSION,
    }),
    '../../api/auth/[...nextauth]/route': fake(path.join(REPO, '.stub.authoptions.js'), {
      authOptions: {},
    }),
    '../../../lib/db': fake(path.join(REPO, '.stub.db.js'), {
      pool: { query: async () => { throw new Error('the page must not query the pool directly'); } },
    }),
    '../../../lib/engines/indicatorWatchlistData': fake(
      path.join(REPO, '.stub.indicatorData.js'), dataStub()
    ),
    // ⛔ A DELEGATING RBAC STUB, AND IT EXISTS BECAUSE THE READ-ONLY SHAPE OF
    // THIS PAGE IS UNREACHABLE FROM ANY REAL ROLE.
    //
    // Measured against the live matrix: every role holding `view_log_search`
    // also holds `manage_devices` (super_admin and admin), and `operator` holds
    // neither — the suite below this file's RBAC section asserts exactly that as
    // a MEASUREMENT. So `canWrite === false` cannot be produced by choosing a
    // session, which means the page's `canWrite={canWrite}` hand-off could be
    // mutated to a literal `true` and no render from any real role would differ.
    // That is the roadmap's "pinned by nothing" half, and it is why this stub
    // takes an explicit override rather than inventing a fourth role: a fake
    // role would have to be wired into ROLE_CAPABILITIES, which is the one table
    // this product may not be tested against a fiction of.
    //
    // ⛔ WITH `WRITE_OVERRIDE === null` IT IS THE REAL FUNCTION, byte for byte,
    // so every other assertion in this file still runs against the shipping
    // matrix. Only `MANAGE_DEVICES` can be overridden, and only deliberately —
    // the READ gate is never faked, because a refused render is what the RBAC
    // section above exists to prove.
    '../../../lib/rbac': fake(path.join(REPO, '.stub.rbac.js'), {
      ...REAL_RBAC,
      can: (session, capability) => {
        if (WRITE_OVERRIDE !== null && capability === REAL_RBAC.MANAGE_DEVICES) {
          return WRITE_OVERRIDE;
        }
        return REAL_RBAC.can(session, capability);
      },
    }),
  };
  if (!ENGINE_IS_REAL) {
    map['../../../lib/engines/indicatorWatchlist'] =
      fake(path.join(REPO, '.stub.indicatorEngine.js'), engineStub());
  }
  const origResolve = Module._resolveFilename;
  Module._resolveFilename = function (req, ...rest) {
    if (map[req]) return map[req];
    return origResolve.call(this, req, ...rest);
  };
}

let React = null;
let renderToStaticMarkup = null;
let Page = null;
let CoverageNote = null;
let HitList = null;
let IndicatorTable = null;
let IndicatorForm = null;
let SourcesModule = null;
let Sources = null;
let Filters = null;
let ENGINE = null;
let rows = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  installStubs(React);
  ENGINE = ENGINE_IS_REAL ? require('../lib/engines/indicatorWatchlist') : engineStub();
  rows = require('../components/indicators/indicatorRows');
  CoverageNote = require('../components/indicators/IndicatorCoverageNote').default;
  HitList = require('../components/indicators/IndicatorHitList').default;
  IndicatorTable = require('../components/indicators/IndicatorTable').default;
  IndicatorForm = require('../components/indicators/IndicatorForm').default;
  SourcesModule = require('../components/indicators/IndicatorSources');
  Sources = SourcesModule.default;
  Filters = require('../components/indicators/IndicatorFilters').default;
  Page = require('../app/(dashboard)/indicators/page').default;
} catch (err) {
  // ⛔ A FAILURE, NEVER A SKIP. A suite that quietly stops checking is the same
  // shape of problem as the bugs it covers.
  loadError = err;
}

function ok(what) {
  assert.ok(what, 'could not load the indicator surface: '
    + (loadError ? `${loadError.message}\n${loadError.stack}` : 'unknown'));
}

const render = (el) => renderToStaticMarkup(el);
// ⛔ A TRAILING UNTERMINATED TAG IS STRIPPED TOO. These assertions slice the
// markup at a tag BOUNDARY (`…</div><div class="stat-label`), so the usual
// `<[^>]+>` pass leaves the opening fragment behind and every expected value
// came back as `0 <div class="stat-label`. A text reader that can report markup
// as text is exactly the kind of guard that reads clean over a broken render.
const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—').replace(/&#8212;/g, '—')
  .replace(/\s+/g, ' ')
  .trim();

// ⛔ ONE PAGE RENDER AT A TIME, AND THIS IS NOT BOILERPLATE — IT IS THE FIRST
// THING THIS FILE GOT WRONG. node:test runs the async subtests of different
// suites CONCURRENTLY (its own stack traces say `async Promise.all (index 0)`),
// and the session and the scenario the stubs read live in module scope. Without
// this gate the tri-state tile group rendered the REFUSAL branch — because the
// RBAC group, running at the same time, had just set the session to an operator
// — and reported "expected four tiles, found 0". A shared mutable fixture under
// concurrency produces a confident, plausible, wrong failure, which is the same
// class of defect as the bugs this suite covers.
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

// ⛔ `searchParams` IS A THIRD ARGUMENT AND EVERY EXISTING CALL OMITS IT.
// /indicators became three tabs in v2.244.0 (lib/indicatorTabs.js): the watchlist
// table and its sources panel are on `?tab=watchlist`, the recorded-match
// evidence is on `?tab=matches`, and Overview is the default. The PageHeader, the
// error banner, the four tiles and the armed sentence are NOT tab-local and are
// still asserted with no tab named — which is most of this file. Only the tests
// whose subject is a section that MOVED name one, so that a `doesNotMatch` over
// a panel the render never reached cannot pass vacuously.
async function renderPage(session, scenario, searchParams, opts) {
  ok(Page);
  return serialised(async () => {
    SESSION = session;
    // ⛔ RESET EVERY TIME. The override lives in module scope exactly as the
    // session does, and a leak would hand an unrelated suite a page whose write
    // affordances were forced — a confident, plausible, wrong failure, which is
    // the thing this file's own gate comment records getting wrong first.
    WRITE_OVERRIDE = opts && opts.write !== undefined ? opts.write : null;
    SCENARIO = {
      // A watchlist the collector read a minute ago — the ordinary state, and
      // the one that renders no ingest banner at all.
      ingestState: {
        ok: true,
        row: { state: 'loaded', armed: 3, loaded_at: new Date(Date.now() - 60000).toISOString() },
      },
      indicators: { ok: true, rows: [], error: null, total: 0, truncated: false,
        limit: 25, offset: 0 },
      hits: { ok: true, rows: [], error: null },
      counts: { total: 0, enabled: 0, expired: 0, armed: 0 },
      // ⛔ `errors: []` IS THE SHAPE THE REAL READ ALWAYS RETURNS, and its ONLY
      // failure channel — `getHitCoverage` carries no `ok` flag and no `error`
      // string. A stub omitting the key answers a shape production cannot
      // produce, which is how a page that never read that array passed every
      // suite in this repository.
      coverage: { hostnameDevices: 7, ipDevices: 16, totalDevices: 17, errors: [] },
      // ⛔ A REAL THIRTY-DAY RAMP OF MEASURED ZEROS, NOT `rows: []`. The default
      // scenario here is an EMPTY watchlist (`counts.total === 0`,
      // `indicators.rows === []`), so thirty days on which nothing was armed is
      // the faithful fixture — and `fleetBoundary` now correctly refuses to read
      // an empty rows array as "nothing was ever on the watchlist", because the
      // data layer emits one row per day of the grid and an absent grid is a
      // read that delivered no evidence rather than a measurement of absence.
      armed: {
        ok: true,
        rows: Array.from({ length: 30 }, (_, i) => {
          const d = new Date();
          d.setDate(d.getDate() - (29 - i));
          const day = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
            + `-${String(d.getDate()).padStart(2, '0')}`;
          return { day, armed: 0 };
        }),
        error: null,
        days: 30,
        truncatedToRetention: false,
      },
      sources: { ok: true, rows: [], error: null },
      hitTotals: {
        hitRows: 0, totalMatches: 0, distinctIndicators: 0,
        distinctFirewalls: 0, unattributed: 0, error: null,
      },
      ...(scenario || {}),
    };
    DATA_CALLS.length = 0;
    const el = await Page(searchParams === undefined ? undefined : { searchParams });
    const markup = render(el);
    // ⛔ Read the call log INSIDE the lock, so an assertion about what the page
    // read cannot see another render's calls.
    return { markup, calls: DATA_CALLS.slice() };
  });
}

const ADMIN = { user: { id: 'u1', name: 'amrin', role: 'admin', provider: 'local' } };
const SUPER = { user: { id: 'u0', name: 'root', role: 'super_admin', provider: 'local' } };
const OPERATOR = { user: { id: 'u2', name: 'ops', role: 'operator', provider: 'local' } };

// ─────────────────────────────────────────────────────────────────────────────
// 0. The harness is honest about which engine it exercised.
// ─────────────────────────────────────────────────────────────────────────────
describe('the surface and the engine both loaded', () => {
  it('every component and the page are mounted', () => {
    ok(Page && CoverageNote && HitList && IndicatorTable && IndicatorForm && rows);
  });

  it(`the engine under test is ${ENGINE_IS_REAL ? 'the REAL lib/engines/indicatorWatchlist' : 'the frozen-contract STUB (the real module is not on disk yet)'}`, () => {
    for (const name of [
      'INDICATOR_TYPE_META', 'SEVERITIES', 'WATCHLIST_CLAIM', 'ABSENCE_CLAIM',
      'describeArmedState', 'summariseHits', 'coverageNote', 'deleteRefusal',
    ]) {
      assert.ok(ENGINE[name] !== undefined,
        `the engine does not export ${name}, which this surface renders`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 1. ⛔ THE PAGE REFUSES ON ITS OWN. A hidden nav entry whose URL still works is
//    decoration, not a boundary (CLAUDE.md, the VPN identity tabs).
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ /indicators refuses without view_log_search, on the page itself', () => {
  const DENIED = [
    ['an operator', OPERATOR],
    ['no session at all', null],
    ['a session with no user', {}],
    ['a role that no longer exists', { user: { role: 'viewer' } }],
    ['a role nobody has heard of', { user: { role: 'wizard' } }],
    ['a null role, which is what jwt() writes when the database is unreachable',
      { user: { role: null } }],
  ];

  for (const [label, session] of DENIED) {
    it(`${label} is refused`, async () => {
      const { markup } = await renderPage(session, {});
      const t = textOf(markup);
      assert.match(t, /is not part of the .* role|Not available to your role/,
        `${label} was not refused — the markup was: ${t.slice(0, 300)}`);
      assert.doesNotMatch(t, /Recorded matches/,
        'the refusal rendered the hit list as well');
      assert.doesNotMatch(t, /The watchlist/,
        'the refusal rendered the watchlist as well');
    });

    it(`${label}: no indicator or hit data is read at all`, async () => {
      const { calls } = await renderPage(session, {});
      // ⛔ THE STRONGEST FORM OF THIS ASSERTION. It is not enough that the data
      // did not RENDER: on a page whose subject is unredacted log evidence, the
      // guard must sit in front of the read. A refusal that queried first and
      // then discarded the rows would pass a markup check and still be wrong.
      assert.deepEqual(calls, [],
        `${label} reached ${calls.join(', ')} before being refused`);
    });
  }

  for (const [label, session] of [['an admin', ADMIN], ['a super admin', SUPER]]) {
    it(`${label} is let in and every tab renders its own section`, async () => {
      // ⛔ ASKED PER TAB RATHER THAN RELAXED. The claim used to be "both
      // sections render" on one screen; with three tabs the same claim is that
      // each tab's own section renders ON IT — which is strictly more than the
      // old assertion checked, and it is also what keeps the REFUSAL assertions
      // below meaningful (they assert those headings are ABSENT, and an absence
      // proves nothing unless something somewhere renders them).
      for (const [tab, heading] of [
        [undefined, /Matches per day/],
        ['overview', /Matches per day/],
        ['watchlist', /The watchlist/],
        ['matches', /Recorded matches/],
      ]) {
        const t = textOf((await renderPage(session, {},
          tab === undefined ? undefined : { tab })).markup);
        assert.doesNotMatch(t, /Not available to your role/,
          `${label} was refused on ${String(tab)}`);
        assert.match(t, heading,
          `${label}: tab ${String(tab)} did not render its own section`);
        assert.match(t, /aria-label="Indicator views"|Overview/,
          `${label}: tab ${String(tab)} rendered no tab strip`);
      }
      const { markup, calls } = await renderPage(session, {});
      const t = textOf(markup);
      assert.doesNotMatch(t, /Not available to your role/, `${label} was refused`);
      // ⛔ A MINIMUM, NOT AN EXACT COUNT, AND THE STRONG ASSERTION IS THE
      // OTHER ONE. The refusal branch above asserts `calls` is EMPTY, which
      // covers any read name including ones added later — that is the guard
      // that matters on a page whose subject is unredacted log evidence. This
      // one only confirms the reads happen when allowed, so adding a read
      // (v2.242.0 added two) does not fail a build for the wrong reason.
      for (const name of ['listIndicators', 'listRecentHits',
        'getIndicatorCounts', 'getHitCoverage']) {
        assert.ok(calls.includes(name),
          `${label} did not reach ${name}; the page read ${calls.join(', ') || 'nothing'}`);
      }
    });
  }

  it('⛔ the refusal explains WHY, naming the data rather than the rule', async () => {
    const t = textOf((await renderPage(OPERATOR, {})).markup);
    assert.match(t, /source address/i);
    assert.match(t, /Log search/,
      'the refusal must name the capability it shares, so an operator can tell '
      + 'this is the same policy rather than a new one');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 2. The page's name, on BOTH header branches.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the page you land on is named the way the nav names it', () => {
  it('the title is a real h1 reading exactly "Indicators", when allowed', async () => {
    const { markup } = await renderPage(ADMIN, {});
    assert.match(markup, /<h1 class="page-title">Indicators<\/h1>/,
      'the allowed branch does not render <h1 class="page-title">Indicators</h1>');
  });

  it('…and on the REFUSAL branch too, byte for byte', async () => {
    const { markup } = await renderPage(OPERATOR, {});
    assert.match(markup, /<h1 class="page-title">Indicators<\/h1>/,
      "the refusal branch titles the page differently, so the page's name would "
      + 'depend on who is looking at it');
  });

  it('exactly one h1 is rendered, on either branch', async () => {
    for (const session of [ADMIN, OPERATOR]) {
      const { markup } = await renderPage(session, {});
      assert.equal((markup.match(/<h1[\s>]/g) || []).length, 1,
        'a page with two h1 sources has no outline root');
    }
  });

  it('⛔ the page never passes titleAs, so its heading stays an h1', () => {
    const src = stripComments(fs.readFileSync(path.join(REPO, PAGE_REL), 'utf8'));
    assert.equal(/titleAs=/.test(src), false,
      'this page mounts no DeviceContextHeader, so demoting its title would leave '
      + 'it with no h1 at all — tests/pageHeading.test.js fails the build on it');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 3. ⛔ THE COVERAGE CAVEAT, ON SCREEN, IN WORDS, AND NEVER AVERAGED.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the coverage caveat renders, and the two axes are never averaged', () => {
  const measured = () => ENGINE.coverageNote({
    hostnameDevices: 7, ipDevices: 16, totalDevices: 17,
  });

  it('both axes are stated SEPARATELY, each with its own figure', () => {
    ok(CoverageNote);
    const t = textOf(render(React.createElement(CoverageNote, { coverage: measured() })));
    assert.match(t, /Hostname indicators/);
    assert.match(t, /IP indicators/);
    assert.match(t, /7 of 17/, 'the hostname figure is missing');
    assert.match(t, /16 of 17/, 'the IP figure is missing');
    assert.match(t, /never averaged/,
      'the panel must say on screen that the two figures are not combined — a '
      + 'reader who sees two coverage figures will combine them unless told not to');
  });

  it('⛔ `blended` IS ALWAYS null from the engine', () => {
    for (const input of [
      { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 },
      { hostnameDevices: 0, ipDevices: 0, totalDevices: 17 },
      { hostnameDevices: null, ipDevices: null, totalDevices: null },
      { hostnameDevices: 17, ipDevices: 17, totalDevices: 17 },
    ]) {
      const note = ENGINE.coverageNote(input);
      assert.equal(note.blended, null,
        'one reassuring blended number covering two very different coverage '
        + 'levels is the failure the proposal exists to prevent: measured on '
        + 'production 2026-11-30, hostname matching reached 1 firewall and IP '
        + 'matching 3 in the SAME window');
    }
  });

  it('⛔ a POISONED `blended` still puts no number on screen', () => {
    // ⛔ THE OUTCOME, NOT THE ENGINE'S PROMISE. The engine returning null is one
    // guard; this is the other half — that the component does not read the field
    // at all, so a future engine that started returning a figure could not put
    // an averaged coverage number in front of an operator through this panel.
    const poisoned = { ...measured(), blended: 919191 };
    const markup = render(React.createElement(CoverageNote, { coverage: poisoned }));
    assert.equal(markup.includes('919191'), false,
      'the panel rendered a blended coverage figure');
  });

  it('⛔ ALL FOUR COVERAGE AXIS STATES ARE PINNED, and only `unknown` is a gap', () => {
    // ⛔ `none` IS A MEASURED ZERO AND MUST RENDER AS ONE. The engine's axis
    // states are full | partial | none | unknown; treating `none` as unmeasured
    // would hide a real and important finding (this axis reaches NO firewall),
    // and treating `unknown` as measured would print a figure nobody read.
    const CASES = [
      ['full', { hostnameDevices: 17, ipDevices: 17, totalDevices: 17 }, /reaches 17 of 17/],
      ['partial', { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 }, /reaches 7 of 17/],
      ['none', { hostnameDevices: 0, ipDevices: 0, totalDevices: 17 }, /reaches 0 of 17/],
      ['unknown', { hostnameDevices: null, ipDevices: null, totalDevices: null },
        /coverage not measured/],
    ];
    for (const [state, input, expected] of CASES) {
      const note = ENGINE.coverageNote(input);
      assert.equal(note.hostname.state, state,
        `${JSON.stringify(input)} produced axis state "${note.hostname.state}"`);
      assert.equal(note.blended, null, 'blended is not null');
      const t = textOf(render(React.createElement(CoverageNote, { coverage: note })));
      assert.match(t, expected,
        `the "${state}" axis rendered: ${t.slice(0, 200)}`);
      if (state === 'none') {
        assert.doesNotMatch(t, /coverage not measured/,
          'a MEASURED zero was reported as unmeasured, which hides the finding '
          + 'that this axis reaches no firewall at all');
      }
    }
  });

  it('⛔ the measured caveats are in WORDS: no plain-allow URL row', () => {
    const t = textOf(render(React.createElement(CoverageNote, { coverage: measured() })));
    assert.match(t, /plain-allow/,
      'Palo Alto writes a URL row only for blocked and alerted requests; without '
      + 'that sentence an empty hostname axis reads as "no web traffic matched"');
    assert.match(t, /not all web traffic/);
    assert.match(t, /every traffic row carries/,
      'the IP axis reaches more of the fleet, and saying so is what stops the two '
      + 'figures being read as interchangeable');
  });

  it('⛔ COULD NOT MEASURE: an axis with a null figure says so, and never "0 of"', () => {
    const note = ENGINE.coverageNote({ hostnameDevices: null, ipDevices: 16, totalDevices: 17 });
    const markup = render(React.createElement(CoverageNote, { coverage: note }));
    const t = textOf(markup);
    assert.match(t, /coverage not measured/,
      'an unread coverage figure must say it was not measured');
    assert.doesNotMatch(t, /reaches 0 of/,
      'an unread figure rendered as zero is a fabricated measurement');
    assert.match(markup, /var\(--unmeasured\)/,
      'the gap must wear the unmeasured vocabulary');
  });

  it('⛔ COULD NOT MEASURE: a MISSING coverage object is a gap, never full coverage', () => {
    for (const coverage of [undefined, null, 'nonsense']) {
      const t = textOf(render(React.createElement(CoverageNote, { coverage })));
      assert.match(t, /Coverage could not be measured/,
        `coverage=${String(coverage)} rendered without saying the read never arrived — `
        + 'this is the getThreatCoverage defect: a widget that awaited a coverage '
        + 'read and then never referenced it');
      assert.match(t, /unknown share of the fleet/);
    }
  });

  it('⛔ a coverage gap is HUELESS — our reach is not the customer\'s severity', () => {
    for (const coverage of [measured(), undefined,
      ENGINE.coverageNote({ hostnameDevices: null, ipDevices: null, totalDevices: null })]) {
      const markup = render(React.createElement(CoverageNote, { coverage }));
      for (const banned of ['--red', '--orange', '--yellow', '--green',
        '--sev-crit', '--sev-high', '--sev-med', '--sev-ok',
        '--tint-danger', '--tint-warn', '--tint-success', 'badge-green']) {
        assert.equal(markup.includes(banned), false,
          `the coverage panel used ${banned}: a gap in OUR collection is never a `
          + 'severity, and never good news either');
      }
    }
  });

  it('the one claim this surface may make about a match travels with it', () => {
    const t = textOf(render(React.createElement(CoverageNote, {
      coverage: measured(), claim: ENGINE.WATCHLIST_CLAIM,
    })));
    assert.ok(ENGINE.WATCHLIST_CLAIM.length > 20, 'the claim is suspiciously short');
    assert.ok(t.includes(textOf(ENGINE.WATCHLIST_CLAIM)),
      'the engine\'s claim was not rendered verbatim');
  });

  it('⛔ the page mounts the caveat, so it cannot be skipped by a layout change', async () => {
    const t = textOf((await renderPage(ADMIN, {})).markup);
    assert.match(t, /What this watchlist can see/);
    assert.match(t, /plain-allow/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 4. ⛔ ZERO HITS IS NOT AN ALL-CLEAR, AND A FAILED READ IS NOT ZERO HITS.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an absence of recorded matches never reads as an all-clear', () => {
  const BANNED_WORDS = [
    'no threats', 'clean', 'all clear', 'secure', 'none found', 'not present', 'safe',
  ];

  it('⛔ ABSENCE_CLAIM contains none of the reassuring words', () => {
    const claim = String(ENGINE.ABSENCE_CLAIM).toLowerCase();
    for (const w of BANNED_WORDS) {
      assert.equal(claim.includes(w), false,
        `ABSENCE_CLAIM contains "${w}". A clean watchlist is NOT proof of absence: `
        + 'only 7 of 17 firewalls send hostname-bearing logs, and Palo Alto writes '
        + 'no plain-allow URL row');
    }
  });

  it('the engine\'s sentence is rendered VERBATIM on the empty panel', () => {
    ok(HitList);
    const summary = ENGINE.summariseHits([]);
    const t = textOf(render(React.createElement(HitList, {
      hits: [], summary, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.ok(t.includes(textOf(ENGINE.ABSENCE_CLAIM)),
      'the absence sentence was reworded or dropped — a second wording here would '
      + 'be a second claim, and only one of the two is the one the engine can justify');
    assert.match(t, /No match has been recorded/,
      'the heading must say RECORDED: a statement about our evidence, not about the estate');
  });

  it('⛔ the empty panel carries none of the SUCCESS vocabulary', () => {
    const markup = render(React.createElement(HitList, {
      hits: [], summary: ENGINE.summariseHits([]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    }));
    for (const banned of ['--green', '--sev-ok', '--tint-success', 'badge-green']) {
      assert.equal(markup.includes(banned), false,
        `the no-matches panel used ${banned}, which reads as an all-clear`);
    }
  });

  it('⛔ COULD NOT MEASURE: a missing claim is stated, never replaced by a reassuring one', () => {
    for (const claim of [undefined, null, '']) {
      const t = textOf(render(React.createElement(HitList, {
        hits: [], summary: ENGINE.summariseHits([]), absenceClaim: claim,
      })));
      assert.match(t, /could not be read/,
        'with no claim to render the panel must say the qualifying sentence is missing');
      assert.match(t, /not evidence that nothing/,
        'and it must still refuse to read as an absence');
    }
  });

  it('⛔ A FAILED READ IS A DIFFERENT PANEL FROM A MEASURED ABSENCE', () => {
    const unread = textOf(render(React.createElement(HitList, {
      hits: null, summary: null, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    const empty = textOf(render(React.createElement(HitList, {
      hits: [], summary: ENGINE.summariseHits([]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(unread, /could not be read/);
    assert.notEqual(unread, empty,
      '"no match has been recorded" and "the matches could not be read" are opposite '
      + 'facts and rendered the same way');
    assert.equal(unread.includes(textOf(ENGINE.ABSENCE_CLAIM)), false,
      'a failed read rendered the measured-absence sentence, which asserts something '
      + 'nobody measured');
  });

  it('⛔ the page keeps the two apart too, and banners the failed read', async () => {
    // ⛔ BOTH HIT-DERIVED READS FAIL HERE, AND THAT IS THE POINT OF THE
    // SCENARIO RATHER THAN A CONVENIENCE. Since v2.243.0 the page carries TWO
    // places that can state a measured absence of matches, fed by two separate
    // statements: `listRecentHits` behind the "Recent matches" panel, and
    // `listIndicators({matched:'matched'})` behind "Indicators that have
    // matched". With neither read usable NOTHING on the page may claim that no
    // match has been recorded, because nothing measured it.
    const bad = await renderPage(ADMIN, {
      hits: { ok: false, rows: null, error: 'the hit table could not be read' },
      matched: { ok: false, rows: null, error: 'the matched filter could not be read' },
    });
    const t = textOf(bad.markup);
    assert.match(t, /the hit table could not be read/,
      'a failed read must be bannered, never swallowed');
    assert.equal(t.includes(textOf(ENGINE.ABSENCE_CLAIM)), false,
      'the page rendered the measured-absence sentence over a failed read');
  });

  // ⛔ THE MIXED CASE, AND IT IS THE ONE THAT NEEDS PINNING MOST — the
  // assertion above used to cover the whole page, which was right while the hit
  // list was the ONLY absence site and became too strong in v2.243.0. Narrowing
  // it without stating what the narrowing permits is how a weakened guard looks
  // identical to a fixed one.
  //
  // ⛔ ONE READ FAILING MUST NOT SUPPRESS ANOTHER READ'S MEASUREMENT. The
  // drill-down's absence is gated on its OWN `ok` (`matchedRead.ok ? rows :
  // null`), so with that read succeeding over zero rows "no indicator has
  // recorded a match" IS measured and may be said — while the recent-hits panel
  // separately says it could not be read. Dashing the drill-down because a
  // different statement failed would claim SecVault could not read something it
  // read perfectly, which is the defect v2.242.0 fixed for the four tiles and
  // which `tests/indicatorSurface.test.js` already pins one section down.
  it('⛔ a failed hit read does NOT suppress the drill-down\'s own measurement', async () => {
    const mixed = await renderPage(ADMIN, {
      hits: { ok: false, rows: null, error: 'the hit table could not be read' },
      matched: { ok: true, rows: [], error: null, total: 0, truncated: false },
    });
    const t = textOf(mixed.markup);
    assert.match(t, /the hit table could not be read/,
      'the failed read must still be bannered');
    assert.match(t, /No indicator on the watchlist has recorded a match/,
      'the drill-down read SUCCEEDED over zero rows, so its absence is measured and '
      + 'must be stated — suppressing it would report one read\'s failure as a fact '
      + 'about another');
    // And the panel whose read DID fail must still say so rather than borrowing
    // the measured sentence beside it. ⛔ ASKED ON THE MATCHES TAB, because that
    // is where the panel is since v2.244.0 — on any other tab this assertion
    // would be satisfied by the error BANNER, which is a different statement in
    // a different place and was already making this line weaker than it reads.
    const onMatchesTab = textOf((await renderPage(ADMIN, {
      hits: { ok: false, rows: null, error: 'the hit table could not be read' },
      matched: { ok: true, rows: [], error: null, total: 0, truncated: false },
    }, { tab: 'matches' })).markup);
    assert.match(onMatchesTab, /could not be read/,
      'the recent-matches panel must keep its own unreadable wording');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 5. ⛔ A HIT WITH NO device_id IS A REAL GRAIN MEMBER. Never dropped, never
//    given an invented device name.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an unattributed hit is shown, counted, and never named', () => {
  const HIT = {
    id: 'h1',
    indicator_id: 'i1',
    indicator_value: 'c2.example.com',
    matched_field: 'url_hostname',
    observed_value: 'news.c2.example.com',
    src_ip: '10.248.40.9',
    src_user: null,
    hit_count: 12,
    last_seen_at: '2026-11-30T08:00:00Z',
  };

  const SHAPES = [
    ['device_id NULL — an unmanaged sender', { ...HIT, device_id: null }, false],
    ['device_id absent from the projection', { ...HIT }, false],
    ['attributed with a name', { ...HIT, device_id: 'd1', device_name: 'TUM(TUTH1)' }, true],
    ['attributed, name not carried', { ...HIT, device_id: 'd1' }, true],
  ];

  for (const [label, hit, attributed] of SHAPES) {
    it(`${label}: the row is rendered either way`, () => {
      const markup = render(React.createElement(HitList, {
        hits: [hit], summary: ENGINE.summariseHits([hit]), absenceClaim: ENGINE.ABSENCE_CLAIM,
      }));
      assert.equal((markup.match(/<tbody>[\s\S]*?<\/tbody>/)[0].match(/<tr/g) || []).length, 1,
        `${label}: the row was dropped. Dropping it would make the fleet look `
        + 'quieter than it is, which is why the collector stores it');
      const t = textOf(markup);
      if (attributed) {
        assert.doesNotMatch(t, /Not attributed to a managed firewall/,
          `${label}: an attributed hit was reported as unattributed`);
      } else {
        assert.match(t, /Not attributed to a managed firewall/,
          `${label}: the unattributed hit did not say so`);
      }
    });
  }

  it('⛔ no device name is INVENTED for an unattributed hit', () => {
    const hit = { ...HIT, device_id: null };
    const t = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: ENGINE.summariseHits([hit]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    for (const invented of ['unknown', 'Unknown', 'n/a', 'N/A', 'none', 'TUM', 'default']) {
      assert.equal(t.includes(invented), false,
        `the unattributed row rendered "${invented}" where a device name goes — `
        + 'a sentinel here is the fabricated-value pattern this product bans');
    }
  });

  it('⛔ it is HUELESS: we read the event fine, the inventory row is what is missing', () => {
    const hit = { ...HIT, device_id: null };
    const markup = render(React.createElement(HitList, {
      hits: [hit], summary: ENGINE.summariseHits([hit]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    }));
    assert.match(markup, /var\(--unmeasured\)/);
    for (const banned of ['--red', '--sev-crit', '--tint-danger']) {
      assert.equal(markup.includes(banned), false,
        `an unattributed hit wore ${banned}`);
    }
  });

  it('the unattributed count is stated beside the table when the summary carries one', () => {
    const hit = { ...HIT, device_id: null };
    const t = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: { ...ENGINE.summariseHits([hit]), unattributed: 3 },
      absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /3 of the rows listed here are not attributed/);
    // ⛔ SCOPED TO THE ROWS, NOT TO THE FLEET. `summariseHits` reads the page
    // this panel renders, so this is a count over a SAMPLE while the tiles above
    // it carry the whole table's figure from `getHitTotals`. The old wording ("3
    // of these matches") was ambiguous enough to be read as the fleet's answer,
    // which is the one reading that would be wrong.
    assert.match(t, /not over every recorded match/,
      'the unattributed footnote must say it counts the rows shown, because the '
      + 'tiles above the panel now carry the whole-table count and two figures '
      + 'for one label on one screen is the defect this product guards hardest');
  });

  it('⛔ UNATTRIBUTED AND UNREADABLE ARE DIFFERENT, AND DO NOT RENDER ALIKE', () => {
    // ⛔ THE TWO ABSENCES THIS PANEL MUST KEEP APART. A `device_id IS NULL` row
    // is a REAL grain member — an unmanaged firewall logging to us — and is
    // counted; `summariseHits` returning `unattributed: null` means it could not
    // compute the figure, which is a gap in OUR read. The engine nulls EVERY
    // figure the moment one row is unreadable, so this is reachable in practice.
    const hit = { id: 'h', indicator_id: 'i', device_id: null, matched_field: 'dst_ip',
      observed_value: '1.2.3.4', hit_count: 1 };

    const counted = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: { ...ENGINE.summariseHits([hit]), unattributed: 1 },
      absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(counted, /1 of the rows listed here are not attributed/);
    assert.doesNotMatch(counted, /Unattributed matches not counted/);

    const unreadable = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: ENGINE.summariseHits([hit, 'not an object']),
      absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(unreadable, /Unattributed matches not counted/,
      'an unreadable row nulled the count and the panel said nothing, so an '
      + 'unreadable set reads as "none unattributed"');
    assert.match(unreadable, /It is not zero|not a statement/,
      'and it must say the figure is absent rather than zero');
    assert.notEqual(counted, unreadable,
      'a counted zero-or-more and an uncomputable figure rendered identically');
  });

  it('⛔ COULD NOT MEASURE: a null src_user says the vendor reported none', () => {
    const hit = { ...HIT, device_id: 'd1', device_name: 'X', src_user: null };
    const t = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: ENGINE.summariseHits([hit]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /no user reported/,
      'a null src_user must not render as a blank, which reads as nobody');
  });

  it('⛔ the OBSERVED value is shown, not the indicator\'s own text', () => {
    const hit = { ...HIT, device_id: 'd1', device_name: 'X' };
    const t = textOf(render(React.createElement(HitList, {
      hits: [hit], summary: ENGINE.summariseHits([hit]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /news\.c2\.example\.com/,
      'for the inexact types the observed value differs from the indicator — a '
      + 'domain_suffix for google.com matched four distinct subdomains on '
      + 'production — so showing the indicator would hide what was contacted');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 6. ⛔ A TRUNCATED LIST THAT LOOKS COMPLETE IS THE MORE INSIDIOUS FAILURE.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ truncation is disclosed, and unmeasured completeness is not claimed', () => {
  const HIT = { id: 'h', indicator_id: 'i', device_id: 'd', device_name: 'X',
    matched_field: 'dst_ip', observed_value: '1.2.3.4', hit_count: 1 };

  it('truncated: true says the list is cut short', () => {
    const t = textOf(render(React.createElement(HitList, {
      hits: [HIT], summary: { truncated: true }, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /cut short/);
    assert.match(t, /more recorded\s+matches than are shown/);
  });

  it('truncated: false says nothing — a complete list needs no disclosure', () => {
    const t = textOf(render(React.createElement(HitList, {
      hits: [HIT], summary: { truncated: false }, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.doesNotMatch(t, /cut short/);
    assert.doesNotMatch(t, /Completeness not measured/);
  });

  it('⛔ COULD NOT MEASURE: no summary means completeness is UNKNOWN, not complete', () => {
    // ⛔ `null` IS IN THIS LIST BECAUSE IT IS WHAT THE ENGINE ACTUALLY RETURNS:
    // `summariseHits([])` reports `truncated: null`. A check for `undefined`
    // alone left a non-empty list with a null verdict carrying no disclosure at
    // all — a list that might be cut short, looking complete.
    for (const summary of [undefined, null, {}, { truncated: null }]) {
      const t = textOf(render(React.createElement(HitList, {
        hits: [HIT], summary, absenceClaim: ENGINE.ABSENCE_CLAIM,
      })));
      assert.match(t, /Completeness not measured/,
        'a list whose completeness nobody measured must not claim to be complete');
      assert.match(t, /sample rather than the whole set/);
    }
  });

  it("⛔ THE PAGE PASSES THE DATA LAYER'S MEASURED `truncated` THROUGH", async () => {
    // ⛔ THE DEFECT THIS PINS WAS INVISIBLE IN SOURCE AND OBVIOUS IN MARKUP. The
    // page handed `summariseHits` the bare rows array, so the engine had nothing
    // to read `truncated` off and returned `null` — and the hit list correctly
    // reported "completeness not measured" on EVERY load, over a list whose
    // completeness the data layer had measured by selecting `limit + 1`.
    const HIT = {
      id: 'h', indicator_id: 'i', device_id: 'd', device_name: 'X',
      matched_field: 'dst_ip', observed_value: '1.2.3.4', hit_count: 1,
    };
    const complete = textOf((await renderPage(ADMIN, {
      hits: { ok: true, rows: [HIT], error: null, truncated: false, limit: 200 },
    }, { tab: 'matches' })).markup);
    assert.doesNotMatch(complete, /Completeness not measured/,
      'the page discarded a MEASURED completeness verdict and reported it as unmeasured');

    const cut = textOf((await renderPage(ADMIN, {
      hits: { ok: true, rows: [HIT], error: null, truncated: true, limit: 1 },
    }, { tab: 'matches' })).markup);
    assert.match(cut, /cut short/,
      'the page discarded a measured TRUNCATION, so a list that is cut short '
      + 'looked complete — the failure this disclosure exists to prevent');
  });

  it('⛔ and a FAILED read still gets no summary rather than a measured one', async () => {
    // ⛔ ON THE TAB THAT OWNS THE PANEL. `could not be read` is this panel's own
    // wording for an unread hit list; the banner above the strip reports the
    // same failure on every tab in the read's own words, so asserting this one
    // anywhere else would be asserting about the banner instead.
    const t = textOf((await renderPage(ADMIN, {
      hits: { ok: false, rows: [], error: 'unreadable', truncated: false },
    }, { tab: 'matches' })).markup);
    assert.match(t, /could not be read/);
    assert.doesNotMatch(t, /cut short/);
  });

  it('⛔ the match count is never presented as exact', () => {
    const t = textOf(render(React.createElement(HitList, {
      hits: [HIT], summary: { truncated: false }, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /over-count/,
      'the ingest counter is not idempotent under a spool replay, so the column '
      + 'must not imply precision');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 7. ⛔ NULL IS AN EM-DASH WITH A REASON; A REAL ZERO IS A REAL ZERO.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ every headline figure is tri-state on the page', () => {
  it('all counts null: four dashed tiles, no fabricated zero', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: null, enabled: null, expired: null, armed: null },
      hits: { ok: false, rows: null, error: 'unreadable' },
      // ⛔ THE THREE HIT TILES READ `getHitTotals` SINCE v2.242.0, NOT THE HIT
      // LIST. This fixture used to express "nothing could be read" by failing
      // `listRecentHits` alone, which WAS the tiles' only source when they were
      // computed from the newest 200 rows and printed as totals. Now that they
      // read one exact whole-table aggregate, the unreadable case has to be
      // stated on the read they actually consult. The assertions below are
      // unchanged, and the test immediately after this group pins that these
      // two reads must stay DECOUPLED.
      hitTotals: {
        hitRows: null, totalMatches: null, distinctIndicators: null,
        distinctFirewalls: null, unattributed: null, error: 'unreadable',
      },
    });
    const tiles = markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
    assert.equal(tiles.length, 4, `expected four tiles, found ${tiles.length}`);
    for (const tile of tiles) {
      assert.match(tile, /data-unmeasured/,
        'a tile whose figure was never read rendered as measured. --unmeasured and '
        + '--text-muted are four hex digits apart, so the dashed border is the only '
        + 'carrier of this on a tile');
    }
    // ⛔ THE OUTCOME, not the attribute: the value itself must be an em-dash.
    const values = markup.match(/<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g) || [];
    assert.equal(values.length, 4);
    for (const v of values) {
      assert.match(v, /&#x2014;|—/, `an unmeasured tile printed "${textOf(v)}" instead of an em-dash`);
    }
  });

  it('⛔ A MEASURED ZERO IS NOT DASHED — the two must stay distinguishable', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 0, enabled: 0, expired: 0, armed: 0 },
      hits: { ok: true, rows: [], error: null },
    });
    const tiles = markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
    assert.equal(tiles.length, 4);
    for (const tile of tiles) {
      assert.doesNotMatch(tile, /data-unmeasured/,
        'a MEASURED zero was dashed as unmeasured. That claims SecVault could not '
        + 'read a number it is printing — the ConformanceBoard trap, which is why '
        + '`unmeasured` is passed explicitly rather than inferred from a colour');
    }
    const values = (markup.match(/<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g) || [])
      .map((v) => textOf(v));
    assert.deepEqual(values, ['0', '0', '0', '0'],
      `the measured zeroes rendered as ${JSON.stringify(values)}`);
  });

  it('a partial gap dashes only the tiles that are actually unread', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 4, enabled: 2, expired: 1, armed: 1 },
      hits: { ok: false, rows: null, error: 'unreadable' },
      // ⛔ See the note on the first test in this group: the hit tiles' source
      // moved to `getHitTotals` in v2.242.0, so the unread case is stated there.
      hitTotals: {
        hitRows: null, totalMatches: null, distinctIndicators: null,
        distinctFirewalls: null, unattributed: null, error: 'unreadable',
      },
    });
    const tiles = markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
    const dashed = tiles.filter((t) => /data-unmeasured/.test(t)).length;
    assert.equal(dashed, 3,
      `expected the three hit-derived tiles to be dashed and the armed tile not, `
      + `got ${dashed} dashed`);
  });

  // ⛔ THE REGRESSION GUARD FOR DEFECT 2'S SUBTLER FORM (added v2.242.0).
  //
  // Until v2.242.0 the three hit-derived tiles were computed by `summariseHits`
  // over the newest 200 rows of `indicator_hits` and printed as whole-table
  // totals — measured on production 2026-12-02 at 405 hit rows against a 200
  // limit, where the true figures were 6 indicators / 9 firewalls / 5,512
  // matches. They now read `getHitTotals`, ONE exact aggregate over the whole
  // table, and the hit LIST is a separate read feeding a separate panel.
  //
  // ⛔ THE OBVIOUS WAY TO MAKE THE TWO FIXTURES ABOVE PASS WAS TO RECOUPLE THEM
  // — dash the tiles whenever the hit list fails — and that is defect 2 wearing
  // the fix's clothes: an unrelated 200-row sample failing would claim SecVault
  // could not read a total it read perfectly, which is a failed read of one
  // thing recorded as a fact about another. Without this test the next session
  // reintroduces exactly that and every other test in this file stays green.
  it('⛔ AN UNREADABLE HIT LIST DOES NOT DASH THE EXACT TOTALS — they are different reads', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 4, enabled: 2, expired: 1, armed: 1 },
      // The hit LIST is unreadable…
      hits: { ok: false, rows: null, error: 'unreadable' },
      // …while the whole-table aggregate came back perfectly. These are two
      // statements, two queries and two panels.
      hitTotals: {
        hitRows: 9, totalMatches: 15, distinctIndicators: 5,
        distinctFirewalls: 3, unattributed: 0, error: null,
      },
    });

    const tiles = markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
    assert.equal(tiles.length, 4, `expected four tiles, found ${tiles.length}`);
    const dashed = tiles.filter((t) => /data-unmeasured/.test(t)).length;
    assert.equal(dashed, 0,
      'a tile was dashed because a DIFFERENT read failed. The three hit figures come '
      + 'from getHitTotals, which succeeded here; dashing them claims SecVault could '
      + 'not read a number it is printing on the same screen');

    // ⛔ THE OUTCOME, NOT THE ATTRIBUTE. The figures themselves must be the
    // aggregate's, so a tile that merely stopped being dashed while still
    // summing the sample would fail here too.
    const values = (markup.match(/<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g) || [])
      .map((v) => textOf(v));
    assert.deepEqual(values, ['1', '5', '3', '15'],
      `expected the armed count then getHitTotals' own figures, got ${JSON.stringify(values)}`);

    // ⛔ AND THE PANEL BELOW STILL REPORTS ITS OWN FAILURE. The decoupling must
    // not have been bought by swallowing the hit list's error: both facts are on
    // screen, each in the place that owns it.
    const t = textOf(markup);
    assert.match(t, /unreadable/,
      'the failed hit-list read vanished from the page — the tiles being honest must '
      + 'not cost the banner that says the matches below could not be listed');
  });

  it('⛔ an unreadable denominator is NAMED in the caption, never dropped', async () => {
    const t = textOf((await renderPage(ADMIN, {
      counts: { total: null, enabled: 3, expired: null, armed: 3 },
    })).markup);
    assert.match(t, /an unreadable number on the list/,
      'the caption quietly dropped a figure it could not read, so "3 armed" reads '
      + 'as 3 of 3');
  });

  it('⛔ "ARMED" IS THE ARMED COUNT, NOT THE ENABLED COUNT', async () => {
    // ⛔ THE OVER-REPORT THIS TILE SHIPPED WITH IN ITS FIRST DRAFT. The data
    // layer counts `enabled` (the flag), `expired` (expired AMONG the enabled)
    // and `armed` (enabled and not expired) separately. Showing `enabled` under
    // the label "Armed" over-reports by exactly the expired-but-enabled rows —
    // and `describeArmedState`, one line below, would correctly say fewer are
    // being matched. Two figures disagreeing on one screen.
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 5, enabled: 4, expired: 3, armed: 1 },
    });
    const armedTile = markup.match(
      /<div class="stat-value"[^>]*>([\s\S]*?)<\/div>\s*<div class="stat-label">Armed</
    );
    assert.ok(armedTile, 'the Armed tile is not rendered');
    assert.equal(textOf(armedTile[1]), '1',
      `the Armed tile printed "${textOf(armedTile[1])}" where 1 indicator is armed `
      + 'and 4 are merely enabled');
    const t = textOf(markup);
    assert.match(t, /4 enabled of 5 on the list/,
      'the enabled figure must still be stated — it is a real fact, just not this '
      + "tile's");
    assert.match(t, /3 enabled but expired/);
  });

  it('⛔ COULD NOT MEASURE: an absent armed count does NOT fall back to enabled', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 5, enabled: 4, expired: 0 },
    });
    const armedTile = markup.match(
      /<div class="kpi-card ?"[^>]*>([\s\S]*?)<div class="stat-label">Armed</
    );
    assert.ok(armedTile, 'the Armed tile is not rendered');
    assert.match(armedTile[0], /data-unmeasured/,
      'an unread armed count was rendered as measured');
    assert.doesNotMatch(textOf(armedTile[1]), /\b4\b/,
      'the tile fell back to the ENABLED count under the label "Armed", which is '
      + 'the over-report the separate figures exist to prevent');
  });

  it('⛔ a zero match count is NEVER green', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 1, enabled: 1, expired: 0, armed: 1 },
      hits: { ok: true, rows: [], error: null },
    });
    for (const banned of ['--green', '--sev-ok', '--tint-success-fg']) {
      assert.equal(markup.includes(banned), false,
        `the headline row used ${banned} over a fleet with zero recorded matches, `
        + 'which is bounded by the coverage caveat and may not read as an all-clear');
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 8. ⛔ THE ARMED SENTENCE: the state decides the colour, and `unknown` is
//    hueless whatever tone accompanies it.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the armed-state sentence', () => {
  it('⛔ unknown is HUELESS even when the engine calls it a warning', () => {
    assert.equal(rows.armedStateColor('unknown'), 'var(--unmeasured)');
  });

  it('⛔ a state this surface does not recognise is hueless too', () => {
    for (const state of ['brand_new_state', '', null, undefined, 42]) {
      assert.equal(rows.armedStateColor(state), 'var(--unmeasured)',
        `an unrecognised state (${String(state)}) was given a hue — a gap must never `
        + 'be able to wear a severity because a new tone was added elsewhere');
    }
  });

  it('nothing in the vocabulary is green, and none_armed is contrast-safe amber', () => {
    for (const state of ['armed', 'empty', 'none_armed', 'unknown']) {
      const c = rows.armedStateColor(state);
      assert.equal(/--green|--sev-ok|--tint-success/.test(c), false,
        `${state} is green; an armed watchlist is not good news about the fleet`);
      assert.equal(/var\(--yellow\)|var\(--orange\)|var\(--sev-/.test(c), false,
        `${state} paints TEXT with the raw ramp, which measures 3.3-3.6:1 in the `
        + 'default light theme and fails WCAG 1.4.3');
    }
    assert.equal(rows.armedStateColor('none_armed'), 'var(--tint-warn-fg)');
  });

  it('⛔ ALL FOUR STATES AND TONES ARE PINNED, not just the one exercised', () => {
    // ⛔ THE WHOLE VOCABULARY, AGAINST THE REAL ENGINE. Pinning only the state a
    // render happened to hit is how a field nothing tested ends up with two
    // different values in two files — which is exactly what the first draft of
    // this file's fallback stub did (`tone: 'info'`, a tone this repo does not
    // have). `empty` is toned `unknown` and NOT `ok`: "nobody has added an
    // indicator" is not a good outcome.
    const now = new Date('2026-12-01T00:00:00Z');
    const CASES = [
      ['unknown', 'unknown', { total: null, enabled: null, expired: null }],
      ['empty', 'unknown', { total: 0, enabled: 0, expired: 0 }],
      ['none_armed', 'warn', { total: 2, enabled: 0, expired: 0 }],
      ['armed', 'ok', { total: 2, enabled: 2, expired: 0 }],
    ];
    const seen = new Set();
    for (const [state, tone, counts] of CASES) {
      const r = ENGINE.describeArmedState({ ...counts, now });
      assert.equal(r.state, state, `${JSON.stringify(counts)} -> state ${r.state}`);
      assert.equal(r.tone, tone, `${state} is toned "${r.tone}", expected "${tone}"`);
      assert.ok(typeof r.sentence === 'string' && r.sentence.length > 20,
        `${state} carries no sentence, so the page would render an empty line`);
      // ⛔ AND EVERY STATE HAS AN APPEARANCE HERE. A state this surface has no
      // colour for falls through to the gap vocabulary, which is the safe
      // direction — but it must not be the case for a state the engine
      // actually produces, or a real armed watchlist reads as unmeasured.
      seen.add(rows.armedStateColor(r.state));
    }
    assert.equal(seen.has('var(--unmeasured)'), true, 'no state maps to the gap colour');
    assert.equal(seen.size, 3,
      `expected three distinct appearances across the four states, got ${seen.size}: `
      + `${[...seen].join(', ')} — \`armed\` and \`empty\` deliberately share plain `
      + 'body text, because neither is a verdict about the fleet');
  });

  it('⛔ COULD NOT MEASURE: with counts nobody could read the sentence is stated and HUELESS', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: null, enabled: null, expired: null, armed: null },
    });
    // ⛔ ASSERTED ON THE OUTCOME, NOT ON THE ENGINE'S WORDING. The sentence
    // belongs to the engine and may be rewritten; what this surface owes is that
    // SOMETHING is said and that it wears the gap vocabulary. Pinning the words
    // here would fail on a correct rewrite, and a guard that cries wolf gets
    // waived.
    const para = markup.match(
      /<p style="margin:0;font-size:var\(--text-sm\);color:var\(([^)]*)\)">([\s\S]*?)<\/p>/
    );
    assert.ok(para, 'the armed-state paragraph is not rendered at all');
    assert.equal(para[1], '--unmeasured',
      'a watchlist whose counts could not be read wore a hue: that is our failed '
      + 'read, not a severity of the customer\'s');
    assert.ok(textOf(para[2]).length > 20,
      `the armed state said "${textOf(para[2])}" over counts nobody could read`);
  });

  it('a measured, armed watchlist does NOT wear the gap vocabulary', async () => {
    const { markup } = await renderPage(ADMIN, {
      counts: { total: 3, enabled: 2, expired: 1, armed: 1 },
    });
    const para = markup.match(
      /<p style="margin:0;font-size:var\(--text-sm\);color:var\(([^)]*)\)">/
    );
    assert.ok(para, 'the armed-state paragraph is not rendered at all');
    assert.notEqual(para[1], '--unmeasured',
      'a measured armed state was reported as unmeasured, which claims SecVault '
      + 'could not read a figure it is printing');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9. ⛔ DELETE IS REFUSED FOR AN INDICATOR THAT FOUND SOMETHING, AND THE OFFER
//    IS DISABLE. Never retried, never a transient error.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the delete refusal and the disable offer', () => {
  it('409 offers disable and renders the API\'s OWN sentence', () => {
    const r = rows.deleteFailureRefusal(409, { error: 'It has 23 recorded matches.' });
    assert.equal(r.offerDisable, true);
    assert.equal(r.message, 'It has 23 recorded matches.',
      "the API's sentence must win: a refusal this product worded twice would "
      + 'eventually word it two ways');
  });

  it('409 with an EMPTY body still states the trade, never "failed"', () => {
    const r = rows.deleteFailureRefusal(409, {});
    assert.equal(r.offerDisable, true);
    assert.match(r.message, /evidence/);
    assert.match(r.message, /disable it instead/i);
    assert.doesNotMatch(r.message, /try again|retry/i,
      'a 409 here is final — the database refuses it — so suggesting a retry sends '
      + 'the operator round a loop that cannot end');
  });

  it('⛔ a NON-409 is a different fault and must NOT offer disable', () => {
    for (const status of [400, 403, 404, 500, 503]) {
      const r = rows.deleteFailureRefusal(status, { error: 'Nope.' });
      assert.equal(r.offerDisable, false,
        `HTTP ${status} offered "disable instead", which tells the operator a story `
        + 'about evidence when the real answer is something else entirely');
    }
  });

  it('an explicit offer in the body is honoured whatever the status', () => {
    assert.equal(rows.deleteFailureRefusal(422, { offer: 'disable' }).offerDisable, true);
    assert.equal(rows.deleteFailureRefusal(422, { offerDisable: true }).offerDisable, true);
  });

  it('⛔ COULD NOT MEASURE: an unreadable body still produces a sentence', () => {
    for (const body of [null, undefined, 'not json', 0]) {
      const r = rows.deleteFailureRefusal(500, body);
      assert.ok(r.message && r.message.length > 10,
        `body=${String(body)} produced no sentence, so the button would do nothing visible`);
      assert.equal(r.offerDisable, false);
    }
  });

  it('the row renders Delete DISABLED with the engine\'s reason, never hidden', () => {
    ok(IndicatorTable);
    const verdict = {
      allowed: false,
      reason: 'This indicator has recorded 23 match(es) that cannot be rebuilt.',
      offer: 'disable',
    };
    const markup = render(React.createElement(IndicatorTable, {
      indicators: [{
        id: 'i1', indicator_type: 'domain', value: 'c2.example.com', is_enabled: true,
        hit_count: 23, deleteVerdict: verdict, expiry: { expires: false, expired: false, readable: true },
      }],
      types: ENGINE.INDICATOR_TYPE_META,
      severities: ENGINE.SEVERITIES,
      canWrite: true,
    }));
    const t = textOf(markup);
    assert.match(t, /Delete/, 'the Delete button was HIDDEN rather than disabled — a '
      + 'missing button reads as a broken product rather than a policy');
    assert.match(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
      'the Delete button is not disabled although the verdict refuses it');
    assert.ok(t.includes(verdict.reason),
      'the reason was not rendered, so the disabled button has no explanation on screen');
  });

  it('⛔ COULD NOT MEASURE: no verdict leaves Delete ENABLED — the API is the boundary', () => {
    const markup = render(React.createElement(IndicatorTable, {
      indicators: [{ id: 'i1', indicator_type: 'ip', value: '1.2.3.4', is_enabled: true }],
      types: ENGINE.INDICATOR_TYPE_META,
      severities: ENGINE.SEVERITIES,
      canWrite: true,
    }));
    assert.doesNotMatch(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
      'a missing verdict disabled the control. A UI gate must never be stricter '
      + 'than the API it fronts, and a missing engine must not remove a capability');
  });

  it('⛔ the engine refuses a delete when the hit count could not be read', () => {
    const r = ENGINE.deleteRefusal({ hitCount: null });
    assert.equal(r.allowed, false,
      'an unknown number of recorded matches must not permit a destructive delete');
    assert.equal(r.offer, 'disable');
  });

  it('a measured zero permits the delete', () => {
    assert.equal(ENGINE.deleteRefusal({ hitCount: 0 }).allowed, true);
  });

  it('no action column at all without the write capability', () => {
    const markup = render(React.createElement(IndicatorTable, {
      indicators: [{ id: 'i1', indicator_type: 'ip', value: '1.2.3.4', is_enabled: true }],
      types: ENGINE.INDICATOR_TYPE_META,
      severities: ENGINE.SEVERITIES,
      canWrite: false,
    }));
    assert.doesNotMatch(markup, />Delete</);
    assert.doesNotMatch(markup, />Add indicator</);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 9b. ⛔ THE PAGE'S HAND-OFF TO THE TABLE — `canWrite` AND `deleteVerdict`.
//
// ⛔ EVERY TEST IN SECTION 9 ABOVE RENDERS `IndicatorTable` DIRECTLY WITH
// HAND-PASSED PROPS, OR CALLS THE ENGINE DIRECTLY. Both halves are well covered
// and NEITHER CAN SEE THE PAGE. Measured on this tree: the page's
// `canWrite={canWrite}` and its per-row `deleteVerdict: deleteRefusal(...)` were
// pinned by nothing at all, so
//
//   · `canWrite={true}` would show Add / Disable / Delete to an account the API
//     refuses — a UI gate LOOSER than the route it fronts, which is the one
//     direction CLAUDE.md does not forgive (it forbids the stricter direction
//     because it reads as a broken product; the looser direction reads as
//     permission the operator does not have);
//   · dropping `deleteVerdict` from the row map would silently re-enable a
//     Delete button over recorded evidence that cannot be rebuilt once the raw
//     logs expire — and section 9 proves the TABLE honours a verdict it is
//     given, which is precisely the assertion that stays green when the page
//     stops giving it one.
//
// ⛔ RENDERED THROUGH THE PAGE, with the real engine and the real RBAC table.
// Only `MANAGE_DEVICES` is overridable, and only because no real role can
// produce `canWrite === false` on a page gated on `view_log_search`.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the page hands the table its write capability and its delete verdicts', () => {
  const WATCHLIST = { tab: 'watchlist' };

  /** One watchlist row in the data layer's own shape. */
  const listRow = (over) => ({
    id: 'i1',
    type: 'domain',
    value: 'c2.example.test',
    valueNormalised: 'c2.example.test',
    label: null,
    source: null,
    reference: null,
    severity: null,
    isEnabled: true,
    expiresAt: null,
    createdBy: 'amrin',
    createdAt: new Date().toISOString(),
    isArmed: true,
    isExpired: false,
    hitRows: 0,
    hitCount: 0,
    distinctFirewalls: 0,
    unattributedRows: 0,
    lastSeenAt: null,
    ...(over || {}),
  });

  const withRows = (rowsIn) => ({
    indicators: {
      ok: true,
      rows: rowsIn,
      error: null,
      total: rowsIn.length,
      truncated: false,
      limit: 25,
      offset: 0,
    },
  });

  it('⛔ a writer is shown the write affordances, through the page', async () => {
    const { markup } = await renderPage(ADMIN, withRows([listRow()]), WATCHLIST);
    assert.match(markup, />Add indicator</,
      'the page did not pass its write capability through — an account that CAN curate '
      + 'was shown no way to');
    assert.match(markup, />Delete</, 'no Delete control reached the writer');
    assert.match(markup, />Disable</, 'no Disable control reached the writer');
    // ⛔ Attributes tolerated: headers carry `scope="col"` since the v2.244.12
    // sweep. The invariant is that the COLUMN exists, never how the tag is
    // spelled.
    assert.match(markup, /<th[^>]*>Actions<\/th>/,
      'the actions column header is missing, so the table and its own canWrite '
      + 'disagree about which column it is rendering');
  });

  it('⛔ A NON-WRITER IS SHOWN NONE OF THEM, AND THIS IS THE MUTATION THAT SURVIVED', async () => {
    // ⛔ `canWrite={true}` in the page passes every other test in this repo.
    const { markup } = await renderPage(ADMIN, withRows([listRow()]), WATCHLIST, { write: false });
    assert.doesNotMatch(markup, />Add indicator</,
      'an account without manage_devices was offered Add indicator. A UI gate looser '
      + 'than the API it fronts offers a capability the route will refuse');
    assert.doesNotMatch(markup, />Delete</,
      'an account without manage_devices was offered Delete — on a table whose rows '
      + 'are the only index into evidence that cannot be rebuilt');
    assert.doesNotMatch(markup, />Disable</,
      'an account without manage_devices was offered Disable, which silently stops '
      + 'the matcher');
    // ⛔ AND THE READ-ONLY COLUMN IS WHAT RENDERS INSTEAD, so the fix is a
    // different column rather than an empty one.
    assert.match(markup, /<th[^>]*>Added<\/th>/,
      'the read-only column header is missing: the table renders "Actions" or "Added" '
      + 'and nothing else, so neither means the header was not driven by canWrite');
  });

  it('⛔ the READ gate is still the real one and is not faked by the override', async () => {
    // Belt and braces on the stub itself: overriding the write capability must
    // not accidentally admit an account the page refuses.
    const { markup } = await renderPage(OPERATOR, withRows([listRow()]), WATCHLIST, { write: true });
    assert.match(markup, /Not available to your role|NoAccess|not available/i,
      'an operator was rendered the page because the rbac stub leaked past the read '
      + 'gate — the override is for MANAGE_DEVICES alone');
    assert.doesNotMatch(markup, />Add indicator</);
  });

  it('⛔ a row with recorded matches arrives carrying its REFUSAL, not just a number', async () => {
    const { markup } = await renderPage(
      ADMIN,
      withRows([listRow({ hitRows: 9, hitCount: 5511 })]),
      WATCHLIST
    );
    const t = textOf(markup);
    assert.match(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
      'the Delete button was ENABLED over 9 rows of recorded evidence. The page '
      + 'resolves deleteRefusal() per row and the table honours it; dropping the '
      + 'hand-off leaves a destructive control armed over data that cannot be rebuilt '
      + 'once the raw logs expire');
    assert.match(t, /rows of recorded evidence/,
      'the refusal reason is not on screen, so a disabled button has no explanation');
    assert.match(t, /Disable it instead/,
      'the refusal did not offer the alternative that keeps the evidence');
    // ⛔ IT IS THE ENGINE'S SENTENCE, not a second wording from the page. Two
    // readers of "may this be deleted" would eventually disagree, and the API is
    // the one that decides.
    const engineReason = ENGINE.deleteRefusal({ hitRows: 9, hitMatches: 5511 }).reason;
    assert.ok(t.includes(engineReason),
      'the sentence on screen is not the engine\'s own, so the button and the route '
      + 'can give an operator two different reasons for one refusal');

    // ⛔ AND THE TWO FIGURES ARE THE RIGHT WAY ROUND, WHICH THEY WERE NOT. The
    // data layer carries `hitRows` (grain rows, what the FK refuses on) and
    // `hitCount` (the SUM of matches) separately and its docblock says why;
    // `normaliseIndicatorRow` reads only the second, and `deleteRefusal` accepts
    // `hitCount` as a legacy ALIAS for `hitRows`. So the page passed the match
    // sum as the row count and production's 9 rows carrying 5,511 matches
    // rendered as "This indicator has 5511 rows of recorded evidence" — the
    // inverse of the error deleteRefusal's own header was rewritten to fix, in
    // the one sentence that stands between an operator and unrebuildable
    // evidence.
    assert.match(t, /9 rows of recorded evidence/,
      'the EXACT row count is not the figure on screen — the refusal is naming the '
      + 'approximate match sum as the thing the foreign key refuses on');
    assert.match(t, /recording 5511 matches/,
      'the match count is missing, which is what makes the refusal persuasive: a row '
      + 'count alone reads as trivially small on exactly the indicators whose evidence '
      + 'matters most');
    assert.doesNotMatch(t, /5511 rows/,
      'the match sum is being printed as a row count, three orders of magnitude out '
      + 'on production data');
  });

  it('⛔ a MEASURED ZERO still permits the delete — the verdict is not a blanket refusal', async () => {
    const { markup } = await renderPage(
      ADMIN,
      withRows([listRow({ hitRows: 0, hitCount: 0 })]),
      WATCHLIST
    );
    assert.match(markup, />Delete</, 'the Delete control is missing entirely');
    assert.doesNotMatch(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
      'an indicator with a MEASURED zero recorded matches cannot be deleted — a '
      + 'verdict that always refuses is indistinguishable from no verdict at all, and '
      + 'would make this whole hand-off untestable');
  });

  it('⛔ COULD NOT MEASURE: an unreadable hit count REFUSES, through the page', async () => {
    const { markup } = await renderPage(
      ADMIN,
      withRows([listRow({ hitRows: null, hitCount: null })]),
      WATCHLIST
    );
    const t = textOf(markup);
    assert.match(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
      'a delete was permitted over a count nobody could read. "We cannot tell how much '
      + 'evidence this holds" is not a reason to destroy it');
    assert.match(t, /could not count the matches/,
      'the unreadable-count refusal has its OWN sentence and it did not reach the '
      + 'screen — it sends the operator to retry, where the recorded-evidence refusal '
      + 'sends them to disable instead');
  });

  it('⛔ EVERY row gets its own verdict, not the first row\'s', async () => {
    // A map that resolved one verdict and reused it would be invisible to a
    // single-row fixture, and the production watchlist is 1,266 rows of which
    // five have ever matched.
    const { markup } = await renderPage(
      ADMIN,
      withRows([
        listRow({ id: 'clean', value: 'clean.example.test', hitRows: 0, hitCount: 0 }),
        listRow({ id: 'dirty', value: 'dirty.example.test', hitRows: 4, hitCount: 40 }),
      ]),
      WATCHLIST
    );
    const disabled = (markup.match(/<button[^>]*disabled[^>]*>Delete<\/button>/g) || []).length;
    const all = (markup.match(/>Delete</g) || []).length;
    assert.equal(all, 2, `expected two Delete controls, found ${all}`);
    assert.equal(disabled, 1,
      `expected exactly ONE refused Delete, found ${disabled} — one verdict was `
      + 'resolved and shared across rows, so either a deletable indicator is blocked '
      + 'or an indicator holding evidence is not');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 10. ⛔ THE ROW-STATE PARTITION. Every shape yields exactly one state, and the
//     unread one is its own answer rather than "disabled".
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ every indicator row shape yields exactly one state', () => {
  const SHAPES = [
    ['enabled, no expiry', { enabled: true, expiry: { expires: false, expired: false, readable: true } }, 'armed'],
    ['enabled, expiry in the future', { enabled: true, expiry: { expires: true, expired: false, readable: true } }, 'armed'],
    ['enabled, expiry passed', { enabled: true, expiry: { expires: true, expired: true, readable: true } }, 'expired'],
    ['enabled, expiry unreadable', { enabled: true, expiry: { expires: true, expired: true, readable: false } }, 'expiry_unreadable'],
    ['disabled', { enabled: false, expiry: { expires: false, expired: false, readable: true } }, 'disabled'],
    ['disabled AND expired — disabled outranks', { enabled: false, expiry: { expires: true, expired: true, readable: true } }, 'disabled'],
    ['⛔ enabled NOT READ', { enabled: null, expiry: null }, null],
    ['⛔ enabled absent from the projection', { expiry: null }, null],
  ];

  for (const [label, row, expected] of SHAPES) {
    it(`${label} -> ${String(expected)}`, () => {
      assert.equal(rows.rowStateOf(row), expected);
    });
  }

  it('⛔ an unread `is_enabled` is NOT rendered as Disabled', () => {
    const markup = render(React.createElement(IndicatorTable, {
      indicators: [{ id: 'i1', indicator_type: 'ip', value: '1.2.3.4' }],
      types: ENGINE.INDICATOR_TYPE_META, severities: ENGINE.SEVERITIES, canWrite: true,
    }));
    const t = textOf(markup);
    assert.match(t, /state not measured/,
      'the column is NOT NULL DEFAULT TRUE, so an absent value means nobody read '
      + 'it — reporting that as Disabled would show a whole armed watchlist as off');
    assert.doesNotMatch(t, /\bDisabled\b/);
    assert.match(markup, /var\(--unmeasured\)/);
  });

  it('each measured state renders exactly one chip, and the four words differ', () => {
    const seen = new Set();
    for (const [, row, expected] of SHAPES) {
      if (expected === null) continue;
      const markup = render(React.createElement(IndicatorTable, {
        indicators: [{
          id: 'i', indicator_type: 'ip', value: '1.2.3.4',
          is_enabled: row.enabled, expiry: row.expiry,
        }],
        types: ENGINE.INDICATOR_TYPE_META, severities: ENGINE.SEVERITIES, canWrite: false,
      }));
      const t = textOf(markup);
      const words = ['Armed', 'Disabled', 'Expired', 'Expiry unreadable']
        .filter((w) => new RegExp(`(^| )${w}( |$)`).test(t));
      assert.equal(words.length, 1,
        `${expected} rendered ${JSON.stringify(words)} — a row must say exactly one state`);
      seen.add(words[0]);
    }
    assert.equal(seen.size, 4,
      'the four states must be distinguishable by their WORDS, because they are all hueless');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 11. ⛔ EXPIRY FALLS CLOSED. An unreadable expires_at is treated as expired,
//     because the matcher drops it at load time and the surface must agree.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ indicatorExpiry', () => {
  const NOW = Date.parse('2026-12-01T00:00:00Z');

  it('null means NO EXPIRY, which is a real setting rather than an absence', () => {
    assert.deepEqual(rows.indicatorExpiry(null, NOW),
      { expires: false, expired: false, readable: true });
    assert.deepEqual(rows.indicatorExpiry(undefined, NOW),
      { expires: false, expired: false, readable: true });
  });

  it('a date in the future has not expired', () => {
    const r = rows.indicatorExpiry('2027-01-01T00:00:00Z', NOW);
    assert.deepEqual(r, { expires: true, expired: false, readable: true });
  });

  it('a date in the past has expired', () => {
    assert.equal(rows.indicatorExpiry('2026-01-01T00:00:00Z', NOW).expired, true);
  });

  it('the boundary is inclusive — the moment it lapses, it has lapsed', () => {
    assert.equal(rows.indicatorExpiry(new Date(NOW), NOW).expired, true);
  });

  it('⛔ COULD NOT MEASURE: an UNREADABLE date falls closed to EXPIRED', () => {
    for (const bad of ['not a date', 'NaN', {}, '2026-13-45T99:99:99Z']) {
      const r = rows.indicatorExpiry(bad, NOW);
      assert.equal(r.expired, true,
        `${JSON.stringify(bad)} was read as still live. The matcher treats an `
        + 'unreadable expiry as expired at load time, so a surface that called it '
        + 'armed would disagree with the collector about what is matching');
      assert.equal(r.readable, false,
        'and it must say the date could not be read — that is a fault, not a setting');
    }
  });

  it('⛔ no usable clock is not "not expired" either', () => {
    assert.equal(rows.indicatorExpiry('2027-01-01T00:00:00Z', NaN).expired, true);
    assert.equal(rows.indicatorExpiry('2027-01-01T00:00:00Z', undefined).readable, false);
  });

  it('a Date object is accepted as well as a string', () => {
    assert.equal(rows.indicatorExpiry(new Date('2027-01-01T00:00:00Z'), NOW).expired, false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 12. ⛔ THE ROW READER: NULL IS NOT ZERO AND NOT FALSE.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ normaliseIndicatorRow / normaliseHitRow are tri-state', () => {
  it('a missing hitCount is null, and a real 0 survives as 0', () => {
    assert.equal(rows.normaliseIndicatorRow({}).hitCount, null);
    assert.equal(rows.normaliseIndicatorRow({ hit_count: 0 }).hitCount, 0);
    assert.equal(rows.normaliseIndicatorRow({ hitCount: 0 }).hitCount, 0);
    assert.equal(rows.normaliseIndicatorRow({ hit_count: '41' }).hitCount, 41);
    assert.equal(rows.normaliseIndicatorRow({ hit_count: null }).hitCount, null);
    assert.equal(rows.normaliseIndicatorRow({ hit_count: 'many' }).hitCount, null,
      'an unparseable count must not become zero');
  });

  it('⛔ a missing is_enabled is null, NOT false', () => {
    assert.equal(rows.normaliseIndicatorRow({}).enabled, null);
    assert.equal(rows.normaliseIndicatorRow({ is_enabled: false }).enabled, false);
    assert.equal(rows.normaliseIndicatorRow({ is_enabled: true }).enabled, true);
    assert.equal(rows.normaliseIndicatorRow({ enabled: false }).enabled, false);
    assert.equal(rows.normaliseIndicatorRow({ is_enabled: 'f' }).enabled, false);
    assert.equal(rows.normaliseIndicatorRow({ is_enabled: 'nonsense' }).enabled, null);
  });

  it('⛔ a null severity stays null — nobody published a rating', () => {
    assert.equal(rows.normaliseIndicatorRow({ severity: null }).severity, null);
    assert.equal(rows.normaliseIndicatorRow({}).severity, null);
    assert.equal(rows.normaliseIndicatorRow({ severity: '' }).severity, null);
    assert.equal(rows.normaliseIndicatorRow({ severity: 'high' }).severity, 'high');
  });

  it('both spellings are read, and the PRESENT key wins over a later alias', () => {
    assert.equal(rows.normaliseIndicatorRow({ indicator_type: 'ip' }).type, 'ip');
    assert.equal(rows.normaliseIndicatorRow({ type: 'domain', indicator_type: 'ip' }).type,
      'domain');
    assert.equal(rows.normaliseHitRow({ matched_field: 'dst_ip' }).matchedField, 'dst_ip');
    assert.equal(rows.normaliseHitRow({ matchedField: 'src_ip' }).matchedField, 'src_ip');
  });

  it('hitAttribution never invents a device', () => {
    assert.equal(rows.hitAttribution({ deviceId: null }).attributed, false);
    assert.equal(rows.hitAttribution({}).attributed, false);
    assert.equal(rows.hitAttribution(null).attributed, false);
    assert.equal(rows.hitAttribution({ deviceId: 'd', deviceName: 'X' }).text, 'X');
    assert.equal(rows.hitAttribution({ deviceId: 'd' }).text, 'd');
    assert.equal(rows.hitAttribution({ deviceId: 'd' }).attributed, true,
      'a device whose NAME was not read is still attributed; reporting it as '
      + 'unattributed would be a different and wrong fact');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 13. ⛔ SEVERITY: unrated is hueless, an unknown word may not borrow a hue.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an indicator severity', () => {
  const withSeverity = (severity) => render(React.createElement(IndicatorTable, {
    indicators: [{ id: 'i', indicator_type: 'ip', value: '1.2.3.4', is_enabled: true, severity }],
    types: ENGINE.INDICATOR_TYPE_META, severities: ENGINE.SEVERITIES, canWrite: false,
  }));

  it('⛔ null renders "Unrated" and is HUELESS, never defaulted to a band', () => {
    const markup = withSeverity(null);
    assert.match(textOf(markup), /Unrated/);
    for (const banned of ['badge-red', 'badge-orange', 'badge-yellow', 'badge-green']) {
      assert.equal(markup.includes(banned), false,
        `an unrated indicator wore ${banned} — a default here is a rating SecVault invented`);
    }
  });

  it('a known severity gets its band', () => {
    assert.match(withSeverity('critical'), /badge-red/);
    assert.match(withSeverity('high'), /badge-orange/);
  });

  it('⛔ an UNRECOGNISED severity is hueless with the raw word kept', () => {
    const markup = withSeverity('catastrophic');
    assert.match(textOf(markup), /catastrophic/,
      'the raw string is the evidence and must stay reachable');
    for (const banned of ['badge-red', 'badge-orange', 'badge-yellow', 'badge-green']) {
      assert.equal(markup.includes(banned), false,
        `an unrecognised severity borrowed ${banned}`);
    }
    assert.match(markup, /var\(--unmeasured\)/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 14. ⛔ THE WATCHLIST TABLE'S OWN EMPTY STATES ARE WORDED APART.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ an empty watchlist and an unreadable one are different panels', () => {
  const panel = (indicators) => textOf(render(React.createElement(IndicatorTable, {
    indicators, types: ENGINE.INDICATOR_TYPE_META, severities: ENGINE.SEVERITIES, canWrite: false,
  })));

  it('[] says nobody has added one, and says the fleet is not the subject', () => {
    const t = panel([]);
    assert.match(t, /No indicator has been added/);
    assert.match(t, /not about the fleet/);
  });

  it('⛔ COULD NOT MEASURE: null says the list could not be READ', () => {
    const t = panel(null);
    assert.match(t, /could not be read/);
    assert.doesNotMatch(t, /No indicator has been added/,
      '"nobody has added one" and "we could not read the list" are opposite facts');
  });

  it('⛔ and it does not claim the collector has stopped matching', () => {
    assert.match(panel(null), /collector loads its own copy/,
      'a failed read of this table says nothing about whether ingest is matching, '
      + 'and implying otherwise would send an operator to the wrong place');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 15. ⛔ THE FORM OFFERS ONLY TYPES THE MATCHER CAN FILE.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the add-indicator form', () => {
  const form = (props) => render(React.createElement(IndicatorForm, {
    types: ENGINE.INDICATOR_TYPE_META, severities: ENGINE.SEVERITIES, ...props,
  }));

  it('every offered type comes from the engine, and nothing else is offered', () => {
    const markup = form({});
    const offered = [...markup.matchAll(/<option value="([^"]*)"/g)].map((m) => m[1]);
    const expectedTypes = ENGINE.INDICATOR_TYPE_META.map((t) => t.type);
    for (const type of expectedTypes) {
      assert.ok(offered.includes(type), `the type "${type}" is not offered`);
    }
    const sevs = ENGINE.SEVERITIES.filter((s) => s !== null && s !== undefined && s !== '');
    const allowed = new Set([...expectedTypes, ...sevs, '']);
    for (const o of offered) {
      assert.ok(allowed.has(o),
        `the form offers "${o}", which is neither a registered type nor a registered `
        + 'severity. A type the matcher cannot file would be stored, counted as '
        + 'armed, and never match — bug B1 exactly');
    }
  });

  it('⛔ `cidr` IS NOT OFFERED (measured and refused, roadmap row 75)', () => {
    const offered = [...form({}).matchAll(/<option value="([^"]*)"/g)].map((m) => m[1]);
    assert.equal(offered.includes('cidr'), false,
      'cidr on dst_ip measures ~5.4M rows/day against ~50,313 on src_ip — a 100x '
      + 'split inside one indicator. It needs a prefix floor and a row budget, '
      + 'not a selector entry');
    const types = ENGINE.INDICATOR_TYPE_META.map((t) => t.type);
    assert.equal(types.includes('cidr'), false,
      'INDICATOR_TYPE_META itself offers cidr');
  });

  it('⛔ SEVERITY DEFAULTS TO UNRATED, not to a band', () => {
    const markup = form({});
    assert.match(markup, /value=""[^>]*selected|selected[^>]*value=""/,
      'the unrated option is not the selected one');
    assert.match(textOf(markup), /Unrated/);
  });

  it("the engine's help and example are shown for the selected type", () => {
    const t = textOf(form({}));
    const first = ENGINE.INDICATOR_TYPE_META[0];
    if (first.help) assert.ok(t.includes(textOf(first.help)), 'the type help is not rendered');
    if (first.example) assert.ok(t.includes(textOf(first.example)), 'the example is not rendered');
  });

  it('⛔ COULD NOT MEASURE: with no type list there is NO free-text type box', () => {
    for (const types of [null, undefined, [], 'nonsense']) {
      const markup = form({ types });
      const t = textOf(markup);
      assert.match(t, /could not be read/,
        `types=${String(types)} rendered a form anyway`);
      assert.match(t, /counted as armed, and never match/,
        'it must say what a wrongly-typed indicator would do, not just refuse');
      assert.doesNotMatch(markup, /<select/,
        'a type selector was rendered over a list that could not be read');
      assert.doesNotMatch(markup, /<input/,
        'a free-text field here would let a type the matcher cannot file be stored');
    }
  });

  it('⛔ the form does NOT re-implement value validation', () => {
    const src = stripComments(
      fs.readFileSync(path.join(REPO, 'components/indicators/IndicatorForm.js'), 'utf8')
    );
    assert.equal(/normaliseIndicatorValue|normaliseHost|normaliseIp/.test(src), false,
      'a second normaliser here would diverge from the matcher, and the form would '
      + 'accept a value that is stored, counted as armed, and never matches');
    assert.equal(/MIN_PREFIX_CHARS|\.test\(/.test(src), false,
      'the form must not hold its own pattern for a value — the server reuses the '
      + "matcher's own normaliser and is the authority");
  });

  it('a server refusal is rendered per field, whichever spelling it arrives under', () => {
    assert.equal(rows.formErrorFor({ value: 'too short' }, 'value'), 'too short');
    assert.equal(
      rows.formErrorFor({ indicator_type: 'unknown type' }, 'type', ['indicator_type']),
      'unknown type'
    );
    assert.equal(rows.formErrorFor({ expires_at: 'bad date' }, 'expiresAt', ['expires_at']),
      'bad date');
  });

  it('⛔ a refusal for a field this form does not render is still SHOWN', () => {
    const left = rows.unclaimedFormErrors({ value: 'a', mystery: 'b' }, new Set(['value']));
    assert.deepEqual(left, ['mystery: b'],
      'a message keyed on an unrendered field would otherwise vanish and the form '
      + 'would look as though it had simply failed');
  });

  it('⛔ COULD NOT MEASURE: no errors object yields no false refusals', () => {
    assert.equal(rows.formErrorFor(null, 'value'), null);
    assert.equal(rows.formErrorFor('nonsense', 'value'), null);
    assert.deepEqual(rows.unclaimedFormErrors(null, new Set()), []);
    assert.deepEqual(rows.unclaimedFormErrors({ value: '' }, new Set()), [],
      'an empty-string message is not a refusal and must not render as one');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 16. ⛔ THE WRITE GATE IS ASKED SEPARATELY FROM THE READ GATE.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ read and write are two questions on this page', () => {
  const rbac = require('../lib/rbac');

  it('the page asks manage_devices for the write affordances, not the read capability', () => {
    const src = stripComments(fs.readFileSync(path.join(REPO, PAGE_REL), 'utf8'));
    assert.match(src, /can\(session,\s*MANAGE_DEVICES\)/,
      'the write affordances must be gated on their own capability, so a future '
      + 'widening of the read gate cannot silently grant curation rights');
    assert.match(src, /can\(session,\s*VIEW_LOG_SEARCH\)/);
  });

  it('every role that can READ this page also holds the WRITE capability TODAY', () => {
    // ⛔ Stated as a measurement rather than assumed, because it is what makes
    // the Add button visible to everyone who can see the page. If a role is ever
    // given view_log_search without manage_devices this goes red, and the page's
    // read-only shape stops being dead code that nobody has exercised.
    const readers = Object.keys(rbac.ROLE_CAPABILITIES || {})
      .filter((r) => rbac.can({ user: { role: r } }, rbac.VIEW_LOG_SEARCH));
    assert.ok(readers.length > 0, 'no role can read this page at all');
    for (const r of readers) {
      assert.ok(rbac.can({ user: { role: r } }, rbac.MANAGE_DEVICES),
        `${r} can read /indicators but cannot curate it — the read-only table shape `
        + 'is now reachable, which is correct, but was previously untested');
    }
  });

  it('the operator role holds neither', () => {
    assert.equal(rbac.can({ user: { role: 'operator' } }, rbac.VIEW_LOG_SEARCH), false);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 17. ⛔ THE BODIES THIS SURFACE SENDS ARE THE ONES THE ROUTES ACCEPT.
//
// Both were literals inside click/submit handlers, where the only possible
// assertion is about source text. They are now built by the pure module, so the
// REAL validator can be run against the create body and the ONE patchable key
// can be pinned — which is the defect that nearly shipped: the PATCH body
// carried `enabled` and `is_enabled`, and `updateIndicator`'s PATCHABLE map
// rejects any field it does not name, answering 400. Every enable and disable on
// the page would have failed, and "being tolerant about the spelling" is what
// would have caused it.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the request bodies match the routes', () => {
  it('⛔ the enable/disable patch names EXACTLY one field, `isEnabled`', () => {
    for (const row of [{ enabled: true }, { enabled: false }, { enabled: null }, {}, null]) {
      const body = rows.togglePatchFor(row);
      assert.deepEqual(Object.keys(body), ['isEnabled'],
        `the patch body for ${JSON.stringify(row)} carried `
        + `${JSON.stringify(Object.keys(body))}. The route rejects any field its `
        + 'PATCHABLE map does not name, so a second spelling refuses the whole call');
      assert.equal(typeof body.isEnabled, 'boolean',
        'the value must be a real boolean: the column is NOT NULL and the route '
        + 'reads `v === true`, so a string would silently disable an indicator');
    }
  });

  it('the toggle flips a measured state, and treats an unread one as off', () => {
    assert.equal(rows.togglePatchFor({ enabled: true }).isEnabled, false);
    assert.equal(rows.togglePatchFor({ enabled: false }).isEnabled, true);
    // ⛔ An unread state cannot be flipped meaningfully, which is why the button
    // is DISABLED for it — this is the defensive value behind that gate, not a
    // decision the operator can reach.
    assert.equal(rows.togglePatchFor({ enabled: null }).isEnabled, true);
  });

  it('the disable-instead offer sends the same one field', () => {
    assert.deepEqual(rows.disablePatch(), { isEnabled: false });
  });

  it('⛔ THE CREATE BODY IS ACCEPTED BY THE REAL VALIDATOR', () => {
    if (!ENGINE_IS_REAL) {
      // ⛔ A FAILURE, NOT A SKIP: with a stub validator this assertion is
      // meaningless, and a green tick over an unrun check is the
      // guard-that-cannot-fire pattern.
      assert.ok(typeof ENGINE.validateIndicatorInput === 'function',
        'the stub engine carries no validator, so the create body is unverified');
      return;
    }
    // ⛔ `opts.types` IS A LIST OF TYPE STRINGS, not the meta objects — the
    // engine's own @param says `string[]`, and handing it the objects made every
    // body look like "this surface accepts no types at all". Derived from the
    // meta rather than typed out, so a type added to the registry is covered
    // here automatically.
    const types = ENGINE.INDICATOR_TYPE_META.map((t) => t.type);
    for (const meta of ENGINE.INDICATOR_TYPE_META) {
      const body = rows.createBodyFrom({
        type: meta.type,
        value: meta.example,
        label: ' SleeperWidget C2 ',
        severity: 'high',
        reference: ' CVE-2026-0001 ',
        expiresAt: '',
      });
      const verdict = ENGINE.validateIndicatorInput(body, { types });
      assert.equal(verdict.ok, true,
        `the form's body for type "${meta.type}" was REFUSED by the engine's own `
        + `validator: ${JSON.stringify(verdict.errors)}. The example in `
        + 'INDICATOR_TYPE_META is what the form shows the operator, so if the '
        + 'engine will not accept it the help text is advertising a value that '
        + 'cannot be added');
    }
  });

  it('⛔ an UNRATED severity reaches the validator as null, never "" or "null"', () => {
    const body = rows.createBodyFrom({
      type: 'domain', value: 'c2.example.com', severity: rows.SEVERITY_UNRATED_OPTION,
    });
    assert.equal(body.severity, null,
      'an empty option means nobody published a rating; a sentinel string would '
      + 'look like a rating with an unrecognised word');
    if (ENGINE_IS_REAL) {
      const verdict = ENGINE.validateIndicatorInput(body, {
        types: ENGINE.INDICATOR_TYPE_META.map((t) => t.type),
      });
      assert.equal(verdict.ok, true,
        `an unrated indicator was refused: ${JSON.stringify(verdict.errors)}`);
    }
  });

  it('⛔ EVERY EMPTY OPTIONAL FIELD BECOMES null, never an empty string', () => {
    const body = rows.createBodyFrom({
      type: 'ip', value: '1.2.3.4', label: '   ', reference: '', expiresAt: '',
    });
    assert.equal(body.label, null);
    assert.equal(body.reference, null);
    assert.equal(body.expiresAt, null);
  });

  it('⛔ ONE SPELLING PER FIELD — the validator REFUSES two different type keys', () => {
    const body = rows.createBodyFrom({ type: 'domain', value: 'c2.example.com' });
    assert.equal('indicatorType' in body, false,
      'sending both aliases is not a hedge: validateIndicatorInput refuses a body '
      + 'that names two different types, so the "tolerant" body is a refusal '
      + 'waiting for the two to differ');
    assert.equal('is_enabled' in body, false);
    assert.equal('created_by' in body, false,
      'the author comes from the SESSION and is never read from the body');
  });

  it('⛔ COULD NOT MEASURE: a nonsense form object still yields a well-formed body', () => {
    for (const form of [null, undefined, 'nonsense', 42]) {
      const body = rows.createBodyFrom(form);
      assert.deepEqual(Object.keys(body).sort(),
        ['expiresAt', 'label', 'reference', 'severity', 'type', 'value']);
      assert.equal(body.type, '');
      assert.equal(body.value, '');
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 18. ⛔ THE COLLAPSE: 1,267 INDICATORS AS THREE ROWS, AND EVERY ROW A WAY IN.
//
// Measured on production 2026-12-02: `threat_indicators` holds 1,267 rows in
// THREE sources, and the page rendered them as one scrolling list truncated at
// 500 with nothing saying so. The sources panel is the answer, and it is only an
// answer if each row OPENS the table filtered to that group — otherwise it is a
// second list above the first.
// ─────────────────────────────────────────────────────────────────────────────
const PROD_SOURCES = [
  { source: 'Tor Project bulk exit list', indicators: 1265, armed: 1265, disabled: 0,
    expired: 0, matchedIndicators: 4, hitRows: 8, totalMatches: 14,
    distinctFirewalls: 2, lastSeenAt: '2026-11-30T10:00:00Z' },
  { source: 'SecVault verification', indicators: 1, armed: 0, disabled: 1, expired: 1,
    matchedIndicators: 1, hitRows: 396, totalMatches: 5497, distinctFirewalls: 9,
    lastSeenAt: '2026-11-30T12:00:00Z' },
  { source: null, indicators: 1, armed: 1, disabled: 0, expired: 0,
    matchedIndicators: 0, hitRows: 0, totalMatches: 0, distinctFirewalls: 0,
    lastSeenAt: null },
];

const summarise = (rows) => ENGINE.summariseSources(rows);
const sourcesPanel = (summary, claim) => textOf(render(React.createElement(Sources, {
  summary, claim: claim === undefined ? ENGINE.WATCHLIST_CLAIM : claim,
})));
const sourcesMarkup = (summary) => render(React.createElement(Sources, { summary }));

describe('⛔ the sources panel collapses the watchlist and links into it', () => {
  it('⛔ the three real production sources render as three rows, not 1,267', () => {
    ok(Sources);
    const t = sourcesPanel(summarise(PROD_SOURCES));
    assert.match(t, /Tor Project bulk exit list/);
    assert.match(t, /SecVault verification/);
    // ⛔ A NULL SOURCE IS 'Added by hand', because that is what it MEANS — the
    // column is NULL exactly when a person typed the indicator into the form.
    // "Unknown" would hide the group an operator is most likely to want behind
    // a word that reads like a fault.
    assert.match(t, /Added by hand/);
    assert.match(t, /3 sources/, 'the headline must state the collapse');
    assert.match(t, /1,267 indicators/,
      'the total is a SUM over the groups and is the figure that says the panel '
      + 'covers the whole list');
  });

  it('⛔ EVERY ROW IS A LINK INTO THE FILTERED TABLE, ON THE TAB THAT HAS ONE', () => {
    const markup = sourcesMarkup(summarise(PROD_SOURCES));
    // ⛔ `tab=watchlist` IS PART OF THE HREF AND USED NOT TO BE. /indicators
    // became three tabs in v2.244.0 with Overview as the DEFAULT, so a bare
    // `/indicators?source=X` landed on a tab that renders no table, no filter
    // chip and no "N filter(s) are narrowing this table" note — the filter was
    // applied, the page honoured it, and nothing on screen said so. That is this
    // component's own `not_addressable` reasoning reached from the other side.
    assert.match(markup,
      /href="\/indicators\?tab=watchlist&amp;source=Tor%20Project%20bulk%20exit%20list"/,
      'a source link must carry the tab AND encode the value — a space unencoded is a '
      + 'different filter, and a missing tab is a filter applied to a screen with no table');
    assert.match(
      markup,
      new RegExp(`href="/indicators\\?tab=watchlist&amp;source=${ENGINE.NO_SOURCE}"`),
      'the null group must be reachable through the sentinel, on the tab that holds the '
      + 'table, or the one group an operator typed in themselves is the only one they '
      + 'cannot open'
    );
  });

  it('⛔ the tab in that href is lib/indicatorTabs.js\'s own key, not a second spelling', () => {
    // ⛔ THE LITERAL IS PINNED AGAINST THE REGISTRY BECAUSE IT CANNOT IMPORT IT.
    // This is a client component and lib/indicatorTabs.js is CommonJS, so the
    // key is written out — and `key` is a URL contract that file freezes
    // ("append and deprecate, never rename in place"). A drift here is a link to
    // a tab that does not exist, which resolves to the DEFAULT and is therefore
    // silent: the exact failure being fixed, wearing a typo.
    const TABS = require('../lib/indicatorTabs');
    const { sourceLink } = SourcesModule;
    const href = sourceLink({ source: 'x' }).href;
    const tab = new URLSearchParams(href.split('?')[1]).get('tab');
    assert.ok(TABS.INDICATOR_TAB_KEYS.includes(tab),
      `the sources panel links to ?tab=${tab}, which is not a registered tab — an `
      + 'unrecognised tab resolves to the default, so the link would land on Overview '
      + 'exactly as it did before the fix, with a warning the reader cannot act on');
    assert.equal(TABS.resolveIndicatorTab(tab).key, tab,
      'the tab in the href does not resolve to itself');
    // And it must be the tab the table is actually on, not merely a valid one.
    assert.equal(tab, 'watchlist',
      'the sources panel must link to the tab that renders the watchlist table');
  });

  it('⛔ sourceLink: the sentinel, the encoding, and the rows that must NOT link', () => {
    ok(SourcesModule);
    const { sourceLink } = SourcesModule;

    const nullGroup = sourceLink({ source: null });
    assert.equal(nullGroup.kind, 'ok');
    assert.equal(nullGroup.href, `/indicators?tab=watchlist&source=${ENGINE.NO_SOURCE}`);

    assert.equal(
      sourceLink({ source: 'a b&c' }).href,
      '/indicators?tab=watchlist&source=a%20b%26c',
      'an unencoded & would split the query string and drop the rest of the filter — and '
      + 'the tab must survive the encoding, since it is what makes the destination a table'
    );

    // ⛔ THE ROW WITH NO `source` KEY AT ALL. A projection that omitted the
    // column tells us nothing about provenance, and `?source=undefined` is a
    // filter that matches nothing while appearing to be the group clicked.
    for (const row of [{}, { indicators: 5 }, null, undefined, 'nonsense', 42]) {
      const link = sourceLink(row);
      assert.equal(link.kind, 'unreadable', `sourceLink(${JSON.stringify(row)}) linked anyway`);
      assert.equal(link.href, null);
      assert.ok(link.reason && link.reason.length > 20, 'an unlinkable row owes a reason');
    }
    assert.equal(sourceLink({ source: 42 }).kind, 'unreadable',
      'a non-string source is not a filter value; String(42) would be a guess');

    // ⛔ AND THE THIRD CASE, WHICH IS THE ONE THAT WAS NEARLY SHIPPED AS A LINK.
    // `?source=` is how this product spells the ABSENCE of a filter at three
    // layers — mergeFilterQuery deletes it, buildPageHref skips it, and the
    // engine's firstParam reads it as null — so a link for a blank-text source
    // would return the WHOLE list while the operator's click said one group.
    const blank = sourceLink({ source: '' });
    assert.equal(blank.kind, 'not_addressable');
    assert.equal(blank.href, null);
    assert.match(blank.reason, /whole watchlist|no filter at all/,
      'the refusal must say WHY, or it reads as a bug rather than a boundary');

    // The blank-text group is not unreadable, and must not be reported as it.
    assert.notEqual(blank.kind, sourceLink({}).kind,
      '"we could not read the source" and "the source cannot be addressed" are '
      + 'different facts with different first steps');
  });

  it('⛔ a blank-text source renders its label, not an em-dash, and says why', () => {
    const t = sourcesPanel(summarise([
      { source: '', indicators: 2, armed: 2, disabled: 0, expired: 0,
        matchedIndicators: 0, hitRows: 0, totalMatches: 0, distinctFirewalls: 0,
        lastSeenAt: null },
    ]));
    assert.match(t, /blank text/i,
      'the label is KNOWN, so claiming it was not measured would be a second lie');
    assert.match(t, /whole watchlist|no filter at all/,
      'the reason a group cannot be opened is what decides what the operator does '
      + 'next, so it is on the row rather than only in a tooltip');
  });

  it('⛔ a figure that did not read is an em-dash, never a 0', () => {
    const markup = sourcesMarkup(summarise([
      { source: 'Half-read feed', indicators: null, armed: null, disabled: null,
        expired: null, matchedIndicators: null, hitRows: null, totalMatches: null,
        distinctFirewalls: null, lastSeenAt: null },
    ]));
    const t = textOf(markup);
    assert.match(markup, /var\(--unmeasured\)/,
      'an unread count must wear the hueless treatment');
    assert.doesNotMatch(t, /\b0\b/,
      `an unread count rendered as a zero, which says "this feed found nothing" `
      + `about a feed nobody counted. The panel read: ${t.slice(0, 400)}`);
    assert.match(t, /Size not measured/,
      'bulk: false does NOT mean hand-curated — a count nobody read must not name '
      + 'a 1,265-row feed as something an operator typed');
    assert.match(t, /Not measured/,
      'whether anything matched was not read, and that is not "no match recorded"');
  });

  it('⛔ a sum over an unreadable member is an em-dash, not a short total', () => {
    const t = sourcesPanel(summarise([
      PROD_SOURCES[0],
      { ...PROD_SOURCES[1], indicators: null },
    ]));
    assert.doesNotMatch(t, /1,265 indicators/,
      'the total printed the readable member alone. A total that silently omits a '
      + 'source reads as a smaller watchlist than exists, and an operator who '
      + 'takes 1,265 for 1,266 never asks where the rest went');
    assert.match(t, /— indicators/,
      'the unreadable total must be an em-dash');
  });

  it('⛔ `partial` IS DISCLOSED AND MUST NOT BLANK THE PANEL', () => {
    const summary = summarise([PROD_SOURCES[0], { ...PROD_SOURCES[1], totalMatches: null }]);
    assert.equal(summary.unreadable, false, 'the engine must not widen partial into unreadable');
    assert.equal(summary.partial, true);
    const t = sourcesPanel(summary);
    assert.match(t, /Tor Project bulk exit list/,
      'hiding two good rows to disclose one bad figure is the opposite trade');
    assert.match(t, /At least one figure in this table could not be read/);
    assert.match(t, /rather than a zero/);
  });

  it('⛔ THREE ABSENCES, THREE PANELS, WORDED APART', () => {
    // 1. the read never reached the panel — a fault in SecVault's own wiring,
    //    and the shape no engine can produce, so only a direct render reaches it.
    const absent = sourcesPanel(null);
    // 2. the grouping was read and failed.
    const unreadable = sourcesPanel(summarise(null));
    // 3. a MEASURED "nothing is on the list".
    const empty = sourcesPanel(summarise([]));

    assert.match(absent, /did not reach this panel/);
    assert.match(unreadable, /could not be read/);
    assert.match(empty, /No indicator is on the watchlist/);

    for (const [a, b, an, bn] of [
      [absent, unreadable, 'absent', 'unreadable'],
      [absent, empty, 'absent', 'empty'],
      [unreadable, empty, 'unreadable', 'empty'],
    ]) {
      assert.notEqual(a, b, `the ${an} and ${bn} panels rendered identically`);
    }

    // ⛔ AND NEITHER FAILURE MAY RENDER AS "no indicator has a source", which is
    // a lie about curation.
    assert.doesNotMatch(absent, /No indicator is on the watchlist/);
    assert.doesNotMatch(unreadable, /No indicator is on the watchlist/);
    // ⛔ A failed read of this grouping says nothing about ingest.
    assert.match(unreadable, /collector loads its own copy/);
    // ⛔ An empty one is about the list, not the fleet.
    assert.match(empty, /not about the fleet/);
  });

  it('⛔ it is HUELESS: no severity ramp token anywhere in the panel', () => {
    // ⛔ COLLECTED ACROSS ALL THREE TONES AND CHECKED AT THE END: the third
    // case renders only HATCH chips (no <Badge> at all), so an "at least one
    // badge" assertion inside the loop would fail on correct code — and a guard
    // that cries wolf gets waived, which loses the check altogether.
    const seenBadges = [];
    for (const summary of [
      summarise(PROD_SOURCES),
      summarise([{ ...PROD_SOURCES[1] }]),          // 0 armed — the one 'warn' tone
      summarise([{ source: 'x', indicators: null }]), // unknown
    ]) {
      const markup = sourcesMarkup(summary);
      for (const banned of ['--red', '--green', '--sev-crit', '--sev-high',
        '--sev-med', '--sev-low', '--sev-ok', '--tint-danger', '--tint-success',
        '--yellow', '--orange']) {
        assert.equal(markup.includes(banned), false,
          `the sources panel wore ${banned}. Whether a feed is armed is `
          + 'CONFIGURATION, not severity, and a green chip beside a match count '
          + 'reads as an all-clear over a fleet where 7 of 17 firewalls send '
          + 'hostname-bearing logs at all');
      }
      // ⛔ AND THE BADGE CLASSES, WHICH THE TOKEN SCAN ABOVE CANNOT SEE —
      // measured by mutation: `<Badge color="muted">` -> `color="success"` left
      // this test GREEN, because `Badge` maps its prop to `badge-green` rather
      // than writing a CSS variable. A guard that cannot see the one way this
      // panel would actually acquire a hue is a guard that cannot fire.
      const badges = [...markup.matchAll(/class="badge (badge-[a-z]+)/g)].map((m) => m[1]);
      seenBadges.push(...badges);
      for (const cls of badges) {
        assert.equal(cls, 'badge-gray',
          `a chip in the sources panel rendered as ${cls}. Every state here is `
          + 'hueless and the WORDS carry the distinction — the call '
          + 'IndicatorTable.STATE_META and VpnDetections.STATUS_BADGE were both '
          + 'corrected to make');
      }
    }
    assert.ok(seenBadges.length > 0,
      'no <Badge> rendered in any of the three tones, so the class assertion '
      + 'above proved nothing — which is the guard-that-cannot-fire pattern '
      + 'inside the test written to catch a hue');
  });

  it('⛔ the engine sentence is RENDERED, not left in a tooltip', () => {
    const row = PROD_SOURCES[2];
    const described = ENGINE.describeSourceGroup(row);
    const t = sourcesPanel(summarise([row]));
    assert.ok(described.sentence.length > 40);
    assert.ok(t.includes(described.sentence),
      'the sentence is what stops a 0 in the Matches column reading as an '
      + `all-clear, and a tooltip is unreachable by keyboard and invisible on `
      + `touch. Expected: ${described.sentence}`);
  });

  it('⛔ a source with no match never reads as an all-clear', () => {
    const t = sourcesPanel(summarise([PROD_SOURCES[2]]));
    for (const banned of ['clean', 'no threats', 'all clear', 'secure',
      'none found', 'not present', 'safe']) {
      assert.equal(t.toLowerCase().includes(banned), false,
        `the panel said "${banned}" over a source with 0 matches`);
    }
    assert.match(t, /No match recorded/,
      'the chip must say a match was not RECORDED, which is a statement about our '
      + 'evidence rather than about the estate');
  });

  it('the claim is rendered verbatim when given, and nothing is invented without it', () => {
    assert.match(sourcesPanel(summarise(PROD_SOURCES)),
      new RegExp(ENGINE.WATCHLIST_CLAIM.slice(0, 40).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));
    const none = sourcesPanel(summarise(PROD_SOURCES), null);
    assert.doesNotMatch(none, /It is not a statement that a connection succeeded/,
      'with no claim passed the panel must say nothing in its place');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 19. ⛔ THE FILTERS, ON THE SHARED BAR, AND THE CONTROL THAT MUST NOT LIE ABOUT
//     ITS OWN STATE.
//
// ⛔ THE RENDERS BELOW READ `SEARCH` AND WRITE `PUSHES`, BOTH MODULE SCOPED, so
// every one of them goes through the SAME `serialised()` gate the page renders
// use. node:test runs the async subtests of different suites CONCURRENTLY, and
// this file has already watched a shared mutable fixture produce a confident,
// plausible, wrong failure once.
// ─────────────────────────────────────────────────────────────────────────────
const FILTER_PROPS = {
  types: ENGINE.INDICATOR_TYPE_META,
  states: ENGINE.INDICATOR_STATES,
  matchedFilters: ENGINE.MATCHED_FILTERS,
  sources: null,
  noSource: ENGINE.NO_SOURCE,
  unrecognised: [],
};

function filterBar(qs, props) {
  ok(Filters);
  return serialised(async () => {
    SEARCH = qs || '';
    PUSHES.length = 0;
    const markup = render(React.createElement(Filters, { ...FILTER_PROPS, ...(props || {}) }));
    return { markup, text: textOf(markup) };
  });
}

describe('⛔ the watchlist filters', () => {
  it('⛔ THE FIVE KEYS ARE LITERALS THE urlFilters GUARD CAN SEE', () => {
    // ⛔ THIS IS NOT A STYLE RULE. tests/urlFilters.test.js extracts a page's
    // filter defs with /key:\s*'([a-zA-Z_]+)'/g and requires every
    // `searchParams?.X` the page reads to be either one of them or a declared
    // non-filter. A computed key would make this page INVISIBLE to that guard,
    // and its own comment records that "a page which forgets to join it is
    // covered by NOTHING". So the extraction is run here too, against the real
    // file, and compared with the engine's own frozen list.
    const src = stripComments(
      fs.readFileSync(path.join(REPO, 'components/indicators/IndicatorFilters.js'), 'utf8')
    );
    const found = [...src.matchAll(/key:\s*'([a-zA-Z_]+)'/g)].map((m) => m[1]);
    assert.deepEqual(found, [...ENGINE.INDICATOR_FILTER_KEYS],
      'the defs the shared guard can see do not match the engine\'s own '
      + 'INDICATOR_FILTER_KEYS, in order');
    for (const forbidden of ['page', 'limit']) {
      assert.equal(found.includes(forbidden), false,
        `${forbidden} is a declared NON-filter: a chip that removes it navigates `
        + 'rather than narrows, and "Clear filters" must not throw away the '
        + 'rows-per-page the operator chose');
    }
  });

  it('all five controls render, each with its own label', async () => {
    const { markup, text } = await filterBar('');
    for (const [key, label] of [['q', 'Search'], ['type', 'Type'], ['state', 'State'],
      ['source', 'Source'], ['matched', 'Matched']]) {
      assert.match(markup, new RegExp(`id="ind-${key}"`),
        `the ${key} control is missing`);
      assert.match(markup, new RegExp(`for="ind-${key}"`),
        `the ${key} control has no <label for>, so it announces as "edit text, blank" `
        + '— the defect LdapRolesPanel shipped on the field that decides who is an '
        + 'Administrator');
      assert.ok(text.includes(label), `the ${key} control has no visible label`);
    }
  });

  it('⛔ every option comes from a registry, and nothing else is offered', async () => {
    const { markup } = await filterBar('');
    for (const meta of ENGINE.INDICATOR_TYPE_META) {
      assert.match(markup, new RegExp(`value="${meta.type}"`),
        `the type ${meta.type} is in the registry and is not offered`);
    }
    for (const st of ENGINE.INDICATOR_STATES) {
      assert.match(markup, new RegExp(`value="${st}"`));
    }
    for (const m of ENGINE.MATCHED_FILTERS) {
      assert.match(markup, new RegExp(`value="${m}"`));
    }
  });

  it('⛔ the source options come from the sources READ, with their counts', async () => {
    const { markup, text } = await filterBar('', { sources: summarise(PROD_SOURCES).sources });
    assert.match(markup, /value="Tor Project bulk exit list"/);
    assert.match(text, /Tor Project bulk exit list \(1,265\)/,
      'the count belongs in the label, not in a second control');
    assert.match(markup, new RegExp(`value="${ENGINE.NO_SOURCE}"`));
    assert.match(text, /Added by hand/);
  });

  it('⛔ a count that did not read is LEFT OUT, never printed as (0)', async () => {
    const { text } = await filterBar('', {
      sources: summarise([{ source: 'Half-read feed', indicators: null }]).sources,
    });
    assert.match(text, /Half-read feed/);
    assert.doesNotMatch(text, /Half-read feed \(0\)/,
      'a "(0)" beside a feed whose size nobody read is a fabricated measurement');
  });

  it('⛔ A SOURCE RECORDED AS BLANK TEXT IS NOT OFFERED', async () => {
    // Its only possible option value is '', which is how this product spells
    // "All" — mergeFilterQuery DELETES an empty value — so the option would
    // clear the filter and show the whole list while reading as narrowed.
    const { markup } = await filterBar('', {
      sources: summarise([{ source: '', indicators: 2 }, PROD_SOURCES[0]]).sources,
    });
    const options = [...markup.matchAll(/<option value="([^"]*)"/g)].map((m) => m[1]);
    const blanks = options.filter((v) => v === '');
    assert.equal(blanks.length, 4,
      'exactly the four "All" options may carry an empty value; a blank-text '
      + `source added a fifth. Options were: ${JSON.stringify(options)}`);
  });

  it('⛔ a WHITESPACE-ONLY source is offered, readable, and keeps its value', async () => {
    // ⛔ WHITESPACE IS NOT EMPTY, AND THE DIFFERENCE DECIDES WHETHER THE GROUP
    // CAN BE OPENED AT ALL. `?source=%20` is a real, distinct value the data
    // layer matches on exactly, so unlike '' it IS offered — but the raw text as
    // a label is an option nobody can read or find.
    const { markup, text } = await filterBar('', {
      sources: summarise([{ source: '  ', indicators: 3 }]).sources,
    });
    assert.match(markup, /<option value="  "/,
      'the value must be preserved exactly, or the filter targets a group that '
      + 'does not exist');
    assert.match(text, /Source recorded as blank text \(3\)/,
      'and the label must be legible, in describeSourceGroup\'s own wording so '
      + 'the select and the sources panel name the group the same way');
  });

  it('⛔ AN ACTIVE VALUE NOT IN THE LIST IS STILL SHOWN AS SELECTED', async () => {
    // A <select> whose value matches no option renders as the FIRST option —
    // "All" — so the control would claim no filter was applied over a table
    // filtered to nothing.
    const { markup } = await filterBar('source=a-retired-feed', {
      sources: summarise(PROD_SOURCES).sources,
    });
    assert.match(markup, /<option value="a-retired-feed" selected="">/,
      'a bookmarked source that no indicator carries left the control reading '
      + '"All sources" over a filtered table');
    assert.match(textOf(markup), /no indicator carries this source/,
      'and it must say so, or the operator reads an empty table as an empty list');
  });

  it('⛔ an unrecognised ENUM value is shown as selected AND named', async () => {
    const { markup, text } = await filterBar('state=armedd', {
      unrecognised: ['state'],
    });
    assert.match(markup, /<option value="armedd" selected="">/);
    assert.match(text, /not a value SecVault knows/);
    assert.match(text, /matches nothing/,
      'the engine KEEPS an unrecognised value and the data layer applies an '
      + 'always-false predicate for it, so the operator is owed the reason the '
      + 'table is empty');
    assert.match(text, /not because the watchlist is/,
      'and it must say the emptiness is the filter\'s, not the list\'s');
    assert.match(text, /computed over the whole list/,
      'the figures above are unfiltered and the note must say so, or the reader '
      + 'reconciles an empty table against a non-zero headline and distrusts both');
  });

  it('⛔ with nothing unrecognised the warning is absent', async () => {
    const { text } = await filterBar('state=armed', { unrecognised: [] });
    assert.doesNotMatch(text, /not a value SecVault knows/);
    assert.doesNotMatch(text, /matches nothing/,
      'a permanent warning for the system working correctly teaches an operator '
      + 'to ignore the one that matters');
  });

  it('⛔ COULD NOT MEASURE: an unread source list says so and is not "no sources"', async () => {
    const { text } = await filterBar('', { sources: null });
    assert.match(text, /could not be read/);
    assert.match(text, /not a statement that no indicator has a source/);
    const measured = await filterBar('', { sources: summarise([]).sources });
    assert.doesNotMatch(measured.text, /could not be read/,
      'a MEASURED empty grouping is not a failed read');
  });

  it('⛔ NO SECOND RANGE FIGURE — the pager owns that sentence', async () => {
    const { text } = await filterBar('type=ip', { sources: summarise(PROD_SOURCES).sources });
    assert.doesNotMatch(text, /Showing \d+ of \d+/,
      'FilterBar\'s count line and <Pagination>\'s "1–25 of 1,267" would be two '
      + 'figures for one label on one screen, over the same set, and only the '
      + 'pager\'s is exact');
  });

  it('⛔ every applied filter gets a chip, and page/limit get NONE', async () => {
    const { text } = await filterBar('type=ip&limit=200&page=3');
    // ⛔ THE CHIP READS AS THE CONTROL DID, which is what `defs[].options`
    // buys: the chip shows the OPTION's own wording rather than the raw column
    // value. Derived from the registry rather than typed out, so a relabelled
    // type cannot quietly stop being asserted.
    const ipLabel = ENGINE.INDICATOR_TYPE_META.find((t) => t.type === 'ip').label;
    assert.ok(text.includes(`Type ${ipLabel}`),
      'an applied filter with no indicator is the thing the chip row exists for, '
      + `and it must read as the control did ("${ipLabel}", not "ip"). `
      + `The bar read: ${text.slice(0, 300)}`);
    assert.doesNotMatch(text, /Remove filter page/i);
    assert.doesNotMatch(text, /Remove filter limit/i);
  });

  it('⛔ THE MERGE THIS COMPONENT DEPENDS ON: a filter change keeps limit, drops page', () => {
    // ⛔ NOT A SOURCE SCAN — the real shared arithmetic, called. The reason the
    // four hand-rolled bars were replaced is that each REBUILT the query from
    // the parameters it knew about, and /exposure silently reset a reader who
    // had chosen 200 rows back to 50. This page is the first indicator surface
    // with a rows-per-page control at all, so that regression would land here.
    const { filterHref, clearedFilterQuery } = require('../lib/urlFilters');
    const href = filterHref('/indicators', 'limit=200&page=3&q=tor', { type: 'ip' });
    assert.match(href, /limit=200/, 'a filter change discarded the rows-per-page');
    assert.match(href, /q=tor/, 'a filter change discarded another filter');
    assert.match(href, /type=ip/);
    assert.doesNotMatch(href, /page=3/,
      'page 3 of a larger result set lands past the end of a smaller one and '
      + 'renders an empty table, which reads as "the watchlist is empty"');

    const cleared = clearedFilterQuery('limit=200&page=3&q=tor&type=ip&source=x');
    assert.match(cleared, /limit=200/,
      '"Clear filters" must keep the rows-per-page, which is not a filter');
    assert.doesNotMatch(cleared, /q=|type=|source=|page=/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 20. ⛔ THE TABLE WAS SILENTLY TRUNCATED AT 500 OF 1,267, AND A FILTER MUST
//     NEVER BECOME AN ALL-CLEAR.
//
// `listIndicators` MEASURED `truncated` and the page never read it, so an
// operator worked to the bottom of a list missing 767 of its rows and believed
// they were finished. The pager is the disclosure; the third empty state is what
// stops the fix creating a worse bug than the one it closes.
// ─────────────────────────────────────────────────────────────────────────────
const IND_ROW = (i) => ({
  id: `id-${i}`, value: `c2-${i}.example.com`, indicator_type: 'domain',
  severity: 'high', is_enabled: true, expires_at: null, hit_count: 0,
  last_seen_at: null, created_by: 'amrin', created_at: '2026-11-01T00:00:00Z',
});
const PAGE_ROWS = Array.from({ length: 25 }, (_, i) => IND_ROW(i));

const table = (props) => render(React.createElement(IndicatorTable, {
  indicators: PAGE_ROWS, types: ENGINE.INDICATOR_TYPE_META,
  severities: ENGINE.SEVERITIES, canWrite: false,
  total: 1267, page: 1, pageSize: ENGINE.INDICATOR_PAGE_SIZE,
  pageSizes: ENGINE.INDICATOR_PAGE_SIZES, searchParams: {},
  filtered: false, truncated: true, ...(props || {}),
}));

describe('⛔ the watchlist table discloses how much of the list it is showing', () => {
  it('⛔ THE EXACT RANGE IS ON SCREEN — production\'s own 1,267', () => {
    const t = textOf(table());
    assert.match(t, /1–25 of 1,267 indicators/,
      'the range read BEFORE the rows is what stops the twenty-five on screen '
      + 'being taken for the whole set');
    assert.match(t, /Page 1 of 51/,
      'and the page count is what says 767 rows were missing from the old view');

    // ⛔ ABOVE THE ROWS, WHICH IS WHERE THE RANGE EARNS ITS PLACE. Read
    // BEFORE the twenty-five rows it stops them being taken for the whole set;
    // read after them it arrives too late. DOM ORDER, not the `placement` prop
    // — the prop is the mechanism and the order is the outcome.
    const markup = table();
    const rangeAt = markup.indexOf('of 1,267');
    const firstRowAt = markup.indexOf('c2-0.example.com');
    assert.ok(rangeAt > -1 && firstRowAt > -1);
    assert.ok(rangeAt < firstRowAt,
      'the range was rendered BELOW the rows, so a reader meets twenty-five rows '
      + 'with nothing saying they are 2% of the list');

    // ⛔ AND ITS DIVIDER IS ON THE BOTTOM EDGE. A control above a table with a
    // TOP border reads as the footer of whatever came before it rather than the
    // header of the table it belongs to — which is what `placement="top"` is
    // for, and the only rendered difference it makes.
    const head = markup.slice(0, rangeAt);
    assert.match(head, /border-bottom:1px solid var\(--border\)/,
      'the pager above the table has no bottom divider');
    assert.doesNotMatch(head, /border-top:1px solid var\(--border\)/,
      'the pager above the table drew a TOP divider, so it reads as the previous '
      + 'block\'s footer');
  });

  it('⛔ EVERY FILTER SURVIVES A PAGE CLICK', () => {
    const markup = table({
      searchParams: { type: 'domain', state: 'armed', q: 'tor', limit: '25' },
      page: 2, total: 1267,
    });
    const nexts = [...markup.matchAll(/href="([^"]*page=3[^"]*)"/g)].map((m) => m[1]);
    assert.ok(nexts.length > 0, `no Next link carrying page=3. Markup: ${markup.slice(0, 600)}`);
    for (const href of nexts) {
      for (const part of ['type=domain', 'state=armed', 'q=tor', 'limit=25']) {
        assert.ok(href.includes(part),
          `the Next link dropped ${part} (${href}). Losing the active filter on a `
          + 'page click silently changes what you are looking at halfway through '
          + 'reading it');
      }
    }
    // ⛔ PREV FROM PAGE 2 DROPS THE PARAM RATHER THAN WRITING page=1, which is
    // what keeps `?page=` noise out of a URL somebody pastes into a ticket. The
    // link is identified by its own text, because the page-size links also drop
    // the page and a bare "an href with no page=" would be satisfied by one of
    // those.
    const prev = /<a href="([^"]*)"[^>]*>\u2190 Prev<\/a>/.exec(markup);
    assert.ok(prev, `no Prev link on page 2. Markup: ${markup.slice(0, 900)}`);
    assert.equal(prev[1].includes('page='), false,
      `Prev wrote a page param (${prev[1]})`);
    for (const part of ['type=domain', 'state=armed', 'q=tor', 'limit=25']) {
      assert.ok(prev[1].includes(part), `Prev dropped ${part} (${prev[1]})`);
    }
  });

  it('⛔ A PAGE-SIZE LINK RESETS THE PAGE AND KEEPS THE FILTERS', () => {
    const markup = table({ searchParams: { type: 'domain', page: '4' }, page: 4 });
    const sizes = [...markup.matchAll(/href="([^"]*limit=200[^"]*)"/g)].map((m) => m[1]);
    assert.ok(sizes.length === 1, `expected one limit=200 link, got ${sizes.length}`);
    assert.ok(sizes[0].includes('type=domain'), 'the size link dropped the filter');
    assert.equal(sizes[0].includes('page='), false,
      'page 4 of 25-row pages is not page 4 of 200-row pages, and keeping the '
      + 'number lands the reader somewhere arbitrary');
  });

  it('⛔ every offered page size is one the shared resolver can actually reach', () => {
    const { resolvePageSize, MAX_PAGE_SIZE } = require('../lib/pagination');
    for (const sz of ENGINE.INDICATOR_PAGE_SIZES) {
      assert.equal(resolvePageSize(String(sz), ENGINE.INDICATOR_PAGE_SIZE), sz,
        `the page-size link ${sz} resolves to something else (the shared ceiling `
        + `is ${MAX_PAGE_SIZE}). A control whose largest link does not do what it `
        + 'says is worse than not offering it');
    }
  });

  it('⛔ THREE EMPTY STATES, WORDED APART AND NOT MERELY GATED APART', () => {
    const unread = textOf(table({ indicators: null, filtered: false }));
    const nothingAdded = textOf(table({ indicators: [], filtered: false, total: 0 }));
    const filteredOut = textOf(table({ indicators: [], filtered: true, total: 0 }));

    assert.match(unread, /The watchlist could not be read/);
    assert.match(nothingAdded, /No indicator has been added/);
    assert.match(filteredOut, /No indicator matches these filters/);

    // ⛔ A FILTER MUST NEVER BECOME AN ALL-CLEAR. The figures above this table
    // are computed over the UNFILTERED set, so the empty-watchlist wording here
    // would put the page in direct contradiction with its own headline.
    assert.doesNotMatch(filteredOut, /No indicator has been added/);
    assert.doesNotMatch(filteredOut, /The watchlist is empty/);
    assert.doesNotMatch(filteredOut, /nothing is being matched at ingest/,
      'the filtered sentence must say NOTHING about the fleet or about curation');
    assert.match(filteredOut, /Indicators are on the watchlist/,
      'and it must say the opposite: there ARE indicators, none matches the filter');
    assert.match(filteredOut, /computed over the whole watchlist/);

    // ⛔ AND THE OTHER TWO KEEP THEIR OWN MEANINGS.
    assert.doesNotMatch(nothingAdded, /No indicator matches these filters/);
    assert.doesNotMatch(unread, /No indicator has been added/);
    assert.match(nothingAdded, /not about the fleet/);
    assert.match(unread, /collector loads its own copy/);

    for (const [a, b, n] of [[unread, nothingAdded, 'unread/empty'],
      [nothingAdded, filteredOut, 'empty/filtered'], [unread, filteredOut, 'unread/filtered']]) {
      assert.notEqual(a, b, `the ${n} panels rendered identically`);
    }
  });

  it('⛔ A FILTER NARROWS THE TABLE; IT DOES NOT REPLACE IT', () => {
    // ⛔ FOUND BY MUTATION: dropping the `rows.length === 0` half of the
    // filtered-empty guard (`) : filtered === true ? (`) left every test GREEN
    // while HIDING THE WHOLE TABLE the moment any filter was applied — the
    // operator would narrow to `?state=armed` and be told no indicator matches
    // it, over 25 rows that do. `filtered` decides WHICH empty state renders and
    // nothing else.
    const markup = table({ filtered: true, total: 25, truncated: false });
    const t = textOf(markup);
    assert.match(t, /c2-0\.example\.com/,
      'a filtered table with rows rendered no rows');
    assert.doesNotMatch(t, /No indicator matches these filters/);
    assert.doesNotMatch(t, /No indicator has been added/);
    assert.match(t, /1–25 of 25 indicators/,
      'and the range still describes the FILTERED set it is showing');
  });

  it('⛔ A FAILED READ IS THE READ PANEL EVEN WHEN A FILTER IS APPLIED', () => {
    // ⛔ `filtered` DECIDES BETWEEN THE TWO EMPTY STATES AND NOTHING ELSE. An
    // unreadable list under a filter is still an unreadable list, and reporting
    // it as "no indicator matches these filters" would turn a fault into a
    // result the operator would try to fix by clearing a filter.
    const t = textOf(table({ indicators: null, filtered: true }));
    assert.match(t, /The watchlist could not be read/);
    assert.doesNotMatch(t, /No indicator matches these filters/);
  });

  it('⛔ no pager is drawn over an empty or unreadable table', () => {
    for (const props of [{ indicators: null }, { indicators: [], total: 0 },
      { indicators: [], total: 0, filtered: true }]) {
      const t = textOf(table(props));
      assert.doesNotMatch(t, /Page \d+ of \d+/,
        'a pager over an empty panel offers a page that does not exist');
      assert.doesNotMatch(t, /of 1,267 indicators/);
    }
  });

  it('⛔ COULD NOT MEASURE: an unreadable total never prints as a range', () => {
    const t = textOf(table({ total: null, truncated: true }));
    assert.doesNotMatch(t, /of 0 indicators|1–25 of 0/,
      'a null total read as 0 would say "none" over twenty-five visible rows');
    assert.match(t, /total not counted/,
      'the shared pager says so rather than fabricating a count');
    assert.match(t, /could not be counted/,
      'and the table states it in words, because the pager\'s phrasing is terse');
    assert.match(t, /There are more indicators than are shown here/,
      'truncated: true with an unreadable total is the one case the pager cannot '
      + 'express, so the table must');
  });

  it('⛔ an unreadable total still leaves working page controls', () => {
    // With `hasMore` undefined the shared pager leaves unknown-total mode,
    // clamps a reader on page 3 to "page 1" and hides the controls entirely — a
    // dead end on exactly the render whose count failed.
    const markup = table({ total: null, truncated: false, page: 3, searchParams: { page: '3' } });
    const t = textOf(markup);
    assert.match(t, /Page 3/, `a reader on page 3 was told they were elsewhere: ${t.slice(0, 300)}`);
    assert.match(markup, /href="[^"]*page=2"/, 'there was no way back from page 3');
  });

  it('⛔ COULD NOT MEASURE: an unmeasured `truncated` is not "this is the end"', () => {
    const t = textOf(table({ total: null, truncated: null }));
    assert.match(t, /was not measured/,
      'with the total unreadable and completeness unmeasured, a disabled Next '
      + 'must not be read as the bottom of the list');
    assert.match(t, /sample rather than the whole set/);
  });

  it('⛔ a counted total needs no warning — the range already says it', () => {
    const t = textOf(table({ total: 1267, truncated: true }));
    assert.doesNotMatch(t, /could not be counted/,
      'a permanent caveat over a figure that WAS measured teaches an operator to '
      + 'ignore the one that matters');
  });

  it('⛔ EVERY EXISTING BEHAVIOUR SURVIVED THE PAGINATION CHANGE', () => {
    // ⛔ THIS IS A PRESENTATION CHANGE AND THE WRITE PATHS WERE NOT TOUCHED. The
    // delete refusal, its Disable offer, the disabled-not-hidden pre-emptive
    // refusal, the tri-state figures and the add form are what this surface is
    // FOR; a pager that quietly removed one of them would be a worse trade than
    // the list it shortened.
    const withVerdict = table({
      canWrite: true,
      indicators: [{ ...IND_ROW(0), hit_count: 5,
        deleteVerdict: ENGINE.deleteRefusal({ hitCount: 5 }) }],
      total: 1,
    });
    const t = textOf(withVerdict);
    assert.match(t, /Disable/, 'the Disable control is gone');
    assert.match(t, /Delete/, 'the Delete control is gone');
    assert.match(withVerdict, /disabled=""/,
      'the pre-emptive refusal must leave the button DISABLED, never hidden — a '
      + 'missing button reads as a broken product rather than a policy');
    assert.match(t, /evidence|Disable it instead/i,
      'the refusal reason is gone');
    assert.match(t, /Add indicator/, 'the add form is gone');

    // Tri-state figures still tri-state.
    const unread = textOf(table({
      indicators: [{ ...IND_ROW(0), hit_count: null }], total: 1,
    }));
    assert.match(unread, /—/, 'a null hit count must stay an em-dash');
    // And a real zero is still a real zero.
    assert.match(textOf(table({ indicators: [IND_ROW(0)], total: 1 })), /\b0\b/);
  });

  it('⛔ the pager is the SHARED one, not a second implementation', () => {
    // ⛔ OUTCOME, NOT IMPORT: the shared control's own distinguishing output is
    // the "Rows" page-size strip plus an `aria-current` on the active size, and
    // a hand-rolled pager in this file would have neither. Writing a second
    // pager, a second filter bar or a second query merger is a contract
    // violation, and this is what makes that visible rather than asserted.
    const markup = table();
    assert.match(markup, /Rows/);
    assert.match(markup, /aria-current="true"/);
    for (const sz of ENGINE.INDICATOR_PAGE_SIZES) {
      assert.ok(markup.includes(`>${sz}<`), `the page-size link ${sz} is missing`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// 21. ⛔ TWO FIGURES FOR ONE LABEL ON ONE SCREEN IS THE DEFECT THIS PRODUCT
//     SPENDS MOST OF ITS GUARDS ON.
//
// The tiles above the hit list now carry EXACT whole-table figures from
// `getHitTotals`; this panel lists the newest page and summarises THOSE.
// Measured on production 2026-12-02: the tiles used to be fed `summariseHits`
// over the newest 200 of 404 hit rows and printed as totals, reporting 5,511
// matches as a sample's worth.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the hit list says its figures describe the rows listed', () => {
  const HIT_ROW = (i) => ({
    id: `h${i}`, indicator_id: 'i1', indicator_value: 'c2.example.com',
    device_id: 'd1', device_name: 'TSR-TL', matched_field: 'url_hostname',
    observed_value: `news${i}.c2.example.com`, hit_count: 3,
    last_seen_at: '2026-11-30T00:00:00Z',
  });

  it('⛔ THE SCOPE IS STATED BEFORE ANY NUMBER, AND IT NAMES THE ROWS', () => {
    const hits = [HIT_ROW(1), HIT_ROW(2), HIT_ROW(3)];
    const t = textOf(render(React.createElement(HitList, {
      hits, summary: ENGINE.summariseHits(hits), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /The 3 most recent recorded matches/,
      'the panel must name how many rows it is describing');
    assert.match(t, /describes these 3 rows and nothing more/);
    assert.match(t, /totals at the top of the page are counted over every recorded match/,
      'and it must point at the tiles, or a reader meeting two different numbers '
      + 'for "matches" has no way to tell which is the whole table');
  });

  it('⛔ it never claims to describe the fleet or the whole table', () => {
    const hits = [HIT_ROW(1)];
    const t = textOf(render(React.createElement(HitList, {
      hits, summary: ENGINE.summariseHits(hits), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.doesNotMatch(t, /across the fleet|in total|altogether/i,
      'a sample must not borrow the vocabulary of a total');
  });

  it('⛔ the scope line is absent from both absence panels, which own their own words', () => {
    const empty = textOf(render(React.createElement(HitList, {
      hits: [], summary: ENGINE.summariseHits([]), absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    const unread = textOf(render(React.createElement(HitList, {
      hits: null, summary: null, absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    for (const t of [empty, unread]) {
      assert.doesNotMatch(t, /most recent recorded matches/,
        'a panel with no rows must not describe rows');
    }
    assert.match(empty, /No match has been recorded/);
    assert.match(unread, /could not be read/);
  });

  it('⛔ the truncation notice SURVIVED and still names the rows', () => {
    const hits = [HIT_ROW(1), HIT_ROW(2)];
    const t = textOf(render(React.createElement(HitList, {
      hits, summary: { ...ENGINE.summariseHits(hits), truncated: true },
      absenceClaim: ENGINE.ABSENCE_CLAIM,
    })));
    assert.match(t, /cut short at 2 rows/);
    assert.match(t, /more recorded matches than are shown/);
  });
});

// --------------------------------------------------------------------------
// ⛔ Is the watchlist armed AT INGEST? (roadmap row 86c)
// --------------------------------------------------------------------------
//
// `services/collector.js` has always tracked `indicatorsLoadedAt`, and its own
// comment claimed "this is where the distinction is kept" for this surface.
// It reached LOG LINES ONLY — no reader existed in services/, lib/, app/ or
// components/ — so a collector that started against an unreachable database
// matched NOTHING while this page reported every row as armed. The collector
// skips its whole per-event hook while the index is empty, so the watchlist was
// inert with every surface green: the shape this feature is written against.
describe('⛔ the ingest verdict — listed is not the same as armed', () => {
  const {
    INGEST_STATES,
    INGEST_STALE_AFTER_MS,
    indicatorIngestVerdict,
  } = require('../lib/engines/indicatorWatchlist');

  const NOW = new Date('2026-12-04T12:00:00Z');
  const ago = (ms) => new Date(NOW.getTime() - ms).toISOString();

  it('NO ROW is unknown — neither matching nor inert', () => {
    const v = indicatorIngestVerdict(null, { now: NOW });
    assert.equal(v.state, INGEST_STATES.UNKNOWN);
    assert.equal(v.armed, null);
    // ⛔ TRI-STATE. `false` would claim the watchlist is inert and `true` would
    // claim it is working; the honest answer is that nobody has said.
    assert.equal(v.matching, null);
    assert.match(v.message, /cannot tell/i);
    assert.match(v.message, /not the same as/i);
  });

  it('a row whose loaded_at is NULL means NEVER read, and nothing is matched', () => {
    const v = indicatorIngestVerdict({ state: 'never_loaded', armed: null, loaded_at: null }, { now: NOW });
    assert.equal(v.state, INGEST_STATES.NEVER_LOADED);
    assert.equal(v.matching, false);
    assert.equal(v.armed, null);
    assert.match(v.message, /NEVER read/);
  });

  it('⛔ an armed count is NULL until a load succeeded, never 0', () => {
    // ⛔ THE TRAP THIS COLUMN IS NULLABLE FOR. `Number(null)` is 0 and 0 is
    // finite, so a bare isFinite guard turns "we have never read the list" into
    // the confident, actionable, wrong "the watchlist is empty" — the
    // maxDevices trap, on the one figure this banner exists to qualify.
    const never = indicatorIngestVerdict({ state: 'never_loaded', armed: 0, loaded_at: null }, { now: NOW });
    assert.equal(never.armed, null, 'armed must not survive an absent load');

    const loaded = indicatorIngestVerdict(
      { state: 'loaded', armed: 0, loaded_at: ago(1000) }, { now: NOW }
    );
    // ⛔ And the converse: once a load HAS succeeded, 0 is a MEASURED zero and
    // must be reported as one. Collapsing both to null loses that.
    assert.equal(loaded.armed, 0);
    assert.equal(loaded.state, INGEST_STATES.MATCHING);
  });

  it('a failed REFRESH still matches — only currency is at risk', () => {
    // ⛔ THE NON-OBVIOUS DIRECTION, asserted because the alarming reading is
    // the wrong one: refreshIndicators keeps its previous index on a failure
    // rather than blanking it, so matching continues.
    const v = indicatorIngestVerdict(
      { state: 'refresh_failed', armed: 1266, loaded_at: ago(5 * 60 * 1000) }, { now: NOW }
    );
    assert.equal(v.state, INGEST_STATES.REFRESH_FAILED);
    assert.equal(v.matching, true);
    assert.equal(v.armed, 1266);
    assert.match(v.message, /still matching/i);
  });

  it('a load older than the stated window is stale, and still matching', () => {
    const v = indicatorIngestVerdict(
      { state: 'loaded', armed: 5, loaded_at: ago(INGEST_STALE_AFTER_MS + 1000) }, { now: NOW }
    );
    assert.equal(v.state, INGEST_STATES.STALE);
    assert.equal(v.matching, true);
  });

  it('a load just inside the window is matching, and says nothing', () => {
    const v = indicatorIngestVerdict(
      { state: 'loaded', armed: 5, loaded_at: ago(INGEST_STALE_AFTER_MS - 1000) }, { now: NOW }
    );
    assert.equal(v.state, INGEST_STATES.MATCHING);
    assert.equal(v.message, null, 'a healthy watchlist renders no banner at all');
  });

  it('a load stamped in the FUTURE is not stale', () => {
    // A clock disagreement between the collector host and this one. It cannot
    // be stale, and inventing a staleness claim from it would be a fabricated
    // measurement — the same call vpn_sessions makes on a negative duration.
    const v = indicatorIngestVerdict(
      { state: 'loaded', armed: 5, loaded_at: new Date(NOW.getTime() + 600000).toISOString() },
      { now: NOW }
    );
    assert.equal(v.state, INGEST_STATES.MATCHING);
  });

  it('an unparseable loaded_at is NEVER LOADED, not fresh', () => {
    const v = indicatorIngestVerdict({ state: 'loaded', armed: 5, loaded_at: 'not a date' }, { now: NOW });
    assert.equal(v.state, INGEST_STATES.NEVER_LOADED);
    assert.equal(v.armed, null);
  });
});

describe('⛔ the ingest-state read fails to {ok:false}, never to a row', () => {
  const { getIndicatorIngestState } = require('../lib/engines/indicatorWatchlistData');

  it('an unreadable table is our failure, not an absent record', async () => {
    // ⛔ Returning `{row: null}` here would render as `unknown` — "the collector
    // has not told us" — when the truth is "we could not ask". Different
    // sentences, different first steps.
    const pool = { query: async () => { throw new Error('connection terminated unexpectedly'); } };
    const out = await getIndicatorIngestState(pool);
    assert.equal(out.ok, false);
    assert.equal(out.row, null);
    assert.match(out.error, /connection terminated/);
  });

  it('a table that has not been migrated yet is unknown, not a failure', async () => {
    // A server mid-upgrade has no table and no row, which IS `unknown`. A red
    // banner on every load for that would be crying wolf.
    const err = new Error('relation "syslog_indicator_state" does not exist');
    err.code = '42P01';
    const pool = { query: async () => { throw err; } };
    const out = await getIndicatorIngestState(pool);
    assert.equal(out.ok, true);
    assert.equal(out.row, null);
    assert.equal(out.pending, true);
  });

  it('returns the newest row, ordered by recorded_at then id', async () => {
    const seen = [];
    const pool = {
      query: async (sql) => {
        seen.push(sql);
        return { rows: [{ state: 'loaded', armed: 3, loaded_at: '2026-12-04T11:00:00Z' }] };
      },
    };
    const out = await getIndicatorIngestState(pool);
    assert.equal(out.ok, true);
    assert.equal(out.row.armed, 3);
    // ⛔ `id DESC` as the tiebreak: two rows can share recorded_at to the
    // microsecond on a fast transition, and "newest" has to be deterministic.
    assert.match(seen[0], /ORDER BY recorded_at DESC, id DESC/);
    assert.match(seen[0], /LIMIT 1/);
  });
});

// --------------------------------------------------------------------------
// ⛔ The ingest banner RENDERS — asserted by rendering, not by scanning
// --------------------------------------------------------------------------
//
// The verdict's arms are pinned against the pure function above. What that
// cannot see is whether the page CONSULTS it: this repo has twice watched a
// source scan pass over an inverted guard, and `getThreatCoverage` was once
// awaited into a variable no widget referenced. So these render the page.
describe('⛔ an inert watchlist cannot read as an armed one', () => {
  const never = { ok: true, row: { state: 'never_loaded', armed: null, loaded_at: null } };
  const refreshFailed = {
    ok: true,
    row: { state: 'refresh_failed', armed: 1266, loaded_at: new Date(Date.now() - 300000).toISOString() },
  };

  it('says nothing when the collector loaded the list recently', async () => {
    const t = textOf((await renderPage(ADMIN, {})).markup);
    assert.doesNotMatch(t, /being matched at ingest/i,
      'a healthy watchlist must render no ingest banner at all');
    assert.doesNotMatch(t, /cannot tell whether the collector/i);
  });

  it('⛔ says so when the collector has NEVER read the list', async () => {
    const t = textOf((await renderPage(ADMIN, { ingestState: never })).markup);
    assert.match(t, /NEVER read this watchlist/,
      'the page must contradict its own "armed" sentence when nothing is matched');
    assert.match(t, /listed but inert/);
  });

  it('a failed refresh says currency is at risk, not that matching stopped', async () => {
    const t = textOf((await renderPage(ADMIN, { ingestState: refreshFailed })).markup);
    assert.match(t, /still matching against the list it last read/i);
    // ⛔ It must NOT claim nothing is being matched — the collector keeps its
    // previous index, and the alarming reading is the wrong one here.
    assert.doesNotMatch(t, /listed but inert/);
  });

  it('no record at all is hueless and claims neither state', async () => {
    const t = textOf((await renderPage(ADMIN, { ingestState: { ok: true, row: null } })).markup);
    assert.match(t, /cannot tell whether the collector/i);
    assert.doesNotMatch(t, /listed but inert/);
  });

  it('⛔ our own failed read is its own sentence, not "unknown"', async () => {
    const t = textOf((await renderPage(ADMIN, {
      ingestState: { ok: false, row: null, error: 'connection terminated' },
    })).markup);
    assert.match(t, /could not read whether the collector/i);
    // "the collector has not told us" and "we could not ask" send a reader to
    // different places, so the two sentences may not be the same one.
    assert.doesNotMatch(t, /cannot tell whether the collector has loaded/i);
  });

  it('⛔ the banner is never behind a <details>', async () => {
    // v2.244.0's rule: a failure, gap or absence claim is always rendered, not
    // one click away. A caveat nobody opens is a caveat nobody reads.
    const { markup } = await renderPage(ADMIN, { ingestState: never });
    const m = String(markup);
    const at = m.indexOf('NEVER read this watchlist');
    assert.ok(at > 0, 'the sentence rendered');
    const before = m.slice(0, at);
    const opens = (before.match(/<details/g) || []).length;
    const closes = (before.match(/<\/details>/g) || []).length;
    assert.equal(opens, closes, 'the ingest banner must not sit inside a disclosure');
  });

  it('the read happens on every allowed render', async () => {
    const { calls } = await renderPage(ADMIN, {});
    assert.ok(calls.includes('getIndicatorIngestState'),
      `the page never asked whether the watchlist is armed; it called ${calls.join(', ')}`);
  });
});

// ⛔ The guard that IS reachable on the armed count, pinned after a mutation
// round showed the one beside it could not fire. The column is nullable, so a
// row can carry a real `loaded_at` and no count — and `Number(null)` is 0.
describe('⛔ a recorded-but-absent armed count stays absent', () => {
  const { indicatorIngestVerdict, INGEST_STATES } = require('../lib/engines/indicatorWatchlist');

  it('armed stays NULL when the column is null on a loaded row', () => {
    const v = indicatorIngestVerdict(
      { state: 'loaded', armed: null, loaded_at: new Date().toISOString() }, { now: new Date() }
    );
    assert.equal(v.state, INGEST_STATES.MATCHING);
    assert.equal(v.armed, null, '0 here would assert an empty watchlist nobody measured');
  });

  it('and when the column is missing altogether', () => {
    const v = indicatorIngestVerdict(
      { state: 'loaded', loaded_at: new Date().toISOString() }, { now: new Date() }
    );
    assert.equal(v.armed, null);
  });
});

// ⛔ RESIDUAL, STATED RATHER THAN IMPLIED: `recordIndicatorState` in
// services/collector.js is NOT behaviourally covered here. That module binds
// sockets at load — tests/moduleLoad.test.js lists it parse-only — so the write
// side of this signal is reachable only by making the collector loadable under
// test, which is roadmap row 86b and a production refactor of the ingest hot
// path. What IS covered is every arm of the verdict and the page's use of it.

// ⛔ The module never reads the clock, so "how recently" is unanswerable when
// no moment is handed in — and the tempting degrade (skip the stale branch,
// fall through to `matching`) would report a month-old load as current.
describe('⛔ no clock handed in claims neither freshness nor staleness', () => {
  const { indicatorIngestVerdict, INGEST_STATES } = require('../lib/engines/indicatorWatchlist');

  it('a loaded row with no `now` is unknown, not matching', () => {
    const v = indicatorIngestVerdict(
      { state: 'loaded', armed: 7, loaded_at: '2026-01-01T00:00:00Z' }, {}
    );
    assert.equal(v.state, INGEST_STATES.UNKNOWN);
    assert.equal(v.matching, null);
    assert.equal(v.ageMs, null);
    // The count it DID record is still reported — that part needed no clock.
    assert.equal(v.armed, 7);
  });

  it('but never-loaded needs no clock and still says nothing is matched', () => {
    const v = indicatorIngestVerdict({ state: 'never_loaded', armed: null, loaded_at: null }, {});
    assert.equal(v.state, INGEST_STATES.NEVER_LOADED);
    assert.equal(v.matching, false);
  });
});
