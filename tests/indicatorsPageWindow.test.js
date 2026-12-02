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
      WINDOWS.push({ limit, offset });
      if (FAIL_READS) {
        return { ok: false, rows: [], error: 'stub: unreadable', truncated: false, limit, offset, total: null };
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

async function renderWith(searchParams, { rows = 1266, fail = false } = {}) {
  assert.equal(loadError, null, `the page did not load: ${loadError && loadError.message}`);
  return serialised(async () => {
    SESSION = ADMIN;
    FAIL_READS = fail;
    CORPUS = [];
    for (let i = 0; i < rows; i += 1) CORPUS.push(row(i));
    WINDOWS.length = 0;
    const markup = renderToStaticMarkup(await Page({ searchParams }));
    return { markup, text: textOf(markup), windows: WINDOWS.slice() };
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
    const { text } = await renderWith({ page: '60' });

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
    const { text } = await renderWith({ page: '60' });
    assert.match(text, /1,266/, 'the exact total is missing from the range label');
    assert.doesNotMatch(text, /could not be counted/,
      'the count was read perfectly on the re-read and must not be reported unreadable');
  });

  it('⛔ an ordinary first page says NOTHING about a stale page', async () => {
    const { text, windows } = await renderWith(undefined);
    assert.doesNotMatch(text, /was requested and there is no page/,
      'a page that exists must not carry a notice about one that does not — a warning '
      + 'that fires when nothing is wrong is one an operator learns to ignore');
    assert.equal(windows.length, 1, 'the ordinary render must cost ONE read');
  });

  it('⛔ a page that exists renders it, rather than being clamped to the first', async () => {
    const { text, windows } = await renderWith({ page: '3' });
    assert.deepEqual(windows, [{ limit: 25, offset: 50 }],
      'page 3 at 25 a page is offset 50; routing the first read through pageWindow '
      + 'before a total is known would have served offset 0 and called it page 3');
    assert.match(text, /host-50\.example\.test/);
    assert.doesNotMatch(text, /was requested and there is no page/);
  });

  it('⛔ the page size the operator chose survives the clamp', async () => {
    const { text, windows } = await renderWith({ page: '60', limit: '100' });
    assert.equal(windows[0].limit, 100, 'the requested page size must reach the read');
    assert.match(text, /Page 13 is the last page/,
      '1,266 rows at 100 a page is 13 pages — clamping against the default page size '
      + 'would name a page of a different list');
  });

  it('⛔ a FAILED read is still a failed read, with no stale sentence invented', async () => {
    const { text } = await renderWith({ page: '60' }, { fail: true });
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
    const { text } = await renderWith({ state: 'armed' });
    assert.match(text, /narrowing this table/,
      'a reader comparing the headline count with a short table has nothing telling '
      + 'them the two are over different sets');
    assert.match(text, /computed over the whole watchlist/);
  });

  it('⛔ an UNFILTERED table carries no such note', async () => {
    const { text } = await renderWith(undefined);
    assert.doesNotMatch(text, /narrowing this table/);
  });

  it('⛔ DEFECT 1: the range is stated, so 25 rows can never read as 1,266', async () => {
    const { text } = await renderWith(undefined);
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
    const { markup } = await renderWith(undefined);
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
