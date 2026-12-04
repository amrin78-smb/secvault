'use strict';

// tests/indicatorTabs.test.js
//
// /indicators became three tabs. This file covers the registry that decides
// which one is showing, and — the half that matters — what the PAGE renders on
// each of them.
//
// ⛔ THE ONE NEW HAZARD TABS CREATE, AND THE REASON MOST OF THIS FILE EXISTS.
// Before the split, every read's failure was bannered on the only screen there
// was. With three tabs there are two ways to lose that:
//
//   1. the banner becomes TAB-LOCAL — rendered inside the tab that owns the
//      broken widget — so a reader on either of the other two sees a page with
//      no fault reported on it;
//   2. the READS become tab-local, which is worse, because a read that never ran
//      cannot fail: "the watchlist could not be read" would simply stop being
//      said to anybody looking at Overview.
//
// Either way the page looks its most reassuring exactly when it is least
// trustworthy, which is this codebase's signature bug wearing a tab. So the
// central test below drives EVERY banner-able read to failure with its own
// distinct sentence and asserts that sentence is on screen on ALL THREE TABS —
// it goes red if a failure is reported on one tab and not another.
//
// ⛔ RENDERED, NOT SOURCE-SCANNED. Project memory
// (feedback_verify_outcome_not_mechanism) records that a source scan and an
// attribute check shipped three broken features on this very surface in one day,
// and CLAUDE.md records two occasions where an assertion about a guard's SOURCE
// TEXT stayed green over an inverted guard. `assert.match(src, /{errors.length/)`
// is satisfied by a banner wrapped in `{false && …}`; only the markup is not.
//
// ⛔ ITS OWN FILE, like tests/indicatorsPageWindow.test.js and for the same
// reason: `node --test` runs each file in its own process, so the compile hook
// and the module stubs installed here cannot reach the other two harnesses —
// whose stubs answer one fixed shape and cannot express "this one read failed".

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');
const PAGE_REL = 'app/(dashboard)/indicators/page.js';

const { stripComments } = require('./stripComments');
const TABS = require('../lib/indicatorTabs');
const { NON_FILTER_PARAMS } = require('../lib/urlFilters');

// ═══════════════════════════════════════════════════════════════════════════
// 1. The registry, pure.
// ═══════════════════════════════════════════════════════════════════════════

describe('the tab registry is data, in the frozen order', () => {
  it('three tabs, overview first and therefore the default', () => {
    assert.deepEqual(TABS.INDICATOR_TAB_KEYS, ['overview', 'watchlist', 'matches'],
      'the frozen split is overview / watchlist / matches, in that order — the strip '
      + 'order is the registry order, and `key` is a URL contract');
    assert.equal(TABS.DEFAULT_INDICATOR_TAB, 'overview',
      'a bookmark to plain /indicators must land on "has anything matched", not on a '
      + '1,266-row list of what we are looking FOR');
    assert.equal(TABS.DEFAULT_INDICATOR_TAB, TABS.INDICATOR_TABS[0].key,
      'the default must BE the first tab, not a second declaration of it');
  });

  it('every tab carries a label and a description', () => {
    for (const t of TABS.INDICATOR_TABS) {
      assert.ok(typeof t.label === 'string' && t.label.length > 0, `${t.key} has no label`);
      assert.ok(typeof t.description === 'string' && t.description.length > 10,
        `${t.key} has no description`);
    }
  });

  it('⛔ no tab label reads as an all-clear', () => {
    // A strip is chrome on a security page; a tab called "Clean" would be a
    // verdict nobody measured, rendered on every load.
    const words = ['clean', 'no threats', 'all clear', 'secure', 'none found',
      'not present', 'safe'];
    for (const t of TABS.INDICATOR_TABS) {
      const text = `${t.label} ${t.description}`.toLowerCase();
      for (const w of words) {
        assert.equal(text.includes(w), false, `tab ${t.key} uses the banned word "${w}"`);
      }
    }
  });
});

describe('⛔ resolveIndicatorTab always lands somewhere, and SAYS when it had to', () => {
  it('each real key resolves to itself and is recognised', () => {
    for (const key of TABS.INDICATOR_TAB_KEYS) {
      assert.deepEqual(TABS.resolveIndicatorTab(key),
        { key, requested: key, recognised: true });
    }
  });

  it('an ABSENT parameter is the default and is NOT reported', () => {
    // A warning that fires when nothing is wrong is one an operator learns to
    // ignore, so the ordinary first render must carry none.
    for (const raw of [undefined, null, '']) {
      const r = TABS.resolveIndicatorTab(raw);
      assert.equal(r.key, 'overview');
      assert.equal(r.requested, null, `${String(raw)} was reported as a request`);
      assert.equal(r.recognised, true, `${String(raw)} was reported as unrecognised`);
    }
  });

  it('⛔ AN UNRECOGNISED VALUE IS REPORTED, never silently swallowed', () => {
    // lib/analysisTabs.js records the cost: /devices/[id]/analysis carried a
    // second copy of its tab list beside its links, and "forgetting the second
    // fell through to `summary` silently".
    for (const raw of ['sources', 'Watchlist', ' matches ', 'OVERVIEW', 'x', 42, {}]) {
      const r = TABS.resolveIndicatorTab(raw);
      assert.equal(r.key, 'overview', `${String(raw)} did not fall back to the default`);
      assert.equal(r.recognised, false,
        `${String(raw)} was reported as a recognised tab, so a bookmark to a tab that `
        + 'does not exist would quietly show something else');
      assert.ok(typeof r.requested === 'string' && r.requested.length > 0,
        `${String(raw)} lost the value that was asked for, so nothing can name it`);
    }
  });

  it('a repeated parameter takes the first entry, like every other param here', () => {
    assert.equal(TABS.resolveIndicatorTab(['matches', 'watchlist']).key, 'matches');
    assert.equal(TABS.resolveIndicatorTab([]).key, 'overview');
  });

  it('⛔ the sentence names the value asked for AND the tab shown instead', () => {
    const note = TABS.describeUnrecognisedTab(TABS.resolveIndicatorTab('sources'));
    assert.ok(note && note.includes('sources'),
      'the sentence does not name the tab the operator asked for');
    assert.ok(note.includes('Overview'), 'the sentence does not name the tab being shown');
    for (const banned of ['clean', 'all clear', 'secure', 'deleted', 'removed']) {
      assert.equal(note.toLowerCase().includes(banned), false,
        `the unrecognised-tab sentence used "${banned}" — it is about the REQUEST and `
        + 'must say nothing about the data or imply anything was lost');
    }
  });

  it('a RECOGNISED tab produces no sentence at all', () => {
    for (const raw of [undefined, 'overview', 'watchlist', 'matches']) {
      assert.equal(TABS.describeUnrecognisedTab(TABS.resolveIndicatorTab(raw)), null);
    }
    assert.equal(TABS.describeUnrecognisedTab(null), null);
    assert.equal(TABS.describeUnrecognisedTab(undefined), null);
  });
});

describe('⛔ indicatorTabHref MERGES and changes ONLY `tab`', () => {
  it('every unrelated parameter survives a tab click', () => {
    // The defect components/exposure/ExposureFilters.js documented against
    // itself: a control that REBUILDS the query from the parameters it knows
    // about silently discards the rest.
    const sp = {
      q: 'tor', type: 'ip', state: 'armed', source: 'Tor Project bulk exit list',
      matched: 'matched', page: '40', limit: '100', tab: 'overview',
    };
    const href = TABS.indicatorTabHref('matches', sp);
    const got = new URLSearchParams(href.split('?')[1]);
    assert.equal(got.get('tab'), 'matches', 'the tab did not change');
    for (const [k, v] of Object.entries(sp)) {
      if (k === 'tab') continue;
      assert.equal(got.get(k), v, `${k} was dropped by a tab click`);
    }
  });

  it('⛔ THE PAGE NUMBER SURVIVES, which mergeFilterQuery does NOT do by default', () => {
    // `mergeFilterQuery` resets `page` whenever a FILTER changes, because a page
    // number from a larger result set lands past the end of a smaller one. A tab
    // narrows nothing, so dropping it here would silently return a reader on
    // page 40 of 51 to the top of the list.
    const href = TABS.indicatorTabHref('watchlist', { page: '40' });
    assert.match(href, /page=40/,
      'the page number was reset by a tab click — `{reset: []}` is missing');
  });

  it('it is always an /indicators path, and always names its tab', () => {
    for (const key of TABS.INDICATOR_TAB_KEYS) {
      const href = TABS.indicatorTabHref(key, {});
      assert.equal(href, `/indicators?tab=${key}`);
    }
  });

  it('an unrecognised key resolves rather than writing itself into a URL', () => {
    assert.equal(TABS.indicatorTabHref('nope', {}), '/indicators?tab=overview',
      'a bogus key must not become a link to a tab that does not exist');
  });

  it('an empty value is dropped rather than written through', () => {
    const href = TABS.indicatorTabHref('matches', { q: '', type: undefined, state: null });
    assert.equal(href, '/indicators?tab=matches');
  });

  it('no searchParams at all is fine, in every shape', () => {
    for (const sp of [undefined, null, {}]) {
      assert.equal(TABS.indicatorTabHref('overview', sp), '/indicators?tab=overview');
    }
  });

  it('⛔ `tab` is a declared NON-FILTER, so no chip can remove it', () => {
    assert.ok(NON_FILTER_PARAMS.has('tab'),
      'a chip that removes `tab` is a chip that NAVIGATES SOMEWHERE ELSE while '
      + 'appearing to widen a result set, and "Clear filters" would do it silently');
  });

  it('⛔ the page reads `searchParams?.tab` EXPLICITLY, so urlFilters’ walk can see it', () => {
    // ⛔ A SOURCE ASSERTION, AND HERE THAT IS THE INVARIANT RATHER THAN A PROXY
    // FOR ONE. `tests/urlFilters.test.js` scans this page for `searchParams?.x`
    // reads and requires each to be a declared filter or a declared non-filter;
    // what it CANNOT see is a page that resolves its parameters through a
    // helper, and its own comment says so ("a page that LOOKS covered and is not
    // is worse"). So the thing being protected is literally the presence of the
    // read in the text this guard walks. That the tab then WORKS is asserted by
    // the rendered tests below, not by this line.
    // ⛔ COMMENTS STRIPPED, AND THE FIRST DRAFT PROVED WHY. Without this the
    // assertion was satisfied by the page's OWN COMMENT explaining that the
    // parameter is read explicitly — prose read as code, which stayed GREEN
    // under a mutation replacing the read with `(searchParams || {}).tab`.
    // CLAUDE.md records this trap three times over (a `useFocusTrap` check
    // passing on a file that imports it and never calls it, a device-scope check
    // believing lib/notificationChannels.js's comment, a `RISK_MARK[tier]` check
    // matching the marker's own text) and it took one mutation round to repeat
    // it here.
    const src = stripComments(fs.readFileSync(path.join(REPO, PAGE_REL), 'utf8'));
    assert.match(src, /searchParams\?\.tab/,
      'the page no longer names `tab` as a parameter it reads, so urlFilters’ walk '
      + 'reports this page green while saying nothing about the tab parameter');
  });

  it('⛔ `tab` is NOT one of IndicatorFilters’ filter defs', () => {
    const src = fs.readFileSync(
      path.join(REPO, 'components/indicators/IndicatorFilters.js'), 'utf8'
    );
    const defs = [...src.matchAll(/key:\s*'([a-zA-Z_]+)'/g)].map((m) => m[1]);
    assert.ok(defs.length > 0, 'found no filter defs to check against');
    assert.equal(defs.includes('tab'), false,
      'a `tab` filter def would render a meaningless "tab: overview ×" chip and make '
      + 'hasActiveFilters claim an unfiltered table was filtered');
  });
});

describe('indicatorTabStrip hands TabBar one consistent set of hrefs', () => {
  it('three tabs, and the active href is one of them', () => {
    const strip = TABS.indicatorTabStrip('matches', { q: 'tor' });
    assert.equal(strip.tabs.length, 3);
    assert.equal(strip.active, 'matches');
    assert.ok(strip.tabs.some((t) => t.href === strip.activeHref),
      'the active href matches no tab in the strip, so nothing would be underlined — '
      + 'a second spelling of the current URL is how a strip comes to highlight nothing');
  });

  it('⛔ an UNRECOGNISED tab still underlines the tab actually being shown', () => {
    const strip = TABS.indicatorTabStrip('sources', {});
    assert.equal(strip.active, 'overview');
    assert.equal(strip.recognised, false);
    const active = strip.tabs.find((t) => t.href === strip.activeHref);
    assert.ok(active, 'an unrecognised ?tab= left the strip with nothing active');
    assert.equal(active.key, 'overview');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
// 2. The page, rendered on each tab.
// ═══════════════════════════════════════════════════════════════════════════
//
// ⛔ `lib/rbac`, `lib/indicatorTabs`, `lib/urlFilters`, the watchlist engine and
// the window resolver are ALL REAL. Only the session, the pool and the data
// layer are substituted — and the data layer here can fail ONE read at a time,
// which is the whole point of the file.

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
const OPERATOR = { user: { id: 'u2', name: 'ops', role: 'operator', provider: 'local' } };

let SESSION = ADMIN;
// ⛔ WHICH READ IS BROKEN, AND ITS OWN SENTENCE. Each failure carries a UNIQUE
// string, so "the banner is on every tab" cannot be satisfied by some other
// read's error happening to be there.
let BROKEN = null;
const CALLS = [];

const ERR = (name) => `stub failure of ${name} and nothing else`;
const failing = (name, extra) => ({
  ok: false, rows: [], error: ERR(name), ...(extra || {}),
});

/** 'YYYY-MM-DD' for `now - n` days, from LOCAL parts — never `toISOString()`. */
function dayKey(offsetDays) {
  const d = new Date();
  d.setDate(d.getDate() - offsetDays);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
    + `-${String(d.getDate()).padStart(2, '0')}`;
}

function watchlistRow(i) {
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

const CORPUS = [];
for (let i = 0; i < 60; i += 1) CORPUS.push(watchlistRow(i));

const MATCHED = [{
  ...watchlistRow(0),
  id: 'matched-0',
  value: '192.42.116.20',
  type: 'ip',
  hitRows: 2,
  hitCount: 4,
  distinctFirewalls: 2,
  unattributedRows: 0,
  lastSeenAt: new Date().toISOString(),
}];

// One recorded match, so the Matches tab has a populated render path rather than
// its (perfectly real, but weaker) measured-absence panel.
const HITS = [{
  id: 'h1',
  indicator_id: 'matched-0',
  indicator_value: '192.42.116.20',
  matched_field: 'src_ip',
  observed_value: '192.42.116.20',
  src_ip: '192.42.116.20',
  src_user: null,
  device_id: 'dev-1',
  device_name: 'TFM-MH',
  hit_count: 4,
  last_seen_at: new Date().toISOString(),
}];

function armedRows() {
  const out = [];
  for (let i = 29; i >= 0; i -= 1) out.push({ day: dayKey(i), armed: i <= 1 ? CORPUS.length : 0 });
  return out;
}

function dataStub() {
  const rec = (n) => { CALLS.push(n); };
  return {
    listIndicators: async (_pool, opts = {}) => {
      // ⛔ DISCRIMINATED ON `offset`, the call tests/indicatorSurface.test.js
      // explains: `resolveIndicatorWindow` ALWAYS passes one and the drill-down
      // never does, so keying on `matched: 'matched'` would misroute the TABLE's
      // read the moment a test exercises `?matched=matched`.
      if (!opts || opts.offset === undefined) {
        rec('matched');
        if (BROKEN === 'matched') return failing('matched', { truncated: false, total: null });
        return {
          ok: true, rows: MATCHED, error: null, truncated: false,
          limit: 25, offset: 0, total: MATCHED.length,
        };
      }
      rec('window');
      const limit = Number(opts.limit) || 25;
      const offset = Number(opts.offset) || 0;
      if (BROKEN === 'window') {
        return failing('window', { truncated: false, limit, offset, total: null });
      }
      const slice = CORPUS.slice(offset, offset + limit);
      return {
        ok: true, rows: slice, error: null,
        truncated: offset + slice.length < CORPUS.length,
        limit, offset,
        total: slice.length ? CORPUS.length : (offset === 0 ? 0 : null),
      };
    },
    listRecentHits: async () => {
      rec('hits');
      if (BROKEN === 'hits') return { ok: false, rows: null, error: ERR('hits') };
      return { ok: true, rows: HITS, error: null, truncated: false, limit: 200 };
    },
    getIndicatorCounts: async () => {
      rec('counts');
      if (BROKEN === 'counts') {
        return { total: null, enabled: null, expired: null, armed: null };
      }
      return { total: CORPUS.length, enabled: CORPUS.length, expired: 0, armed: CORPUS.length };
    },
    // ⛔ THE READ ROW 86c ADDED (v2.244.4), defaulting to a HEALTHY,
    // recently-loaded watchlist. Every scenario in this file predates it;
    // defaulting it to `never_loaded` would put a red "nothing is being matched
    // at ingest" banner on all of them, so a test about something else would be
    // asserting over a page reporting an unrelated outage.
    getIndicatorIngestState: async () => ({
      ok: true,
      row: { state: 'loaded', armed: 3, loaded_at: new Date(Date.now() - 60000).toISOString() },
    }),
    getHitTotals: async () => {
      rec('hitTotals');
      if (BROKEN === 'hitTotals') {
        return {
          hitRows: null, totalMatches: null, distinctIndicators: null,
          distinctFirewalls: null, unattributed: null, error: ERR('hitTotals'),
        };
      }
      return {
        hitRows: 2, totalMatches: 15, distinctIndicators: 5,
        distinctFirewalls: 3, unattributed: 0, error: null,
      };
    },
    // ⛔ `errors: []` IS NOT DECORATION — IT IS THE SHAPE THE REAL READ ALWAYS
    // RETURNS, and the only channel it has for reporting a failure.
    // `getHitCoverage` has no `ok` flag and no `error` string: it answers with
    // null figures and pushes the cause into `errors`. A stub omitting the key
    // answers a shape production never produces, which is how the page's own
    // "every read is bannered" claim went unchecked for this one.
    getHitCoverage: async () => {
      rec('coverage');
      if (BROKEN === 'coverage') {
        // ⛔ NULL FIGURES WITH NO REPORTED CAUSE — deliberately kept as its own
        // case and deliberately NOT bannered. It is the panel's "coverage not
        // measured" wording that owns this one, and the real function cannot
        // produce it (a failing query always pushes a reason), so it stands for
        // a read that measured nothing and said why nowhere.
        return { hostnameDevices: null, ipDevices: null, totalDevices: null, errors: [] };
      }
      if (BROKEN === 'coverageErrors') {
        return {
          hostnameDevices: null,
          ipDevices: null,
          totalDevices: null,
          errors: [ERR('coverageErrors')],
        };
      }
      if (BROKEN === 'coverageShape') {
        // The contract violation: a result that cannot say whether it failed.
        return { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 };
      }
      return { hostnameDevices: 7, ipDevices: 16, totalDevices: 17, errors: [] };
    },
    listIndicatorSources: async () => {
      rec('sources');
      if (BROKEN === 'sources') return { ok: false, rows: null, error: ERR('sources') };
      return {
        ok: true,
        rows: [{
          source: 'Tor Project bulk exit list',
          indicators: CORPUS.length, armed: CORPUS.length, disabled: 0, expired: 0,
          matchedIndicators: 1, hitRows: 2, totalMatches: 15, distinctFirewalls: 3,
          lastSeenAt: null,
        }],
        error: null,
      };
    },
    getMatchSeries: async (_pool, opts = {}) => {
      rec('series');
      if (BROKEN === 'series') {
        return { ...failing('series'), days: opts.days, truncatedToRetention: false };
      }
      return {
        ok: true,
        rows: [
          { day: dayKey(1), matches: 14, hitRows: 8 },
          { day: dayKey(0), matches: 1, hitRows: 1 },
        ],
        error: null,
        days: opts.days,
        truncatedToRetention: false,
      };
    },
    getArmedCounts: async (_pool, opts = {}) => {
      rec('armed');
      if (BROKEN === 'armed') {
        return { ...failing('armed'), days: opts.days, truncatedToRetention: false };
      }
      return {
        ok: true, rows: armedRows(), error: null,
        days: opts.days, truncatedToRetention: false,
      };
    },
    getMatchesByFirewall: async () => {
      rec('byFirewall');
      if (BROKEN === 'byFirewall') return failing('byFirewall');
      return {
        ok: true,
        rows: [{ deviceId: 'dev-1', deviceName: 'TFM-MH', matches: 15, hitRows: 2 }],
        error: null,
      };
    },
    getMatchesByField: async () => {
      rec('byField');
      if (BROKEN === 'byField') return failing('byField');
      return {
        ok: true,
        rows: [{ matchedField: 'src_ip', matches: 14, hitRows: 8, indicators: 4 }],
        error: null,
      };
    },
  };
}

// ⛔ EVERY READ THE PAGE MAKES. The count is asserted below rather than stated,
// so a read added later without being bannered fails a build.
const ALL_READS = [
  'window', 'hits', 'counts', 'hitTotals', 'coverage', 'sources',
  'series', 'armed', 'byFirewall', 'byField', 'matched',
];

// ⛔ THE READS WHOSE FAILURE THE BANNER OWNS. `counts` answers with nulls and no
// error channel at all — its gap is stated by a dashed tile — so it is
// deliberately not in this list and is covered separately.
//
// ⛔ `coverageErrors` IS IN IT AND USED NOT TO BE, WHICH WAS THE DEFECT. This
// list previously excluded `coverage` wholesale on the grounds that it "answers
// with nulls rather than an error string" and that the panel's own "coverage not
// measured" wording covered it. Half of that was true and the conclusion was
// wrong: `getHitCoverage` DOES report a cause, in an `errors` array, and neither
// page read it — so a coverage query that timed out produced two em-dashes in a
// panel at the bottom of one tab and nothing anywhere saying a read had failed.
// That panel is what bounds every other figure on the page, so its silence is
// the most expensive silence available on this surface.
const BANNERED_READS = [
  'window', 'hits', 'hitTotals', 'sources',
  'series', 'armed', 'byFirewall', 'byField', 'matched', 'coverageErrors',
];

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
    'next/navigation': fake(path.join(REPO, '.t.nav.js'), {
      useRouter: () => ({ refresh() {}, push() {} }),
      useSearchParams: () => new URLSearchParams(''),
    }),
    // ⛔ EVERY PROP IS FORWARDED, not just `href`. The other two harnesses drop
    // the rest, which would make `aria-current` — the only thing that tells a
    // screen reader which tab is showing — untestable here.
    'next/link': fake(path.join(REPO, '.t.link.js'), {
      __esModule: true,
      default: ({ href, children, ...rest }) => R('a', { href, ...rest }, children),
    }),
    'next-auth': fake(path.join(REPO, '.t.nextauth.js'), {
      getServerSession: async () => SESSION,
    }),
    '../../api/auth/[...nextauth]/route': fake(path.join(REPO, '.t.auth.js'), {
      authOptions: {},
    }),
    '../../../lib/db': fake(path.join(REPO, '.t.db.js'), {
      pool: { query: async () => { throw new Error('the page must not query the pool directly'); } },
    }),
    '../../../lib/engines/indicatorWatchlistData': fake(
      path.join(REPO, '.t.data.js'), dataStub()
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
  .replace(/&#x201C;/g, '“').replace(/&#x201D;/g, '”')
  .replace(/\s+/g, ' ')
  .trim();

// ⛔ ONE RENDER AT A TIME. The session and `BROKEN` live in module scope, and
// node:test runs the async subtests of different suites CONCURRENTLY — which
// tests/indicatorSurface.test.js records as the first thing it got wrong,
// producing a confident, plausible, wrong failure.
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

async function renderTab(tab, { broken = null, session = ADMIN, extra = null } = {}) {
  assert.equal(loadError, null, `the page did not load: ${loadError && loadError.message}`);
  return serialised(async () => {
    SESSION = session;
    BROKEN = broken;
    CALLS.length = 0;
    const searchParams = { ...(tab === undefined ? {} : { tab }), ...(extra || {}) };
    const markup = renderToStaticMarkup(await Page({ searchParams }));
    return { markup, text: textOf(markup), calls: CALLS.slice() };
  });
}

const REAL_TABS = ['overview', 'watchlist', 'matches'];

describe('the harness loaded the real page', () => {
  it('it renders on every tab', async () => {
    for (const tab of REAL_TABS) {
      const { markup } = await renderTab(tab);
      assert.match(markup, /<h1 class="page-title">Indicators<\/h1>/,
        `${tab} did not render the page's own h1`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE INVARIANT THIS FILE EXISTS FOR.
// ─────────────────────────────────────────────────────────────────────────────

describe('⛔ A READ FAILURE IS REPORTED ON EVERY TAB, NOT ONLY THE ONE THAT OWNS IT', () => {
  for (const read of BANNERED_READS) {
    it(`⛔ a failed ${read} read is on screen on all three tabs`, async () => {
      const seen = {};
      for (const tab of REAL_TABS) {
        const { text } = await renderTab(tab, { broken: read });
        seen[tab] = text.includes(ERR(read));
      }
      const missing = REAL_TABS.filter((t) => !seen[t]);
      assert.deepEqual(missing, [],
        `the ${read} read failed and its sentence was MISSING from ${missing.join(', ')}. `
        + 'A banner rendered only on the tab owning the broken widget is a failure '
        + 'invisible from the other two — and if the READ itself became tab-local, the '
        + 'failure would be structurally unreportable there, because a read that never '
        + 'ran cannot fail');
    });
  }

  it('⛔ and the sentence is ABOVE the tab strip, so it cannot be scrolled past as tab content', async () => {
    const { markup } = await renderTab('matches', { broken: 'series' });
    const banner = markup.indexOf(ERR('series'));
    const strip = markup.indexOf('aria-label="Indicator views"');
    assert.ok(banner > -1, 'the banner is missing entirely');
    assert.ok(strip > -1, 'the tab strip is missing entirely');
    assert.ok(banner < strip,
      'the failure was reported INSIDE a tab body rather than above the strip — on the '
      + 'Matches tab the broken read belongs to Overview, so a reader would have had to '
      + 'change tabs to discover a fault on the page they were looking at');
  });

  it('⛔ a healthy page carries NO banner on any tab', async () => {
    // A warning that fires when nothing is wrong is one an operator learns to
    // ignore, which would cost the assertions above their whole value.
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      assert.doesNotMatch(text, /stub failure of/, `${tab} bannered a failure that did not happen`);
      assert.doesNotMatch(text, /could not be read/,
        `${tab} claimed something could not be read over eleven healthy reads`);
    }
  });

  it('⛔ ALL ELEVEN READS RUN ON EVERY TAB', async () => {
    // ⛔ THE STRUCTURAL HALF OF THE INVARIANT ABOVE. Deferring a read to its own
    // tab would be the cheap-looking change that makes a failure unreportable
    // elsewhere; this fails the moment one stops being issued.
    for (const tab of REAL_TABS) {
      const { calls } = await renderTab(tab);
      const missing = ALL_READS.filter((r) => !calls.includes(r));
      assert.deepEqual(missing, [],
        `${tab} did not issue ${missing.join(', ')} — a read that never ran cannot fail, `
        + 'so its failure could never be bannered on this tab');
      assert.equal(calls.length, ALL_READS.length,
        `${tab} issued ${calls.length} reads (${calls.join(', ')}); the page makes `
        + `${ALL_READS.length} and this count is what catches a read added without a banner`);
    }
  });

  it('⛔ EVERY READ FAILURE THE PAGE CAN HAVE IS EITHER BANNERED OR STATED IN PLACE', async () => {
    // ⛔ THE ONE READ THAT IS DELIBERATELY NOT BANNERED STILL SAYS SO ON SCREEN,
    // on every tab, because it sits above the strip: an unread count is a dashed
    // tile. It may not print a confident zero.
    for (const tab of REAL_TABS) {
      const counts = await renderTab(tab, { broken: 'counts' });
      const tiles = counts.markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
      assert.equal(tiles.length, 4, `${tab}: expected four tiles, found ${tiles.length}`);
      assert.match(tiles[0], /data-unmeasured/,
        `${tab}: an unread armed count rendered as measured`);
      assert.match(counts.text, /could not be described|unreadable number/,
        `${tab}: counts nobody could read produced no sentence`);
    }
    // ⛔ AND THE COVERAGE PANEL SAYS SO ON EVERY TAB NOW, not just on Overview.
    // Before the fix this assertion read "the coverage panel lives on Overview"
    // and asserted one tab, which is exactly how the panel going tab-local
    // passed a suite written to catch tab-local honesty.
    for (const tab of REAL_TABS) {
      const cov = await renderTab(tab, { broken: 'coverage' });
      assert.match(cov.text, /coverage not measured|could not be measured/,
        `${tab}: an unread coverage figure did not say it was not measured`);
      assert.doesNotMatch(cov.text, /reaches 0 of/,
        `${tab}: an unread coverage figure rendered as zero, a fabricated measurement`);
    }
  });

  // ───────────────────────────────────────────────────────────────────────────
  // ⛔ THE COVERAGE READ'S OWN FAILURE CHANNEL.
  //
  // `getHitCoverage` is the only read on this page with neither an `ok` flag nor
  // an `error` string: it answers with null figures and pushes the cause into an
  // `errors` ARRAY. Both pages carried a comment claiming every read's failure
  // was bannered and neither touched that array — so the shape of every other
  // test above (`ok === false`, `.error`) sailed straight past it.
  // ───────────────────────────────────────────────────────────────────────────
  it('⛔ A READ THAT CANNOT SAY WHETHER IT FAILED IS NOT A CLEAN READ', async () => {
    // `errors` absent entirely: `getHitCoverage` always returns the array, so
    // this is a contract violation upstream. Reading a missing field as a clean
    // bill of health is the `hit_count DEFAULT 0` bug in another column.
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab, { broken: 'coverageShape' });
      assert.match(text, /could not be read/,
        `${tab}: a coverage result with no errors channel was read as healthy`);
      assert.match(text, /unknown share of the fleet/,
        `${tab}: the banner did not say what the unreadable coverage costs`);
    }
  });

  it('⛔ a coverage read that reports a cause NAMES it, on every tab', async () => {
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab, { broken: 'coverageErrors' });
      assert.ok(text.includes(ERR('coverageErrors')),
        `${tab}: the coverage read's own reason was not on screen. The operator cannot `
        + 'act on "something failed" — and the alternative here was two em-dashes in a '
        + 'panel at the bottom of one tab');
    }
  });

  it('⛔ a MEASURED coverage read banners nothing at all', async () => {
    // The guard that keeps the three assertions above worth having: a banner
    // that fires over a healthy read is one an operator learns to ignore.
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      assert.doesNotMatch(text, /unknown share of the fleet/,
        `${tab}: a healthy coverage read produced the unreadable-coverage banner`);
      assert.match(text, /reaches 7 of 17 firewalls/,
        `${tab}: the measured hostname coverage figure is not on screen`);
      assert.match(text, /reaches 16 of 17 firewalls/,
        `${tab}: the measured address coverage figure is not on screen`);
    }
  });

  it('⛔ A BROKEN READ NEVER MAKES A TAB READ AS AN ALL-CLEAR', async () => {
    const banned = ['clean', 'no threats', 'all clear', 'secure', 'none found',
      'not present', 'safe'];
    for (const read of BANNERED_READS) {
      for (const tab of REAL_TABS) {
        const { text } = await renderTab(tab, { broken: read });
        const lower = text.toLowerCase();
        for (const w of banned) {
          assert.equal(lower.includes(w), false,
            `${tab} with ${read} broken used the banned word "${w}"`);
        }
      }
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ WHAT IS ABOVE THE STRIP, AND WHAT IS ON EACH TAB.
// ─────────────────────────────────────────────────────────────────────────────

describe('⛔ the header, the four tiles and the armed sentence are on EVERY tab', () => {
  it('four tiles with their own figures, whichever tab is showing', async () => {
    for (const tab of REAL_TABS) {
      const { markup } = await renderTab(tab);
      const values = (markup.match(
        /<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g
      ) || []).map((v) => textOf(v));
      assert.deepEqual(values, ['60', '5', '3', '15'],
        `${tab} rendered ${JSON.stringify(values)} — the headline figures are not `
        + 'tab-local and must be identical on all three');
    }
  });

  it('the armed-state sentence is on every tab', async () => {
    for (const tab of REAL_TABS) {
      const { markup } = await renderTab(tab);
      const para = markup.match(
        /<p style="margin:0;font-size:var\(--text-sm\);color:var\(([^)]*)\)">([\s\S]*?)<\/p>/
      );
      assert.ok(para, `${tab} did not render the armed-state paragraph`);
      assert.ok(textOf(para[2]).length > 20,
        `${tab} rendered an empty armed-state line`);
    }
  });

  it('the subtitle is on every tab, so no tab reads as a different page', async () => {
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      assert.match(text, /matched against every event as it arrives/,
        `${tab} lost the page's own subtitle`);
    }
  });
});

describe('⛔ THE FROZEN SPLIT: each section is on exactly one tab', () => {
  // The heading each section is identified by, and the tab it belongs to.
  const WHERE = [
    ['Matches per day', 'overview'],
    ['Where these matches were recorded', 'overview'],
    ['Indicators that have matched', 'overview'],
    // ⛔ "What this watchlist can see" IS NO LONGER IN THIS TABLE, AND THAT IS
    // THE FIX RATHER THAN A RELAXATION. It was listed here as an overview-only
    // section, which is precisely how the dangling pointer shipped: the engine's
    // `ABSENCE_CLAIM` ends "Read the hostname and address coverage figures BESIDE
    // THIS", and it renders on the Matches tab, where there were none; and
    // `IndicatorSources`' no-match chip pointed at "the coverage figures above"
    // from the Watchlist tab, where there were none either. The panel is now on
    // all three tabs and has its own suite below, which asserts the stronger
    // property — that the figures are wherever the claim is.
    ['Where these indicators came from', 'watchlist'],
    ['The watchlist', 'watchlist'],
    ['Recorded matches', 'matches'],
  ];

  for (const [heading, owner] of WHERE) {
    it(`"${heading}" is on ${owner} and on no other tab`, async () => {
      for (const tab of REAL_TABS) {
        const { text } = await renderTab(tab);
        if (tab === owner) {
          assert.ok(text.includes(heading),
            `"${heading}" is missing from its own tab (${tab})`);
        } else {
          assert.equal(text.includes(heading), false,
            `"${heading}" rendered on ${tab} as well as ${owner}. Two copies of one `
            + 'section is two things to keep in step, and the brief’s whole point was '
            + 'that ten stacked sections on one screen is six-and-a-half screens of scroll');
        }
      }
    });
  }

  it('⛔ the watchlist TABLE is only on the watchlist tab, rows and all', async () => {
    const watchlist = await renderTab('watchlist');
    assert.match(watchlist.text, /host-0\.example\.test/, 'the table rendered no rows');
    for (const tab of ['overview', 'matches']) {
      const { text } = await renderTab(tab);
      assert.equal(text.includes('host-0.example.test'), false,
        `${tab} rendered the watchlist's rows`);
    }
  });

  it('⛔ the drill-down link into /indicators/[id] survives on the overview tab', async () => {
    // It is the ONLY route into the detail page — IndicatorTable's rows do not
    // link — so a tab split that moved it somewhere nobody lands would make that
    // page a capability nobody can reach.
    const { markup } = await renderTab('overview');
    assert.match(markup, /href="\/indicators\/matched-0"/,
      'the drill-down link is gone from the default tab');
  });

  // ───────────────────────────────────────────────────────────────────────────
  // ⛔ THE ONE SECTION THAT IS DELIBERATELY ON ALL THREE TABS, AND WHY.
  //
  // Every other section answers one of the three questions the split was built
  // around. This one is a QUALIFIER on figures that are themselves not
  // tab-local, and two sentences the product already ships point AT it from two
  // other tabs:
  //
  //   `ABSENCE_CLAIM`  (engine) — "Read the hostname and address coverage
  //     figures BESIDE THIS before reading anything more into it." It renders on
  //     the Matches tab's absence panel and on the Overview drill-down's.
  //   `IndicatorSources`' no-match chip — pointed at "the coverage figures
  //     above", from the Watchlist tab.
  //
  // Both were dangling after v2.244.0. The claim string is CORRECT and was not
  // reworded; the page stopped keeping its promise, so the page was fixed.
  // ───────────────────────────────────────────────────────────────────────────
  it('⛔ the coverage figures are on EVERY tab, because the absence claim points at them', async () => {
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      assert.ok(text.includes('What this watchlist can see'),
        `${tab} has no coverage panel. Every tab of this page can render a sentence `
        + 'telling the reader to read the coverage figures beside it');
      assert.match(text, /reaches 7 of 17 firewalls/,
        `${tab} did not state the hostname axis's own figure`);
      assert.match(text, /reaches 16 of 17 firewalls/,
        `${tab} did not state the address axis's own figure`);
      assert.match(text, /never averaged/,
        `${tab} stated two coverage figures without the line that stops a reader `
        + 'combining them — measured on production 2026-11-30, the hostname plant '
        + 'reached 1 firewall and the IP plant 3 in the SAME window');
    }
  });

  it('⛔ NO BLENDED COVERAGE FIGURE ON ANY TAB', async () => {
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      assert.doesNotMatch(text, /blended/i,
        `${tab} printed a blended coverage figure. coverageNote().blended is `
        + 'permanently null: one reassuring number covering a 3x difference between '
        + 'two axes is the failure the two separate figures exist to prevent');
    }
  });

  it('⛔ the absence claim and the figures it points at are on the SAME tab', async () => {
    // ⛔ THE POINTER, TESTED AS A POINTER. With nothing matched, the Matches tab
    // and the Overview drill-down both render `ABSENCE_CLAIM` — whose closing
    // sentence is an instruction to read two figures "beside this". This asserts
    // the instruction is followable from where it is given, which is the whole
    // defect: the sentence was right and the screen was not.
    const ENGINE = require('../lib/engines/indicatorWatchlist');
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab, { broken: null, extra: { matched: 'unmatched' } });
      if (!text.includes('coverage figures beside this')) continue;
      assert.match(text, /reaches 7 of 17 firewalls/,
        `${tab} renders ABSENCE_CLAIM's "read the coverage figures beside this" and `
        + 'there are none beside it');
    }
    // And the claim itself is unchanged — another agent's work depends on this
    // string, and the fix was never to soften it.
    assert.match(ENGINE.ABSENCE_CLAIM, /coverage figures beside this/,
      'ABSENCE_CLAIM no longer points at the coverage figures. If that sentence is '
      + 'ever reworded, this suite is asserting a promise the product no longer makes');
  });

  it('⛔ WATCHLIST_CLAIM renders exactly ONCE per tab, never twice', async () => {
    // ⛔ THE COST OF PUTTING THE PANEL ON EVERY TAB, AND IT IS PAID RATHER THAN
    // IGNORED. `IndicatorSources` already renders the engine's claim verbatim in
    // its own disclosure on the Watchlist tab, so handing the same string to the
    // coverage panel there would print it twice on one screen in two collapsed
    // blocks with different summaries — the v2.244.0 failure in miniature:
    // stacking the same qualification until nobody reads either copy.
    const ENGINE = require('../lib/engines/indicatorWatchlist');
    const needle = 'a blocked or an alerted request is a hit';
    assert.ok(ENGINE.WATCHLIST_CLAIM.includes(needle),
      'the claim no longer contains the clause this count is keyed on');
    for (const tab of REAL_TABS) {
      const { text } = await renderTab(tab);
      const n = text.split(needle).length - 1;
      assert.equal(n, 1,
        `${tab} rendered WATCHLIST_CLAIM ${n} time(s). Exactly one copy: zero loses `
        + 'what a recorded match proves, two is density, which this page already '
        + 'measured as its own kind of dishonesty');
    }
  });

  it('⛔ the sources panel links INTO the watchlist tab, not onto Overview', async () => {
    // ⛔ WITHOUT THE TAB THE FILTER IS APPLIED AND NOTHING ON SCREEN SAYS SO.
    // Overview is the default, and it renders no table, no filter chip and no
    // "N filter(s) are narrowing this table" note — so a reader who clicked a
    // source group landed on a chart with a filter silently in force.
    const { markup } = await renderTab('watchlist');
    const hrefs = [...markup.matchAll(/href="(\/indicators\?[^"]*source=[^"]*)"/g)]
      .map((m) => m[1].replace(/&amp;/g, '&'));
    assert.ok(hrefs.length >= 1,
      'the sources panel rendered no source link at all — a summary panel that '
      + 'cannot be drilled into is a second list above the first');
    for (const href of hrefs) {
      assert.match(href, /[?&]tab=watchlist(&|$)/,
        `the source link ${href} drops the tab, so it lands on Overview — where the `
        + 'table it filters is not rendered at all');
    }
  });

  it('⛔ and following one of those links renders the narrowed table AND says so', async () => {
    // The outcome, not the href: the link is only a fix if the page it reaches
    // shows the table and discloses the filter.
    const { text } = await renderTab('watchlist', { extra: { source: 'Tor Project bulk exit list' } });
    assert.match(text, /narrowing this table/,
      'the destination of a sources link does not disclose that a filter is applied');
    assert.match(text, /computed over the whole watchlist/,
      'the destination does not say the figures above it are unnarrowed');
  });

  it('⛔ the recorded-match EVIDENCE is only on the matches tab', async () => {
    const matches = await renderTab('matches');
    assert.match(matches.text, /192\.42\.116\.20/, 'the hit list rendered no observed value');
    const overview = await renderTab('overview');
    assert.equal(overview.text.includes('Not attributed to a managed firewall'), false,
      'the hit list rendered on the overview tab');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE STRIP ITSELF.
// ─────────────────────────────────────────────────────────────────────────────

describe('⛔ the strip is three real links, and it says which one is showing', () => {
  it('one <a> per tab, each to a real URL', async () => {
    const { markup } = await renderTab('watchlist');
    for (const key of REAL_TABS) {
      assert.ok(markup.includes(`href="/indicators?tab=${key}"`),
        `no link to ?tab=${key} — a tab that is not a link is not bookmarkable, not `
        + 'shareable, and does not survive the 60s AutoRefresh');
    }
  });

  it('⛔ exactly ONE tab is marked current, and it is the one being shown', async () => {
    for (const tab of REAL_TABS) {
      const { markup } = await renderTab(tab);
      const nav = markup.match(/<nav aria-label="Indicator views"[\s\S]*?<\/nav>/);
      assert.ok(nav, `${tab}: the tab strip is missing`);
      const current = [...nav[0].matchAll(/<a[^>]*aria-current="page"[^>]*>([^<]*)</g)]
        .map((m) => m[1]);
      assert.equal(current.length, 1,
        `${tab}: ${current.length} tabs claim to be current (${current.join(', ')}) — `
        + 'aria-current is what tells a screen reader which tab is showing, so two or '
        + 'none is a page that cannot say where you are');
      assert.equal(current[0], TABS.indicatorTab(tab).label);
    }
  });

  it('⛔ a tab click carries the reader’s filters and page number with it', async () => {
    const { markup } = await renderTab('watchlist', {
      extra: { q: 'tor', state: 'armed', page: '2', limit: '100' },
    });
    const nav = markup.match(/<nav aria-label="Indicator views"[\s\S]*?<\/nav>/)[0];
    for (const key of REAL_TABS) {
      const href = (nav.match(new RegExp(`href="([^"]*tab=${key}[^"]*)"`)) || [])[1];
      assert.ok(href, `no link to ?tab=${key}`);
      // ⛔ `&` IS SERVED AS `&amp;`, and parsing the raw attribute reads the
      // SECOND parameter's name as `amp;q`. Found by this assertion failing on
      // correct code — a query-string test that forgets the HTML escaping is
      // reporting on a URL no browser ever sees.
      const got = new URLSearchParams(href.replace(/&amp;/g, '&').split('?')[1]);
      assert.equal(got.get('q'), 'tor', `${key}: the search term was dropped`);
      assert.equal(got.get('state'), 'armed', `${key}: the state filter was dropped`);
      assert.equal(got.get('limit'), '100', `${key}: the rows-per-page choice was dropped`);
      assert.equal(got.get('page'), '2',
        `${key}: the page number was dropped — a tab narrows nothing, so returning a `
        + 'reader to the top of the list is state they deliberately set and never asked '
        + 'to lose');
    }
  });

  it('⛔ the strip is NOT rendered on the refusal branch', async () => {
    // A strip over a refusal would offer three views of data the session may not
    // see, and the refusal's own assertions ("Recorded matches" is absent) would
    // stop distinguishing a refusal from an ordinary Overview render.
    const { markup, calls } = await renderTab('watchlist', { session: OPERATOR });
    assert.doesNotMatch(markup, /aria-label="Indicator views"/,
      'the refused page offered a tab strip');
    assert.deepEqual(calls, [], 'the refused page read data before refusing');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ AN UNRECOGNISED TAB.
// ─────────────────────────────────────────────────────────────────────────────

describe('⛔ a ?tab= this product does not have is NAMED on screen', () => {
  it('it renders the default tab AND says which view was asked for', async () => {
    const { text } = await renderTab('sources');
    assert.match(text, /no .sources. view on this page/,
      'the requested tab is not named on screen, so a bookmark to a retired tab '
      + 'quietly shows something else and the reader concludes the product moved '
      + 'their data');
    assert.match(text, /Overview/, 'the tab being shown instead is not named');
    assert.match(text, /Matches per day/, 'the default tab’s body did not render');
  });

  it('⛔ the sentence the engine wrote is what reaches the screen, verbatim', async () => {
    // ⛔ SCOPED TO THE SENTENCE, NOT TO THE PAGE. The first draft scanned the
    // whole rendered text for the banned words and failed on CORRECT code,
    // because the drill-down section's own prose contains "deleted" — prose read
    // as the thing under test, which is the trap CLAUDE.md records three times
    // over. The banned-word check belongs on the string itself and is in the
    // pure group above; what this owes is that the string is RENDERED rather
    // than computed and dropped, which is the defect
    // tests/indicatorsPageWindow.test.js exists for.
    const sentence = TABS.describeUnrecognisedTab(TABS.resolveIndicatorTab('sources'));
    const { text } = await renderTab('sources');
    assert.ok(text.includes(textOf(sentence)),
      'the sentence was computed and never rendered — 193 passing tests once stayed '
      + 'green over exactly that mutation on this page');
    // And the figures are untouched: this is a view selector, not a filter.
    const { markup } = await renderTab('sources');
    const values = (markup.match(
      /<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g
    ) || []).map((v) => textOf(v));
    assert.deepEqual(values, ['60', '5', '3', '15'],
      'an unrecognised tab changed a headline figure');
  });

  it('⛔ a RECOGNISED tab and an ABSENT one carry no such sentence', async () => {
    for (const tab of [undefined, ...REAL_TABS]) {
      const { text } = await renderTab(tab);
      assert.doesNotMatch(text, /view on this page/,
        `${String(tab)} carried a notice about a tab that does not exist`);
    }
  });

  it('⛔ an absent ?tab= lands on Overview', async () => {
    const { text } = await renderTab(undefined);
    assert.match(text, /Matches per day/, 'plain /indicators did not land on Overview');
    assert.equal(text.includes('The watchlist'), false,
      'plain /indicators landed on the 1,266-row list rather than on whether anything '
      + 'has matched');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ THE WATCHLIST TAB KEEPS THE TWO SENTENCES THAT MAKE ITS FIGURES HONEST.
// ─────────────────────────────────────────────────────────────────────────────

describe('⛔ a filter still never becomes an all-clear', () => {
  it('a filtered table says the figures above it are NOT narrowed', async () => {
    const { text } = await renderTab('watchlist', { extra: { state: 'armed' } });
    assert.match(text, /narrowing this table/,
      'a reader comparing the headline count with a short table has nothing telling '
      + 'them the two are over different sets');
    assert.match(text, /computed over the whole watchlist/);
  });

  it('an UNFILTERED table carries no such note', async () => {
    const { text } = await renderTab('watchlist');
    assert.doesNotMatch(text, /narrowing this table/);
  });

  it('⛔ a filter does not move a single headline figure, on any tab', async () => {
    for (const tab of REAL_TABS) {
      const { markup } = await renderTab(tab, { extra: { state: 'armed', q: 'host-1' } });
      const values = (markup.match(
        /<div class="stat-value"[^>]*>[\s\S]*?<\/div>\s*<div class="stat-label/g
      ) || []).map((v) => textOf(v));
      assert.deepEqual(values, ['60', '5', '3', '15'],
        `${tab}: a filter narrowed a figure computed over the unfiltered set`);
    }
  });

  it('⛔ a stale page number is still named, and only on the tab that pages', async () => {
    const { text } = await renderTab('watchlist', { extra: { page: '40' } });
    assert.match(text, /Page 40 was requested/,
      'the stale-page sentence is gone — a bookmarked page past the end would render '
      + 'as though nothing had happened');
    assert.doesNotMatch(text, /No indicator has been added/,
      'an empty window past the end read as an empty watchlist');
  });
});
