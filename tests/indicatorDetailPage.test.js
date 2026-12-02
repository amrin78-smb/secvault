'use strict';

// tests/indicatorDetailPage.test.js
//
// ⛔ THE ONLY TEST THAT RENDERS `/indicators/[id]`, AND IT RENDERS RATHER THAN
// SCANS FOR THE REASON THE SIBLING FILE RECORDS. On this very tree, wrapping a
// computed sentence in `{false && …}` on the list page left 193 of 193 tests
// green — the sentence built, the render deleted. This codebase has shipped
// that shape four times over (`getThreatCoverage()` awaited into a variable a
// widget never referenced, `getDeviceThreatSummary()` delegating its
// no-coverage case to a caller that never implemented it, `EmptyState`
// swallowing a `title` four call sites passed, the MFA field with `hidden=""`
// and fully visible on screen).
//
// So every assertion below reads the OUTCOME of a real render:
//
//   1. THE RBAC GUARD IS FIRST AND FAILS CLOSED, and a refused render issues
//      ZERO reads — not even the lookup, so it cannot disclose whether the id
//      exists.
//   2. A MALFORMED ID AND AN UNKNOWN ID ARE DIFFERENT FACTS WITH DIFFERENT
//      SENTENCES. `getIndicatorById` answers `ok:false` for the first (22P02
//      from the `::uuid` cast lands in its catch) and `ok:true, row:null` for
//      the second; telling an operator an indicator had been removed because a
//      query failed is this codebase's signature bug with a URL attached.
//   3. `buildMatchSeries` IS HANDED THE WHOLE READ, NEVER `.rows`. Over a
//      window that WAS watched, the bare array after a failed read yields
//      MEASURED ZEROS — baseline ticks asserting the matcher ran and found
//      nothing on days nobody read.
//   4. THE BOUNDARY IS THIS INDICATOR'S OWN `created_at`, not the fleet's.
//
// ⛔ ITS OWN FILE, because `node --test` runs each file in its own process and
// the compile hook plus module stubs here must not reach any other suite.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');
const PAGE_REL = 'app/(dashboard)/indicators/[id]/page.js';

// ── Harness ─────────────────────────────────────────────────────────────────
//
// ⛔ `lib/rbac` AND BOTH ENGINES ARE REAL. Only what cannot run in a test is
// substituted: the session, the pool, and the DATA LAYER — so the verdicts on
// screen are the ones the shipping engines produce.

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
const OPERATOR = { user: { id: 'u2', name: 'op', role: 'operator', provider: 'local' } };

const ID = '11111111-2222-3333-4444-555555555555';

let SESSION = ADMIN;
let LOOKUP = 'found'; // 'found' | 'missing' | 'unreadable'
let SERIES_OK = true;
const READS = [];

/** 'YYYY-MM-DD' for `now - n` days, from LOCAL parts — never `toISOString()`. */
function dayKey(offsetDays) {
  const d = new Date();
  d.setDate(d.getDate() - offsetDays);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}`
    + `-${String(d.getDate()).padStart(2, '0')}`;
}

/**
 * ⛔ THE INDICATOR WAS CREATED YESTERDAY, which is what makes the boundary
 * assertion meaningful: 28 of the 30 days in the window fall before it, so a
 * page that borrowed the fleet boundary (or invented one) would report them as
 * measured.
 */
function createdAt() {
  const d = new Date();
  d.setDate(d.getDate() - 1);
  d.setHours(9, 0, 0, 0);
  return d;
}

function indicatorRow() {
  return {
    id: ID,
    type: 'ip',
    value: '192.42.116.143',
    valueNormalised: '192.42.116.143',
    label: 'Tor exit node',
    source: 'Tor Project bulk exit list',
    reference: null,
    severity: 'low',
    isEnabled: true,
    expiresAt: null,
    createdBy: 'amrin',
    createdAt: createdAt(),
    isArmed: true,
    isExpired: false,
    hitRows: 2,
    hitCount: 4,
    distinctFirewalls: 2,
    unattributedRows: 0,
    lastSeenAt: new Date().toISOString(),
  };
}

function dataStub() {
  const log = (name) => READS.push(name);
  return {
    getIndicatorById: async () => {
      log('getIndicatorById');
      if (LOOKUP === 'unreadable') {
        return {
          ok: false,
          row: null,
          error: 'invalid input syntax for type uuid: "not-a-uuid"',
        };
      }
      if (LOOKUP === 'missing') return { ok: true, row: null, error: null };
      return { ok: true, row: indicatorRow(), error: null };
    },
    getMatchSeries: async () => {
      log('getMatchSeries');
      return {
        ok: SERIES_OK,
        rows: SERIES_OK ? [{ day: dayKey(1), matches: 4, hitRows: 2 }] : [],
        error: SERIES_OK ? null : 'stub: the daily match history could not be read',
        days: 30,
        truncatedToRetention: false,
      };
    },
    getArmedCounts: async () => {
      log('getArmedCounts');
      const rows = [];
      for (let i = 29; i >= 0; i -= 1) rows.push({ day: dayKey(i), armed: i <= 1 ? 1266 : 0 });
      return { ok: true, rows, error: null, days: 30, truncatedToRetention: false };
    },
    getMatchesByFirewall: async () => {
      log('getMatchesByFirewall');
      return {
        ok: true,
        rows: [
          { deviceId: 'dev-1', deviceName: 'TFM-MH', matches: 3, hitRows: 1 },
          { deviceId: 'dev-2', deviceName: 'ITC-SLY', matches: 1, hitRows: 1 },
        ],
        error: null,
      };
    },
    getMatchesByField: async () => {
      log('getMatchesByField');
      return {
        ok: true,
        rows: [{ matchedField: 'src_ip', matches: 4, hitRows: 2, indicators: 1 }],
        error: null,
      };
    },
    getObservedValues: async () => {
      log('getObservedValues');
      return {
        ok: true,
        rows: [{
          observedValue: '192.42.116.143',
          matchedField: 'src_ip',
          matches: 4,
          hitRows: 2,
          distinctFirewalls: 2,
          unattributedRows: 0,
          firstSeenAt: null,
          lastSeenAt: new Date().toISOString(),
        }],
        error: null,
        truncated: false,
        limit: 100,
      };
    },
    listRecentHits: async () => {
      log('listRecentHits');
      return { ok: true, rows: [], error: null, truncated: false };
    },
    getHitCoverage: async () => {
      log('getHitCoverage');
      return { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 };
    },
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
    'next/navigation': fake(path.join(REPO, '.d.nav.js'), {
      useRouter: () => ({ refresh() {}, push() {} }),
      useSearchParams: () => new URLSearchParams(''),
    }),
    'next/link': fake(path.join(REPO, '.d.link.js'), {
      __esModule: true,
      default: ({ href, children }) => R('a', { href }, children),
    }),
    'next-auth': fake(path.join(REPO, '.d.nextauth.js'), { getServerSession: async () => SESSION }),
    '../../../api/auth/[...nextauth]/route': fake(path.join(REPO, '.d.auth.js'), { authOptions: {} }),
    '../../../../lib/db': fake(path.join(REPO, '.d.db.js'), {
      pool: { query: async () => { throw new Error('the page must not query the pool directly'); } },
    }),
    '../../../../lib/engines/indicatorWatchlistData': fake(
      path.join(REPO, '.d.data.js'), dataStub()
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

// ⛔ ONE RENDER AT A TIME. The session and the stub switches live in module
// scope, and node:test runs the async subtests of different suites CONCURRENTLY.
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

async function render({ session = ADMIN, lookup = 'found', seriesOk = true, id = ID } = {}) {
  assert.equal(loadError, null, `the page did not load: ${loadError && loadError.message}`);
  return serialised(async () => {
    SESSION = session;
    LOOKUP = lookup;
    SERIES_OK = seriesOk;
    READS.length = 0;
    const markup = renderToStaticMarkup(await Page({ params: { id } }));
    return { markup, text: textOf(markup), reads: READS.slice() };
  });
}

describe('the harness loaded the real page', () => {
  it('it renders at all', async () => {
    const { text } = await render();
    assert.match(text, /192\.42\.116\.143/, 'the indicator value is not the page title');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ 1. RBAC FIRST, FAILING CLOSED, WITH NO READ ABOVE IT.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the RBAC guard is first and fails closed', () => {
  for (const [name, session] of [
    ['no session', null],
    ['an operator (no view_log_search)', OPERATOR],
    ['an unknown role', { user: { id: 'u3', role: 'nonsense', provider: 'local' } }],
    ['a legacy viewer', { user: { id: 'u4', role: 'viewer', provider: 'local' } }],
  ]) {
    it(`⛔ ${name} is refused, and the page reads NOTHING`, async () => {
      const { text, reads } = await render({ session });
      assert.match(text, /is not part of the/,
        'the refusal copy did not render — NoAccess is what this page must show');
      assert.deepEqual(reads, [],
        'a refused render issued a read. Nothing may be read above the guard: the lookup '
        + 'alone would disclose whether this identifier names a watched indicator');
      assert.doesNotMatch(text, /192\.42\.116\.143/,
        'the refused page leaked the indicator value');
    });
  }

  it('⛔ the refusal names the same reason the list page gives', async () => {
    const { text } = await render({ session: OPERATOR });
    assert.match(text, /same unredacted log data as Log search/,
      'the two indicator surfaces must give one reason; an operator refused on one and '
      + 'not the other reads the difference as a bug');
  });

  it('⛔ an admin is allowed and every read runs', async () => {
    const { reads } = await render();
    for (const fn of [
      'getIndicatorById', 'getMatchSeries', 'getArmedCounts', 'getMatchesByFirewall',
      'getMatchesByField', 'getObservedValues', 'listRecentHits', 'getHitCoverage',
    ]) {
      assert.ok(reads.includes(fn), `${fn} was never called`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ 2. TWO WAYS OF NOT FINDING AN INDICATOR, WORDED APART.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ a failed lookup and an unknown id are different facts', () => {
  it('⛔ a MALFORMED id is a READ FAILURE, never "not on the watchlist"', async () => {
    const { text } = await render({ lookup: 'unreadable', id: 'not-a-uuid' });
    assert.match(text, /could not look this indicator up/,
      'a failed lookup must say the lookup failed');
    assert.match(text, /invalid input syntax for type uuid/,
      "the data layer's own error is not on screen, so there is nothing to act on");
    assert.doesNotMatch(text, /Not on the watchlist|is on the watchlist/,
      'THE DEFECT: a query that failed reported as a measured absence. An operator would '
      + 'conclude a watched indicator had been removed');
    assert.match(text, /fault to investigate/);
  });

  it('⛔ an UNKNOWN id is a measured absence, not an error and not a crash', async () => {
    const { text } = await render({ lookup: 'missing' });
    assert.match(text, /Not on the watchlist/,
      'a well-formed id that matched nothing must say exactly that');
    assert.match(text, /lookup succeeded and matched nothing/);
    assert.doesNotMatch(text, /could not look this indicator up/,
      'a successful lookup must not be reported as a failure');
  });

  it('⛔ neither absence reads as an all-clear', async () => {
    for (const lookup of ['missing', 'unreadable']) {
      const { text } = await render({ lookup });
      for (const banned of ['clean', 'no threats', 'all clear', 'secure', 'none found', 'not present', 'safe']) {
        assert.ok(!text.toLowerCase().includes(banned),
          `the "${lookup}" page used the banned word "${banned}"`);
      }
    }
  });

  it('⛔ both absences offer the way back, so the page is never a dead end', async () => {
    for (const lookup of ['missing', 'unreadable']) {
      const { markup } = await render({ lookup });
      assert.match(markup, /href="\/indicators"/, `the "${lookup}" page has no way back`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ 3. THE WHOLE READ, NEVER `.rows`.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the series is built from the READ, not from its rows', () => {
  it('⛔ a FAILED series read renders as unreadable days, never as measured zeros', async () => {
    const { text } = await render({ seriesOk: false });
    assert.match(text, /No day in this window could be read/,
      'a failed series read must say so');
    assert.match(text, /no figure was measured at all/);
    assert.doesNotMatch(text, /days measured · |with no match recorded/,
      'THE DEFECT: measured days reported over a read that failed. `{ok:false, rows:[]}` '
      + 'handed over as `.rows` makes every day from the boundary onward a MEASURED ZERO, '
      + 'drawn as a baseline tick asserting the matcher ran');
    assert.match(text, /could not be read/, 'the failure must also be bannered');
  });

  it('⛔ a successful read charts the measured day and counts the rest', async () => {
    const { text } = await render();
    assert.match(text, /Matches per day/, 'the trend is not on the page');
    assert.match(text, /28 days not watched/,
      'THE BOUNDARY IS THIS INDICATOR\'S OWN created_at. It was created yesterday, so 28 '
      + 'of the 30 days fall before it — a page borrowing the fleet boundary would report '
      + 'them as measured zeros it never measured');
    assert.match(text, /4 matches recorded in this window/);
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ 4. THE BODY, THE CAVEAT AND THE WRITE GATE.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the detail body renders every section it was handed', () => {
  it('⛔ the breakdowns, the observed values and the hit list all render', async () => {
    const { text } = await render();
    assert.match(text, /Where these matches were recorded/);
    assert.match(text, /Source address/, 'the field axis did not render');
    assert.match(text, /Destination address/,
      'dst_ip is absent from the read and must still show as a MEASURED ZERO');
    assert.match(text, /TFM-MH/, 'the by-firewall axis did not render');
    assert.match(text, /Values this indicator matched/);
    assert.match(text, /Recorded matches/);
  });

  it('⛔ the coverage caveat is on this page, and no blended figure is', async () => {
    const { text } = await render();
    assert.match(text, /What this watchlist can see/,
      'this is the screen where "no match recorded" about ONE indicator is read, which is '
      + 'the single most misreadable figure in the feature');
    assert.doesNotMatch(text, /blended/i,
      'the hostname and address coverage figures are never averaged');
  });

  it('⛔ the write actions render for manage_devices and NOT otherwise', async () => {
    const { text } = await render();
    assert.match(text, /Disable/, 'an admin holds manage_devices and must see the actions');

    // ⛔ A READER WITH `view_log_search` AND WITHOUT `manage_devices` CANNOT BE
    // CONSTRUCTED FROM THIS PRODUCT'S THREE ROLES — both capabilities belong to
    // `admin` and `super_admin` alike — so this arm is asserted by passing
    // `canWrite` directly to the component, which is the only way to reach it.
    // A gate that cannot be exercised is a gate nobody has tested.
    const Detail = require('../components/indicators/IndicatorDetail').default;
    const markup = renderToStaticMarkup(React.createElement(Detail, {
      indicator: { ...indicatorRow(), expiry: null, deleteVerdict: null },
      series: null,
      byFirewall: null,
      byField: null,
      observed: null,
      hits: null,
      hitSummary: null,
      absenceClaim: null,
      canWrite: false,
    }));
    assert.doesNotMatch(markup, />Disable</,
      'the actions rendered for a reader without manage_devices');
    assert.doesNotMatch(markup, />Delete</,
      'the delete button rendered for a reader without manage_devices');
  });

  it('⛔ the page title is the indicator, and the breadcrumb is not a heading', async () => {
    const { markup } = await render();
    assert.match(markup, /<h1[^>]*>192\.42\.116\.143<\/h1>/,
      'the indicator value must be the page h1 — PageHeader\'s titleAs defaults to h1 and '
      + 'this page does not override it');
    const h1s = (markup.match(/<h1/g) || []).length;
    assert.equal(h1s, 1,
      `${h1s} h1 elements rendered. The breadcrumb is PageHeader's eyebrow, which renders `
      + 'above the h1 — a breadcrumb built out of headings would break the outline it '
      + 'exists to clarify');
  });
});
