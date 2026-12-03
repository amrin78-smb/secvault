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

// ⛔ THE COVERAGE READ'S OWN FAILURE CHANNEL, WHICH THIS PAGE NEVER READ.
// `getHitCoverage` carries no `ok` flag and no `error` string: it answers with
// null figures and pushes the cause into an `errors` ARRAY. Every banner test on
// this page is `ok === false`, so the one read whose failure matters most HERE —
// this is the screen where "no match recorded" is read about ONE indicator —
// sailed past all of them.
const COVERAGE_ERROR = 'stub: the coverage query could not be run';
let COVERAGE_ERRORS = [];
// `null` = the real capability matrix. See the rbac stub in installStubs.
const REAL_RBAC = require('../lib/rbac');
let WRITE_OVERRIDE = null;
// Overrides merged into the looked-up indicator row, for the delete verdict.
let ROW_OVERRIDE = null;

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
    ...(ROW_OVERRIDE || {}),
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
    // ⛔ `errors` IS THE SHAPE THE REAL READ ALWAYS RETURNS. A stub omitting the
    // key answers a shape production cannot produce, which is how a page that
    // never read that array passed every suite in this repository.
    getHitCoverage: async () => {
      log('getHitCoverage');
      if (COVERAGE_ERRORS === 'no-channel') {
        // The contract violation: a result that cannot say whether it failed.
        return { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 };
      }
      const failed = Array.isArray(COVERAGE_ERRORS) && COVERAGE_ERRORS.length > 0;
      return {
        hostnameDevices: failed ? null : 7,
        ipDevices: failed ? null : 16,
        totalDevices: failed ? null : 17,
        errors: COVERAGE_ERRORS,
      };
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
    // ⛔ A DELEGATING RBAC STUB, BECAUSE THE READ-ONLY SHAPE OF THIS PAGE IS
    // UNREACHABLE FROM ANY REAL ROLE. Both `view_log_search` and
    // `manage_devices` belong to `admin` and `super_admin` alike and `operator`
    // holds neither, so no session produces `canWrite === false` here — which is
    // why the suite below used to assert that arm by rendering the COMPONENT
    // directly, and said so. That proves the component honours the prop; it
    // cannot see whether the PAGE supplies it, so `canWrite={true}` as a literal
    // would have passed.
    // ⛔ WITH `WRITE_OVERRIDE === null` IT IS THE REAL FUNCTION, so the RBAC
    // suite above still runs against the shipping matrix, and only
    // `MANAGE_DEVICES` is overridable — the READ gate is never faked.
    '../../../../lib/rbac': fake(path.join(REPO, '.d.rbac.js'), {
      ...REAL_RBAC,
      can: (session, capability) => {
        if (WRITE_OVERRIDE !== null && capability === REAL_RBAC.MANAGE_DEVICES) {
          return WRITE_OVERRIDE;
        }
        return REAL_RBAC.can(session, capability);
      },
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

async function render({
  session = ADMIN,
  lookup = 'found',
  seriesOk = true,
  id = ID,
  coverageErrors = [],
  write = null,
  row = null,
} = {}) {
  assert.equal(loadError, null, `the page did not load: ${loadError && loadError.message}`);
  return serialised(async () => {
    SESSION = session;
    LOOKUP = lookup;
    SERIES_OK = seriesOk;
    // ⛔ RESET EVERY TIME. These live in module scope exactly as the session
    // does, and node:test runs the async subtests of different suites
    // CONCURRENTLY — a leak hands an unrelated suite a page whose write
    // affordances or coverage read were forced, which is a confident, plausible,
    // wrong failure.
    COVERAGE_ERRORS = coverageErrors;
    WRITE_OVERRIDE = write;
    ROW_OVERRIDE = row;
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

    // ⛔ THIS ARM USED TO BE ASSERTED AGAINST THE COMPONENT, AND SAID SO. A
    // reader with `view_log_search` and without `manage_devices` cannot be
    // constructed from this product's three roles, so the only way to reach the
    // read-only shape was to pass `canWrite: false` to `IndicatorDetail`
    // directly — which proves the COMPONENT honours the prop and can say nothing
    // about whether the PAGE supplies it. `canWrite={true}` as a literal passed.
    // It is now rendered THROUGH THE PAGE with the capability overridden; the
    // component-level render is kept below as the second half, because the two
    // assert different things.
    const { markup } = await render({ write: false });
    assert.doesNotMatch(markup, />Disable</,
      'the actions rendered for a reader without manage_devices, THROUGH THE PAGE — '
      + 'the page is not passing its own capability check through');
    assert.doesNotMatch(markup, />Delete</,
      'the delete button rendered for a reader without manage_devices');

    const Detail = require('../components/indicators/IndicatorDetail').default;
    const direct = renderToStaticMarkup(React.createElement(Detail, {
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
    assert.doesNotMatch(direct, />Disable</,
      'the component itself ignored canWrite: false');
    assert.doesNotMatch(direct, />Delete</);
  });

  // ───────────────────────────────────────────────────────────────────────────
  // ⛔ THE DELETE VERDICT'S HAND-OFF, WHICH WAS PINNED BY NOTHING.
  //
  // The page resolves `deleteRefusal()` per render and `IndicatorDetail` honours
  // whatever verdict it is given — both halves tested, neither able to see the
  // wire between them. Dropping it leaves a destructive control armed over
  // recorded evidence that cannot be rebuilt once the raw logs expire.
  // ───────────────────────────────────────────────────────────────────────────
  describe('⛔ the page hands the detail body its delete verdict', () => {
    it('⛔ recorded evidence REFUSES the delete, with the engine\'s own sentence', async () => {
      const { markup, text } = await render({ row: { hitRows: 9, hitCount: 5511 } });
      assert.match(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
        'the Delete button was ENABLED over 9 rows of recorded evidence');
      const ENGINE = require('../lib/engines/indicatorWatchlist');
      assert.ok(text.includes(ENGINE.deleteRefusal({ hitRows: 9, hitMatches: 5511 }).reason),
        'the sentence on screen is not the engine\'s own, so the button and the route '
        + 'can give an operator two different reasons for one refusal');

      // ⛔ AND THE TWO FIGURES ARE THE RIGHT WAY ROUND, WHICH THEY WERE NOT.
      // `hitRows` is the grain-row count the FK refuses on; `hitCount` is the SUM
      // of matches. The page passed only the second, under `deleteRefusal`'s
      // legacy `hitCount` alias for the FIRST — so production's 9 rows carrying
      // 5,511 matches rendered as "5511 rows of recorded evidence". The gate was
      // always right and only the figure was wrong, which is exactly why no
      // assertion about `allowed` could see it.
      assert.match(text, /9 rows of recorded evidence/,
        'the exact row count is not the figure on screen');
      assert.match(text, /recording 5511 matches/,
        'the match count is missing, and it is what makes the refusal persuasive');
      assert.doesNotMatch(text, /5511 rows/,
        'the match sum is printed as a row count, three orders of magnitude out');
    });

    it('⛔ a MEASURED ZERO permits it — the verdict is not a blanket refusal', async () => {
      const { markup } = await render({ row: { hitRows: 0, hitCount: 0 } });
      assert.match(markup, />Delete</, 'the Delete control is missing entirely');
      assert.doesNotMatch(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
        'an indicator with a measured zero recorded matches could not be deleted — a '
        + 'verdict that always refuses is indistinguishable from no verdict at all');
    });

    it('⛔ COULD NOT MEASURE: an unreadable count refuses, with its OWN sentence', async () => {
      const { markup, text } = await render({ row: { hitRows: null, hitCount: null } });
      assert.match(markup, /<button[^>]*disabled[^>]*>Delete<\/button>/,
        '"we cannot tell how much evidence this holds" is not a reason to destroy it');
      assert.match(text, /could not count the matches/,
        'the unreadable-count refusal has its own sentence — it sends the operator to '
        + 'retry, where the recorded-evidence refusal sends them to disable instead');
    });
  });

  // ───────────────────────────────────────────────────────────────────────────
  // ⛔ THE COVERAGE READ'S FAILURE, ON THE SCREEN WHERE IT MATTERS MOST.
  // ───────────────────────────────────────────────────────────────────────────
  describe('⛔ a failed coverage read is bannered here too', () => {
    it('⛔ the reason is named on screen', async () => {
      const { text } = await render({ coverageErrors: [COVERAGE_ERROR] });
      assert.ok(text.includes(COVERAGE_ERROR),
        'this is the screen where "no match recorded" is read about ONE indicator, and '
        + 'the coverage figures are the only thing standing between that and an '
        + 'all-clear. A failed coverage query rendered as two em-dashes and nothing else');
      assert.match(text, /unknown share of the fleet/,
        'the banner did not say what an unreadable coverage figure costs');
      assert.match(text, /coverage not measured/,
        'the panel must still state the gap in place as well as in the banner');
      assert.doesNotMatch(text, /reaches 0 of/,
        'an unread coverage figure rendered as zero, a fabricated measurement');
    });

    it('⛔ a read that cannot say whether it failed is not a clean read', async () => {
      const { text } = await render({ coverageErrors: 'no-channel' });
      assert.match(text, /could not be read/,
        'a coverage result with no errors channel was read as healthy — reading a '
        + 'missing field as a clean bill of health is the hit_count DEFAULT 0 bug in '
        + 'another column');
    });

    it('⛔ a healthy coverage read banners nothing', async () => {
      const { text } = await render();
      assert.doesNotMatch(text, /unknown share of the fleet/,
        'a banner over a healthy read is one an operator learns to ignore');
      assert.match(text, /reaches 7 of 17 firewalls/);
      assert.match(text, /reaches 16 of 17 firewalls/);
    });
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
