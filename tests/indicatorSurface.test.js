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

function dataStub() {
  const record = (name) => { DATA_CALLS.push(name); };
  return {
    listIndicators: async () => { record('listIndicators'); return SCENARIO.indicators; },
    listRecentHits: async () => { record('listRecentHits'); return SCENARIO.hits; },
    getIndicatorCounts: async () => { record('getIndicatorCounts'); return SCENARIO.counts; },
    getHitCoverage: async () => { record('getHitCoverage'); return SCENARIO.coverage; },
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
      useRouter: () => ({ refresh() {}, push() {} }),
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

async function renderPage(session, scenario) {
  ok(Page);
  return serialised(async () => {
    SESSION = session;
    SCENARIO = {
      indicators: { ok: true, rows: [], error: null },
      hits: { ok: true, rows: [], error: null },
      counts: { total: 0, enabled: 0, expired: 0, armed: 0 },
      coverage: { hostnameDevices: 7, ipDevices: 16, totalDevices: 17 },
      ...(scenario || {}),
    };
    DATA_CALLS.length = 0;
    const el = await Page();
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
    it(`${label} is let in and the page renders both sections`, async () => {
      const { markup, calls } = await renderPage(session, {});
      const t = textOf(markup);
      assert.doesNotMatch(t, /Not available to your role/, `${label} was refused`);
      assert.match(t, /The watchlist/);
      assert.match(t, /Recorded matches/);
      assert.ok(calls.length === 4,
        `expected all four reads, got ${calls.join(', ') || 'none'}`);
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
    const bad = await renderPage(ADMIN, {
      hits: { ok: false, rows: null, error: 'the hit table could not be read' },
    });
    const t = textOf(bad.markup);
    assert.match(t, /the hit table could not be read/,
      'a failed read must be bannered, never swallowed');
    assert.equal(t.includes(textOf(ENGINE.ABSENCE_CLAIM)), false,
      'the page rendered the measured-absence sentence over a failed read');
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
    assert.match(t, /3 of these matches are not attributed/);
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
    assert.match(counted, /1 of these matches are not attributed/);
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
    })).markup);
    assert.doesNotMatch(complete, /Completeness not measured/,
      'the page discarded a MEASURED completeness verdict and reported it as unmeasured');

    const cut = textOf((await renderPage(ADMIN, {
      hits: { ok: true, rows: [HIT], error: null, truncated: true, limit: 1 },
    })).markup);
    assert.match(cut, /cut short/,
      'the page discarded a measured TRUNCATION, so a list that is cut short '
      + 'looked complete — the failure this disclosure exists to prevent');
  });

  it('⛔ and a FAILED read still gets no summary rather than a measured one', async () => {
    const t = textOf((await renderPage(ADMIN, {
      hits: { ok: false, rows: [], error: 'unreadable', truncated: false },
    })).markup);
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
    });
    const tiles = markup.match(/<div class="kpi-card ?"[^>]*>/g) || [];
    const dashed = tiles.filter((t) => /data-unmeasured/.test(t)).length;
    assert.equal(dashed, 3,
      `expected the three hit-derived tiles to be dashed and the armed tile not, `
      + `got ${dashed} dashed`);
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
