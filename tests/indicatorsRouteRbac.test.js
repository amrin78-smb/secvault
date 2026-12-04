'use strict';

// tests/indicatorsRouteRbac.test.js
//
// ⛔ THE AUTHORISATION ON `/api/indicators` AND `/api/indicators/[id]`, ASSERTED
// AS AN OUTCOME: this file CALLS the real exported handlers with a real
// `lib/rbac` and a stubbed session, and reads the status and the body that come
// back.
//
// ⛔ IT EXISTS BECAUSE FIVE ONE-TOKEN MUTATIONS SURVIVED `npm test` COMPLETELY
// GREEN. Measured on this tree, each on its own:
//
//   1. drop the `!` in `if (!can(session, VIEW_LOG_SEARCH))` in the GET — the
//      whole fleet's `src_user` / `src_ip` / `dst_ip` / observed-hostname rows
//      are served to every signed-in account WITHOUT `view_log_search`, and
//      every account that HAS it is refused. Both halves wrong at once, and the
//      second is the one somebody would report, so the leak gets fixed last.
//   2. the same drop in `POST` — any account without `manage_devices` adds an
//      indicator, which changes what the collector matches at ingest.
//   3. the same drop in `PATCH` — any such account edits or disables one, and
//      disabling is how matching is stopped.
//   4. the same drop in `DELETE` — any such account removes one.
//   5. `if (result.restricted)` → `if (!result.restricted)` in `DELETE` — the
//      evidence refusal becomes a raw 500 and every ordinary successful delete
//      answers 409 claiming evidence that does not exist. The 409 is the whole
//      reason that file is careful: `indicator_hits` is `ON DELETE RESTRICT`
//      because a hit row is eventually the only record that an indicator was
//      ever seen on this fleet.
//
// ⛔ WHY NOTHING ELSE COULD SEE THEM.
//
//   · `tests/indicatorsRoute.test.js` executes the real DATA LAYER — where
//     409-vs-500, constraint-by-name and null-not-zero are decided — and then
//     SOURCE-SCANS the two routes, because its own header recorded that an ESM
//     route importing `next-auth/next` "cannot be `require`d from a CommonJS
//     test". ⛔ THAT REASON IS FALSE, and this file is the counter-example:
//     `tests/indicatorsPageWindow.test.js` has loaded an ESM+JSX page through an
//     SWC compile hook since v2.244.0. The scan is satisfied by all five
//     mutations above — `can(session, VIEW_LOG_SEARCH)` matches whether or not
//     a `!` precedes it, and `result.restricted` matches whether or not a `!`
//     precedes it, at the same character offsets, so the ordering assertions
//     beside it still pass too.
//   · `scripts/apiSweep.js` probes with ONE super_admin account, so a genuine
//     403 is unproducible there by construction; its own header says so.
//   · `tests/rbac.test.js` pins the capability MATRIX and never calls a route,
//     so it cannot see which capability a route asks for, or whether it asks.
//
// ⛔ A SOURCE SCAN WAS CONSIDERED AND REFUSED, AND NOT ON PRINCIPLE — IT WAS
// MEASURED INERT AGAINST THE EXACT DEFECT. `assert.match(src, /!can\(/)` is
// satisfied by a comment mentioning the identifier and by any OTHER `!can(` in
// the same file, which both route files have. CLAUDE.md records this trap four
// times over: a `useFocusTrap` check passing on a file that imports it and
// never calls it, a device-scope check believing a comment, a `RISK_MARK[tier]`
// check matching the marker's own text, and
// `tests/fixedVersionFromRanges.test.js` section 3 both failing on a harmless
// hoist and surviving `THEN advisories.…` → `THEN EXCLUDED.…`.
//
// ⛔ `lib/rbac.js` IS REAL AND SO ARE THE ROLE NAMES. The point is that the
// matrix and the route decide TOGETHER: a stubbed `can()` would pin only that
// the route calls something, and `operator` — which holds neither
// `view_log_search` nor `manage_devices` — is the interesting role precisely
// because the real matrix says so. The four preconditions in the first suite
// below assert that against the real matrix, so if a capability is ever granted
// to `operator` this file fails loudly instead of going vacuously green.
//
// ⛔ ONLY WHAT CANNOT RUN IS SUBSTITUTED: the session, the pool, the data layer,
// the licence verdict and the audit log. `lib/rbac`, `lib/apiUtils` and
// `lib/engines/indicatorWatchlist` (the sentences, the armed state, the
// coverage note) are the shipping modules.
//
// ⛔ THE POOL STUB THROWS ON ANY QUERY, so a route that reached the database
// directly rather than through the data layer would fail here rather than pass
// quietly.
//
// This file asserts NOTHING about row shapes, SQL, filter validation or the
// data layer's own verdicts — `tests/indicatorsRoute.test.js` owns all of that
// and is not duplicated here. What is new is the ROUTE's mapping from a session
// and a verdict to a status code and a body.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');
const COLLECTION_REL = 'app/api/indicators/route.js';
const ITEM_REL = 'app/api/indicators/[id]/route.js';

// ── the real policy ─────────────────────────────────────────────────────────
const {
  can,
  SUPER_ADMIN_ROLE,
  ADMIN_ROLE,
  OPERATOR_ROLE,
  MANAGE_DEVICES,
  VIEW_LOG_SEARCH,
} = require('../lib/rbac');

// ── harness ─────────────────────────────────────────────────────────────────
//
// The SWC compile hook from tests/indicatorsPageWindow.test.js, minus JSX: the
// route files are ESM with no React in them.

function installCompileHook() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: { parser: { syntax: 'ecmascript', jsx: false }, target: 'es2020' },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}

const UUID = '11111111-2222-4333-8444-555555555555';

/** Module-scope switches. One handler call at a time — see `serialised`. */
let SESSION = null;
let LICENCE_BLOCK = null;
let DELETE_RESULT = { ok: true };
let UPDATE_RESULT = null;
let CREATE_RESULT = null;
const CALLS = [];

function record(name) {
  return (...args) => {
    CALLS.push({ name, args });
    return undefined;
  };
}

/**
 * ⛔ THE REAL DATA MODULE'S EXPORTS, SPREAD, WITH ONLY THE SIX READS AND THREE
 * WRITES OVERRIDDEN. `MAX_HIT_LIMIT`, `INDICATOR_LIMIT`, `OFFSET_CEILING` and
 * `PATCHABLE` are what the routes validate against, and a hand-written copy of
 * them here would be a second definition free to drift from the one that ships.
 */
function dataStub() {
  const real = require('../lib/engines/indicatorWatchlistData');
  const noteAndReturn = (name, value) => async (...args) => {
    CALLS.push({ name, args });
    return typeof value === 'function' ? value(...args) : value;
  };
  return {
    ...real,
    listIndicators: noteAndReturn('listIndicators', {
      ok: true, rows: [], error: null, truncated: false, limit: 25, offset: 0, total: 0,
    }),
    listRecentHits: noteAndReturn('listRecentHits', {
      ok: true, rows: [], error: null, truncated: false,
    }),
    listIndicatorSources: noteAndReturn('listIndicatorSources', {
      ok: true, rows: [], error: null,
    }),
    getIndicatorCounts: noteAndReturn('getIndicatorCounts', {
      total: 0, enabled: 0, expired: 0, armed: 0,
    }),
    // ⛔ THE READ ROW 86c ADDED (v2.244.4), defaulting to a HEALTHY,
    // recently-loaded watchlist. Every scenario in this file predates it;
    // defaulting it to `never_loaded` would put a red "nothing is being matched
    // at ingest" banner on all of them, so a test about something else would be
    // asserting over a page reporting an unrelated outage.
    getIndicatorIngestState: async () => ({
      ok: true,
      row: { state: 'loaded', armed: 3, loaded_at: new Date(Date.now() - 60000).toISOString() },
    }),
    getHitTotals: noteAndReturn('getHitTotals', {
      hitRows: 0, totalMatches: 0, distinctIndicators: 0,
      distinctFirewalls: 0, unattributed: 0, error: null,
    }),
    getHitCoverage: noteAndReturn('getHitCoverage', {
      hostnameDevices: 7, ipDevices: 16, totalDevices: 17,
    }),
    createIndicator: noteAndReturn('createIndicator', () => (
      CREATE_RESULT || { ok: true, id: UUID }
    )),
    updateIndicator: noteAndReturn('updateIndicator', () => (
      UPDATE_RESULT || { ok: true, row: { type: 'ip', value: '1.2.3.4' }, changed: ['isEnabled'] }
    )),
    deleteIndicator: noteAndReturn('deleteIndicator', () => DELETE_RESULT),
  };
}

/**
 * ⛔ BOTH RELATIVE SPELLINGS OF EVERY STUBBED SPECIFIER. The collection route
 * sits one directory above the item route, so it says `../../../lib/db` where
 * the item route says `../../../../lib/db`. `Module._resolveFilename` is keyed
 * on the request STRING, so a map holding only one depth would silently load
 * the real module in the other route — and the real `productLicenseData` would
 * then query the pool, whose stub throws, turning an authorisation test into an
 * unrelated failure.
 */
function installStubs() {
  const fake = (id, exports) => {
    const m = new Module(id, null);
    m.filename = id;
    m.loaded = true;
    m.exports = exports;
    Module._cache[id] = m;
    return id;
  };

  const ids = {
    nextauth: fake(path.join(REPO, '.rbac.nextauth.js'), {
      getServerSession: async () => SESSION,
    }),
    authRoute: fake(path.join(REPO, '.rbac.authroute.js'), { authOptions: {} }),
    db: fake(path.join(REPO, '.rbac.db.js'), {
      pool: {
        query: async () => {
          throw new Error('a route must not query the pool directly');
        },
      },
    }),
    licence: fake(path.join(REPO, '.rbac.licence.js'), {
      licenceBlockForWrite: async () => {
        CALLS.push({ name: 'licenceBlockForWrite', args: [] });
        return LICENCE_BLOCK;
      },
    }),
    activity: fake(path.join(REPO, '.rbac.activity.js'), { logActivity: record('logActivity') }),
    data: fake(path.join(REPO, '.rbac.data.js'), dataStub()),
  };

  const map = {
    'next-auth/next': ids.nextauth,
    'next-auth': ids.nextauth,
    '../auth/[...nextauth]/route': ids.authRoute,
    '../../auth/[...nextauth]/route': ids.authRoute,
    '../../../lib/db': ids.db,
    '../../../../lib/db': ids.db,
    '../../../lib/productLicenseData': ids.licence,
    '../../../../lib/productLicenseData': ids.licence,
    '../../../lib/activityLog': ids.activity,
    '../../../../lib/activityLog': ids.activity,
    '../../../lib/engines/indicatorWatchlistData': ids.data,
    '../../../../lib/engines/indicatorWatchlistData': ids.data,
  };

  const origResolve = Module._resolveFilename;
  Module._resolveFilename = function (req, ...rest) {
    if (map[req]) return map[req];
    return origResolve.call(this, req, ...rest);
  };
}

let collection = null;
let item = null;
let loadError = null;

try {
  installCompileHook();
  installStubs();
  collection = require(`../${COLLECTION_REL}`);
  item = require(`../${ITEM_REL}`);
} catch (err) {
  loadError = err;
}

// ⛔ ONE HANDLER CALL AT A TIME. The session lives in module scope and
// node:test runs the async subtests of different suites CONCURRENTLY, which the
// two neighbouring indicator suites both record as the first thing they got
// wrong — producing a confident, plausible, wrong failure.
let gate = Promise.resolve();
function serialised(fn) {
  const run = gate.then(fn, fn);
  gate = run.then(() => {}, () => {});
  return run;
}

const sessionFor = (role) => (role === null
  ? null
  : { user: { id: 'u1', name: 'tester', role, provider: 'local' } });

/** Call a handler with a session, and read status + parsed body back. */
function callWith(role, invoke, { licence = null } = {}) {
  assert.equal(loadError, null, `the routes did not load: ${loadError && loadError.stack}`);
  return serialised(async () => {
    SESSION = sessionFor(role);
    LICENCE_BLOCK = licence;
    CALLS.length = 0;
    const res = await invoke();
    let body = null;
    try {
      body = await res.json();
    } catch {
      body = null;
    }
    return { status: res.status, body, calls: CALLS.map((c) => c.name) };
  });
}

const get = (role, qs = '', opts) => callWith(
  role,
  () => collection.GET(new Request(`https://x.test/api/indicators${qs}`)),
  opts
);

const post = (role, body = { type: 'ip', value: '203.0.113.9' }, opts) => callWith(
  role,
  () => collection.POST(new Request('https://x.test/api/indicators', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })),
  opts
);

const patch = (role, body = { isEnabled: false }, opts) => callWith(
  role,
  () => item.PATCH(
    new Request(`https://x.test/api/indicators/${UUID}`, {
      method: 'PATCH',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    }),
    { params: { id: UUID } }
  ),
  opts
);

const del = (role, opts) => callWith(
  role,
  () => item.DELETE(
    new Request(`https://x.test/api/indicators/${UUID}`, { method: 'DELETE' }),
    { params: { id: UUID } }
  ),
  opts
);

/** The data-layer functions a GET must reach once it is allowed through. */
const READS = ['listIndicators', 'listRecentHits', 'getIndicatorCounts',
  'getHitCoverage', 'getHitTotals', 'listIndicatorSources'];
const WRITES = ['createIndicator', 'updateIndicator', 'deleteIndicator'];

const touchedAny = (calls, names) => calls.some((n) => names.includes(n));

/**
 * ⛔ THE 403 BODY MUST NAME THE MISSING CAPABILITY. CLAUDE.md records why:
 * "Forbidden — admin role required" became actively misleading once three roles
 * existed, so `forbiddenResponse` names the authority and the route has to pass
 * it the right one. A 403 that named the WRONG capability would send an
 * administrator to grant the wrong thing, and a bare status check cannot see it.
 */
function assertRefusal(res, capability, why) {
  assert.equal(res.status, 403, why);
  assert.equal(res.body && res.body.required, capability,
    `the 403 body must carry required: "${capability}" — ${why}`);
  assert.match(String(res.body && res.body.error), new RegExp(capability),
    `the 403 sentence must name "${capability}" rather than a role — ${why}`);
}

// ─────────────────────────────────────────────────────────────────────────────
describe('the harness loaded the real routes, and the real matrix still makes operator the interesting role', () => {
  it('both route modules exported their handlers', () => {
    assert.equal(loadError, null, `the routes did not load: ${loadError && loadError.stack}`);
    assert.equal(typeof collection.GET, 'function');
    assert.equal(typeof collection.POST, 'function');
    assert.equal(typeof item.PATCH, 'function');
    assert.equal(typeof item.DELETE, 'function');
  });

  it('⛔ PRECONDITION: operator holds NEITHER capability in the real matrix', () => {
    const operator = sessionFor(OPERATOR_ROLE);
    assert.equal(can(operator, VIEW_LOG_SEARCH), false,
      'if operator is ever granted view_log_search, every refusal assertion below '
      + 'becomes vacuous — fix this file in the same commit as the matrix');
    assert.equal(can(operator, MANAGE_DEVICES), false,
      'if operator is ever granted manage_devices, every write refusal below becomes vacuous');
  });

  it('⛔ PRECONDITION: admin and super_admin hold both, so the allow assertions are real', () => {
    for (const role of [SUPER_ADMIN_ROLE, ADMIN_ROLE]) {
      assert.equal(can(sessionFor(role), VIEW_LOG_SEARCH), true, `${role} must hold view_log_search`);
      assert.equal(can(sessionFor(role), MANAGE_DEVICES), true, `${role} must hold manage_devices`);
    }
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ MUTATION 1: the GET's capability gate.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ GET /api/indicators is gated on view_log_search — these rows carry src_user, src_ip and requested URLs', () => {
  it('⛔ NO SESSION IS 401, and nothing is read', async () => {
    const res = await get(null);
    assert.equal(res.status, 401, 'an unauthenticated read must be refused');
    assert.notEqual(res.status, 403,
      '401 and 403 are different answers: "we do not know who you are" and "you may not" '
      + 'send an operator to different places');
    assert.equal(touchedAny(res.calls, READS), false,
      'the refusal must come BEFORE the reads — a 401 carrying a completed query has '
      + 'already touched the data it refused to serve');
  });

  it('⛔ AN OPERATOR IS REFUSED, and the 403 names view_log_search', async () => {
    const res = await get(OPERATOR_ROLE);
    assertRefusal(res, VIEW_LOG_SEARCH,
      'an operator reached the whole fleet\'s matched traffic: src_user, src_ip, dst_ip '
      + 'and the observed hostname. This is the identical disclosure /api/logs/search is '
      + 'gated for');
    assert.equal(touchedAny(res.calls, READS), false,
      'no read may run for a refused caller');
  });

  it('⛔ AN UNRECOGNISED AND A NULL ROLE ARE REFUSED TOO — the gate fails closed', async () => {
    for (const role of ['viewer', 'wat', '']) {
      const res = await get(role === '' ? null : role);
      assert.ok(res.status === 403 || res.status === 401,
        `role ${JSON.stringify(role)} must not be served: got ${res.status}`);
      assert.equal(touchedAny(res.calls, READS), false,
        `role ${JSON.stringify(role)} reached the reads`);
    }
  });

  it('⛔ AN ADMIN AND A SUPER_ADMIN ARE SERVED, and the reads actually run', async () => {
    for (const role of [ADMIN_ROLE, SUPER_ADMIN_ROLE]) {
      const res = await get(role);
      assert.notEqual(res.status, 403,
        `${role} holds view_log_search and was refused — a gate stricter than the policy `
        + 'reads as a broken product rather than as a boundary');
      assert.equal(res.status, 200, `${role} must be served: got ${res.status}`);
      for (const read of READS) {
        assert.ok(res.calls.includes(read),
          `${role} was answered 200 without ${read} ever running — the payload would be `
          + 'a 200 describing nothing');
      }
    }
  });

  it('⛔ a served payload still carries the engine\'s own sentences, so a 200 is a real answer', async () => {
    const res = await get(ADMIN_ROLE);
    assert.equal(res.status, 200);
    assert.equal(typeof res.body.claim, 'string');
    assert.equal(typeof res.body.absence, 'string');
    assert.ok(res.body.filters, 'the applied filters must be echoed back');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ MUTATIONS 2, 3 AND 4: the three write gates.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ every write on the watchlist is gated on manage_devices — an indicator changes what the collector matches at ingest', () => {
  const cases = [
    ['POST /api/indicators', (role, opts) => post(role, undefined, opts), 'createIndicator', 201],
    ['PATCH /api/indicators/[id]', (role, opts) => patch(role, undefined, opts), 'updateIndicator', 200],
    ['DELETE /api/indicators/[id]', (role, opts) => del(role, opts), 'deleteIndicator', 200],
  ];

  for (const [name, invoke, writeFn, okStatus] of cases) {
    it(`⛔ ${name}: AN OPERATOR IS REFUSED and nothing is written`, async () => {
      const res = await invoke(OPERATOR_ROLE);
      assertRefusal(res, MANAGE_DEVICES, `${name} accepted a write from an operator`);
      assert.equal(res.calls.includes(writeFn), false,
        `${name} reached ${writeFn} for a caller without manage_devices`);
    });

    it(`⛔ ${name}: NO SESSION IS REFUSED and nothing is written`, async () => {
      // ⛔ 403, not 401, and that is the current, correct behaviour rather than
      // an oversight: these verbs hold no separate `if (!session)` branch, so an
      // unauthenticated caller fails the capability check. `middleware.js`
      // answers 401 for an unauthenticated API call long before this point. What
      // matters here is that the write DOES NOT HAPPEN.
      const res = await invoke(null);
      assert.equal(res.status, 403, `${name} must refuse an unauthenticated write`);
      assert.equal(res.body && res.body.required, MANAGE_DEVICES);
      assert.equal(res.calls.includes(writeFn), false,
        `${name} wrote to the watchlist with no session at all`);
    });

    it(`⛔ ${name}: AN ADMIN AND A SUPER_ADMIN ARE ALLOWED THROUGH to the write`, async () => {
      for (const role of [ADMIN_ROLE, SUPER_ADMIN_ROLE]) {
        const res = await invoke(role);
        assert.notEqual(res.status, 403,
          `${name}: ${role} holds manage_devices and was refused`);
        assert.equal(res.status, okStatus, `${name}: ${role} expected ${okStatus}, got ${res.status}`);
        assert.ok(res.calls.includes(writeFn),
          `${name}: ${role} was answered ${okStatus} without ${writeFn} running at all`);
      }
    });

    it(`⛔ ${name}: RBAC OUTRANKS THE LICENCE GUARD, and the body is what proves which fired`, async () => {
      // Both guards answer 403, so the STATUS cannot tell them apart — the body
      // can. CLAUDE.md's rule: "RBAC first, because 'you may not do this'
      // outranks 'this costs more'." A licence lapse must never be able to
      // present itself as the reason an operator was refused, and a refused
      // operator must never be told to renew a subscription.
      const licence = {
        status: 403,
        body: { error: 'Subscription expired', code: 'LICENSE_EXPIRED', licenseStatus: 'expired' },
      };
      const refused = await invoke(OPERATOR_ROLE, { licence });
      assert.equal(refused.body && refused.body.required, MANAGE_DEVICES,
        `${name}: an operator was handed the LICENCE refusal — the licence guard ran first, `
        + 'and it fails OPEN, so an unreadable licence state would have let the write through');
      assert.equal(refused.body && refused.body.code, undefined);
      assert.equal(refused.calls.includes('licenceBlockForWrite'), false,
        `${name}: the licence guard ran for a caller who was never authorised`);

      // ⛔ And the licence guard IS wired, so the assertion above is not vacuous.
      const admin = await invoke(ADMIN_ROLE, { licence });
      assert.equal(admin.status, 403);
      assert.equal(admin.body && admin.body.code, 'LICENSE_EXPIRED',
        `${name}: the licence block never reached the response, so the ordering test above `
        + 'would pass with no licence guard at all');
      assert.equal(admin.calls.includes(writeFn), false,
        `${name}: the write ran despite a licence block`);
    });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ MUTATION 5: the DELETE's verdict chain.
//
// `tests/indicatorsRoute.test.js` proves what `deleteIndicator` DECIDES and
// then source-scans this route for the order of its branches. The scan is
// satisfied by `if (!result.restricted)`: the identifier is still there, at the
// same offset, and `status: 409` still precedes `status: 500`. So the mapping
// from a verdict to a status code is asserted here by CALLING the handler.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ DELETE maps the data layer\'s verdict to the right status, and the evidence refusal is never a 500', () => {
  it('⛔ A RESTRICTED DELETE IS 409, naming the evidence and offering disable', async () => {
    DELETE_RESULT = {
      restricted: true,
      error: 'This indicator holds 23 row(s) of recorded evidence',
      offer: 'Disable it instead (is_enabled = false)',
      hitRows: 23,
      hitCount: 41,
    };
    const res = await del(ADMIN_ROLE);
    assert.equal(res.status, 409,
      'the database refused for a reason the operator can act on; a 500 reaches them as a '
      + 'foreign-key error naming an internal table, which is what this route exists to replace');
    assert.notEqual(res.status, 500);
    assert.equal(res.body.restricted, true);
    assert.equal(res.body.hitRows, 23, 'the evidence count must reach the caller');
    assert.ok(res.body.offer, 'the refusal must name the alternative the schema itself offers');
    assert.ok(res.calls.includes('logActivity'),
      'a refused delete is the audit line an auditor reads for: somebody tried to destroy '
      + 'evidence and was stopped');
    DELETE_RESULT = { ok: true };
  });

  it('⛔ AN ORDINARY SUCCESSFUL DELETE IS 200 — never a 409 claiming evidence that does not exist', async () => {
    DELETE_RESULT = { ok: true };
    const res = await del(ADMIN_ROLE);
    assert.equal(res.status, 200, 'an indicator with no hits must simply be deleted');
    assert.equal(res.body.ok, true);
    assert.notEqual(res.status, 409,
      'a 409 here tells the operator the indicator holds evidence it does not hold, and the '
      + 'row is gone or not depending on a branch that was never taken');
    assert.equal(res.body.restricted, undefined);
  });

  it('⛔ AN UNREADABLE EVIDENCE COUNT IS STILL A 409, with hitRows NULL and never 0', async () => {
    DELETE_RESULT = {
      restricted: true,
      error: 'The recorded-match count could not be read, so the delete was not attempted',
      offer: 'Disable it instead',
      hitRows: null,
      hitCount: null,
    };
    const res = await del(ADMIN_ROLE);
    assert.equal(res.status, 409, 'it fails closed: an uncountable evidence set is not an empty one');
    assert.equal(res.body.hitRows, null,
      'a 0 here would claim no evidence exists inside the refusal raised because it does');
    DELETE_RESULT = { ok: true };
  });

  it('⛔ A MISSING INDICATOR IS 404, read before the refusal branch', async () => {
    DELETE_RESULT = { notFound: true };
    const res = await del(ADMIN_ROLE);
    assert.equal(res.status, 404);
    DELETE_RESULT = { ok: true };
  });

  it('⛔ A GENUINE FAILURE IS 500 — the one case where that is the honest answer', async () => {
    DELETE_RESULT = { ok: false, error: 'stub: the delete failed' };
    const res = await del(ADMIN_ROLE);
    assert.equal(res.status, 500);
    assert.equal(res.calls.includes('logActivity'), false,
      'nothing was deleted, so nothing may be recorded as deleted');
    DELETE_RESULT = { ok: true };
  });
});
