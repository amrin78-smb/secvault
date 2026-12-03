'use strict';

// tests/indicatorsRoute.test.js — pins lib/engines/indicatorWatchlistData.js
// (the watchlist's data layer) and the two API routes over it.
//
// WHY THIS FILE EXISTS: this feature's ordinary healthy state is ZERO ROWS. A
// clean fleet produces no hits, nothing is written unless an indicator matches,
// and an operator who has not curated anything has no indicators either. So
// EVERY failed read in this module produces the same screen as a correct
// measurement unless it is told apart here, and the one that reads as an
// all-clear is the failure. That is the case tests/README.md names, and it is
// the centre of every group below: a throwing query must never look like a
// quiet fleet, and a count that did not arrive must never arrive as 0.
//
// ⛔ NO DATABASE. Every function under test only ever calls
// `pool.query(sql, params)`, so each test hands it a stub that RECORDS the
// statement and parameters it was given and returns canned rows — the
// convention configRetention.test.js established and changeOutcomeData.test.js
// follows. That gives two independent things to pin: the SQL that is built, and
// how the result is interpreted.
//
// SQL assertions match a meaningful FRAGMENT, never a whole statement, so a
// legitimate reformat is a one-line test update while a REMOVED guarantee still
// fails loudly.
//
// ⛔ WHAT THIS FILE CAN AND CANNOT EXECUTE, STATED RATHER THAN IMPLIED. The two
// route files are ESM and import `next-auth/next` plus the NextAuth route, so
// they cannot be `require`d from a CommonJS test — the same limitation
// tests/reportRoute.test.js and tests/dataDirAcl.test.js record about their own
// subjects. Groups 1-9 EXECUTE the real data layer, where every decision that
// matters lives: 409-vs-500, constraint-by-name, null-not-zero, the LEFT JOIN,
// truncation. Group 10 is a SOURCE SCAN over the routes, which carry only the
// mapping from those verdicts to a status code — and it reads comment-stripped
// source, because this repo has repeatedly watched a scan satisfied by the very
// comment explaining the thing it was hunting.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const D = require('../lib/engines/indicatorWatchlistData');
const {
  listIndicators,
  listRecentHits,
  getIndicatorCounts,
  getHitCoverage,
  createIndicator,
  updateIndicator,
  deleteIndicator,
  ARMED_PREDICATE_SQL,
  EXPIRED_PREDICATE_SQL,
  EXPIRED_AMONG_ENABLED_SQL,
  HOSTNAME_FIELDS,
  IP_FIELDS,
  PATCHABLE,
  PREFIX_CEILING,
  HOSTNAME_PREFIX_TYPE,
  REQUIRED_NORMALISED,
  missingNormalised,
  DEFAULT_HIT_LIMIT,
  MAX_HIT_LIMIT,
  INDICATOR_LIMIT,
  HIT_INDICATOR_FK,
  INDICATOR_UNIQUE,
  isHitEvidenceRestriction,
  isDuplicateIndicator,
  INDICATOR_SELECT_SQL,
} = D;

const { MATCHED_FIELDS, INDICATOR_TYPES } = require('../lib/syslog/indicatorMatch');
// ⛔ THE REAL ENGINE, not a stand-in. The count semantics below exist only
// because of what `describeArmedState` does with them, so the assertion that
// those figures are readable has to be made against the function that reads
// them.
const { describeArmedState, deleteRefusal, validateIndicatorInput } = require('../lib/engines/indicatorWatchlist');

const ROOT = path.join(__dirname, '..');
const DATA_PATH = path.join(ROOT, 'lib', 'engines', 'indicatorWatchlistData.js');
const COLLECTION_ROUTE_PATH = path.join(ROOT, 'app', 'api', 'indicators', 'route.js');
const ITEM_ROUTE_PATH = path.join(ROOT, 'app', 'api', 'indicators', '[id]', 'route.js');

// ⛔ EVERY 'must NOT contain' ASSERTION BELOW RUNS AGAINST COMMENT-STRIPPED
// SOURCE. The files under test document, in prose, several things they must
// never do — "never `now()` in the SQL", "never an inner join", "never
// `created_by` in the SET list" — so a raw-text scan would be satisfied by the
// paragraph forbidding the thing. Stripping is crude on purpose and only ever
// feeds a doesNotMatch, where over-removal can lose coverage but can never
// invent a failure.
const BLOCK_COMMENT = new RegExp('/\\*[\\s\\S]*?\\*/', 'g');
const LINE_COMMENT = new RegExp('(^|[\\s{(;,])//[^\\n]*', 'gm');
const stripComments = (src) =>
  String(src).replace(BLOCK_COMMENT, ' ').replace(LINE_COMMENT, '$1 ');

const DATA_CODE = stripComments(fs.readFileSync(DATA_PATH, 'utf8'));
const COLLECTION_CODE = stripComments(fs.readFileSync(COLLECTION_ROUTE_PATH, 'utf8'));
const ITEM_CODE = stripComments(fs.readFileSync(ITEM_ROUTE_PATH, 'utf8'));

// --------------------------------------------------------------------------
// Stub pool
// --------------------------------------------------------------------------

/**
 * ⛔ THE STUB ROUTES ON THE STATEMENT, AND THE ORDER IS LOAD-BEARING. Four of
 * these statements name `indicator_hits` and two name `devices`, so a route
 * keyed on a table alone would hand one read's fixture to another and every
 * assertion downstream would be measuring the stub rather than the code.
 * The narrowest discriminators are checked first.
 *
 * An unrouted statement returns NO rows deliberately: a query this file has not
 * thought about must read as "nothing there" rather than inherit another
 * source's fixture.
 *
 * A fixture that is an Error is THROWN, which is how every failed-read case
 * below is driven.
 */
function stubPool(fixtures = {}) {
  const calls = [];
  const give = (v) => {
    if (v instanceof Error) throw v;
    if (v === 'NO_ROWS_ARRAY') return { rowCount: 0 };
    const rows = (v || []).map((r) => ({ ...r }));
    return { rows, rowCount: rows.length };
  };
  return {
    calls,
    async query(sql, params) {
      const text = String(sql);
      calls.push({ sql: text, params });
      if (/DELETE\s+FROM\s+threat_indicators/i.test(text)) return give(fixtures.del);
      if (/INSERT\s+INTO\s+threat_indicators/i.test(text)) return give(fixtures.insert);
      if (/UPDATE\s+threat_indicators/i.test(text)) return give(fixtures.update);
      // ⛔ MATCHED ON THE UN-ALIASED `sum(hit_count)`, WHICH IS UNIQUE TO
      // `countHitsFor`. It used to match `AS hit_rows FROM indicator_hits`,
      // which broke the moment that statement grew a second column — the stub
      // then fell through to `give([])`, `countHitsFor` saw no row, and
      // `deleteIndicator` correctly failed CLOSED, so nine tests failed for a
      // reason that had nothing to do with what they assert. Every other
      // `sum()` over this column in the module carries a table alias
      // (`sum(h.hit_count)` / `sum(x.hit_count)`), so this cannot collide with
      // the LATERAL roll-up or the source grouping.
      if (/sum\(hit_count\)\s+AS\s+total_matches/i.test(text)) return give(fixtures.hitCount);
      if (/hostname_devices/i.test(text)) return give(fixtures.coverage);
      if (/FROM\s+devices\s+WHERE\s+active/i.test(text)) return give(fixtures.fleet);
      if (/value_normalised\s*=\s*\$2/i.test(text)) return give(fixtures.existing);
      if (/LEFT\s+JOIN\s+devices\s+d/i.test(text)) return give(fixtures.hits);
      if (/LEFT\s+JOIN\s+LATERAL/i.test(text)) return give(fixtures.indicators);
      if (/AS\s+total,/i.test(text)) return give(fixtures.counts);
      return give([]);
    },
  };
}

const sqlFor = (pool, re) => {
  const hit = pool.calls.find((c) => re.test(c.sql));
  assert.ok(hit, `expected a statement matching ${re}`);
  return hit;
};

const noSqlFor = (pool, re, why) => {
  const hit = pool.calls.find((c) => re.test(c.sql));
  assert.equal(hit, undefined, `${why || `expected NO statement matching ${re}`}, got:\n${hit ? hit.sql : ''}`);
};

const dbError = (code, constraint, message = 'stub database error') => {
  const e = new Error(message);
  e.code = code;
  if (constraint !== undefined) e.constraint = constraint;
  return e;
};

// --------------------------------------------------------------------------
// Fixtures
// --------------------------------------------------------------------------

const NOW = new Date('2026-12-01T09:00:00.000Z');
const ID_A = '11111111-2222-3333-4444-555555555555';
const DEV_A = '99999999-8888-7777-6666-555555555555';

/** One `threat_indicators` row as node-postgres hands it back. Counts arrive as
 *  STRINGS, which is what the driver does with `bigint` — a fixture using
 *  numbers would skip the one conversion this module owns. */
const indicatorRow = (over = {}) => ({
  id: ID_A,
  indicator_type: 'domain',
  value: 'Evil.Example.COM',
  value_normalised: 'evil.example.com',
  label: 'Known C2',
  source: 'internal',
  reference: null,
  severity: null,
  is_enabled: true,
  expires_at: null,
  created_by: 'amrin',
  created_at: '2026-11-30T00:00:00.000Z',
  is_armed: true,
  is_expired: false,
  hit_rows: '3',
  total_matches: '41',
  distinct_firewalls: '2',
  unattributed_rows: '1',
  last_seen_at: '2026-12-01T08:00:00.000Z',
  ...over,
});

const hitRow = (over = {}) => ({
  id: 'hit-1',
  indicator_id: ID_A,
  device_id: DEV_A,
  matched_field: MATCHED_FIELDS.URL_HOSTNAME,
  observed_value: 'evil.example.com',
  src_ip: '10.1.1.5',
  src_user: 'TU\\someone',
  dst_ip: '203.0.113.9',
  action: 'block-url',
  log_class: 'threat',
  log_subtype: 'url',
  hit_date: '2026-12-01',
  hit_count: '7',
  first_seen_at: '2026-12-01T06:00:00.000Z',
  last_seen_at: '2026-12-01T08:00:00.000Z',
  device_name: 'TSR-TL',
  indicator_type: 'domain',
  indicator_value: 'Evil.Example.COM',
  indicator_label: 'Known C2',
  indicator_severity: 'high',
  ...over,
});

// ==========================================================================
describe('listIndicators', () => {
// ==========================================================================

  it('shapes a row, keeping the exact row count and the approximate match count apart', async () => {
    const pool = stubPool({ indicators: [indicatorRow()] });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.ok, true);
    assert.equal(out.error, null);
    assert.equal(out.rows.length, 1);
    const r = out.rows[0];
    assert.equal(r.id, ID_A);
    assert.equal(r.type, 'domain');
    assert.equal(r.value, 'Evil.Example.COM');
    assert.equal(r.valueNormalised, 'evil.example.com');
    // ⛔ TWO COUNTS, NOT ONE. `hitRows` is the exact number of grain rows and is
    // what the delete refusal turns on; `hitCount` is the summed match total,
    // which a spool replay over-counts in one direction. Collapsing them makes
    // a delete refusal unexplainable on a 1-row indicator with 41 matches.
    assert.equal(r.hitRows, 3);
    assert.equal(r.hitCount, 41);
    assert.equal(r.distinctFirewalls, 2);
    assert.equal(r.unattributedRows, 1);
    assert.equal(r.lastSeenAt, '2026-12-01T08:00:00.000Z');
    assert.equal(r.isArmed, true);
    assert.equal(r.isExpired, false);
  });

  it('⛔ a throwing query is ok:false with an error, NEVER an empty watchlist', async () => {
    const pool = stubPool({ indicators: new Error('connection terminated') });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /connection terminated/);
  });

  it('⛔ a driver result with no rows array is a FAILED READ, not an empty list', async () => {
    const pool = stubPool({ indicators: 'NO_ROWS_ARRAY' });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /failed read/i);
  });

  it('⛔ a count that did not arrive is null, never 0', async () => {
    const pool = stubPool({
      indicators: [indicatorRow({ hit_rows: null, total_matches: null, distinct_firewalls: null, unattributed_rows: null, last_seen_at: null })],
    });
    const out = await listIndicators(pool, { now: NOW });
    const r = out.rows[0];
    assert.equal(r.hitRows, null);
    assert.equal(r.hitCount, null);
    assert.equal(r.distinctFirewalls, null);
    assert.equal(r.unattributedRows, null);
    assert.equal(r.lastSeenAt, null);
  });

  it('⛔ an unparseable count is null, never 0', async () => {
    const pool = stubPool({ indicators: [indicatorRow({ hit_rows: 'not-a-number' })] });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.rows[0].hitRows, null);
  });

  it('⛔ a missing is_armed column fails toward NOT armed', async () => {
    const row = indicatorRow();
    delete row.is_armed;
    const pool = stubPool({ indicators: [row] });
    const out = await listIndicators(pool, { now: NOW });
    // Over-reporting a gap is the safe direction on a watchlist: a reader is
    // told it may not be watching, never told it is when it is not.
    assert.equal(out.rows[0].isArmed, false);
  });

  it('⛔ severity is carried as NULL and never defaulted', async () => {
    const pool = stubPool({ indicators: [indicatorRow({ severity: null })] });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.rows[0].severity, null);
  });

  it('⛔ asks for limit + 1 so truncation is DETECTED, and discloses it', async () => {
    const rows = [];
    for (let i = 0; i < 4; i += 1) rows.push(indicatorRow({ id: `id-${i}` }));
    const pool = stubPool({ indicators: rows });
    const out = await listIndicators(pool, { now: NOW, limit: 3 });
    assert.equal(out.truncated, true);
    assert.equal(out.rows.length, 3, 'the extra probe row must never be shown');
    assert.equal(out.limit, 3);
    const call = sqlFor(pool, /LEFT JOIN LATERAL/);
    assert.equal(call.params[call.params.length - 1], 4, 'the bound must be limit + 1');
  });

  it('a full page that is not over the bound is NOT reported truncated', async () => {
    const pool = stubPool({ indicators: [indicatorRow(), indicatorRow({ id: 'id-2' })] });
    const out = await listIndicators(pool, { now: NOW, limit: 2 });
    assert.equal(out.truncated, false);
    assert.equal(out.rows.length, 2);
  });

  it('⛔ DISABLED indicators are listed — disable is the alternative to delete', async () => {
    const pool = stubPool({ indicators: [indicatorRow({ is_enabled: false, is_armed: false })] });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.rows.length, 1);
    assert.equal(out.rows[0].isEnabled, false);
    const call = sqlFor(pool, /FROM threat_indicators i/);
    // Nothing may filter the OUTER row set on is_enabled: the whole point of
    // `is_enabled = false` as the delete alternative is that the row stays
    // visible. It appears only inside the derived armed/expired flags.
    assert.doesNotMatch(
      call.sql.replace(/\(i\.is_enabled = true AND[^)]*\)\s*AS is_armed/, '')
        .replace(/count\(\*\) FILTER[^\n]*/g, ''),
      /WHERE[\s\S]*is_enabled/i
    );
  });

  it('⛔ a type filter is a PARAMETER, and an unknown one still filters (matching nothing) rather than being dropped', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, type: 'not_a_type' });
    const call = sqlFor(pool, /LEFT JOIN LATERAL/);
    assert.match(call.sql, /i\.indicator_type = \$2::text/);
    assert.equal(call.params[1], 'not_a_type');
    assert.doesNotMatch(call.sql, /'not_a_type'/, 'never interpolated');
  });

  it('⛔ the expiry clock is a bind parameter and never now() in the SQL', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW });
    const call = sqlFor(pool, /LEFT JOIN LATERAL/);
    assert.equal(call.params[0], NOW);
    assert.match(call.sql, /\$1::timestamptz/);
    assert.doesNotMatch(call.sql, /\bnow\s*\(\s*\)/i);
  });

  it('⛔ the per-indicator roll-up is keyed on indicator_id, which is what puts it on the indicator index', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW });
    const call = sqlFor(pool, /LEFT JOIN LATERAL/);
    assert.match(call.sql, /WHERE x\.indicator_id = i\.id/);
  });

  it('⛔ an invalid `now` is refused rather than silently replaced', async () => {
    const pool = stubPool({});
    await assert.rejects(() => listIndicators(pool, { now: new Date('nope') }), /valid Date/);
  });

  it('an absent `now` is allowed — this is a label, not the matcher gate', async () => {
    const pool = stubPool({ indicators: [] });
    const out = await listIndicators(pool);
    assert.equal(out.ok, true);
    assert.ok(sqlFor(pool, /LEFT JOIN LATERAL/).params[0] instanceof Date);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => listIndicators(null, {}), /pool is required/);
    await assert.rejects(() => listIndicators({}, {}), /pool is required/);
  });
});

// ==========================================================================
describe('the ARMED predicate may not drift from the one the collector matches on', () => {
// ==========================================================================

  // ⛔ THIS IS THE POINT OF THE GROUP. The collector decides what it matches
  // with the WHERE clause inside `INDICATOR_SELECT_SQL`. If this surface uses a
  // different test it will report an indicator as armed that the matcher
  // ignores — armed-and-inert, the worst state this feature has, because the
  // screen says it is watching.
  const normalise = (s) => String(s)
    .replace(/\bi\./g, '')
    .replace(/\$\d+/g, '$N')
    .replace(/\s+/g, ' ')
    .trim();

  it('⛔ INDICATOR_SELECT_SQL still contains this file\'s armed predicate', () => {
    assert.ok(
      normalise(INDICATOR_SELECT_SQL).includes(normalise(ARMED_PREDICATE_SQL)),
      `the loader's statement no longer contains the surface's armed predicate.\n`
      + `surface: ${normalise(ARMED_PREDICATE_SQL)}\nloader:  ${normalise(INDICATOR_SELECT_SQL)}`
    );
  });

  it('⛔ EXPIRED is not the negation of ARMED — a disabled indicator is not a lapsed one', () => {
    assert.match(EXPIRED_PREDICATE_SQL, /expires_at IS NOT NULL/);
    assert.doesNotMatch(EXPIRED_PREDICATE_SQL, /is_enabled/);
    assert.doesNotMatch(EXPIRED_PREDICATE_SQL, /\bNOT\s*\(/);
  });

  it('⛔ TWO LAPSED PREDICATES, FOR TWO DIFFERENT QUESTIONS, AND THE SCOPED ONE IS BUILT FROM THE PURE ONE', () => {
    // The row flag asks "is this past its date" and must ignore `is_enabled`;
    // the COUNT asks "how many of the enabled ones have lapsed", because its
    // consumer subtracts it from the enabled figure. Building the second from
    // the first is what stops them answering differently about one row.
    assert.ok(EXPIRED_AMONG_ENABLED_SQL.includes(EXPIRED_PREDICATE_SQL));
    assert.match(EXPIRED_AMONG_ENABLED_SQL, /i\.is_enabled = true AND/);
    assert.notEqual(EXPIRED_AMONG_ENABLED_SQL, EXPIRED_PREDICATE_SQL);
  });
});

// ==========================================================================
describe('listRecentHits', () => {
// ==========================================================================

  it('shapes a hit and names both the indicator and the firewall', async () => {
    const pool = stubPool({ hits: [hitRow()] });
    const out = await listRecentHits(pool, {});
    assert.equal(out.ok, true);
    const r = out.rows[0];
    assert.equal(r.indicatorId, ID_A);
    assert.equal(r.deviceId, DEV_A);
    assert.equal(r.deviceName, 'TSR-TL');
    assert.equal(r.attributed, true);
    assert.equal(r.matchedField, MATCHED_FIELDS.URL_HOSTNAME);
    assert.equal(r.observedValue, 'evil.example.com');
    assert.equal(r.hitCount, 7);
    assert.equal(r.srcUser, 'TU\\someone');
  });

  it('⛔ a hit with no device is KEPT and marked unattributed — it is a finding, not noise', async () => {
    const pool = stubPool({ hits: [hitRow({ device_id: null, device_name: null })] });
    const out = await listRecentHits(pool, {});
    assert.equal(out.rows.length, 1, 'an unmanaged sender\'s hit may never be dropped');
    assert.equal(out.rows[0].deviceId, null);
    assert.equal(out.rows[0].attributed, false);
  });

  it('⛔ the device join is a LEFT JOIN — an inner one would silently drop every unattributed hit', async () => {
    const pool = stubPool({ hits: [] });
    await listRecentHits(pool, {});
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /LEFT JOIN devices d ON d\.id = h\.device_id/);
    assert.match(call.sql, /LEFT JOIN threat_indicators i ON i\.id = h\.indicator_id/);
    // Belt and braces against the shape, not just the words: no bare JOIN on
    // either table.
    assert.doesNotMatch(call.sql, /(^|[^T]\s)JOIN devices/);
  });

  it('⛔ `attributed` comes from device_id, NOT from whether a name came back', async () => {
    // A managed firewall with an empty name is still an attribution. Reading
    // the name would file it as "not attributed to a managed firewall" — a
    // wrong answer about which of two very different findings this row is.
    const named = await listRecentHits(stubPool({ hits: [hitRow({ device_name: null })] }), {});
    assert.equal(named.rows[0].attributed, true);
    const unnamed = await listRecentHits(stubPool({ hits: [hitRow({ device_id: null, device_name: 'ghost' })] }), {});
    assert.equal(unnamed.rows[0].attributed, false);
  });

  it('⛔ carries a LIMIT and discloses truncation', async () => {
    const rows = [];
    for (let i = 0; i < 3; i += 1) rows.push(hitRow({ id: `h-${i}` }));
    const pool = stubPool({ hits: rows });
    const out = await listRecentHits(pool, { limit: 2 });
    assert.equal(out.truncated, true);
    assert.equal(out.rows.length, 2);
    assert.equal(out.limit, 2);
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /LIMIT \$\d+::int/);
    assert.equal(call.params[call.params.length - 1], 3);
  });

  it('⛔ the default limit is applied and is bounded; a silly limit is clamped, not honoured', async () => {
    const dflt = stubPool({ hits: [] });
    await listRecentHits(dflt, {});
    assert.equal(dflt.calls[0].params[0], DEFAULT_HIT_LIMIT + 1);

    const huge = stubPool({ hits: [] });
    const out = await listRecentHits(huge, { limit: 10 ** 9 });
    assert.equal(out.limit, MAX_HIT_LIMIT);
    assert.equal(huge.calls[0].params[0], MAX_HIT_LIMIT + 1);

    const tiny = stubPool({ hits: [] });
    const low = await listRecentHits(tiny, { limit: 0 });
    assert.equal(low.limit, 1);
  });

  it('⛔ the unfiltered list orders on last_seen_at — the only ordered index with no WHERE clause', async () => {
    const pool = stubPool({ hits: [] });
    await listRecentHits(pool, {});
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /ORDER BY h\.last_seen_at DESC/);
    assert.doesNotMatch(call.sql, /WHERE h\./);
  });

  it('⛔ an indicator filter pins indicator_id and orders on hit_date — the indicator index', async () => {
    const pool = stubPool({ hits: [] });
    await listRecentHits(pool, { indicatorId: ID_A });
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /h\.indicator_id = \$1::uuid/);
    assert.match(call.sql, /ORDER BY h\.hit_date DESC/);
    assert.equal(call.params[0], ID_A);
  });

  it('⛔ a device filter pins device_id and orders on hit_date — the partial device index', async () => {
    const pool = stubPool({ hits: [] });
    await listRecentHits(pool, { deviceId: DEV_A });
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /h\.device_id = \$1::uuid/);
    assert.match(call.sql, /ORDER BY h\.hit_date DESC/);
  });

  it('both filters at once are ANDed, in order, as parameters', async () => {
    const pool = stubPool({ hits: [] });
    await listRecentHits(pool, { indicatorId: ID_A, deviceId: DEV_A });
    const call = sqlFor(pool, /FROM indicator_hits h/);
    assert.match(call.sql, /WHERE h\.indicator_id = \$1::uuid AND h\.device_id = \$2::uuid/);
    assert.deepEqual(call.params.slice(0, 2), [ID_A, DEV_A]);
  });

  it('⛔ a throwing query is ok:false, NEVER an absence of hits', async () => {
    const pool = stubPool({ hits: new Error('statement timeout') });
    const out = await listRecentHits(pool, {});
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /statement timeout/);
  });

  it('⛔ a driver result with no rows array is a failed read, not an absence of hits', async () => {
    const pool = stubPool({ hits: 'NO_ROWS_ARRAY' });
    const out = await listRecentHits(pool, {});
    assert.equal(out.ok, false);
    assert.match(out.error, /failed read/i);
  });

  it('⛔ an unreadable hit_count is null, never 0', async () => {
    const pool = stubPool({ hits: [hitRow({ hit_count: null })] });
    const out = await listRecentHits(pool, {});
    assert.equal(out.rows[0].hitCount, null);
  });

  it('⛔ a NULL src_user is carried as null — the vendor reported none, which is not "no user"', async () => {
    const pool = stubPool({ hits: [hitRow({ src_user: null })] });
    const out = await listRecentHits(pool, {});
    assert.equal(out.rows[0].srcUser, null);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => listRecentHits(null, {}), /pool is required/);
  });
});

// ==========================================================================
describe('getIndicatorCounts', () => {
// ==========================================================================

  it('reads the four figures, converting the driver\'s bigint strings', async () => {
    const pool = stubPool({ counts: [{ total: '6', enabled: '5', expired: '3', armed: '2' }] });
    const out = await getIndicatorCounts(pool, { now: NOW });
    assert.equal(out.total, 6);
    assert.equal(out.enabled, 5);
    assert.equal(out.expired, 3);
    assert.equal(out.armed, 2);
    assert.equal(out.error, null);
  });

  it('⛔ THE FIGURES ARE NESTED — `expired` IS COUNTED AMONG THE ENABLED, or the consumer reports `unknown`', async () => {
    // `describeArmedState` derives `armed = enabled - expired` and treats
    // `expired > enabled` as a contradiction. A fleet-wide lapsed count
    // legitimately includes rows that are also switched off, so handing it one
    // would make a perfectly readable watchlist claim it could not be read.
    // Verified against the real engine, which answers `unknown` for
    // {total: 6, enabled: 2, expired: 3}.
    const pool = stubPool({ counts: [{ total: '6', enabled: '5', expired: '3', armed: '2' }] });
    await getIndicatorCounts(pool, { now: NOW });
    const sql = sqlFor(pool, /AS total,/).sql;
    const expiredFilter = sql.slice(sql.indexOf('AS enabled,'), sql.indexOf('AS expired,'));
    assert.match(expiredFilter, /i\.is_enabled = true AND/, 'the expired count must be scoped to the enabled rows');

    const armed = describeArmedState({ total: 6, enabled: 5, expired: 3, now: NOW });
    assert.notEqual(armed.state, 'unknown', 'these figures must be readable by the real engine');
  });

  it('⛔ THE MEASURED `armed` EQUALS `enabled - expired` — a real cross-check on both predicates', async () => {
    // If the two SQL predicates ever disagree the derived figure and the
    // measured one diverge, and the screen then shows one number while the
    // collector matches another.
    for (const f of [
      { total: '6', enabled: '5', expired: '3', armed: '2' },
      { total: '1', enabled: '1', expired: '0', armed: '1' },
      { total: '4', enabled: '0', expired: '0', armed: '0' },
    ]) {
      const out = await getIndicatorCounts(stubPool({ counts: [f] }), { now: NOW });
      assert.equal(out.armed, out.enabled - out.expired, `armed must equal enabled - expired for ${JSON.stringify(f)}`);
      assert.ok(out.expired <= out.enabled, 'expired must be a subset of enabled');
      assert.ok(out.enabled <= out.total, 'enabled must be a subset of total');
    }
  });

  it('⛔ the armed filter is the loader\'s own predicate, term for term', async () => {
    const pool = stubPool({ counts: [{ total: '0', enabled: '0', expired: '0', armed: '0' }] });
    await getIndicatorCounts(pool, { now: NOW });
    const sql = sqlFor(pool, /AS total,/).sql;
    assert.ok(sql.includes(ARMED_PREDICATE_SQL), 'the armed count must use the shared predicate, not a third spelling');
  });

  it('⛔ A FAILED READ IS null PER FIGURE, NEVER 0 — "nobody added one" and "we could not read the list" are opposite facts', async () => {
    const pool = stubPool({ counts: new Error('server closed the connection unexpectedly') });
    const out = await getIndicatorCounts(pool, { now: NOW });
    assert.equal(out.total, null);
    assert.equal(out.enabled, null);
    assert.equal(out.expired, null);
    assert.equal(out.armed, null);
    assert.match(out.error, /server closed/);
  });

  it('⛔ a result with no row is nulls plus an error, never zeros', async () => {
    const pool = stubPool({ counts: [] });
    const out = await getIndicatorCounts(pool, { now: NOW });
    assert.equal(out.total, null);
    assert.ok(out.error);
  });

  it('⛔ an unparseable figure is null on its own, not a zero and not a thrown read', async () => {
    const pool = stubPool({ counts: [{ total: 'x', enabled: '2', expired: '0', armed: '2' }] });
    const out = await getIndicatorCounts(pool, { now: NOW });
    assert.equal(out.total, null);
    assert.equal(out.enabled, 2, 'one unreadable column must not null the readable ones');
    assert.equal(out.expired, 0, 'a genuine zero is still a measurement');
  });

  it('⛔ the clock is a bind parameter, never now() in the SQL', async () => {
    const pool = stubPool({ counts: [{ total: '0', enabled: '0', expired: '0', armed: '0' }] });
    await getIndicatorCounts(pool, { now: NOW });
    const call = sqlFor(pool, /AS total,/);
    assert.equal(call.params[0], NOW);
    assert.doesNotMatch(call.sql, /\bnow\s*\(\s*\)/i);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => getIndicatorCounts(null), /pool is required/);
  });
});

// ==========================================================================
describe('getHitCoverage', () => {
// ==========================================================================

  const coverageRow = (over = {}) => ({
    hostname_devices: '1',
    ip_devices: '3',
    hostname_unattributed: '2',
    ip_unattributed: '0',
    other_field_rows: '0',
    ...over,
  });

  it('reports the two kinds of reach separately', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: [{ total: '16' }] });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.hostnameDevices, 1);
    assert.equal(out.ipDevices, 3);
    assert.equal(out.totalDevices, 16);
    assert.deepEqual(out.errors, []);
  });

  it('⛔ NEVER COMPUTES A BLENDED FIGURE. Measured, hostname reached 1 firewall and IP 3 — a 3x difference one number would hide', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: [{ total: '16' }] });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.blended, undefined, 'this module must supply nothing a blended figure could be read off');
    // And nothing in the source averages or blends them.
    assert.doesNotMatch(DATA_CODE, /blend/i);
    assert.doesNotMatch(DATA_CODE, /\baverage\b/i);
    assert.doesNotMatch(DATA_CODE, /hostnameDevices\s*\+\s*ipDevices/);
  });

  it('⛔ AN UNREADABLE NUMERATOR LEAVES THE DENOMINATOR READABLE — the failure is PER FIGURE', async () => {
    const pool = stubPool({ coverage: new Error('relation locked'), fleet: [{ total: '16' }] });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.hostnameDevices, null);
    assert.equal(out.ipDevices, null);
    assert.equal(out.totalDevices, 16, 'the fleet size is an unrelated read and must survive');
    assert.equal(out.errors.length, 1);
    assert.match(out.errors[0], /relation locked/);
  });

  it('⛔ and the other way round — an unreadable fleet size does not erase the reach figures', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: new Error('devices unavailable') });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.hostnameDevices, 1);
    assert.equal(out.totalDevices, null);
    assert.match(out.errors.join(' '), /devices unavailable/);
  });

  it('⛔ unattributed hits are DISCLOSED, because count(DISTINCT device_id) skips them', async () => {
    const pool = stubPool({ coverage: [coverageRow({ hostname_unattributed: '5' })], fleet: [{ total: '16' }] });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.hostnameUnattributed, 5);
    assert.equal(out.ipUnattributed, 0);
    const call = sqlFor(pool, /hostname_devices/);
    assert.match(call.sql, /h\.device_id IS NULL/);
  });

  it('⛔ the field partition is derived from MATCHED_FIELDS and covers every one of them', () => {
    const all = Object.values(MATCHED_FIELDS).slice().sort();
    const partitioned = [...HOSTNAME_FIELDS, ...IP_FIELDS].slice().sort();
    // A field added to the matcher and not partitioned here would be counted as
    // NEITHER kind of coverage and disappear from both figures — the subset bug
    // the matcher's own header records.
    assert.deepEqual(partitioned, all);
    assert.equal(new Set(partitioned).size, partitioned.length, 'no field may be in both halves');
  });

  it('⛔ a field in neither half is still COUNTED, so it cannot vanish silently', async () => {
    const pool = stubPool({ coverage: [coverageRow({ other_field_rows: '12' })], fleet: [{ total: '16' }] });
    const out = await getHitCoverage(pool, {});
    assert.equal(out.otherFieldRows, 12);
  });

  it('⛔ the denominator is the ACTIVE FLEET from `devices`, never the set of devices that happened to match', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: [{ total: '16' }] });
    await getHitCoverage(pool, {});
    const call = sqlFor(pool, /FROM devices WHERE active/);
    assert.match(call.sql, /count\(\*\) AS total FROM devices WHERE active = true/);
    assert.doesNotMatch(call.sql, /indicator_hits/);
  });

  it('the field lists reach the SQL as parameters, never interpolated', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: [{ total: '1' }] });
    await getHitCoverage(pool, {});
    const call = sqlFor(pool, /hostname_devices/);
    assert.deepEqual(call.params[0], HOSTNAME_FIELDS);
    assert.deepEqual(call.params[1], IP_FIELDS);
    assert.match(call.sql, /ANY\(\$1::text\[\]\)/);
    assert.doesNotMatch(call.sql, /'url_hostname'/);
  });

  it('an indicator filter and a since bound are both parameters', async () => {
    const pool = stubPool({ coverage: [coverageRow()], fleet: [{ total: '1' }] });
    await getHitCoverage(pool, { indicatorId: ID_A, since: NOW });
    const call = sqlFor(pool, /hostname_devices/);
    assert.match(call.sql, /h\.indicator_id = \$3::uuid/);
    assert.match(call.sql, /h\.last_seen_at >= \$4::timestamptz/);
    assert.equal(call.params[2], ID_A);
    assert.equal(call.params[3], NOW);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => getHitCoverage(null, {}), /pool is required/);
  });
});

// ==========================================================================
describe('createIndicator', () => {
// ==========================================================================

  const GOOD = { type: 'domain', value: 'Evil.Example.COM', label: 'Known C2' };

  it('⛔ A VALIDATION REFUSAL ISSUES NO INSERT AT ALL', async () => {
    const pool = stubPool({ insert: [{ id: ID_A }] });
    const out = await createIndicator(pool, { type: 'not_a_type', value: 'x' }, 'amrin');
    assert.equal(out.ok, false);
    assert.equal(out.conflict, false);
    assert.ok(out.errors, 'the validator\'s per-field errors must reach the caller');
    noSqlFor(pool, /INSERT INTO threat_indicators/);
  });

  it('⛔ a value the MATCHER cannot normalise is refused at the door, never stored armed-and-inert', async () => {
    const pool = stubPool({ insert: [{ id: ID_A }] });
    // A prefix under MIN_PREFIX_CHARS. Stored, it would be counted as armed and
    // would never match anything — the screen would say we are watching.
    const out = await createIndicator(pool, { type: 'hostname_prefix', value: 'ab' }, 'amrin');
    assert.equal(out.ok, false);
    noSqlFor(pool, /INSERT INTO threat_indicators/);
  });

  it('⛔ created_by IS `who`, and a body-supplied author is ignored', async () => {
    const pool = stubPool({ insert: [{ id: ID_A }] });
    const out = await createIndicator(
      pool,
      { ...GOOD, created_by: 'someone-else', createdBy: 'someone-else', created_at: '1999-01-01' },
      'amrin'
    );
    assert.equal(out.ok, true);
    assert.equal(out.id, ID_A);
    const call = sqlFor(pool, /INSERT INTO threat_indicators/);
    assert.ok(call.params.includes('amrin'), 'the session identity must be bound');
    assert.ok(!call.params.includes('someone-else'), 'a body-supplied author may never be stored');
    assert.doesNotMatch(call.sql, /created_at/, 'the row\'s own default owns created_at');
  });

  it('⛔ a 23505 naming uq_threat_indicators is a CONFLICT, and the message names the existing row', async () => {
    const pool = stubPool({
      insert: dbError('23505', INDICATOR_UNIQUE, 'duplicate key value violates unique constraint'),
      existing: [{ id: 'other-id', indicator_type: 'domain', value: 'EVIL.example.com', label: 'added last week', is_enabled: true }],
    });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.conflict, true);
    assert.equal(out.ok, false);
    assert.equal(out.id, null);
    assert.ok(out.existing);
    assert.equal(out.existing.id, 'other-id');
    // ⛔ The collision is on the NORMALISED value, so two different spellings
    // land here — quoting the operator's own text back would read as a bug.
    assert.match(out.error, /EVIL\.example\.com/);
  });

  it('⛔ a 23505 naming a DIFFERENT constraint is NOT the duplicate case', async () => {
    const pool = stubPool({ insert: dbError('23505', 'threat_indicators_pkey') });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.ok, false);
    assert.equal(out.conflict, false, 'a uuid collision is not "that value is already on the watchlist"');
    assert.match(out.error, /threat_indicators_pkey/);
  });

  it('⛔ a 23505 with NO constraint reported is NOT the duplicate case either', async () => {
    const pool = stubPool({ insert: dbError('23505', undefined) });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.conflict, false);
    assert.match(out.error, /constraint not reported/);
  });

  it('⛔ the conflict stands even when the look-up for its message fails', async () => {
    const pool = stubPool({
      insert: dbError('23505', INDICATOR_UNIQUE),
      existing: new Error('could not read the existing row'),
    });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.conflict, true, 'degrading a 409 into a 500 to protest a failed label read is the worse answer');
    assert.equal(out.existing, null);
    assert.match(out.error, /already on the watchlist/);
  });

  it('⛔ severity passes through as NULL and is never defaulted', async () => {
    const pool = stubPool({ insert: [{ id: ID_A }] });
    await createIndicator(pool, { ...GOOD, severity: null }, 'amrin');
    const call = sqlFor(pool, /INSERT INTO threat_indicators/);
    assert.ok(call.params.includes(null), 'an unrated indicator binds a real NULL');
    assert.doesNotMatch(call.sql, /COALESCE/, 'nothing may substitute a severity');
  });

  it('⛔ an insert that returns no row is a FAILED WRITE, not a success with no id', async () => {
    const pool = stubPool({ insert: [] });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.ok, false);
    assert.equal(out.id, null);
    assert.match(out.error, /failed write/i);
  });

  it('an ordinary database failure is reported with its code, not swallowed', async () => {
    const pool = stubPool({ insert: dbError('42P01', undefined, 'relation does not exist') });
    const out = await createIndicator(pool, GOOD, 'amrin');
    assert.equal(out.ok, false);
    assert.equal(out.conflict, false);
    assert.match(out.error, /42P01/);
  });

  it('every bind parameter carries an explicit cast', async () => {
    const pool = stubPool({ insert: [{ id: ID_A }] });
    await createIndicator(pool, GOOD, 'amrin');
    const call = sqlFor(pool, /INSERT INTO threat_indicators/);
    const slots = call.sql.match(/\$\d+(::\w+)?/g) || [];
    for (const s of slots) {
      assert.match(s, /::/, `parameter ${s} carries no cast — PostgreSQL answers "could not determine data type"`);
    }
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => createIndicator(null, GOOD, 'amrin'), /pool is required/);
  });
});

// ==========================================================================
describe('deleteIndicator — ⛔ the refusal that must never be a 500', () => {
// ==========================================================================

  const NO_HITS = [{ hit_rows: '0' }];

  it('deletes an indicator that holds no evidence', async () => {
    const pool = stubPool({ del: [{ id: ID_A, indicator_type: 'domain', value: 'evil.example.com' }], hitCount: NO_HITS });
    const out = await deleteIndicator(pool, ID_A);
    assert.equal(out.ok, true);
    assert.equal(out.restricted, false);
    assert.equal(out.notFound, false);
  });

  it('⛔ TWO HALVES: THE COUNT IS ASKED FIRST, THEN THE STATEMENT RUNS', async () => {
    const pool = stubPool({ del: [{ id: ID_A }], hitCount: NO_HITS });
    await deleteIndicator(pool, ID_A);
    assert.match(pool.calls[0].sql, /sum\(hit_count\) AS total_matches/, 'ask before acting');
    assert.match(pool.calls[1].sql, /DELETE FROM threat_indicators/);
  });

  it('⛔ AND THE CATCH STILL CLOSES THE RACE THE COUNT CANNOT — a hit landing between the two', async () => {
    // The collector flushes every two seconds, so the count can read zero and a
    // hit can land before the DELETE. A pre-check ALONE would then hand the
    // operator the raw foreign-key error it exists to replace. This is that
    // sequence: count says 0, the statement raises 23503, and the refusal is
    // still a named 409 rather than a 500.
    const pool = stubPool({ del: dbError('23503', HIT_INDICATOR_FK), hitCount: NO_HITS });
    const out = await deleteIndicator(pool, ID_A);
    assert.match(pool.calls[1].sql, /DELETE FROM threat_indicators/, 'the statement must really have been attempted');
    assert.equal(out.restricted, true);
    assert.equal(out.ok, false);
    assert.equal(out.offer, 'disable');
    assert.ok(out.error.length > 40);
  });

  it('⛔ AN UNREADABLE COUNT REFUSES — the half the catch cannot see', async () => {
    // RESTRICT fires on rows EXISTING, not on our ability to count them, so a
    // failed count beside genuinely zero hits would DELETE successfully. That is
    // irreversible, against the one store nothing can rebuild, so this half
    // fails CLOSED — the opposite call from the prefix ceiling, because that is
    // a cost and this is permanent evidence.
    assert.equal(deleteRefusal({ hitCount: null }).allowed, false,
      'if the engine ever allows an unreadable count this test stops exercising the guard');
    const pool = stubPool({ del: [{ id: ID_A }], hitCount: new Error('count failed') });
    const out = await deleteIndicator(pool, ID_A);
    assert.equal(out.restricted, true);
    assert.equal(out.hitRows, null, 'never 0 — that would claim no evidence exists');
    assert.equal(out.offer, 'disable');
    noSqlFor(pool, /DELETE FROM threat_indicators/, 'nothing may be destroyed on a figure nobody read');
  });

  it('an id that matches nothing is notFound, not a failed write', async () => {
    const pool = stubPool({ del: [], hitCount: NO_HITS });
    const out = await deleteIndicator(pool, ID_A);
    assert.equal(out.ok, false);
    assert.equal(out.notFound, true);
    assert.equal(out.restricted, false);
  });

  it('⛔ A KNOWN-NONZERO COUNT IS A NAMED REFUSAL offering disable, and the statement is never attempted', async () => {
    const pool = stubPool({
      del: dbError('23503', HIT_INDICATOR_FK, 'update or delete on table "threat_indicators" violates foreign key constraint'),
      hitCount: [{ hit_rows: '23' }],
    });
    const out = await deleteIndicator(pool, ID_A);
    noSqlFor(pool, /DELETE FROM threat_indicators/, 'with hits known to exist there is nothing to attempt');
    assert.equal(out.ok, false);
    assert.equal(out.restricted, true);
    assert.equal(out.notFound, false);
    assert.equal(out.offer, 'disable');
    assert.equal(out.hitRows, 23);
    // The sentence has to say WHY, because the evidence cannot be rebuilt: the
    // raw logs behind it have aged out with their partitions.
    assert.match(out.error, /disable/i);
    assert.ok(out.error.length > 40, 'a refusal naming only a constraint tells an operator nothing');
    assert.doesNotMatch(out.error, /indicator_hits_indicator_id_fkey/, 'never surface an internal constraint name');
  });

  it('⛔ IN THE CATCH, `restricted` IS A LITERAL — a derived "allowed" can never unrestrict an EXECUTED statement', async () => {
    // The FK fired, so rows exist. If the post-refusal count then reads 0 the
    // engine legitimately answers `allowed: true` — verified against the real
    // engine — and letting that overrule an EXECUTED statement is how a guard
    // that fired gets reported as a guard that passed.
    assert.equal(
      deleteRefusal({ hitCount: 0 }).allowed,
      true,
      'if this ever stops being true the test below no longer exercises the guard'
    );
    const zero = stubPool({ del: dbError('23503', HIT_INDICATOR_FK), hitCount: [{ hit_rows: '0' }] });
    const outZero = await deleteIndicator(zero, ID_A);
    assert.match(zero.calls[1].sql, /DELETE FROM threat_indicators/, 'half one allowed it, so half two must have run');
    assert.equal(outZero.restricted, true);
    assert.equal(outZero.ok, false);
    assert.ok(outZero.error, 'the refusal must still carry a sentence');
    assert.equal(outZero.offer, 'disable', 'the offer must survive an engine verdict that names none');
  });

  it('⛔ 23503 naming the DEVICE foreign key is NOT this case — the names share a prefix', async () => {
    const pool = stubPool({ del: dbError('23503', 'indicator_hits_device_id_fkey'), hitCount: NO_HITS });
    const out = await deleteIndicator(pool, ID_A);
    assert.equal(out.restricted, false, 'a substring test would offer a remedy for a fault the operator does not have');
    assert.equal(out.ok, false);
    assert.match(out.error, /indicator_hits_device_id_fkey/);
  });

  it('⛔ 23503 with no constraint reported is not this case', async () => {
    const pool = stubPool({ del: dbError('23503', undefined), hitCount: NO_HITS });
    const out = await deleteIndicator(pool, ID_A);
    assert.equal(out.restricted, false);
    assert.match(out.error, /constraint not reported/);
  });

  it('⛔ the restriction predicate is equality on the full name, in both directions', () => {
    assert.equal(isHitEvidenceRestriction(dbError('23503', HIT_INDICATOR_FK)), true);
    assert.equal(isHitEvidenceRestriction(dbError('23503', 'indicator_hits_device_id_fkey')), false);
    assert.equal(isHitEvidenceRestriction(dbError('23505', HIT_INDICATOR_FK)), false);
    assert.equal(isHitEvidenceRestriction(dbError('23503', undefined)), false);
    assert.equal(isHitEvidenceRestriction(null), false);
    assert.equal(isDuplicateIndicator(dbError('23505', INDICATOR_UNIQUE)), true);
    assert.equal(isDuplicateIndicator(dbError('23505', 'threat_indicators_pkey')), false);
    assert.equal(isDuplicateIndicator(dbError('23503', INDICATOR_UNIQUE)), false);
    assert.equal(isDuplicateIndicator(undefined), false);
  });

  it('the count is keyed on indicator_id — one bounded index range', async () => {
    const pool = stubPool({ del: dbError('23503', HIT_INDICATOR_FK), hitCount: [{ hit_rows: '2' }] });
    await deleteIndicator(pool, ID_A);
    const call = sqlFor(pool, /sum\(hit_count\) AS total_matches/);
    assert.match(call.sql, /WHERE indicator_id = \$1::uuid/);
  });

  it('an absent id is refused before any statement', async () => {
    const pool = stubPool({});
    const out = await deleteIndicator(pool, '');
    assert.equal(out.ok, false);
    assert.equal(pool.calls.length, 0);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => deleteIndicator(null, ID_A), /pool is required/);
  });
});

// ==========================================================================
describe('updateIndicator', () => {
// ==========================================================================

  it('disables an indicator — the schema\'s own alternative to DELETE', async () => {
    const pool = stubPool({ update: [indicatorRow({ is_enabled: false, is_armed: false })] });
    const out = await updateIndicator(pool, ID_A, { isEnabled: false }, 'amrin');
    assert.equal(out.ok, true);
    assert.deepEqual(out.changed, ['isEnabled']);
    assert.equal(out.row.isEnabled, false);
    const call = sqlFor(pool, /UPDATE threat_indicators/);
    assert.match(call.sql, /is_enabled = \$1::boolean/);
    assert.equal(call.params[0], false);
  });

  it('⛔ created_by IS NEVER IN THE SET LIST — an editor must not overwrite who ADDED it', async () => {
    const pool = stubPool({ update: [indicatorRow()] });
    await updateIndicator(pool, ID_A, { label: 'renamed' }, 'a-different-person');
    const call = sqlFor(pool, /UPDATE threat_indicators/);
    const setClause = call.sql.slice(call.sql.indexOf('SET'), call.sql.indexOf('WHERE'));
    assert.doesNotMatch(setClause, /created_by/);
    assert.doesNotMatch(setClause, /created_at/);
    assert.ok(!call.params.includes('a-different-person'), '`who` is accepted and deliberately not stored');
    assert.ok(!Object.prototype.hasOwnProperty.call(PATCHABLE, 'createdBy'));
    assert.ok(!Object.prototype.hasOwnProperty.call(PATCHABLE, 'created_by'));
  });

  it('⛔ `value` IS NOT PATCHABLE — editing it would re-label evidence as having matched something it never did', async () => {
    const pool = stubPool({ update: [indicatorRow()] });
    const out = await updateIndicator(pool, ID_A, { value: 'other.example.com' }, 'amrin');
    assert.equal(out.ok, false);
    assert.match(out.error, /cannot be changed/);
    assert.match(out.error, /value/);
    noSqlFor(pool, /UPDATE threat_indicators/);
    assert.ok(!Object.prototype.hasOwnProperty.call(PATCHABLE, 'value'));
    assert.ok(!Object.prototype.hasOwnProperty.call(PATCHABLE, 'valueNormalised'));
    assert.ok(!Object.prototype.hasOwnProperty.call(PATCHABLE, 'type'));
  });

  it('⛔ AN UNKNOWN FIELD IS REFUSED BY NAME, never ignored — a dropped field reports success over a change that did not happen', async () => {
    const pool = stubPool({ update: [indicatorRow()] });
    const out = await updateIndicator(pool, ID_A, { label: 'fine', nonsense: 1 }, 'amrin');
    assert.equal(out.ok, false);
    assert.match(out.error, /nonsense/);
    noSqlFor(pool, /UPDATE threat_indicators/);
  });

  it('an empty patch is refused and issues no statement', async () => {
    const pool = stubPool({});
    const out = await updateIndicator(pool, ID_A, {}, 'amrin');
    assert.equal(out.ok, false);
    assert.match(out.error, /no changeable field/);
    assert.equal(pool.calls.length, 0);
  });

  it('a non-object patch is refused', async () => {
    const pool = stubPool({});
    assert.equal((await updateIndicator(pool, ID_A, null, 'a')).ok, false);
    assert.equal((await updateIndicator(pool, ID_A, [1], 'a')).ok, false);
    assert.equal(pool.calls.length, 0);
  });

  it('⛔ no matching row is notFound, not a failed write', async () => {
    const pool = stubPool({ update: [] });
    const out = await updateIndicator(pool, ID_A, { isEnabled: true }, 'amrin');
    assert.equal(out.notFound, true);
    assert.equal(out.ok, false);
  });

  it('clears an expiry with an explicit null rather than refusing it', async () => {
    const pool = stubPool({ update: [indicatorRow({ expires_at: null })] });
    const out = await updateIndicator(pool, ID_A, { expiresAt: null }, 'amrin');
    assert.equal(out.ok, true);
    const call = sqlFor(pool, /UPDATE threat_indicators/);
    assert.match(call.sql, /expires_at = \$1::timestamptz/);
    assert.equal(call.params[0], null);
  });

  it('⛔ a 23505 is a conflict, not a 500', async () => {
    const pool = stubPool({ update: dbError('23505', INDICATOR_UNIQUE) });
    const out = await updateIndicator(pool, ID_A, { label: 'x' }, 'amrin');
    assert.equal(out.conflict, true);
    assert.equal(out.ok, false);
  });

  it('an ordinary failure reports its code and is not a conflict', async () => {
    const pool = stubPool({ update: dbError('40001', undefined, 'serialization failure') });
    const out = await updateIndicator(pool, ID_A, { label: 'x' }, 'amrin');
    assert.equal(out.conflict, false);
    assert.equal(out.notFound, false);
    assert.match(out.error, /40001/);
  });

  it('every patchable column carries an explicit cast', async () => {
    const pool = stubPool({ update: [indicatorRow()] });
    const patch = {};
    for (const k of Object.keys(PATCHABLE)) patch[k] = k === 'isEnabled' ? true : null;
    await updateIndicator(pool, ID_A, patch, 'amrin');
    const call = sqlFor(pool, /UPDATE threat_indicators/);
    for (const spec of Object.values(PATCHABLE)) {
      assert.match(call.sql, new RegExp(`${spec.column} = \\$\\d+::${spec.cast}`));
    }
  });

  it('an absent id is refused before any statement', async () => {
    const pool = stubPool({});
    const out = await updateIndicator(pool, '', { isEnabled: false }, 'amrin');
    assert.equal(out.ok, false);
    assert.equal(pool.calls.length, 0);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => updateIndicator(null, ID_A, { isEnabled: false }, 'a'), /pool is required/);
  });
});

// ==========================================================================
describe('the data layer\'s standing refusals (comment-stripped source)', () => {
// ==========================================================================

  it('⛔ never constructs a pool and never requires the database singleton', () => {
    assert.doesNotMatch(DATA_CODE, /require\(['"][^'"]*\/db['"]\)/);
    assert.doesNotMatch(DATA_CODE, /new Pool\b/);
  });

  it('⛔ INTERPOLATES NO VALUE INTO ANY SQL TEMPLATE', () => {
    // ⛔ SCOPED TO SQL-SHAPED TEMPLATE LITERALS, NOT EVERY `${}` IN THE FILE. A
    // flat scan over the whole source reports every error-message template —
    // `${err.code}`, `${fn}` — and a guard that cries wolf gets waived, which
    // is how the check stops happening. What matters is narrower and exact:
    // nothing reaches a STATEMENT except a parameter slot or a clause built
    // from this file's own literals.
    const templates = DATA_CODE.match(/`[^`]*`/g) || [];
    const sqlTemplates = templates.filter((t) => /\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/.test(t));
    assert.ok(sqlTemplates.length >= 6, `expected to find the statements, found ${sqlTemplates.length}`);
    // Every name permitted inside a statement, and what each one is:
    //   params.length  — a parameter slot number
    //   *_SQL          — a shared predicate constant from this file
    //   typeClause / where.join / orderBy / sets.join — a clause assembled from
    //                    this file's own literals
    //   limitParam     — a parameter slot built two lines above
    //   spec.column / spec.cast — a key of the frozen PATCHABLE table
    const ALLOWED = /^(params\.length|ARMED_PREDICATE_SQL|EXPIRED_PREDICATE_SQL|EXPIRED_AMONG_ENABLED_SQL|typeClause|limitParam|orderBy|where\.length \? `WHERE \$\{where\.join\(' AND '\)\}` : ''|where\.join\(' AND '\)|sets\.join\(', '\)|spec\.column|spec\.cast)$/;
    for (const t of sqlTemplates) {
      for (const m of t.match(/\$\{[^{}]*(\{[^{}]*\}[^{}]*)*\}/g) || []) {
        const inner = m.slice(2, -1).trim();
        assert.match(inner, ALLOWED, `unexpected interpolation into SQL: ${m}`);
      }
    }
  });

  it('⛔ and no statement contains a quoted literal where a parameter belongs', () => {
    const templates = (DATA_CODE.match(/`[^`]*`/g) || [])
      .filter((t) => /\b(SELECT|INSERT INTO|UPDATE|DELETE FROM)\b/.test(t));
    for (const t of templates) {
      // ⛔ THE `${}` EXPRESSIONS ARE REMOVED FIRST. `sets.join(', ')`'s
      // separator is a JS argument, not a SQL literal, and reading it as one is
      // the guard crying wolf about the very mechanism that keeps the statement
      // parameterised.
      const sqlOnly = t.replace(/\$\{[^{}]*(\{[^{}]*\}[^{}]*)*\}/g, ' ');
      // `true` is a boolean keyword, not a value from a caller. A single-quoted
      // string in the remaining text would be an interpolated value or a
      // sentinel, and this module uses neither.
      assert.doesNotMatch(sqlOnly, /'[^']+'/, `a quoted literal appears in a statement: ${sqlOnly.slice(0, 160)}`);
    }
  });

  it('⛔ the raw event table is never named — url_hostname dies with its partitions, which is why hit rows exist', () => {
    assert.doesNotMatch(DATA_CODE, /syslog_events/);
  });

  it('⛔ THERE ARE EXACTLY THREE `is_enabled = true` PREDICATES, AND ALL THREE ARE ACCOUNTED FOR', () => {
    // A COUNT RATHER THAN A CEILING, because a ceiling tuned to today's source
    // passes for whatever is added next. The three are: `ARMED_PREDICATE_SQL`'s
    // own text, `EXPIRED_AMONG_ENABLED_SQL`'s scoping of it, and the plain
    // `enabled` filter in the count statement. A FOURTH is a new spelling of
    // the gate the collector owns — which would report an indicator as armed
    // that the matcher ignores, or as lapsed while it is still firing.
    const predicates = DATA_CODE.match(/is_enabled = true/g) || [];
    assert.equal(
      predicates.length,
      3,
      `found ${predicates.length} \`is_enabled = true\` predicates — a new definition of "armed" may have crept in`
    );
    // Column REFERENCES (the SELECT list, RETURNING, PATCHABLE, the shaper's
    // `=== true`) are not predicates and are deliberately not counted.
    assert.match(ARMED_PREDICATE_SQL, /is_enabled = true/);
    assert.match(EXPIRED_AMONG_ENABLED_SQL, /is_enabled = true/);
  });

  it('⛔ names no internal document in any string literal', () => {
    assert.doesNotMatch(DATA_CODE, /['"`][^'"`]*CLAUDE\.md[^'"`]*['"`]/);
  });
});

// ==========================================================================
describe('the routes (source scan — see this file\'s header for why)', () => {
// ==========================================================================

  it('⛔ both routes are force-dynamic, or `npm run build` prerenders them against the database', () => {
    assert.match(COLLECTION_CODE, /export const dynamic = 'force-dynamic'/);
    assert.match(ITEM_CODE, /export const dynamic = 'force-dynamic'/);
  });

  it('⛔ the GET is gated on VIEW_LOG_SEARCH — these rows carry src_user, src_ip and requested URLs', () => {
    const get = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function GET'), COLLECTION_CODE.indexOf('export async function POST'));
    assert.match(get, /can\(session, VIEW_LOG_SEARCH\)/);
    assert.match(get, /forbiddenResponse\(VIEW_LOG_SEARCH\)/);
  });

  it('⛔ every write is gated on MANAGE_DEVICES, and the 403 names the capability', () => {
    const post = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function POST'));
    assert.match(post, /can\(session, MANAGE_DEVICES\)/);
    assert.match(post, /forbiddenResponse\(MANAGE_DEVICES\)/);
    for (const verb of ['PATCH', 'DELETE']) {
      const body = ITEM_CODE.slice(ITEM_CODE.indexOf(`export async function ${verb}`));
      assert.match(body, /can\(session, MANAGE_DEVICES\)/);
      assert.match(body, /forbiddenResponse\(MANAGE_DEVICES\)/);
    }
  });

  it('⛔ RBAC COMES BEFORE THE LICENCE GUARD in every write — authorisation outranks billing', () => {
    const check = (code, verb) => {
      const body = code.slice(code.indexOf(`export async function ${verb}`));
      const end = body.indexOf('export async function', 1);
      const scope = end === -1 ? body : body.slice(0, end);
      const rbac = scope.indexOf('forbiddenResponse(MANAGE_DEVICES)');
      const licence = scope.indexOf('licenceBlockForWrite');
      assert.ok(rbac > -1 && licence > -1, `${verb}: expected both guards`);
      assert.ok(rbac < licence, `${verb}: the RBAC guard must come first — it fails closed, the licence guard fails open`);
    };
    check(COLLECTION_CODE, 'POST');
    check(ITEM_CODE, 'PATCH');
    check(ITEM_CODE, 'DELETE');
  });

  it('⛔ created_by comes from the session only — no route reads an author out of the body', () => {
    for (const code of [COLLECTION_CODE, ITEM_CODE]) {
      assert.match(code, /session\.user\.name/);
      assert.doesNotMatch(code, /body\.created_?[bB]y/);
      assert.doesNotMatch(code, /body\[['"]created_by['"]\]/);
    }
  });

  it('⛔ A RESTRICTED DELETE IS 409 AND THE 500 BRANCH IS AFTER IT — the refusal can never fall through', () => {
    const del = ITEM_CODE.slice(ITEM_CODE.indexOf('export async function DELETE'));
    const restricted = del.indexOf('result.restricted');
    const fourOhNine = del.indexOf('status: 409');
    const fiveHundred = del.indexOf('status: 500');
    assert.ok(restricted > -1, 'the restricted verdict must be read');
    assert.ok(fourOhNine > -1 && fourOhNine > restricted, 'the restriction must answer 409');
    assert.ok(fiveHundred > fourOhNine, 'a generic 500 must never be reached before the named refusal');
    assert.match(del, /offer: result\.offer/);
    assert.match(del, /hitRows: result\.hitRows/);
  });

  it('⛔ a duplicate value is 409 before any 500 branch, on both writes that can raise it', () => {
    const post = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function POST'));
    assert.ok(post.indexOf('result.conflict') < post.indexOf('result.ok'), 'the conflict must be read before the generic failure');
    assert.match(post, /status: 409/);
    const patch = ITEM_CODE.slice(ITEM_CODE.indexOf('export async function PATCH'), ITEM_CODE.indexOf('export async function DELETE'));
    assert.match(patch, /result\.conflict/);
    assert.match(patch, /status: 409/);
  });

  it('⛔ a not-found id is 404 and is read before the conflict and failure branches', () => {
    const patch = ITEM_CODE.slice(ITEM_CODE.indexOf('export async function PATCH'), ITEM_CODE.indexOf('export async function DELETE'));
    assert.ok(patch.indexOf('result.notFound') < patch.indexOf('result.conflict'));
    assert.match(patch, /status: 404/);
    const del = ITEM_CODE.slice(ITEM_CODE.indexOf('export async function DELETE'));
    assert.ok(del.indexOf('result.notFound') < del.indexOf('result.restricted'));
  });

  it('⛔ a path id is shape-checked before it reaches a uuid-typed column', () => {
    for (const verb of ['PATCH', 'DELETE']) {
      const body = ITEM_CODE.slice(ITEM_CODE.indexOf(`export async function ${verb}`));
      assert.match(body, /isValidUuid\(id\)/);
    }
  });

  it('⛔ an unrecognised GET filter is refused by name, never dropped — a dropped filter widens the query silently', () => {
    const get = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function GET'), COLLECTION_CODE.indexOf('export async function POST'));
    assert.match(get, /isValidUuid\(indicatorId\)/);
    assert.match(get, /isValidUuid\(deviceId\)/);
    assert.match(get, /KNOWN_TYPES\.includes\(type\)/);
    assert.match(get, /status: 400/);
  });

  it('⛔ NO SUMMARY IS BUILT OVER AN UNREADABLE HIT LIST — zeros would read as "nothing matched"', () => {
    const get = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function GET'), COLLECTION_CODE.indexOf('export async function POST'));
    assert.match(get, /hitSummary = null/);
    assert.match(get, /if \(hits\.ok\)/);
    assert.match(get, /summariseHits\(hits\)/, 'the whole result, so the engine sees the truncation flag');
    assert.ok(
      get.indexOf('if (hits.ok)') < get.indexOf('summariseHits('),
      'summariseHits must be reached only inside the ok branch'
    );
  });

  it('⛔ truncation in the summary is the OR of the engine\'s view and the route\'s own read', () => {
    const get = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function GET'), COLLECTION_CODE.indexOf('export async function POST'));
    // Monotone toward disclosure: it may call a complete list truncated and
    // cost a sentence; it may never call a truncated list complete, which costs
    // the operator the belief that they have finished.
    assert.match(get, /truncated:\s*base && base\.truncated === true \? true : hits\.truncated === true/);
  });

  it('⛔ the sentences, the armed state and the coverage note all come from the engine, not from the route', () => {
    assert.match(COLLECTION_CODE, /WATCHLIST_CLAIM/);
    assert.match(COLLECTION_CODE, /ABSENCE_CLAIM/);
    assert.match(COLLECTION_CODE, /describeArmedState\(/);
    assert.match(COLLECTION_CODE, /coverageNote\(/);
    // ⛔ And the route never hands `coverageNote` a blended figure, nor computes
    // one: the two coverage levels differ 3x and one number would hide it.
    assert.doesNotMatch(COLLECTION_CODE, /blended/);
  });

  it('⛔ one clock for the whole payload, so the table and the counts cannot disagree across a second', () => {
    const get = COLLECTION_CODE.slice(COLLECTION_CODE.indexOf('export async function GET'), COLLECTION_CODE.indexOf('export async function POST'));
    assert.equal((get.match(/new Date\(\)/g) || []).length, 1);
    assert.match(get, /listIndicators\(pool, \{ type: [^}]*now \}\)/);
    assert.match(get, /getIndicatorCounts\(pool, \{ now \}\)/);
  });

  it('⛔ every operator action is recorded, including the refused delete', () => {
    assert.match(COLLECTION_CODE, /action: 'indicator_created'/);
    assert.match(ITEM_CODE, /action: 'indicator_updated'/);
    assert.match(ITEM_CODE, /action: 'indicator_deleted'/);
    // A refusal is the interesting one: it says somebody tried to destroy
    // evidence and was stopped, which is exactly what an auditor reads for.
    assert.match(ITEM_CODE, /action: 'indicator_delete_refused'/);
  });

  it('⛔ neither route constructs its own pool, and neither names a raw constraint in a response', () => {
    for (const code of [COLLECTION_CODE, ITEM_CODE]) {
      assert.doesNotMatch(code, /new Pool\b/);
      assert.doesNotMatch(code, /_fkey/);
      assert.doesNotMatch(code, /uq_threat_indicators/);
    }
  });

  it('⛔ the item route accepts no body-driven id, so a patch cannot be aimed elsewhere', () => {
    assert.doesNotMatch(ITEM_CODE, /body\.id\b/);
    assert.match(ITEM_CODE, /const \{ id \} = params/);
  });

  it('INDICATOR_LIMIT and MAX_HIT_LIMIT are real bounds, not placeholders', () => {
    assert.ok(Number.isInteger(INDICATOR_LIMIT) && INDICATOR_LIMIT > 0);
    assert.ok(Number.isInteger(MAX_HIT_LIMIT) && MAX_HIT_LIMIT >= DEFAULT_HIT_LIMIT);
  });
});
