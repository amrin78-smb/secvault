'use strict';

// tests/indicatorWatchlistQuery.test.js — pins the QUERY half of the indicator
// watchlist's data layer: the filters, the page window, and the two whole-table
// aggregates added in v2.242.0.
//
// WHY A SECOND FILE BESIDE tests/indicatorsRoute.test.js. That file pins the
// SHAPE of a row and the 409-vs-500 decisions of the three writes, and it is
// agent D's. This one pins what a FILTER and a PAGE do — a different kind of
// defect with a different signature, and the two defects that produced this
// work were both of this kind:
//
//   1. THE TABLE WAS SILENTLY TRUNCATED AT 500 OF 1,267 ROWS. `listIndicators`
//      measured `truncated` from the day it was written and the page never read
//      the field, so the operator worked to the bottom of a list that was two
//      thirds of itself. A guard that cannot fire.
//   2. THE HEADLINE TILES WERE COMPUTED FROM A 200-ROW SAMPLE OF 404 HIT ROWS
//      and printed as totals. Measured on production 2026-12-02 the truth was
//      5 indicators / 9 firewalls / 5,511 matches; the tiles under-reported.
//
// Both are this repo's signature failure — a partial answer presented as a
// whole one — so every group below includes the "we could not measure this"
// case rather than only the pass and fail cases (tests/README.md). On this
// feature that case is not hypothetical: ZERO is the ordinary healthy state, so
// an unreadable count and a clean fleet render the same screen unless the data
// layer tells them apart.
//
// ⛔ NO DATABASE. `listIndicators`, `listIndicatorSources` and `getHitTotals`
// only ever call `pool.query(sql, params)`, so each test hands them a stub that
// RECORDS the statement and parameters it was given and returns canned rows —
// the convention configRetention.test.js established and coverageRegisterData.test.js
// follows. That gives two independent things to pin: the SQL that is built
// (the WHERE clause, the casts, the LIKE escaping, the ORDER BY) and how the
// result is interpreted.
//
// ⛔ AND IT PINS THE OUTCOME, NOT THE MECHANISM, wherever both are available. A
// filter's outcome is the statement it produces, which is why the SQL is read;
// but every interpretation assertion calls the real function and reads the real
// return value, because this repo has repeatedly watched a test assert that a
// guard's LINE exists while nothing proved it ran.
//
// SQL assertions match a meaningful FRAGMENT, never a whole statement, so a
// legitimate reformat is a one-line test update while a REMOVED guarantee still
// fails loudly.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const D = require('../lib/engines/indicatorWatchlistData');
const {
  listIndicators,
  listIndicatorSources,
  getHitTotals,
  ARMED_PREDICATE_SQL,
  EXPIRED_PREDICATE_SQL,
  EXPIRED_AMONG_ENABLED_SQL,
  NO_SOURCE,
  STATE_PREDICATES,
  MATCHED_PREDICATES,
  NEVER_MATCHES_SQL,
  likePattern,
  clampOffset,
  INDICATOR_LIMIT,
} = D;

const ENGINE = require('../lib/engines/indicatorWatchlist');

// --------------------------------------------------------------------------
// Stub pool
// --------------------------------------------------------------------------

/**
 * ⛔ THE STUB ROUTES ON THE STATEMENT, AND EACH DISCRIMINATOR IS UNIQUE TO ONE
 * READ. All three statements name `indicator_hits`, so a route keyed on a table
 * would hand one read's fixture to another and every assertion downstream would
 * be measuring the stub rather than the code — the failure
 * coverageRegisterData.test.js records in its own header.
 *
 * An unrouted statement returns NO rows deliberately: a query this file has not
 * thought about must read as "nothing there" rather than inherit another read's
 * fixture.
 *
 * A fixture that is an Error is THROWN; the string 'NO_ROWS_ARRAY' produces a
 * driver result with no `rows` array, which is how the malformed-result branch
 * is driven.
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
      if (/count\(\*\) OVER \(\)/.test(text)) return give(fixtures.indicators);
      if (/GROUP BY i\.source/.test(text)) return give(fixtures.sources);
      if (/AS distinct_indicators/.test(text)) return give(fixtures.totals);
      return give([]);
    },
  };
}

const only = (pool) => {
  assert.equal(pool.calls.length, 1, `expected exactly one statement, got ${pool.calls.length}`);
  return pool.calls[0];
};

const NOW = new Date('2026-12-01T09:00:00.000Z');
const ID_A = '11111111-2222-3333-4444-555555555555';

/** One watchlist row as node-postgres hands it back — counts as STRINGS, which
 *  is what the driver does with `bigint`. `total_rows` is the window count. */
const row = (over = {}) => ({
  id: ID_A,
  indicator_type: 'domain',
  value: 'Evil.Example.COM',
  value_normalised: 'evil.example.com',
  label: 'Known C2',
  source: 'Tor Project bulk exit list',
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
  total_rows: '1267',
  ...over,
});

const rowsOf = (n, over = {}) => {
  const out = [];
  for (let i = 0; i < n; i += 1) out.push(row({ id: `id-${i}`, ...over }));
  return out;
};

/** One `listIndicatorSources` group row, counts as driver strings. */
const sourceRow = (over = {}) => ({
  source: 'Tor Project bulk exit list',
  indicators: '1265',
  armed: '1265',
  disabled: '0',
  expired: '0',
  matched_indicators: '4',
  hit_rows: '8',
  total_matches: '14',
  distinct_firewalls: '2',
  last_seen_at: '2026-12-01T08:00:00.000Z',
  ...over,
});

/** The whole-table hit aggregate, as production measured it on 2026-12-02. */
const totalsRow = (over = {}) => ({
  hit_rows: '404',
  total_matches: '5511',
  distinct_indicators: '5',
  distinct_firewalls: '9',
  unattributed: '0',
  ...over,
});

// ==========================================================================
describe('listIndicators — the exact total', () => {
// ==========================================================================

  it('⛔ the count rides on the SAME statement as the rows — one query, so they cannot disagree', async () => {
    const pool = stubPool({ indicators: [row()] });
    const out = await listIndicators(pool, { now: NOW, limit: 25 });
    const call = only(pool);
    assert.match(call.sql, /count\(\*\) OVER \(\) AS total_rows/);
    assert.equal(out.total, 1267);
    // A second COUNT statement could be served a different snapshot, and the
    // page would then print a range above rows drawn from a different set.
    assert.equal(pool.calls.length, 1);
  });

  it('⛔ a total that did not arrive is null, NEVER 0 — 0 reads as "the watchlist is empty"', async () => {
    const missing = stubPool({ indicators: [row({ total_rows: undefined })] });
    assert.equal((await listIndicators(missing, { now: NOW })).total, null);

    const unparseable = stubPool({ indicators: [row({ total_rows: 'not-a-number' })] });
    assert.equal((await listIndicators(unparseable, { now: NOW })).total, null);

    const nulled = stubPool({ indicators: [row({ total_rows: null })] });
    assert.equal((await listIndicators(nulled, { now: NOW })).total, null);
  });

  it('⛔ zero rows on the FIRST page is a MEASURED zero — we read the whole set and it was empty', async () => {
    const pool = stubPool({ indicators: [] });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 0 });
    assert.equal(out.ok, true);
    assert.equal(out.total, 0);
    assert.equal(out.truncated, false);
  });

  it('⛔ zero rows PAST the first page is UNKNOWN, not 0 — the window count has no row to ride on', async () => {
    // "the list is empty" and "this page is past the end" produce the identical
    // empty result, so there is nothing to infer. `pageWindow()` is what keeps
    // a caller off this branch; reporting 0 here would claim an empty watchlist
    // from a bookmarked page number.
    const pool = stubPool({ indicators: [] });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 50 });
    assert.equal(out.ok, true);
    assert.equal(out.total, null);
  });

  it('⛔ a throwing query carries total null and the offset back, never an empty-looking page', async () => {
    const pool = stubPool({ indicators: new Error('connection terminated') });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 25 });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.equal(out.total, null);
    assert.equal(out.offset, 25);
    assert.match(out.error, /connection terminated/);
  });

  it('⛔ a driver result with no rows array is a FAILED read, with total null', async () => {
    const pool = stubPool({ indicators: 'NO_ROWS_ARRAY' });
    const out = await listIndicators(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.equal(out.total, null);
    assert.match(out.error, /failed read/i);
  });

  it('the window is reported back so a caller cannot page against figures it did not get', async () => {
    const pool = stubPool({ indicators: [row()] });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 75 });
    assert.equal(out.limit, 25);
    assert.equal(out.offset, 75);
  });
});

// ==========================================================================
describe('listIndicators — truncation has TWO witnesses', () => {
// ==========================================================================

  it('the probe row still detects more rows when the total cannot be read', async () => {
    const pool = stubPool({ indicators: rowsOf(4, { total_rows: null }) });
    const out = await listIndicators(pool, { now: NOW, limit: 3 });
    assert.equal(out.total, null, 'the total is genuinely unreadable in this fixture');
    assert.equal(out.truncated, true);
    assert.equal(out.rows.length, 3, 'the probe row must never be shown');
    const call = only(pool);
    assert.equal(call.params[call.params.length - 1], 4, 'the bound must be limit + 1');
  });

  it('the exact total reports truncation on a page that is exactly full', async () => {
    // 25 rows at limit 25 does not trip the probe — `result.rows.length > limit`
    // is false — so without the total this page would read as complete.
    const pool = stubPool({ indicators: rowsOf(25, { total_rows: '1267' }) });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 0 });
    assert.equal(out.rows.length, 25);
    assert.equal(out.total, 1267);
    assert.equal(out.truncated, true);
  });

  it('⛔ the LAST page is NOT truncated — total === offset + rows', async () => {
    const pool = stubPool({ indicators: rowsOf(5, { total_rows: '30' }) });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 25 });
    assert.equal(out.total, 30);
    assert.equal(out.truncated, false, 'a correct last page must not claim there is more');
  });

  it('a middle page is truncated from the total alone', async () => {
    const pool = stubPool({ indicators: rowsOf(25, { total_rows: '300' }) });
    const out = await listIndicators(pool, { now: NOW, limit: 25, offset: 100 });
    assert.equal(out.truncated, true);
  });
});

// ==========================================================================
describe('listIndicators — the ORDER BY is deterministic, which is a correctness property', () => {
// ==========================================================================

  it('⛔ interest first, then recency, then the UNIQUE constraint as the tiebreak', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW });
    const { sql } = only(pool);
    const order = sql.slice(sql.indexOf('ORDER BY'));
    assert.match(order, /\(h\.hit_rows > 0\) DESC/, 'anything that has matched comes first');
    assert.match(order, /h\.last_seen_at DESC NULLS LAST/, 'never-seen rows must sort last, not first');
    // ⛔ WITHOUT THIS PAIR THE SORT HAS TIES, and an unstable sort under
    // LIMIT/OFFSET silently drops some rows and repeats others across pages —
    // on a curated watchlist the operator would never see what was missing.
    // (indicator_type, value_normalised) is `uq_threat_indicators`, so it
    // leaves no ties at all.
    assert.match(order, /i\.indicator_type/);
    assert.match(order, /i\.value_normalised/);
    const typeAt = order.indexOf('i.indicator_type');
    const valueAt = order.indexOf('i.value_normalised');
    assert.ok(typeAt > 0 && valueAt > typeAt, 'the unique pair must be the LAST keys, in order');
  });

  it('⛔ NULLS LAST is explicit — PostgreSQL defaults DESC to NULLS FIRST', async () => {
    // Left implicit, every indicator that has never matched would sort ABOVE
    // every one that has, which is the exact inverse of "interest first".
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW });
    assert.doesNotMatch(only(pool).sql, /last_seen_at DESC\s*,/);
  });
});

// ==========================================================================
describe('listIndicators — the free-text filter escapes the operator\'s own wildcards', () => {
// ==========================================================================

  it('⛔ `%` AND `_` ARE NEUTRALISED — unescaped, a typed `%` WIDENS the filter while reading as a narrowing', async () => {
    assert.equal(likePattern('192.168.%'), '%192.168.\\%%');
    assert.equal(likePattern('a_b'), '%a\\_b%');
  });

  it('⛔ a backslash is escaped too, and the escape we add is never re-escaped', async () => {
    // One pass over the ORIGINAL text, so the `\` introduced for `%` cannot be
    // picked up as a special character of its own.
    assert.equal(likePattern('c:\\x'), '%c:\\\\x%');
    assert.equal(likePattern('50%\\'), '%50\\%\\\\%');
  });

  it('⛔ the escaped pattern is what is BOUND, and the raw text never reaches the statement', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, q: '192.168.%' });
    const call = only(pool);
    assert.ok(call.params.includes('%192.168.\\%%'), `expected the escaped pattern, got ${JSON.stringify(call.params)}`);
    assert.ok(!call.params.includes('%192.168.%%'), 'the unescaped pattern must never be bound');
    assert.doesNotMatch(call.sql, /192\.168/, 'never interpolated into the statement');
  });

  it('⛔ ESCAPE \'\\\' is declared on every ILIKE, so the escape is not left to a server default', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, q: 'evil' });
    const { sql } = only(pool);
    const ilikes = sql.match(/ILIKE/g) || [];
    const escapes = sql.match(/ESCAPE '\\'/g) || [];
    assert.equal(ilikes.length, 3, 'value, value_normalised and label');
    assert.equal(escapes.length, 3, 'each ILIKE declares the escape character');
  });

  it('⛔ it searches the typed value, the NORMALISED value and the label — one parameter, three columns', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, q: 'evil' });
    const { sql, params } = only(pool);
    // The split column exists because two spellings are one indicator, so
    // searching only one of them hides a row from somebody who typed the other.
    assert.match(sql, /i\.value ILIKE \$2::text/);
    assert.match(sql, /i\.value_normalised ILIKE \$2::text/);
    assert.match(sql, /i\.label ILIKE \$2::text/);
    assert.equal(params.length, 4, 'now, one pattern, offset, bound');
  });

  it('⛔ an empty or blank q is ABSENT, not a filter matching everything', async () => {
    for (const q of ['', '   ', null, undefined]) {
      const pool = stubPool({ indicators: [] });
      await listIndicators(pool, { now: NOW, q });
      assert.doesNotMatch(only(pool).sql, /ILIKE/, `q=${JSON.stringify(q)} must add no clause`);
    }
  });

  it('q is trimmed before it becomes a pattern', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, q: '  evil  ' });
    assert.ok(only(pool).params.includes('%evil%'));
  });
});

// ==========================================================================
describe('listIndicators — the state filter reuses the collector\'s own predicates', () => {
// ==========================================================================

  it('⛔ `armed` IS ARMED_PREDICATE_SQL VERBATIM, never a second spelling of the gate the matcher owns', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, state: 'armed' });
    const { sql } = only(pool);
    assert.ok(sql.includes(ARMED_PREDICATE_SQL), 'the shared constant must appear in the WHERE clause');
    assert.match(sql, /WHERE[\s\S]*is_enabled = true/);
  });

  it('⛔ `expired` IS THE ENABLED-AND-LAPSED COUNT, so the filter and the headline figure agree', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, state: 'expired' });
    const where = only(pool).sql.split('ON TRUE')[1];
    // `getIndicatorCounts` counts `expired` with EXPIRED_AMONG_ENABLED_SQL. If
    // this filter used the pure lapsed test instead, filtering to `expired`
    // would return MORE rows than the figure above it counted, and no reader
    // could reconcile them.
    assert.ok(where.includes(EXPIRED_AMONG_ENABLED_SQL));
    assert.ok(
      !where.includes(`(${EXPIRED_PREDICATE_SQL})`),
      'the pure lapsed test includes DISABLED rows and is the wrong question here'
    );
    assert.equal(STATE_PREDICATES.expired, `(${EXPIRED_AMONG_ENABLED_SQL})`);
  });

  it('⛔ `disabled` is is_enabled = false, and is NOT derived as "not armed"', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, state: 'disabled' });
    const where = only(pool).sql.split('ON TRUE')[1];
    assert.match(where, /i\.is_enabled = false/);
    assert.doesNotMatch(where, /NOT \(/, 'a lapsed-but-enabled row is not a disabled one');
  });

  it('⛔ AN UNRECOGNISED STATE MATCHES NOTHING AND IS STILL APPLIED — never dropped', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, state: 'nonsense' });
    const where = only(pool).sql.split('ON TRUE')[1];
    // A dropped filter returns the WHOLE list looking as though it had been
    // narrowed, which is the rule /work's filters and the existing `type`
    // branch already follow.
    assert.match(where, /WHERE/);
    // ⛔ THE CLAUSE IS ASSERTED AS A PREDICATE THAT CANNOT BE TRUE, NOT AS
    // "whatever the constant holds". `where.includes(NEVER_MATCHES_SQL)` alone
    // is satisfied by a constant mutated to `TRUE` — measured: that mutation
    // survived, and it turns every unrecognised filter into the WHOLE list
    // while the test still passes. Testing the mechanism instead of the
    // outcome, in the test written to prevent exactly this.
    assert.match(where, /WHERE\s+FALSE\b/);
    assert.doesNotMatch(where, /\bTRUE\b/i, 'an unrecognised value must never widen the list');
  });

  it('⛔ and the always-false clause really is false — a constant that is TRUE inverts every refusal', () => {
    assert.equal(NEVER_MATCHES_SQL, 'FALSE');
  });

  it('⛔ a prototype key is user input and resolves to the always-false clause, not to a Function', async () => {
    for (const state of ['constructor', '__proto__', 'hasOwnProperty', 'toString']) {
      const pool = stubPool({ indicators: [] });
      await listIndicators(pool, { now: NOW, state });
      const where = only(pool).sql.split('ON TRUE')[1];
      assert.match(where, /WHERE\s+FALSE\b/, `?state=${state} must match nothing`);
      assert.doesNotMatch(where, /function|=>/, 'nothing from the prototype may reach a statement');
    }
  });

  it('the three recognised states are exactly armed / disabled / expired', () => {
    assert.deepEqual(Object.keys(STATE_PREDICATES).sort(), ['armed', 'disabled', 'expired']);
  });
});

// ==========================================================================
describe('listIndicators — the source filter and its null sentinel', () => {
// ==========================================================================

  it('⛔ THE SENTINEL BECOMES `IS NULL` AND IS NEVER BOUND AS TEXT', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, source: NO_SOURCE });
    const call = only(pool);
    // `source = '__none__'` would match nothing at all and read as "no
    // indicator was added by hand" — false on this fleet, which holds one.
    assert.match(call.sql, /i\.source IS NULL/);
    assert.ok(!call.params.includes(NO_SOURCE), 'the sentinel is a predicate, not a value');
    assert.doesNotMatch(call.sql, /__none__/);
  });

  it('⛔ a real source is a PARAMETER with an explicit cast, never interpolated', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, source: 'Tor Project bulk exit list' });
    const call = only(pool);
    assert.match(call.sql, /i\.source = \$2::text/);
    assert.equal(call.params[1], 'Tor Project bulk exit list');
    assert.doesNotMatch(call.sql, /Tor Project/, 'never interpolated');
  });

  it('⛔ THE SENTINEL IS THE ENGINE\'S, NOT A SECOND COPY — one token, two modules', () => {
    // The engine owns what a null source is CALLED on screen; this file binds
    // the same token to `IS NULL`. Two tokens would make the sources panel link
    // to a filter that silently matches nothing — the same drift guard
    // ARMED_PREDICATE_SQL carries against the collector's own statement.
    //
    // ⛔ A FALLBACK LITERAL WAS TRIED FIRST AND REMOVED. With the engine
    // exporting the token the fallback was unreachable, so mutating it to a
    // DIFFERENT value changed nothing and no test could see it — dead code
    // holding a frozen constant, free to drift the day the import breaks. The
    // data layer now has no copy at all and THROWS AT MODULE LOAD if the engine
    // stops exporting one, which makes this file fail to require rather than
    // bind `undefined` and silently stop recognising the sentinel.
    assert.equal(typeof NO_SOURCE, 'string');
    assert.ok(NO_SOURCE.length > 0);
    assert.equal(NO_SOURCE, ENGINE.NO_SOURCE);
  });

  it('an absent source adds no clause', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW });
    // After `ON TRUE`, i.e. the clause region — `i.source` is of course still
    // in the PROJECTION, which is where the sources panel's label comes from.
    assert.doesNotMatch(only(pool).sql.split('ON TRUE')[1], /i\.source/);
  });
});

// ==========================================================================
describe('listIndicators — the matched filter reads the roll-up', () => {
// ==========================================================================

  it('matched / unmatched turn on the lateral roll-up\'s own row count', async () => {
    const yes = stubPool({ indicators: [] });
    await listIndicators(yes, { now: NOW, matched: 'matched' });
    assert.match(only(yes).sql.split('ON TRUE')[1], /h\.hit_rows > 0/);

    const no = stubPool({ indicators: [] });
    await listIndicators(no, { now: NOW, matched: 'unmatched' });
    assert.match(only(no).sql.split('ON TRUE')[1], /h\.hit_rows = 0/);
  });

  it('⛔ an unrecognised matched value MATCHES NOTHING, never everything', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, matched: 'maybe' });
    const where = only(pool).sql.split('ON TRUE')[1];
    // The OUTCOME, not the constant — see the state group for the mutation that
    // survived the `includes(NEVER_MATCHES_SQL)` form.
    assert.match(where, /WHERE\s+FALSE\b/);
    assert.doesNotMatch(where, /\bTRUE\b/i);
  });

  it('the two recognised values are exactly matched / unmatched', () => {
    assert.deepEqual(Object.keys(MATCHED_PREDICATES).sort(), ['matched', 'unmatched']);
  });
});

// ==========================================================================
describe('listIndicators — every filter composes, and every slot carries a cast', () => {
// ==========================================================================

  it('all five filters apply together, ANDed', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, {
      now: NOW, type: 'ip', q: 'evil', state: 'armed', source: NO_SOURCE, matched: 'matched',
    });
    const where = only(pool).sql.split('ON TRUE')[1];
    assert.match(where, /i\.indicator_type = \$2::text/);
    assert.match(where, /i\.value ILIKE \$3::text/);
    assert.match(where, /i\.source IS NULL/);
    assert.match(where, /h\.hit_rows > 0/);
    assert.ok(where.includes(ARMED_PREDICATE_SQL));
    assert.equal((where.match(/ AND /g) || []).length >= 4, true, 'the filters are ANDed, never ORed');
  });

  it('⛔ EVERY BIND SLOT CARRIES AN EXPLICIT CAST, or PostgreSQL cannot determine the type', async () => {
    // Reachable rather than hypothetical: most of these filters are legitimately
    // absent, so the planner frequently sees a parameter with nothing around it
    // to infer a type from.
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, {
      now: NOW, type: 'ip', q: 'evil', state: 'expired', source: 'a feed', matched: 'unmatched', offset: 25, limit: 25,
    });
    const { sql, params } = only(pool);
    const slots = new Set((sql.match(/\$\d+/g) || []));
    assert.equal(slots.size, params.length, `every parameter must be referenced: ${[...slots].join(',')} vs ${params.length}`);
    for (const slot of slots) {
      const uncast = new RegExp(`\\${slot}(?!\\d)(?!::)`);
      assert.doesNotMatch(sql, uncast, `${slot} is used without a cast`);
    }
  });

  it('⛔ a type filter keeps its $2 slot, which is the one existing callers depend on', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, type: 'domain' });
    const call = only(pool);
    assert.match(call.sql, /i\.indicator_type = \$2::text/);
    assert.equal(call.params[1], 'domain');
  });

  it('⛔ no filter at all is the WHOLE list — there is no default filter to hide a bulk feed behind', async () => {
    const pool = stubPool({ indicators: [row()] });
    const out = await listIndicators(pool, { now: NOW });
    const after = only(pool).sql.split('ON TRUE')[1];
    assert.doesNotMatch(after, /WHERE/, 'an unfiltered list must carry no WHERE clause at all');
    assert.equal(out.rows.length, 1);
  });

  it('the clock stays a bind parameter and the statement never calls now()', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, state: 'armed' });
    const call = only(pool);
    assert.equal(call.params[0], NOW);
    assert.doesNotMatch(call.sql, /\bnow\s*\(\s*\)/i);
  });
});

// ==========================================================================
describe('listIndicators — the window is clamped', () => {
// ==========================================================================

  it('⛔ an unusable offset is the FIRST page, never a guess', () => {
    assert.equal(clampOffset(undefined), 0);
    assert.equal(clampOffset(null), 0);
    assert.equal(clampOffset('nonsense'), 0);
    assert.equal(clampOffset(-50), 0, 'a negative OFFSET is a syntax error in PostgreSQL');
    assert.equal(clampOffset(25.7), 25);
    assert.equal(clampOffset('50'), 50);
  });

  it('the offset reaches the statement as an int-cast parameter', async () => {
    const pool = stubPool({ indicators: [] });
    await listIndicators(pool, { now: NOW, limit: 25, offset: 50 });
    const call = only(pool);
    assert.match(call.sql, /OFFSET \$\d+::int/);
    assert.ok(call.params.includes(50));
  });

  it('⛔ the limit is still ceilinged at INDICATOR_LIMIT, so a caller cannot ask for the whole table', async () => {
    const pool = stubPool({ indicators: [] });
    const out = await listIndicators(pool, { now: NOW, limit: 100000 });
    assert.equal(out.limit, INDICATOR_LIMIT);
    const call = only(pool);
    assert.equal(call.params[call.params.length - 1], INDICATOR_LIMIT + 1);
  });

  it('the default limit is unchanged for the callers that pass none', async () => {
    const pool = stubPool({ indicators: [] });
    const out = await listIndicators(pool);
    assert.equal(out.limit, INDICATOR_LIMIT);
    assert.equal(out.offset, 0);
  });

  it('refuses to run with no pool, and refuses an invalid clock', async () => {
    await assert.rejects(() => listIndicators(null, {}), /pool is required/);
    await assert.rejects(() => listIndicators({}, {}), /pool is required/);
    await assert.rejects(() => listIndicators(stubPool({}), { now: new Date('nope') }), /valid Date/);
  });
});

// ==========================================================================
describe('listIndicatorSources — the collapse, at the grain curation happens at', () => {
// ==========================================================================

  it('shapes a group row, converting the driver\'s bigint strings', async () => {
    const pool = stubPool({ sources: [sourceRow()] });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.ok, true);
    assert.equal(out.error, null);
    assert.deepEqual(out.rows[0], {
      source: 'Tor Project bulk exit list',
      indicators: 1265,
      armed: 1265,
      disabled: 0,
      expired: 0,
      matchedIndicators: 4,
      hitRows: 8,
      totalMatches: 14,
      distinctFirewalls: 2,
      lastSeenAt: '2026-12-01T08:00:00.000Z',
    });
  });

  it('⛔ COUNTS DISTINCT INDICATOR IDS, NEVER `count(*)` — the hit join FANS OUT', async () => {
    // One indicator with three hit rows arrives as THREE joined rows, so
    // `count(*)` would report a source holding one indicator as holding three:
    // a fabricated figure, in the direction that makes a watchlist look bigger
    // than it is.
    const pool = stubPool({ sources: [] });
    await listIndicatorSources(pool, { now: NOW });
    const { sql } = only(pool);
    const projection = sql.slice(0, sql.indexOf('FROM threat_indicators'));
    assert.match(projection, /count\(DISTINCT i\.id\) AS indicators/);
    assert.doesNotMatch(projection, /count\(\*\)/, 'no indicator-grain figure may count joined rows');
    for (const f of ['armed', 'disabled', 'expired']) {
      assert.match(projection, new RegExp(`count\\(DISTINCT i\\.id\\) FILTER \\(WHERE [^)]*[\\s\\S]*?\\) AS ${f}`));
    }
  });

  it('⛔ distinct firewalls is counted ACROSS the source\'s hits, because it is not summable', async () => {
    // Two indicators in one source matched on the same firewall is ONE
    // firewall; adding their per-indicator distinct counts would report two.
    const pool = stubPool({ sources: [] });
    await listIndicatorSources(pool, { now: NOW });
    const { sql } = only(pool);
    assert.match(sql, /count\(DISTINCT h\.device_id\) AS distinct_firewalls/);
    assert.doesNotMatch(sql, /sum\([^)]*distinct_firewalls/i);
  });

  it('⛔ A LEFT JOIN — a feed that is watching and finding nothing still gets a row', async () => {
    const pool = stubPool({ sources: [] });
    await listIndicatorSources(pool, { now: NOW });
    const { sql } = only(pool);
    assert.match(sql, /LEFT JOIN indicator_hits h ON h\.indicator_id = i\.id/);
    // An inner join would drop exactly the sources the panel exists to report.
    assert.doesNotMatch(sql, /(?<!LEFT )\bJOIN indicator_hits/);
  });

  it('⛔ grouped on the raw column and ordered deterministically, biggest feed first', async () => {
    const pool = stubPool({ sources: [] });
    await listIndicatorSources(pool, { now: NOW });
    const { sql } = only(pool);
    assert.match(sql, /GROUP BY i\.source/);
    assert.match(sql, /ORDER BY count\(DISTINCT i\.id\) DESC, i\.source/);
  });

  it('⛔ A NULL SOURCE IS CARRIED AS NULL AND IS NOT LABELLED HERE', async () => {
    // A null source means the operator typed the indicator into the form. What
    // that is CALLED is the pure module's decision; a sentinel string invented
    // here would both lose the distinction and put a fabricated value into a
    // column somebody will later group on.
    const pool = stubPool({ sources: [sourceRow({ source: null, indicators: '1' })] });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.rows[0].source, null);
    assert.doesNotMatch(only(pool).sql, /coalesce/i);
  });

  it('⛔ A SOURCE WITH NO HITS REPORTS 0 MATCHES, which is MEASURED — sum() over no rows is NULL', async () => {
    // `hit_count` is BIGINT NOT NULL, so a NULL sum can only mean there was
    // nothing to sum. Reporting null there would print an em-dash beside a
    // perfectly readable "nothing has matched yet".
    const pool = stubPool({ sources: [sourceRow({ matched_indicators: '0', hit_rows: '0', total_matches: null, distinct_firewalls: '0', last_seen_at: null })] });
    const out = await listIndicatorSources(pool, { now: NOW });
    const r = out.rows[0];
    assert.equal(r.hitRows, 0);
    assert.equal(r.totalMatches, 0);
    assert.equal(r.distinctFirewalls, 0);
    assert.equal(r.matchedIndicators, 0);
    assert.equal(r.lastSeenAt, null, 'never matched, and matchedIndicators says so');
  });

  it('⛔ BUT A SOURCE WITH HIT ROWS AND AN UNREADABLE SUM IS null, NEVER 0', async () => {
    const pool = stubPool({ sources: [sourceRow({ hit_rows: '8', total_matches: 'not-a-number' })] });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.rows[0].hitRows, 8);
    assert.equal(out.rows[0].totalMatches, null);
  });

  it('⛔ every other count that did not arrive is null, never 0', async () => {
    const pool = stubPool({ sources: [sourceRow({ indicators: null, armed: '', disabled: undefined, expired: 'x', matched_indicators: null, distinct_firewalls: null })] });
    const r = (await listIndicatorSources(pool, { now: NOW })).rows[0];
    assert.equal(r.indicators, null);
    assert.equal(r.armed, null);
    assert.equal(r.disabled, null);
    assert.equal(r.expired, null);
    assert.equal(r.matchedIndicators, null);
    assert.equal(r.distinctFirewalls, null);
  });

  it('⛔ A THROWING QUERY IS ok:false — an empty grouping reads as "no indicator has a source"', async () => {
    const pool = stubPool({ sources: new Error('statement timeout') });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /statement timeout/);
  });

  it('⛔ a driver result with no rows array is a FAILED read, not an absence of sources', async () => {
    const pool = stubPool({ sources: 'NO_ROWS_ARRAY' });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /failed read/i);
  });

  it('a genuinely empty table is ok:true with no rows — a MEASURED absence', async () => {
    const pool = stubPool({ sources: [] });
    const out = await listIndicatorSources(pool, { now: NOW });
    assert.equal(out.ok, true);
    assert.deepEqual(out.rows, []);
    assert.equal(out.error, null);
  });

  it('⛔ the armed figure is the collector\'s own predicate, so the panel cannot disagree with the matcher', async () => {
    const pool = stubPool({ sources: [] });
    await listIndicatorSources(pool, { now: NOW });
    const { sql, params } = only(pool);
    assert.ok(sql.includes(ARMED_PREDICATE_SQL));
    assert.ok(sql.includes(EXPIRED_AMONG_ENABLED_SQL));
    assert.equal(params[0], NOW);
    assert.doesNotMatch(sql, /\bnow\s*\(\s*\)/i);
  });

  it('refuses to run with no pool, and refuses an invalid clock', async () => {
    await assert.rejects(() => listIndicatorSources(null, {}), /pool is required/);
    await assert.rejects(() => listIndicatorSources(stubPool({}), { now: new Date('nope') }), /valid Date/);
  });

  it('`pool` is the first parameter, as it is everywhere in this family', () => {
    assert.match(listIndicatorSources.toString(), /^async function listIndicatorSources\(pool\b/);
    assert.match(getHitTotals.toString(), /^async function getHitTotals\(pool\b/);
  });
});

// ==========================================================================
describe('getHitTotals — the whole table, never a sample', () => {
// ==========================================================================

  it('⛔ ONE AGGREGATE OVER EVERY ROW: no LIMIT, no OFFSET, no window', async () => {
    // This is the fix for tiles that were computed from the newest 200 of 404
    // hit rows and printed as totals.
    const pool = stubPool({ totals: [totalsRow()] });
    await getHitTotals(pool);
    const { sql } = only(pool);
    assert.doesNotMatch(sql, /\bLIMIT\b/i);
    assert.doesNotMatch(sql, /\bOFFSET\b/i);
    assert.doesNotMatch(sql, /OVER \(/);
    assert.match(sql, /FROM indicator_hits h/);
  });

  it('reports production\'s measured figures, converting the driver\'s strings', async () => {
    const pool = stubPool({ totals: [totalsRow()] });
    const out = await getHitTotals(pool);
    assert.deepEqual(out, {
      hitRows: 404,
      totalMatches: 5511,
      distinctIndicators: 5,
      distinctFirewalls: 9,
      unattributed: 0,
      error: null,
    });
  });

  it('⛔ DISTINCT FIREWALLS EXCLUDES NULL, AND `unattributed` IS REPORTED BESIDE IT', async () => {
    // `count(DISTINCT device_id)` skips NULLs, which is correct — we cannot name
    // an unmanaged sender's firewall, so it cannot enter a count OF firewalls —
    // and folding those rows in would invent one. Dropping them silently would
    // make the fleet look cleaner than it is, so they travel separately.
    const pool = stubPool({ totals: [totalsRow({ distinct_firewalls: '9', unattributed: '12' })] });
    const out = await getHitTotals(pool);
    assert.equal(out.distinctFirewalls, 9);
    assert.equal(out.unattributed, 12);
    const { sql } = only(pool);
    assert.match(sql, /count\(DISTINCT h\.device_id\) AS distinct_firewalls/);
    assert.match(sql, /count\(\*\) FILTER \(WHERE h\.device_id IS NULL\) AS unattributed/);
  });

  it('⛔ EVERY FIGURE IS null ON A THROWN QUERY, NEVER 0 — zero hits is this feature\'s healthy state', async () => {
    const pool = stubPool({ totals: new Error('server closed the connection unexpectedly') });
    const out = await getHitTotals(pool);
    assert.deepEqual(out, {
      hitRows: null,
      totalMatches: null,
      distinctIndicators: null,
      distinctFirewalls: null,
      unattributed: null,
      error: out.error,
    });
    assert.match(out.error, /server closed/);
  });

  it('⛔ no row from an aggregate is a FAILED read — an aggregate with no GROUP BY always returns one', async () => {
    for (const fixture of [[], 'NO_ROWS_ARRAY']) {
      const pool = stubPool({ totals: fixture });
      const out = await getHitTotals(pool);
      assert.equal(out.hitRows, null);
      assert.equal(out.distinctIndicators, null);
      assert.match(out.error, /returned no row/);
    }
  });

  it('⛔ an EMPTY hit table reports measured zeroes, which is a different fact from the above', async () => {
    const pool = stubPool({ totals: [{ hit_rows: '0', total_matches: null, distinct_indicators: '0', distinct_firewalls: '0', unattributed: '0' }] });
    const out = await getHitTotals(pool);
    assert.equal(out.hitRows, 0);
    assert.equal(out.totalMatches, 0, 'sum() over no rows is NULL, and that is a measured zero');
    assert.equal(out.distinctIndicators, 0);
    assert.equal(out.error, null, 'a clean fleet is not an error');
  });

  it('⛔ hit rows present with an unreadable sum stays null — the one case that IS unreadable', async () => {
    const pool = stubPool({ totals: [totalsRow({ hit_rows: '404', total_matches: 'x' })] });
    const out = await getHitTotals(pool);
    assert.equal(out.hitRows, 404);
    assert.equal(out.totalMatches, null);
  });

  it('⛔ an unparseable figure is null and does not poison the others', async () => {
    const pool = stubPool({ totals: [totalsRow({ distinct_indicators: 'x', unattributed: null })] });
    const out = await getHitTotals(pool);
    assert.equal(out.distinctIndicators, null);
    assert.equal(out.unattributed, null);
    assert.equal(out.distinctFirewalls, 9, 'the readable figures still arrive');
    assert.equal(out.error, null);
  });

  it('refuses to run with no pool', async () => {
    await assert.rejects(() => getHitTotals(null), /pool is required/);
    await assert.rejects(() => getHitTotals({}), /pool is required/);
  });
});

// ==========================================================================
describe('the additions do not break the frozen API', () => {
// ==========================================================================

  it('every export the page, the routes and dbCheck already use is still exported', () => {
    for (const fn of ['listIndicators', 'listRecentHits', 'getIndicatorCounts', 'getHitCoverage',
      'createIndicator', 'updateIndicator', 'deleteIndicator']) {
      assert.equal(typeof D[fn], 'function', `${fn} must stay exported`);
    }
    for (const fn of ['listIndicatorSources', 'getHitTotals']) {
      assert.equal(typeof D[fn], 'function');
    }
  });

  it('⛔ listIndicators(pool, {}) still answers, and now carries the window fields', async () => {
    const pool = stubPool({ indicators: [row()] });
    const out = await listIndicators(pool, {});
    assert.equal(out.ok, true);
    assert.equal(out.rows.length, 1);
    assert.equal(out.error, null);
    assert.equal(out.truncated, true, '1 row of a measured 1,267 is truncated');
    assert.equal(out.limit, INDICATOR_LIMIT);
    assert.equal(out.offset, 0);
    assert.equal(out.total, 1267);
  });

  it('the row shape is unchanged — the new column is not projected into it', async () => {
    const pool = stubPool({ indicators: [row()] });
    const out = await listIndicators(pool, { now: NOW });
    const r = out.rows[0];
    assert.equal(r.hitRows, 3);
    assert.equal(r.hitCount, 41);
    assert.equal(r.isArmed, true);
    assert.ok(!('total_rows' in r), 'the window count is a page-level figure, not a row-level one');
    assert.ok(!('totalRows' in r));
  });
});
