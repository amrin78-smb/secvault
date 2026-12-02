'use strict';

// tests/indicatorWatchlistViz.test.js — pins the SIX visualisation aggregates
// added to `lib/engines/indicatorWatchlistData.js` in v2.243.0: the day series,
// the per-day watchlist size, the two axis breakdowns, the single-indicator
// lookup and the bounded observed-value list.
//
// WHY A FOURTH FILE OVER THIS MODULE. `tests/indicatorsRoute.test.js` pins the
// SHAPE of a row and the 409-vs-500 decisions of the three writes;
// `tests/indicatorWatchlistQuery.test.js` pins what a FILTER and a PAGE do;
// `tests/indicatorSurface.test.js` pins the wiring. This one pins a different
// kind of claim again — what a CHART is allowed to say — and the defect class is
// specific to it:
//
//   ⛔ ZERO IS NOT NOT-WATCHED. `indicator_hits` carries a daily `hit_date`, so
//      matches-per-day is free; and a naive series plots ZERO for every day
//      before an indicator existed. Zero there does not mean "nothing
//      happened", it means SECVAULT WAS NOT LOOKING — this codebase's signature
//      bug (an absent read recorded as an affirmative value) rendered as a
//      picture, on a security product, on the one surface whose entire job is
//      evidence. Nobody re-derives a chart.
//
// So the split matters and is tested as a split: this half must return only the
// days it MEASURED and must never fabricate a grid, because deciding whether an
// absent day is a measured zero or `not_watched` needs the per-series boundary
// that only the pure engine holds. A gridded zero here would have destroyed the
// distinction before the engine could draw it.
//
// Every group below therefore includes the "we could not measure this" case
// rather than only the pass and fail cases (tests/README.md). On this feature
// that case is not hypothetical: zero hits is the ORDINARY HEALTHY STATE, so an
// unreadable table and a clean fleet render the same chart unless the data layer
// tells them apart.
//
// ⛔ NO DATABASE. Every one of these functions only ever calls
// `pool.query(sql, params)`, so each test hands it a stub that RECORDS the
// statement and parameters it was given and returns canned rows — the
// convention `configRetention.test.js` established, which
// `coverageRegisterData.test.js` and `indicatorWatchlistQuery.test.js` follow.
// That gives two independent things to pin: the SQL that is built (the WHERE
// clause, the casts, the GROUP BY, the ordering, the LEFT JOIN) and how the
// result is interpreted.
//
// ⛔ AND IT PINS THE OUTCOME, NOT THE MECHANISM, wherever both are available.
// Every interpretation assertion calls the real function and reads the real
// return value, because this repo has repeatedly watched a test assert that a
// guard's LINE exists while nothing proved it ran.
//
// SQL assertions match a meaningful FRAGMENT, never a whole statement, so a
// legitimate reformat is a one-line test update while a REMOVED guarantee still
// fails loudly.
//
// FIGURES IN THE FIXTURES ARE PRODUCTION'S, measured read-only on 2026-12-02:
// 1,266 indicators in two sources, 9 hit rows / 15 matches / 5 indicators / 3
// firewalls / 0 unattributed, on TWO days (2026-12-01 and 2026-12-02), split by
// axis as src_ip 14 over 8 rows, url_hostname 1 over 1 and dst_ip ZERO.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const D = require('../lib/engines/indicatorWatchlistData');
const { isoDay } = require('../lib/engines/complianceTrend');
// ⛔ THE PURE HALF IS IMPORTED SO THE HAND-OFF IS TESTED BY BEHAVIOUR. These
// two modules were written by different people against one frozen contract, and
// the one defect neither could see alone is a window that does not line up: a
// match series over 30 days beside an armed ramp over a different 30 days
// carries a coverage figure for the wrong day on every column, and nothing on
// screen could reveal it. The groups at the end feed F's real output into E's
// real evaluator.
const ENGINE = require('../lib/engines/indicatorWatchlist');
const {
  getMatchSeries,
  getArmedCounts,
  getMatchesByFirewall,
  getMatchesByField,
  getIndicatorById,
  getObservedValues,
  listIndicators,
  MATCH_SERIES_MAX_DAYS,
  DEFAULT_MATCH_SERIES_DAYS,
  DEFAULT_OBSERVED_LIMIT,
  MAX_OBSERVED_LIMIT,
  resolveSeriesWindow,
} = D;

const {
  DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
} = require('../lib/engines/indicatorHitRetention');

// --------------------------------------------------------------------------
// Stub pool
// --------------------------------------------------------------------------

/**
 * ⛔ THE STUB ROUTES ON THE STATEMENT, AND EACH DISCRIMINATOR IS UNIQUE TO ONE
 * READ. Five of these six statements name `indicator_hits`, so a route keyed on
 * a table would hand one read's fixture to another and every assertion
 * downstream would be measuring the stub rather than the code — the failure
 * `coverageRegisterData.test.js` records in its own header. Each pattern below
 * is a GROUP BY or a WHERE that appears in exactly one of them, and a test
 * asserts the routing is unambiguous.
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
      if (/GROUP BY h\.hit_date/.test(text)) return give(fixtures.series);
      if (/GROUP BY \(i\.created_at\)::date/.test(text)) return give(fixtures.armed);
      if (/GROUP BY h\.device_id, d\.name/.test(text)) return give(fixtures.byFirewall);
      if (/GROUP BY h\.observed_value/.test(text)) return give(fixtures.observed);
      if (/GROUP BY h\.matched_field/.test(text)) return give(fixtures.byField);
      if (/WHERE i\.id = \$2::uuid/.test(text)) return give(fixtures.indicator);
      if (/count\(\*\) OVER \(\)/.test(text)) return give(fixtures.indicators);
      return give([]);
    },
  };
}

const only = (pool) => {
  assert.equal(pool.calls.length, 1, `expected exactly one statement, got ${pool.calls.length}`);
  return pool.calls[0];
};

const NOW = new Date('2026-12-02T09:00:00+07:00');
const ID_A = '11111111-2222-3333-4444-555555555555';
const DEV_A = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';

/** One day of the series, as node-postgres hands it back — counts as STRINGS,
 *  which is what the driver does with `bigint` and `numeric`. */
const seriesRow = (over = {}) => ({
  day: '2026-12-01',
  matches: '14',
  hit_rows: '8',
  ...over,
});

const addedRow = (over = {}) => ({ created_day: '2026-12-01', added: '1266', ...over });

const firewallRow = (over = {}) => ({
  device_id: DEV_A,
  device_name: 'TSR_EKC',
  matches: '8',
  hit_rows: '4',
  ...over,
});

const fieldRow = (over = {}) => ({
  matched_field: 'src_ip',
  matches: '14',
  hit_rows: '8',
  indicators: '4',
  ...over,
});

const observedRow = (over = {}) => ({
  observed_value: '192.42.116.143',
  matched_field: 'src_ip',
  matches: '4',
  hit_rows: '2',
  distinct_firewalls: '2',
  unattributed_rows: '0',
  first_seen_at: '2026-12-01T10:39:00.000Z',
  last_seen_at: '2026-12-02T01:00:00.000Z',
  ...over,
});

/** The detail row, projected exactly as `listIndicators` projects a list row. */
const indicatorRow = (over = {}) => ({
  id: ID_A,
  indicator_type: 'domain_suffix',
  value: 'duckdns.org',
  value_normalised: 'duckdns.org',
  label: 'Dynamic DNS',
  source: null,
  reference: null,
  severity: null,
  is_enabled: true,
  expires_at: null,
  created_by: 'amrin',
  created_at: '2026-12-01T08:28:00.000Z',
  is_armed: true,
  is_expired: false,
  hit_rows: '1',
  total_matches: '1',
  distinct_firewalls: '1',
  unattributed_rows: '0',
  last_seen_at: '2026-12-02T01:00:00.000Z',
  ...over,
});

const rowsOf = (n, make, over = {}) => {
  const out = [];
  for (let i = 0; i < n; i += 1) out.push(make({ ...over }));
  return out;
};

/** Every `$n` occurrence in a statement, and whether it carries a cast. */
function uncastParams(sql) {
  const bad = [];
  for (const m of String(sql).matchAll(/\$\d+(::)?/g)) {
    if (!m[1]) bad.push(m[0]);
  }
  return bad;
}

/** Collect every statement the six reads build, under one representative call. */
async function allStatements() {
  const calls = [];
  const pool = {
    async query(sql, params) {
      calls.push({ sql: String(sql), params });
      return { rows: [], rowCount: 0 };
    },
  };
  await getMatchSeries(pool, { now: NOW, days: 30, indicatorId: ID_A });
  await getMatchSeries(pool, { now: NOW, days: 30 });
  await getArmedCounts(pool, { now: NOW, days: 30 });
  await getMatchesByFirewall(pool, { indicatorId: ID_A });
  await getMatchesByFirewall(pool, {});
  await getMatchesByField(pool, { indicatorId: ID_A });
  await getMatchesByField(pool, {});
  await getIndicatorById(pool, ID_A, { now: NOW });
  await getObservedValues(pool, { indicatorId: ID_A, limit: 50 });
  return calls;
}

// ==========================================================================
describe('getMatchSeries — the day key never round-trips through a JS Date', () => {
// ==========================================================================

  it('⛔ THE DATE IS NOT FORMATTED IN SQL AT ALL — the raw DATE column is returned', async () => {
    // ⛔ A `to_char(..., 'YYYY-MM-DD')` in the statement would be a THIRD reader
    // of a pg `DATE` column, in a different language, where neither this
    // suite's zone tests nor the pure engine's could see it — and CLAUDE.md
    // forbids a third implementation by name. It would also trip this module's
    // own no-quoted-literal guard in tests/indicatorsRoute.test.js.
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW, days: 30 });
    const { sql } = only(pool);
    assert.match(sql, /SELECT h\.hit_date AS day/);
    assert.doesNotMatch(sql, /to_char/);
    assert.doesNotMatch(sql, /::text/);
  });

  it('⛔ the key is derived by the SHARED isoDay, so a local-midnight DATE cannot slip a day', async () => {
    // `pg` parses a `date` column into a JS Date at LOCAL MIDNIGHT, so under
    // Asia/Bangkok (UTC+7) `2026-12-01` arrives as `2026-11-30T17:00:00Z` and
    // `toISOString()` hands back 2026-11-30. `isoDay` reads LOCAL parts.
    const asDate = new Date(2026, 11, 1, 0, 0, 0); // local midnight, 1 Dec
    const pool = stubPool({ series: [seriesRow({ day: asDate })] });
    const out = await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.equal(out.rows[0].day, '2026-12-01');
    assert.equal(out.rows[0].day, isoDay(asDate), 'the one shared formatter, not a second one');
  });

  it('a plain key passes straight through, so a consumer re-formatting it is a no-op', async () => {
    const pool = stubPool({ series: [seriesRow({ day: '2026-12-01' })] });
    const out = await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.equal(out.rows[0].day, '2026-12-01');
    assert.equal(isoDay(out.rows[0].day), '2026-12-01', 'idempotent, so E formatting again cannot shift it');
  });

  it('a day column that did not arrive is null, never a fabricated key', async () => {
    const pool = stubPool({ series: [seriesRow({ day: undefined })] });
    assert.equal((await getMatchSeries(pool, { now: NOW })).rows[0].day, null);

    const nonsense = stubPool({ series: [seriesRow({ day: 'the other day' })] });
    assert.equal((await getMatchSeries(nonsense, { now: NOW })).rows[0].day, null);
  });
});

// ==========================================================================
describe('getMatchSeries — only MEASURED days are returned', () => {
// ==========================================================================

  it('⛔ no grid is fabricated — two days of hits produce TWO rows, not thirty', async () => {
    // ⛔ THE FILL IS A JUDGEMENT AND IS NOT THIS LAYER'S. A day absent from
    // this result is a MEASURED ZERO if it falls after the indicator existed
    // and `not_watched` — NO VALUE AT ALL — if it falls before, and only the
    // pure engine holds the per-series boundary that decides which. A gridded
    // zero here would destroy that distinction before it could be drawn, and a
    // zero plotted as a bar standing on the axis reads as "nothing happened" on
    // a day SecVault was not looking.
    const pool = stubPool({
      series: [seriesRow({ day: '2026-12-01' }), seriesRow({ day: '2026-12-02', matches: '1', hit_rows: '1' })],
    });
    const out = await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.equal(out.ok, true);
    assert.equal(out.rows.length, 2, 'exactly the days that have rows');
    assert.deepEqual(out.rows.map((r) => r.day), ['2026-12-01', '2026-12-02']);
    const { sql } = only(pool);
    assert.doesNotMatch(sql, /generate_series/, 'the match series must not grid its own days');
  });

  it('an empty result on ok:true is a MEASURED absence of matches', async () => {
    const pool = stubPool({ series: [] });
    const out = await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.equal(out.ok, true);
    assert.deepEqual(out.rows, []);
    assert.equal(out.error, null);
  });

  it('⛔ a failed read is ok:false with rows [] — never an empty measured series', async () => {
    const pool = stubPool({ series: new Error('connection terminated') });
    const out = await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /connection terminated/);
    assert.equal(out.days, 30, 'the window is carried back even on a failure');
  });

  it('⛔ a driver result with no rows array is a FAILED read, not an absence of matches', async () => {
    const pool = stubPool({ series: 'NO_ROWS_ARRAY' });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /failed read/i);
  });
});

// ==========================================================================
describe('getMatchSeries — the window, and the retention bound behind it', () => {
// ==========================================================================

  it('⛔ the ceiling is the RETENTION window, taken from the retention engine', async () => {
    // Beyond retention a day holds survivor rows only — the newest row per
    // (indicator, firewall) pair is never deleted at any age — so it renders as
    // a measured low day when the truth is that the rest was deleted.
    assert.equal(MATCH_SERIES_MAX_DAYS, DEFAULT_INDICATOR_HIT_RETENTION_DAYS);
    assert.equal(MATCH_SERIES_MAX_DAYS, 365);
  });

  it('⛔ a request past retention is CLAMPED and SAYS SO', async () => {
    const pool = stubPool({ series: [] });
    const out = await getMatchSeries(pool, { now: NOW, days: 400 });
    assert.equal(out.days, 365);
    assert.equal(out.truncatedToRetention, true, 'a caption saying "400 days" over 365 is a false denominator');
    assert.equal(only(pool).params[1], 365, 'the clamped value is what reaches the statement');
  });

  it('exactly the maximum is not truncated', async () => {
    const pool = stubPool({ series: [] });
    const out = await getMatchSeries(pool, { now: NOW, days: 365 });
    assert.equal(out.days, 365);
    assert.equal(out.truncatedToRetention, false);
  });

  it('the default is deliberately shorter than the maximum, so a two-day fleet is legible', async () => {
    const pool = stubPool({ series: [] });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.days, DEFAULT_MATCH_SERIES_DAYS);
    assert.ok(DEFAULT_MATCH_SERIES_DAYS < MATCH_SERIES_MAX_DAYS);
    assert.equal(out.truncatedToRetention, false, 'asking for nothing is not asking for too much');
  });

  it('an unreadable or absurd window falls back rather than reaching OFFSET-style nonsense', async () => {
    const pool = stubPool({ series: [] });
    assert.equal((await getMatchSeries(pool, { now: NOW, days: 'lots' })).days, DEFAULT_MATCH_SERIES_DAYS);
    assert.equal((await getMatchSeries(pool, { now: NOW, days: 0 })).days, 1);
    assert.equal((await getMatchSeries(pool, { now: NOW, days: -5 })).days, 1);
  });

  it('⛔ BOTH day reads resolve the window through ONE function, so the two series cannot disagree', async () => {
    // A 30-day match series beside a 29-day armed series would carry a coverage
    // figure for the wrong day on every column, and nothing on screen could
    // reveal it.
    for (const asked of [undefined, 7, 400, 'nope', 0]) {
      const a = await getMatchSeries(stubPool({ series: [] }), { now: NOW, days: asked });
      const b = await getArmedCounts(stubPool({ armed: [] }), { now: NOW, days: asked });
      assert.equal(a.days, b.days, `window disagreement at days=${String(asked)}`);
      assert.equal(a.truncatedToRetention, b.truncatedToRetention);
      assert.equal(a.days, resolveSeriesWindow(asked).days);
    }
  });
});

// ==========================================================================
describe('getMatchSeries — the day bound is always present and always cast', () => {
// ==========================================================================

  it('⛔ the WHERE clause is never empty, so an unbounded scan of a permanent table is unreachable', async () => {
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW, days: 30 });
    const { sql } = only(pool);
    assert.match(sql, /WHERE h\.hit_date > \(\$1::timestamptz\)::date - \$2::int/);
  });

  it('⛔ INCLUSIVE of today, EXCLUSIVE at the far end — `>`, never `>=`', async () => {
    // `>= today - days` spans one day more than the caption claims, which is
    // exactly the kind of error a chart cannot show.
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW, days: 30 });
    assert.doesNotMatch(only(pool).sql, /hit_date >=/);
  });

  it('the indicator filter is added as a cast uuid and the day bound survives it', async () => {
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW, days: 30, indicatorId: ID_A });
    const { sql, params } = only(pool);
    assert.match(sql, /h\.indicator_id = \$3::uuid/);
    assert.match(sql, /h\.hit_date > /);
    assert.deepEqual(params, [NOW, 30, ID_A]);
  });

  it('a blank indicator id is treated as absent, not bound as an empty string', async () => {
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW, days: 30, indicatorId: '   ' });
    const { sql, params } = only(pool);
    assert.doesNotMatch(sql, /indicator_id/);
    assert.equal(params.length, 2);
  });

  it('the clock is a PARAMETER, so a window is pinnable — and an invalid one is refused', async () => {
    const pool = stubPool({ series: [] });
    await getMatchSeries(pool, { now: NOW });
    assert.equal(only(pool).params[0], NOW);
    await assert.rejects(
      () => getMatchSeries(stubPool({ series: [] }), { now: new Date('nope') }),
      /must be a valid Date/
    );
  });
});

// ==========================================================================
describe('getMatchSeries — the two counts mean different things and both survive', () => {
// ==========================================================================

  it('matches is the summed hit_count, hitRows is the exact grain count', async () => {
    const pool = stubPool({ series: [seriesRow({ matches: '14', hit_rows: '8' })] });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.rows[0].matches, 14);
    assert.equal(out.rows[0].hitRows, 8);
    assert.match(only(pool).sql, /sum\(h\.hit_count\) AS matches/);
    assert.match(only(pool).sql, /count\(\*\) AS hit_rows/);
  });

  it('⛔ a count that did not arrive is null, NEVER 0 — 0 is a positive claim about a quiet day', async () => {
    const pool = stubPool({ series: [seriesRow({ hit_rows: undefined, matches: undefined })] });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.rows[0].hitRows, null);
    assert.equal(out.rows[0].matches, null);
  });

  it('an unparseable count is null, not NaN and not 0', async () => {
    const pool = stubPool({ series: [seriesRow({ hit_rows: 'eight', matches: 'fourteen' })] });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.rows[0].hitRows, null);
    assert.equal(out.rows[0].matches, null);
  });

  it('a readable row count with an unreadable sum reports the sum as unknown', async () => {
    const pool = stubPool({ series: [seriesRow({ hit_rows: '8', matches: null })] });
    const out = await getMatchSeries(pool, { now: NOW });
    assert.equal(out.rows[0].hitRows, 8);
    assert.equal(out.rows[0].matches, null, 'rows exist, so a null sum is genuinely unreadable');
  });
});

// ==========================================================================
describe('getArmedCounts — the coverage ramp, which is what stops a bigger list reading as more threat', () => {
// ==========================================================================

  it('⛔ it counts EXISTENCE from created_at — the only durable historical fact on this table', async () => {
    // `is_enabled` is a current flag with no history and `expires_at` is a
    // mutable current value, so "was this armed on 3 November" has no answer in
    // the schema. `created_at` does. The figure is therefore an UPPER BOUND on
    // how many indicators were watching, and the caption must say "on the
    // watchlist".
    const pool = stubPool({ armed: [] });
    await getArmedCounts(pool, { now: NOW, days: 30 });
    const { sql } = only(pool);
    assert.match(sql, /\(i\.created_at\)::date AS created_day/);
    assert.match(sql, /FROM threat_indicators i/);
    assert.doesNotMatch(sql, /is_enabled/, 'a current flag cannot date a historical day');
    assert.doesNotMatch(sql, /expires_at/, 'nor can a mutable expiry');
  });

  it('⛔ ONE ROW PER DAY IN THE WINDOW, which is what the pure engine requires', async () => {
    // ⛔ `buildMatchSeries` sets `armedOnDay` to null — never 0 — for any day
    // ABSENT from a successful read, because nothing on the pure side can tell
    // "the aggregate said zero" from "the aggregate did not cover that day". So
    // a short series here silently nulls the entire coverage ramp, and the one
    // figure that stops a rise in coverage reading as a rise in threat does
    // nothing at all.
    const pool = stubPool({ armed: [addedRow()] });
    const out = await getArmedCounts(pool, { now: NOW, days: 30 });
    assert.equal(out.ok, true);
    assert.equal(out.rows.length, 30, 'every day in the window, not only the days with additions');
    assert.equal(out.rows[0].day, '2026-11-03');
    assert.equal(out.rows[29].day, '2026-12-02', 'the window ends on TODAY');
    for (const cell of out.rows) assert.equal(typeof cell.day, 'string');
  });

  it('⛔ the count is CUMULATIVE — a day after an addition carries it, and so does every later day', async () => {
    const pool = stubPool({
      armed: [addedRow({ created_day: '2026-11-10', added: '5' }), addedRow({ created_day: '2026-11-20', added: '2' })],
    });
    const out = await getArmedCounts(pool, { now: NOW, days: 30 });
    const at = (day) => out.rows.find((r) => r.day === day).armed;
    assert.equal(at('2026-11-09'), 0, 'a measured zero: nothing was on the watchlist that day');
    assert.equal(at('2026-11-10'), 5, 'inclusive of the day it was added');
    assert.equal(at('2026-11-19'), 5, 'and it stays on the list');
    assert.equal(at('2026-11-20'), 7);
    assert.equal(at('2026-12-02'), 7);
  });

  it('⛔ an indicator created BEFORE the window still counts on every day of it', async () => {
    // Without this the ramp restarts at 0 on day one of every window, and a
    // watchlist armed three months ago reads as freshly armed.
    const pool = stubPool({ armed: [addedRow({ created_day: '2026-06-01', added: '1266' })] });
    const out = await getArmedCounts(pool, { now: NOW, days: 7 });
    assert.equal(out.rows.length, 7);
    for (const cell of out.rows) assert.equal(cell.armed, 1266, `day ${cell.day}`);
  });

  it('a day AFTER the window is ignored rather than folded into the last day', async () => {
    const pool = stubPool({ armed: [addedRow({ created_day: '2027-01-01', added: '9' })] });
    const out = await getArmedCounts(pool, { now: NOW, days: 5 });
    for (const cell of out.rows) assert.equal(cell.armed, 0, `day ${cell.day}`);
  });

  it('⛔ an unreadable ADDED count nulls that day and every later one — never a silently LOWER number', async () => {
    // A flatter ramp understates coverage growth, which is the direction that
    // makes a coverage-driven rise in matches read as a rise in THREAT.
    const pool = stubPool({
      armed: [
        addedRow({ created_day: '2026-11-10', added: '5' }),
        addedRow({ created_day: '2026-11-20', added: 'lots' }),
      ],
    });
    const out = await getArmedCounts(pool, { now: NOW, days: 30 });
    const at = (day) => out.rows.find((r) => r.day === day).armed;
    assert.equal(at('2026-11-19'), 5, 'days before the unreadable row are still measured');
    assert.equal(at('2026-11-20'), null);
    assert.equal(at('2026-12-02'), null, 'and it does not recover');
    assert.equal(out.ok, true, 'the READ succeeded; it is one row that could not be read');
  });

  it('⛔ an unreadable DAY nulls the WHOLE series, because the row could belong to any day in it', async () => {
    const pool = stubPool({
      armed: [addedRow({ created_day: '2026-11-10', added: '5' }), addedRow({ created_day: null, added: '3' })],
    });
    const out = await getArmedCounts(pool, { now: NOW, days: 30 });
    assert.equal(out.rows.length, 30);
    for (const cell of out.rows) assert.equal(cell.armed, null, `day ${cell.day}`);
  });

  it('⛔ a MEASURED zero is still a zero — an empty watchlist is not an unreadable one', async () => {
    const pool = stubPool({ armed: [] });
    const out = await getArmedCounts(pool, { now: NOW, days: 3 });
    assert.equal(out.ok, true);
    assert.deepEqual(out.rows.map((r) => r.armed), [0, 0, 0]);
  });

  it('⛔ a failed read is ok:false, never a chart where every day reads as not-watched', async () => {
    const pool = stubPool({ armed: new Error('statement timeout') });
    const out = await getArmedCounts(pool, { now: NOW, days: 30 });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /statement timeout/);
    assert.equal(out.days, 30);
  });

  it('⛔ a malformed driver result is a failed read, not an empty watchlist', async () => {
    const pool = stubPool({ armed: 'NO_ROWS_ARRAY' });
    const out = await getArmedCounts(pool, { now: NOW });
    assert.equal(out.ok, false);
    assert.match(out.error, /failed read/i);
  });

  it('⛔ the statement does NO per-day work and takes NO parameters — the grid is built in JS', async () => {
    // Forced rather than chosen: `generate_series` needs `interval '1 day'` and
    // `date_trunc('day', ...)`, both of which this module's own
    // no-quoted-literal guard refuses. The by-product is that the arithmetic
    // deciding the ramp is a PURE function instead of a string.
    const pool = stubPool({ armed: [] });
    await getArmedCounts(pool, { now: NOW, days: 30 });
    const { sql, params } = only(pool);
    assert.doesNotMatch(sql, /generate_series/);
    assert.doesNotMatch(sql, /date_trunc/);
    assert.doesNotMatch(sql, /interval/);
    assert.match(sql, /GROUP BY \(i\.created_at\)::date/);
    assert.ok(params === undefined || params.length === 0, 'no value is bound, so none can be uncast');
  });

  it('⛔ the grid and the running total are PURE and exported, so they are tested by behaviour', () => {
    assert.equal(typeof D.dayGrid, 'function');
    assert.equal(typeof D.buildArmedSeries, 'function');
    assert.deepEqual(D.dayGrid(NOW, 3), ['2026-11-30', '2026-12-01', '2026-12-02']);
    assert.deepEqual(D.dayGrid(NOW, 1), ['2026-12-02']);
    // ⛔ An unreadable clock yields NO days rather than one guessed day.
    assert.deepEqual(D.dayGrid(null, 3), []);
    assert.deepEqual(D.dayGrid(new Date('nope'), 3), []);
    // And the sum tolerates a malformed rows argument without inventing days.
    assert.deepEqual(D.buildArmedSeries(null, ['2026-12-01']), [{ day: '2026-12-01', armed: 0 }]);
    assert.deepEqual(D.buildArmedSeries([], null), []);
  });

  it('⛔ the grid steps calendar days, so it cannot drift across a month or a year boundary', () => {
    assert.deepEqual(
      D.dayGrid(new Date(2027, 0, 2, 12, 0, 0), 4),
      ['2026-12-30', '2026-12-31', '2027-01-01', '2027-01-02']
    );
    assert.deepEqual(
      D.dayGrid(new Date(2028, 2, 1, 23, 30, 0), 3),
      ['2028-02-28', '2028-02-29', '2028-03-01'],
      'a leap day is a real day'
    );
  });
});

// ==========================================================================
describe('getMatchesByFirewall — the firewall we CANNOT name is the finding', () => {
// ==========================================================================

  it('⛔ LEFT JOIN onto devices, always — an inner join drops exactly the rows that matter most', async () => {
    const pool = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(pool, {});
    const { sql } = only(pool);
    assert.match(sql, /LEFT JOIN devices d ON d\.id = h\.device_id/);
    assert.doesNotMatch(sql, /\bINNER JOIN devices\b/);
    // `FROM indicator_hits h\n JOIN devices` with no LEFT would also be an
    // inner join, so the absence of a bare JOIN is asserted too.
    assert.doesNotMatch(sql, /\n\s*JOIN devices/);
  });

  it('⛔ a device_id IS NULL hit arrives as its OWN GROUP and is carried, never dropped', async () => {
    const pool = stubPool({
      byFirewall: [
        firewallRow(),
        firewallRow({ device_id: null, device_name: null, matches: '3', hit_rows: '1' }),
      ],
    });
    const out = await getMatchesByFirewall(pool, {});
    assert.equal(out.rows.length, 2);
    const unattributed = out.rows.find((r) => r.deviceId === null);
    assert.ok(unattributed, 'the unattributed group must survive into the result');
    assert.equal(unattributed.matches, 3);
    assert.equal(unattributed.hitRows, 1);
    assert.equal(unattributed.deviceName, null);
  });

  it('the group key is the device id, so NULL is a real group rather than a collapsed one', async () => {
    const pool = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(pool, {});
    assert.match(only(pool).sql, /GROUP BY h\.device_id, d\.name/);
  });

  it('⛔ attribution is DERIVED FROM THE ID, never from the name — an empty name is still an attribution', async () => {
    const pool = stubPool({ byFirewall: [firewallRow({ device_name: '' })] });
    const out = await getMatchesByFirewall(pool, {});
    assert.equal(out.rows[0].deviceId, DEV_A, 'the id is the fact');
    assert.equal(out.rows[0].deviceName, '', 'the name is decoration and passes through verbatim');
  });

  it('⛔ the order is fully deterministic and ends on the group key, so a bar chart cannot reshuffle', async () => {
    const pool = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(pool, {});
    const { sql } = only(pool);
    const order = sql.slice(sql.indexOf('ORDER BY'));
    assert.match(order, /sum\(h\.hit_count\) DESC NULLS LAST/);
    assert.match(order, /count\(\*\) DESC/);
    assert.match(order, /d\.name ASC NULLS LAST/);
    assert.match(order, /h\.device_id ASC NULLS LAST/);
    const nameAt = order.indexOf('d.name');
    const idAt = order.indexOf('h.device_id');
    assert.ok(idAt > nameAt && nameAt > 0, 'the group key must be the LAST key, leaving no ties');
  });

  it('⛔ NULLS LAST is explicit — PostgreSQL defaults DESC to NULLS FIRST', async () => {
    // Left implicit, an unreadable sum would sort the unattributed group to the
    // top of the chart on sort mechanics alone rather than on its size.
    const pool = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(pool, {});
    assert.doesNotMatch(only(pool).sql, /sum\(h\.hit_count\) DESC\s*,/);
  });

  it('the indicator filter is optional, cast, and the unscoped form has no WHERE at all', async () => {
    const scoped = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(scoped, { indicatorId: ID_A });
    assert.match(only(scoped).sql, /WHERE h\.indicator_id = \$1::uuid/);
    assert.deepEqual(only(scoped).params, [ID_A]);

    const open = stubPool({ byFirewall: [] });
    await getMatchesByFirewall(open, {});
    assert.doesNotMatch(only(open).sql, /WHERE/);
    assert.deepEqual(only(open).params, []);
  });

  it('⛔ a failed read is ok:false with rows [] — never an absence of matched firewalls', async () => {
    const pool = stubPool({ byFirewall: new Error('server closed the connection') });
    const out = await getMatchesByFirewall(pool, {});
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /server closed/);
  });

  it('⛔ a malformed driver result is a failed read too', async () => {
    const pool = stubPool({ byFirewall: 'NO_ROWS_ARRAY' });
    const out = await getMatchesByFirewall(pool, {});
    assert.equal(out.ok, false);
    assert.match(out.error, /failed read/i);
  });

  it('counts are null rather than 0 when they did not arrive', async () => {
    const pool = stubPool({ byFirewall: [firewallRow({ matches: undefined, hit_rows: undefined })] });
    const out = await getMatchesByFirewall(pool, {});
    assert.equal(out.rows[0].matches, null);
    assert.equal(out.rows[0].hitRows, null);
  });
});

// ==========================================================================
describe('getMatchesByField — which AXIS produced evidence, which is the honesty view', () => {
// ==========================================================================

  it('groups on matched_field and counts distinct indicators beside the two match figures', async () => {
    const pool = stubPool({ byField: [] });
    await getMatchesByField(pool, {});
    const { sql } = only(pool);
    assert.match(sql, /GROUP BY h\.matched_field/);
    assert.match(sql, /count\(DISTINCT h\.indicator_id\) AS indicators/);
    assert.match(sql, /sum\(h\.hit_count\) AS matches/);
    assert.match(sql, /count\(\*\) AS hit_rows/);
  });

  it('production\'s shape survives the round trip: src_ip 14 over 8 rows, url_hostname 1 over 1', async () => {
    const pool = stubPool({
      byField: [
        fieldRow({ matched_field: 'src_ip', matches: '14', hit_rows: '8', indicators: '4' }),
        fieldRow({ matched_field: 'url_hostname', matches: '1', hit_rows: '1', indicators: '1' }),
      ],
    });
    const out = await getMatchesByField(pool, {});
    assert.deepEqual(out.rows, [
      { matchedField: 'src_ip', matches: 14, hitRows: 8, indicators: 4 },
      { matchedField: 'url_hostname', matches: 1, hitRows: 1, indicators: 1 },
    ]);
  });

  it('⛔ an axis with no rows is ABSENT and that absence is a MEASURED zero on ok:true', async () => {
    // `GROUP BY` emits only groups that exist, so on a successful read a
    // missing `dst_ip` means nothing matched on that axis — and completing the
    // vocabulary belongs with the matcher's own `MATCHED_FIELDS` in the pure
    // engine. Fabricating zero rows here would make an unreadable table and a
    // clean axis identical, which is the one distinction this layer exists to
    // preserve.
    const pool = stubPool({ byField: [fieldRow({ matched_field: 'src_ip' })] });
    const out = await getMatchesByField(pool, {});
    assert.equal(out.ok, true);
    assert.equal(out.rows.length, 1);
    assert.equal(out.rows.some((r) => r.matchedField === 'dst_ip'), false);
    assert.doesNotMatch(only(pool).sql, /dst_ip/, 'the vocabulary is not typed out here');
  });

  it('⛔ nothing here can be AVERAGED into one coverage figure', async () => {
    // Hostname matching reached ONE firewall and IP matching THREE in the same
    // window, so a blended number would be reassuring about the weaker half.
    // `coverageNote().blended` is permanently null; this read supplies nothing
    // a blend could be computed from.
    const pool = stubPool({
      byField: [fieldRow({ matched_field: 'src_ip' }), fieldRow({ matched_field: 'url_hostname' })],
    });
    const out = await getMatchesByField(pool, {});
    for (const row of out.rows) {
      assert.deepEqual(Object.keys(row).sort(), ['hitRows', 'indicators', 'matchedField', 'matches']);
      for (const key of Object.keys(row)) {
        assert.doesNotMatch(key, /blend|combined|overall|average/i);
      }
    }
    assert.equal(Object.prototype.hasOwnProperty.call(out, 'blended'), false);
  });

  it('the indicator filter is optional and cast; unscoped has no WHERE', async () => {
    const scoped = stubPool({ byField: [] });
    await getMatchesByField(scoped, { indicatorId: ID_A });
    assert.match(only(scoped).sql, /WHERE h\.indicator_id = \$1::uuid/);

    const open = stubPool({ byField: [] });
    await getMatchesByField(open, {});
    assert.doesNotMatch(only(open).sql, /WHERE/);
  });

  it('⛔ a failed read is ok:false with rows [] — never "no axis produced evidence"', async () => {
    const pool = stubPool({ byField: new Error('relation does not exist') });
    const out = await getMatchesByField(pool, {});
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.match(out.error, /relation does not exist/);

    const malformed = stubPool({ byField: 'NO_ROWS_ARRAY' });
    const bad = await getMatchesByField(malformed, {});
    assert.equal(bad.ok, false);
    assert.match(bad.error, /failed read/i);
  });

  it('counts are null rather than 0 when they did not arrive', async () => {
    const pool = stubPool({ byField: [fieldRow({ matches: undefined, hit_rows: undefined, indicators: undefined })] });
    const out = await getMatchesByField(pool, {});
    assert.equal(out.rows[0].matches, null);
    assert.equal(out.rows[0].hitRows, null);
    assert.equal(out.rows[0].indicators, null);
  });
});

// ==========================================================================
describe('getIndicatorById — "no such indicator" and "we could not look" are different answers', () => {
// ==========================================================================

  it('⛔ an unknown id is ok:true with row null — a MEASURED absence against a primary key', async () => {
    // The detail page turns this into an EmptyState saying the indicator is not
    // on the watchlist, the precedent /compliance/controls/[slug] sets: a
    // curated list legitimately loses entries while links to them survive.
    const pool = stubPool({ indicator: [] });
    const out = await getIndicatorById(pool, ID_A, { now: NOW });
    assert.equal(out.ok, true);
    assert.equal(out.row, null);
    assert.equal(out.error, null);
  });

  it('⛔ a failed read is ok:false — collapsing the two would report a removal because a query timed out', async () => {
    const pool = stubPool({ indicator: new Error('invalid input syntax for type uuid: "oops"') });
    const out = await getIndicatorById(pool, 'oops', { now: NOW });
    assert.equal(out.ok, false);
    assert.equal(out.row, null);
    assert.match(out.error, /invalid input syntax/);
  });

  it('⛔ a malformed driver result is a failed read, not a missing indicator', async () => {
    const pool = stubPool({ indicator: 'NO_ROWS_ARRAY' });
    const out = await getIndicatorById(pool, ID_A, { now: NOW });
    assert.equal(out.ok, false);
    assert.equal(out.row, null);
    assert.match(out.error, /failed read/i);
  });

  it('⛔ a blank id is refused rather than answered — an absent id is a caller fault', async () => {
    for (const id of [undefined, null, '', '   ', 42]) {
      const pool = stubPool({ indicator: [indicatorRow()] });
      const out = await getIndicatorById(pool, id, { now: NOW });
      assert.equal(out.ok, false, `id=${String(id)}`);
      assert.equal(out.row, null);
      assert.match(out.error, /id is required/);
      assert.equal(pool.calls.length, 0, 'no statement is issued for an id that was never supplied');
    }
  });

  it('⛔ the row is shaped EXACTLY as a list row — the same keys, from the same shaper', async () => {
    // A thinner projection would make `isArmed`, `isExpired` or `hitRows` read
    // as absent on the one screen an operator opens to check them — and the
    // `=== true` guards fail toward NOT armed, so a forgotten column would
    // quietly report an armed indicator as disarmed.
    const detailPool = stubPool({ indicator: [indicatorRow()] });
    const detail = await getIndicatorById(detailPool, ID_A, { now: NOW });
    assert.equal(detail.ok, true);

    const listPool = stubPool({ indicators: [{ ...indicatorRow(), total_rows: '1266' }] });
    const list = await listIndicators(listPool, { now: NOW, limit: 25 });
    assert.equal(list.ok, true);

    assert.deepEqual(
      Object.keys(detail.row).sort(),
      Object.keys(list.rows[0]).sort(),
      'the detail page and the list must be the same object'
    );
    assert.deepEqual(detail.row, list.rows[0]);
  });

  it('the roll-up travels with the row, so the detail page states evidence without a second read', async () => {
    const pool = stubPool({ indicator: [indicatorRow()] });
    const out = await getIndicatorById(pool, ID_A, { now: NOW });
    assert.equal(out.row.hitRows, 1);
    assert.equal(out.row.hitCount, 1);
    assert.equal(out.row.distinctFirewalls, 1);
    assert.equal(out.row.unattributedRows, 0);
    assert.match(only(pool).sql, /LEFT JOIN LATERAL/);
  });

  it('⛔ isArmed and isExpired come from the SQL against a PINNED clock', async () => {
    const pool = stubPool({ indicator: [] });
    await getIndicatorById(pool, ID_A, { now: NOW });
    const { sql, params } = only(pool);
    assert.match(sql, /AS is_armed/);
    assert.match(sql, /AS is_expired/);
    assert.match(sql, /\$1::timestamptz/);
    assert.match(sql, /WHERE i\.id = \$2::uuid/);
    assert.equal(params[0], NOW);
    assert.equal(params[1], ID_A);
  });

  it('⛔ an expired indicator reports as expired and NOT armed, which is only testable because the clock is bound', async () => {
    const pool = stubPool({ indicator: [indicatorRow({ is_armed: false, is_expired: true })] });
    const out = await getIndicatorById(pool, ID_A, { now: NOW });
    assert.equal(out.row.isArmed, false);
    assert.equal(out.row.isExpired, true);
  });

  it('⛔ a missing is_armed column reads as NOT armed — the safe direction on a watchlist', async () => {
    const pool = stubPool({ indicator: [indicatorRow({ is_armed: undefined })] });
    const out = await getIndicatorById(pool, ID_A, { now: NOW });
    assert.equal(out.row.isArmed, false);
  });

  it('the id is trimmed before it is bound', async () => {
    const pool = stubPool({ indicator: [] });
    await getIndicatorById(pool, `  ${ID_A}  `, { now: NOW });
    assert.equal(only(pool).params[1], ID_A);
  });

  it('the clock defaults rather than refusing, but an INVALID clock is refused', async () => {
    const pool = stubPool({ indicator: [] });
    const out = await getIndicatorById(pool, ID_A);
    assert.equal(out.ok, true);
    assert.ok(only(pool).params[0] instanceof Date);
    await assert.rejects(
      () => getIndicatorById(stubPool({ indicator: [] }), ID_A, { now: 'yesterday' }),
      /must be a valid Date/
    );
  });
});

// ==========================================================================
describe('getObservedValues — bounded, and it SAYS it is bounded', () => {
// ==========================================================================

  it('⛔ the bound is DISCLOSED from a probe row, never hardcoded and never inferred from a full page', async () => {
    // One `domain_suffix` matches every subdomain beneath its apex, so a single
    // DGA domain can produce thousands of distinct observed values — the
    // measured reason the inexact types were a separate phase. A truncated list
    // that looks complete reads as "these are all the hosts involved".
    const pool = stubPool({ observed: rowsOf(4, observedRow) });
    const out = await getObservedValues(pool, { indicatorId: ID_A, limit: 3 });
    assert.equal(out.truncated, true);
    assert.equal(out.rows.length, 3, 'the probe row must never be shown');
    const { sql, params } = only(pool);
    assert.match(sql, /LIMIT \$2::int/);
    assert.equal(params[1], 4, 'the bound must be limit + 1');
  });

  it('a page shorter than the bound is NOT truncated', async () => {
    const pool = stubPool({ observed: rowsOf(2, observedRow) });
    const out = await getObservedValues(pool, { indicatorId: ID_A, limit: 10 });
    assert.equal(out.truncated, false);
    assert.equal(out.rows.length, 2);
  });

  it('⛔ exactly the limit is NOT truncated, and exactly one more IS', async () => {
    const exact = stubPool({ observed: rowsOf(5, observedRow) });
    assert.equal((await getObservedValues(exact, { indicatorId: ID_A, limit: 5 })).truncated, false);

    const over = stubPool({ observed: rowsOf(6, observedRow) });
    const out = await getObservedValues(over, { indicatorId: ID_A, limit: 5 });
    assert.equal(out.truncated, true);
    assert.equal(out.rows.length, 5);
  });

  it('the limit is clamped and reported back, so a caller cannot render a bound it did not get', async () => {
    const pool = stubPool({ observed: [] });
    const out = await getObservedValues(pool, { indicatorId: ID_A, limit: 99999 });
    assert.equal(out.limit, MAX_OBSERVED_LIMIT);
    assert.equal(only(pool).params[1], MAX_OBSERVED_LIMIT + 1);

    const dflt = stubPool({ observed: [] });
    assert.equal((await getObservedValues(dflt, { indicatorId: ID_A })).limit, DEFAULT_OBSERVED_LIMIT);
    assert.ok(DEFAULT_OBSERVED_LIMIT <= MAX_OBSERVED_LIMIT);
  });

  it('⛔ an indicator id is REQUIRED — unscoped it is a DISTINCT over the whole fleet, answering a different question', async () => {
    for (const id of [undefined, null, '', '  ']) {
      const pool = stubPool({ observed: rowsOf(3, observedRow) });
      const out = await getObservedValues(pool, { indicatorId: id });
      assert.equal(out.ok, false, `indicatorId=${String(id)}`);
      assert.deepEqual(out.rows, []);
      assert.equal(out.truncated, false);
      assert.match(out.error, /indicator id is required/);
      assert.equal(pool.calls.length, 0, 'the filter is refused, never silently widened');
    }
  });

  it('the value and the axis are grouped TOGETHER, because the axis is part of the grain', async () => {
    const pool = stubPool({ observed: [] });
    await getObservedValues(pool, { indicatorId: ID_A });
    const { sql } = only(pool);
    assert.match(sql, /GROUP BY h\.observed_value, h\.matched_field/);
    assert.match(sql, /WHERE h\.indicator_id = \$1::uuid/);
  });

  it('the shape carries both counts, the firewall reach, and the unattributed rows beside it', async () => {
    const pool = stubPool({ observed: [observedRow()] });
    const out = await getObservedValues(pool, { indicatorId: ID_A });
    assert.deepEqual(out.rows[0], {
      observedValue: '192.42.116.143',
      matchedField: 'src_ip',
      matches: 4,
      hitRows: 2,
      distinctFirewalls: 2,
      unattributedRows: 0,
      firstSeenAt: '2026-12-01T10:39:00.000Z',
      lastSeenAt: '2026-12-02T01:00:00.000Z',
    });
  });

  it('⛔ count(DISTINCT device_id) skips NULLs, so the unattributed rows are DISCLOSED separately', async () => {
    const pool = stubPool({ observed: [] });
    await getObservedValues(pool, { indicatorId: ID_A });
    const { sql } = only(pool);
    assert.match(sql, /count\(DISTINCT h\.device_id\) AS distinct_firewalls/);
    assert.match(sql, /count\(\*\) FILTER \(WHERE h\.device_id IS NULL\) AS unattributed_rows/);
  });

  it('⛔ a failed read is ok:false with truncated false — never a short list that looks complete', async () => {
    const pool = stubPool({ observed: new Error('canceling statement due to statement timeout') });
    const out = await getObservedValues(pool, { indicatorId: ID_A });
    assert.equal(out.ok, false);
    assert.deepEqual(out.rows, []);
    assert.equal(out.truncated, false);
    assert.match(out.error, /statement timeout/);

    const malformed = stubPool({ observed: 'NO_ROWS_ARRAY' });
    const bad = await getObservedValues(malformed, { indicatorId: ID_A });
    assert.equal(bad.ok, false);
    assert.match(bad.error, /failed read/i);
  });

  it('counts are null rather than 0 when they did not arrive', async () => {
    const pool = stubPool({
      observed: [observedRow({ matches: undefined, hit_rows: undefined, distinct_firewalls: undefined, unattributed_rows: undefined })],
    });
    const out = await getObservedValues(pool, { indicatorId: ID_A });
    assert.equal(out.rows[0].matches, null);
    assert.equal(out.rows[0].hitRows, null);
    assert.equal(out.rows[0].distinctFirewalls, null);
    assert.equal(out.rows[0].unattributedRows, null);
  });

  it('the order is deterministic and ends on the group key pair', async () => {
    const pool = stubPool({ observed: [] });
    await getObservedValues(pool, { indicatorId: ID_A });
    const { sql } = only(pool);
    const order = sql.slice(sql.indexOf('ORDER BY'));
    assert.match(order, /sum\(h\.hit_count\) DESC NULLS LAST/);
    assert.match(order, /h\.observed_value ASC/);
    assert.match(order, /h\.matched_field ASC/);
  });
});

// ==========================================================================
describe('every new statement — the properties that hold across all six', () => {
// ==========================================================================

  it('⛔ EVERY BIND PARAMETER CARRIES AN EXPLICIT CAST', async () => {
    // Without one PostgreSQL answers "could not determine data type of
    // parameter $N", and that is reachable rather than hypothetical here
    // because most of these filters are legitimately absent.
    const calls = await allStatements();
    assert.ok(calls.length >= 9, `expected every read to have been exercised, got ${calls.length}`);
    for (const { sql } of calls) {
      const bad = uncastParams(sql);
      assert.deepEqual(bad, [], `uncast parameter(s) ${bad.join(', ')} in:\n${sql}`);
    }
  });

  it('⛔ NOTHING INTERPOLATES A VALUE — every statement\'s values arrive as parameters', async () => {
    const calls = await allStatements();
    assert.ok(calls.length >= 9, `expected every read to have been exercised, got ${calls.length}`);
    for (const { sql, params } of calls) {
      // A statement with no placeholders is called with no array at all — the
      // shape `getHitTotals` already uses — and a statement WITH placeholders
      // must carry one. Both directions, so neither can regress into the other.
      const slots = new Set((sql.match(/\$\d+/g) || []));
      if (slots.size === 0) {
        assert.ok(
          params === undefined || (Array.isArray(params) && params.length === 0),
          `a statement with no slots must bind nothing:\n${sql}`
        );
      } else {
        assert.ok(Array.isArray(params), 'a statement with parameter slots must be given an array');
        assert.equal(params.length, slots.size, `every slot must have a value:\n${sql}`);
      }
      // The only run-time construction permitted in this file is the SHAPE of a
      // WHERE clause from a fixed set of branches, so no statement may contain
      // a quoted uuid or a quoted date.
      assert.doesNotMatch(sql, /'[0-9a-f]{8}-[0-9a-f]{4}-/i, 'a uuid must never be inlined');
      assert.doesNotMatch(sql, /'\d{4}-\d{2}-\d{2}T/, 'a timestamp must never be inlined');
    }
    // And the real values did reach the parameter arrays.
    const withId = calls.filter((c) => (c.params || []).includes(ID_A));
    assert.ok(withId.length >= 5, 'the indicator id is bound, not spliced');
  });

  it('⛔ READ-ONLY, and NO SCHEMA CHANGE AND NO NEW INDEX anywhere in this wave', async () => {
    const calls = await allStatements();
    // ⛔ A SCAN THAT FINDS NOTHING PASSES VACUOUSLY, which is the
    // guard-that-cannot-fire pattern aimed at a guard.
    assert.ok(calls.length >= 9, `expected every read to have been exercised, got ${calls.length}`);
    for (const { sql } of calls) {
      for (const forbidden of [/\bINSERT\b/i, /\bUPDATE\b/i, /\bDELETE\b/i, /\bCREATE\b/i, /\bALTER\b/i, /\bDROP\b/i, /\bTRUNCATE\b/i]) {
        assert.doesNotMatch(sql, forbidden, `a visualisation read must not mutate:\n${sql}`);
      }
    }
  });

  it('⛔ only the three existing indicator_hits indexes are relied on, and the device one is PARTIAL', async () => {
    // `idx_indicator_hits_device` is `WHERE device_id IS NOT NULL`, so nothing
    // serves `device_id IS NULL` — which is why no read here offers an
    // unattributed-ONLY filter. Those rows arrive as their own GROUP from
    // getMatchesByFirewall instead, and a test above proves they survive.
    // ⛔ EVERY `device_id IS NULL` MUST BE INSIDE A `FILTER (...)`, i.e. a
    // counted DISCLOSURE in the select list, never a row-restricting predicate.
    // A looser scan is what a first draft used, and it matched the FILTER
    // clause itself — a guard that fires on correct code, which gets waived.
    const calls = await allStatements();
    assert.ok(calls.length >= 9, `expected every read to have been exercised, got ${calls.length}`);
    let filtered = 0;
    for (const { sql } of calls) {
      for (const m of sql.matchAll(/device_id IS NULL/g)) {
        filtered += 1;
        const before = sql.slice(0, m.index);
        assert.match(
          before.slice(-24),
          /FILTER \(WHERE [a-z]\.$/,
          `an unattributed-ONLY predicate has no index to serve it:\n${sql}`
        );
      }
    }
    const schema = require('node:fs').readFileSync(
      require('node:path').join(__dirname, '..', 'lib', 'schema.sql'),
      'utf8'
    );
    assert.ok(filtered >= 2, `expected the FILTER disclosures to be present, saw ${filtered}`);
    assert.match(schema, /idx_indicator_hits_device[\s\S]{0,160}WHERE device_id IS NOT NULL/);
  });

  it('⛔ a missing pool THROWS by name in all six — it is never constructed here', async () => {
    const cases = [
      ['getMatchSeries', () => getMatchSeries(null, {})],
      ['getArmedCounts', () => getArmedCounts(null, {})],
      ['getMatchesByFirewall', () => getMatchesByFirewall(null, {})],
      ['getMatchesByField', () => getMatchesByField(null, {})],
      ['getIndicatorById', () => getIndicatorById(null, ID_A)],
      ['getObservedValues', () => getObservedValues(null, { indicatorId: ID_A })],
    ];
    for (const [name, run] of cases) {
      await assert.rejects(run, new RegExp(`${name}: a database pool is required`), name);
    }
    for (const [name, fn] of [
      ['getMatchSeries', getMatchSeries],
      ['getArmedCounts', getArmedCounts],
      ['getMatchesByFirewall', getMatchesByFirewall],
      ['getMatchesByField', getMatchesByField],
      ['getObservedValues', getObservedValues],
    ]) {
      await assert.rejects(() => fn({}, { indicatorId: ID_A }), /database pool is required/, `${name} with a pool-shaped object`);
    }
  });

  it('⛔ pool is the FIRST parameter in every signature — the house order, which dbCheck relies on', async () => {
    for (const fn of [getMatchSeries, getArmedCounts, getMatchesByFirewall, getMatchesByField, getIndicatorById, getObservedValues]) {
      assert.match(fn.toString().slice(0, 120), /^async function \w+\(pool/, fn.name);
    }
  });

  it('the stub\'s routing is unambiguous — each statement matches exactly one discriminator', async () => {
    // If two reads matched one pattern, every assertion downstream would be
    // measuring the stub rather than the code.
    const patterns = [
      /GROUP BY h\.hit_date/,
      /GROUP BY \(i\.created_at\)::date/,
      /GROUP BY h\.device_id, d\.name/,
      /GROUP BY h\.observed_value/,
      /GROUP BY h\.matched_field/,
      /WHERE i\.id = \$2::uuid/,
    ];
    const calls = await allStatements();
    assert.ok(calls.length >= 9, `expected every read to have been exercised, got ${calls.length}`);
    for (const { sql } of calls) {
      const hits = patterns.filter((p) => p.test(sql)).length;
      assert.equal(hits, 1, `expected exactly one routing match, got ${hits} for:\n${sql}`);
    }
  });

  it('⛔ THE TWO WINDOW CONSTANTS AGREE, and they were written independently', () => {
    // Two copies of a retention-derived bound is how one of them ends up
    // plotting days the other knows are gone, and two copies of a DEFAULT is
    // how a caller passing nothing to each gets two different windows under one
    // caption. The pure engine's own are the authority on screen; F's are what
    // the statement is bounded by.
    assert.equal(MATCH_SERIES_MAX_DAYS, ENGINE.MATCH_SERIES_MAX_DAYS);
    assert.equal(DEFAULT_MATCH_SERIES_DAYS, ENGINE.MATCH_SERIES_DEFAULT_DAYS);
  });

  it('⛔ every pre-existing export still works, unchanged', () => {
    for (const name of [
      'listIndicators', 'listIndicatorSources', 'listRecentHits', 'getIndicatorCounts',
      'getHitTotals', 'getHitCoverage', 'createIndicator', 'updateIndicator', 'deleteIndicator',
      'likePattern', 'clampOffset', 'missingNormalised', 'isHitEvidenceRestriction', 'isDuplicateIndicator',
    ]) {
      assert.equal(typeof D[name], 'function', name);
    }
    for (const name of [
      'NO_SOURCE', 'ARMED_PREDICATE_SQL', 'EXPIRED_PREDICATE_SQL', 'EXPIRED_AMONG_ENABLED_SQL',
      'NEVER_MATCHES_SQL', 'HOSTNAME_PREFIX_TYPE', 'INDICATOR_SELECT_SQL',
    ]) {
      assert.equal(typeof D[name], 'string', name);
    }
    for (const name of ['DEFAULT_HIT_LIMIT', 'MAX_HIT_LIMIT', 'INDICATOR_LIMIT', 'PREFIX_CEILING']) {
      assert.equal(typeof D[name], 'number', name);
    }
  });
});

// ==========================================================================
describe('the hand-off to the pure engine — tested by BEHAVIOUR, not by shape', () => {
// ==========================================================================
//
// ⛔ THE ONE DEFECT NEITHER HALF CAN SEE ALONE IS A WINDOW THAT DOES NOT LINE
// UP. `buildMatchSeries` sets `armedOnDay` to null — never 0 — for any day
// ABSENT from a successful `getArmedCounts` read, because nothing on the pure
// side can tell "the aggregate said zero" from "the aggregate did not cover
// that day". So if F emits only the days that have rows, or anchors its grid
// one day differently, the ENTIRE coverage ramp reads null, `armedMin`/
// `armedMax` are unusable, and the one figure that stops a rise in coverage
// reading as a rise in threat silently does nothing — with every test on both
// sides green. These feed F's real output into E's real evaluator.

  it('⛔ EVERY cell of a 30-day series carries a real armedOnDay', async () => {
    const armedPool = stubPool({ armed: [addedRow({ created_day: '2026-11-10', added: '1266' })] });
    const armed = await getArmedCounts(armedPool, { now: NOW, days: 30 });
    assert.equal(armed.ok, true);

    const seriesPool = stubPool({ series: [seriesRow({ day: '2026-12-01', matches: '14', hit_rows: '8' })] });
    const series = await getMatchSeries(seriesPool, { now: NOW, days: 30 });
    assert.equal(series.ok, true);

    const built = ENGINE.buildMatchSeries({
      rows: series.rows,
      watchedSince: new Date(2026, 10, 10),
      armedCounts: armed.rows,
      days: 30,
      now: NOW,
    });

    assert.equal(built.cells.length, 30);
    const nulls = built.cells.filter((c) => c.armedOnDay === null);
    assert.deepEqual(nulls, [], 'a null armedOnDay means F did not cover that day');
    assert.equal(built.cells[0].armedOnDay, 0, 'before the watchlist existed: a MEASURED zero');
    assert.equal(built.cells[built.cells.length - 1].armedOnDay, 1266);
  });

  it('⛔ the day keys line up EXACTLY — F\'s grid is E\'s window, not one a day out', async () => {
    for (const days of [1, 2, 7, 30, 90]) {
      const armed = await getArmedCounts(stubPool({ armed: [] }), { now: NOW, days });
      const built = ENGINE.buildMatchSeries({ rows: [], armedCounts: armed.rows, days, now: NOW });
      assert.deepEqual(
        armed.rows.map((r) => r.day),
        built.cells.map((c) => c.day),
        `window disagreement at days=${days}`
      );
    }
  });

  it('⛔ a MATCHED day reaches the engine as `watched` with the right count', async () => {
    const armed = await getArmedCounts(
      stubPool({ armed: [addedRow({ created_day: '2026-12-01', added: '1266' })] }),
      { now: NOW, days: 3 }
    );
    const series = await getMatchSeries(
      stubPool({ series: [seriesRow({ day: '2026-12-01', matches: '14', hit_rows: '8' })] }),
      { now: NOW, days: 3 }
    );
    const built = ENGINE.buildMatchSeries({
      rows: series.rows,
      watchedSince: new Date(2026, 11, 1),
      armedCounts: armed.rows,
      days: 3,
      now: NOW,
    });
    const cell = built.cells.find((c) => c.day === '2026-12-01');
    assert.equal(cell.state, 'watched');
    assert.equal(cell.matches, 14);
    assert.equal(cell.hitRows, 8);
    // ⛔ And the day BEFORE the boundary is `not_watched` with NO value — the
    // whole point of the split. A 0 there reads as "nothing happened" on a day
    // SecVault was not looking.
    const before = built.cells.find((c) => c.day === '2026-11-30');
    assert.equal(before.state, 'not_watched');
    assert.equal(before.matches, null);
  });

  it('⛔ a day AFTER the boundary with no row is a MEASURED ZERO, which only works because F omits it', async () => {
    const armed = await getArmedCounts(
      stubPool({ armed: [addedRow({ created_day: '2026-11-30', added: '1266' })] }),
      { now: NOW, days: 3 }
    );
    const series = await getMatchSeries(
      stubPool({ series: [seriesRow({ day: '2026-12-01', matches: '14', hit_rows: '8' })] }),
      { now: NOW, days: 3 }
    );
    const built = ENGINE.buildMatchSeries({
      rows: series.rows,
      watchedSince: new Date(2026, 10, 30),
      armedCounts: armed.rows,
      days: 3,
      now: NOW,
    });
    const quiet = built.cells.find((c) => c.day === '2026-12-02');
    assert.equal(quiet.state, 'watched');
    assert.equal(quiet.matches, 0, 'measured: the watchlist was armed and nothing matched');
  });

  it('⛔ a FAILED series read must reach the engine as unreadable, never as a quiet window', async () => {
    const series = await getMatchSeries(stubPool({ series: new Error('nope') }), { now: NOW, days: 3 });
    assert.equal(series.ok, false);
    assert.deepEqual(series.rows, []);

    const watchedSince = new Date(2026, 10, 1);

    // ⛔ THIS IS WHY `ok` HAS TO TRAVEL WITH THE ROWS, AND IT IS MEASURED HERE
    // RATHER THAN ASSUMED. Handing the engine `series.rows` alone over a window
    // that WAS watched yields three MEASURED ZEROS — "the watchlist was armed
    // and nothing matched" — from a read that failed. Passing the whole result
    // yields three `unreadable` days. The caller must pass the result object.
    const naive = ENGINE.buildMatchSeries({ rows: series.rows, watchedSince, days: 3, now: NOW });
    assert.deepEqual(naive.cells.map((c) => c.state), ['watched', 'watched', 'watched']);
    assert.deepEqual(naive.cells.map((c) => c.matches), [0, 0, 0],
      'if this ever stops being a fabricated zero, the naive hand-off became safe');

    const correct = ENGINE.buildMatchSeries({ rows: series, watchedSince, days: 3, now: NOW });
    assert.deepEqual(correct.cells.map((c) => c.state), ['unreadable', 'unreadable', 'unreadable']);
    assert.deepEqual(correct.cells.map((c) => c.matches), [null, null, null]);
  });

  it('⛔ summariseMatchAxis carries F\'s unattributed group through rather than dropping it', async () => {
    const byFirewall = await getMatchesByFirewall(
      stubPool({
        byFirewall: [
          firewallRow(),
          firewallRow({ device_id: null, device_name: null, matches: '3', hit_rows: '1' }),
        ],
      }),
      {}
    );
    const axis = ENGINE.summariseMatchAxis(byFirewall, { axis: 'firewall' });
    assert.equal(axis.unattributed !== null && axis.unattributed !== undefined, true,
      'an unmanaged firewall whose traffic matched is a FINDING, not noise');
  });
});
