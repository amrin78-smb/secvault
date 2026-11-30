// tests/indicatorStore.test.js
//
// Pins lib/syslog/indicatorStore.js — the loader and the upsert behind the
// indicator (IOC) watchlist.
//
// ⛔ NO DATABASE. Every call gets a stub pool that records the SQL and params
// it was handed and returns canned rows, which is this repo's house pattern
// for a pool-taking function. One stub goes further and behaves like a tiny
// fake PostgreSQL — it applies the loader's own expiry predicate against the
// parameter it was given — because that is the only way to prove the clock
// came from the CALLER rather than from the wall.
//
// ⛔ WHAT THIS FILE IS FOR. Nearly every bug in this class is a failed read
// recorded as an affirmative value, so the cases that matter most here are not
// the hit and the miss:
//   * a read failure that resolves to `[]` — which the collector reads as
//     "match nothing", so the whole watchlist switches off silently;
//   * an expiry evaluated against a clock nobody supplied;
//   * a rejected chunk counted as written;
//   * a NULL device_id or src_ip stringified into 'null' or '', which would
//     defeat the UNIQUE NULLS NOT DISTINCT grain and fabricate a sentinel.
// Each of those produces a plausible, quiet, wrong answer rather than a crash.
//
// ⛔ THE SQL IS ASSERTED AS GENERATED, NOT AS SPELLED. CLAUDE.md records
// tests/fixedVersionFromRanges.test.js being measured INERT because it matched
// the source's spelling of a call site rather than the statement that runs.
// So the upsert is read back out of the stub pool's recorded calls — the real
// bytes the real exported function sent — and SQL comments are stripped before
// any match, so a comment explaining a rule can never satisfy an assertion
// about the rule.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { stripComments } = require('./stripComments');

const {
  INDICATOR_SELECT_SQL,
  HIT_COLUMNS,
  loadIndicatorRows,
  persistHits,
} = require('../lib/syslog/indicatorStore');

// ⛔ `tests/sqlColumns.test.js` CANNOT SEE THIS STATEMENT, so the column names
// in it are validated here instead. That repo-wide guard captures a table
// reference with `\b(?:FROM|JOIN|INTO|UPDATE)\s+(\w+)`, which on
// `DO UPDATE SET` captures the word `SET`; `SET` is not a table in the schema,
// so the whole query is classed unverifiable and SKIPPED. Every
// `ON CONFLICT ... DO UPDATE SET` in this repo is invisible to it for the same
// reason. A typo in a hand-made edit to the conflict clause — `log_subype` —
// would therefore reach production and fail only on the first CONFLICTING
// hit, which on a clean watchlist could be weeks later.
const SCHEMA_SQL = fs.readFileSync(path.join(__dirname, '..', 'lib', 'schema.sql'), 'utf8');

/** Columns of one table, from its CREATE TABLE body plus any later ALTERs. */
function schemaColumns(table) {
  const cols = new Set();
  const create = new RegExp(
    `CREATE TABLE IF NOT EXISTS\\s+${table}\\s*\\(([\\s\\S]*?)\\n\\)[^;]*;`, 'i'
  ).exec(SCHEMA_SQL);
  if (create) {
    for (const line of create[1].replace(/--[^\n]*/g, '').split('\n')) {
      const m = /^\s*([a-z_][a-z0-9_]*)\s+[A-Za-z]/.exec(line);
      if (!m) continue;
      if (['primary', 'unique', 'foreign', 'constraint', 'check'].includes(m[1].toLowerCase())) continue;
      cols.add(m[1]);
    }
  }
  const alter = new RegExp(
    `ALTER TABLE\\s+(?:IF EXISTS\\s+)?${table}\\s+ADD COLUMN IF NOT EXISTS\\s+([a-z_][a-z0-9_]*)`, 'gi'
  );
  for (const m of SCHEMA_SQL.matchAll(alter)) cols.add(m[1]);
  return cols;
}

// ── helpers ─────────────────────────────────────────────────────────────────

function stubPool(responder) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql: String(sql), params: params || [] });
      const canned = typeof responder === 'function'
        ? await responder(String(sql), params || [], calls)
        : null;
      return canned || { rows: [], rowCount: 0 };
    },
  };
}

// ⛔ Comments are removed BEFORE any match, in both directions. A `-- never a
// bare EXCLUDED.x` note is prose, and a test that reads prose as code is the
// trap this repo has hit three times.
//
// ⛔ THROUGH THE SHARED HELPER, NOT A LOCAL PAIR OF REPLACES. This file used to
// roll its own. It was invisible to tests/stripOrder.test.js only because it
// stripped SQL `--` rather than JS `//`, so the guard's `.*$` signature never
// matched — i.e. it was tolerated by accident, not by design. The shared
// stripper also removes LINE comments FIRST, which is the order that stops a
// `/*` inside a `//` comment eating everything to the next `*/`.
const flat = (s) => stripComments(String(s), { sql: true }).replace(/\s+/g, ' ').trim();

/** Every `$N` in a statement, as a sorted numeric array. */
function placeholders(sql) {
  return [...new Set([...String(sql).matchAll(/\$(\d+)/g)].map((m) => Number(m[1])))]
    .sort((a, b) => a - b);
}

/** Position of a column in the bind order, by name. */
const at = (name) => {
  const i = HIT_COLUMNS.indexOf(name);
  assert.notEqual(i, -1, `${name} is not in HIT_COLUMNS`);
  return i;
};

// ── the contract, stated here independently of the implementation ───────────
// Taken from .ai-codex/indicator-watchlist-proposal.md's DDL, not from the
// module. If the module and this table disagree, one of them is wrong about
// the database and the build should say so.
const EXPECTED_HIT_COLUMNS = [
  'indicator_id', 'device_id', 'matched_field', 'observed_value',
  'src_ip', 'src_user', 'dst_ip', 'action', 'log_class', 'log_subtype',
  'hit_date', 'hit_count', 'first_seen_at', 'last_seen_at',
];

const EXPECTED_CAST = {
  indicator_id: 'uuid',
  device_id: 'uuid',
  matched_field: 'text',
  observed_value: 'text',
  src_ip: 'inet',
  src_user: 'text',
  dst_ip: 'inet',
  action: 'text',
  log_class: 'text',
  log_subtype: 'text',
  hit_date: 'date',
  hit_count: 'bigint',
  first_seen_at: 'timestamptz',
  last_seen_at: 'timestamptz',
};

// ── fixtures ────────────────────────────────────────────────────────────────

const NOW = new Date('2026-11-30T09:00:00Z');

// A watchlist with one perpetual indicator, one that expires mid-2026, and one
// an operator has disabled (the documented alternative to DELETE, since
// indicator_hits.indicator_id is ON DELETE RESTRICT).
const WATCHLIST = [
  {
    id: 'i-domain', indicator_type: 'domain',
    value_normalised: 'viewpoint3dearth.com', is_enabled: true, expires_at: null,
  },
  {
    id: 'i-ip', indicator_type: 'ip',
    value_normalised: '203.0.113.7', is_enabled: true,
    expires_at: new Date('2026-06-01T00:00:00Z'),
  },
  {
    id: 'i-disabled', indicator_type: 'ip',
    value_normalised: '198.51.100.9', is_enabled: false, expires_at: null,
  },
];

/**
 * A stub that APPLIES the loader's predicate against the parameter it was
 * handed, rather than returning a fixed list. That is what makes the expiry
 * test real: an implementation that ignored `now` and read the wall clock
 * would be handed a different answer by this stub.
 */
function watchlistPool(rows = WATCHLIST) {
  return stubPool((sql, params) => {
    const asAt = params[0];
    assert.ok(asAt instanceof Date, 'the expiry clock must reach the driver as a Date parameter');
    const live = rows.filter((r) => r.is_enabled
      && (r.expires_at === null || r.expires_at.getTime() > asAt.getTime()));
    return { rows: live, rowCount: live.length };
  });
}

const HIT = {
  indicatorId: '11111111-1111-4111-8111-111111111111',
  deviceId: '22222222-2222-4222-8222-222222222222',
  matchedField: 'url_hostname',
  observedValue: 'viewpoint3dearth.com',
  srcIp: '10.1.2.3',
  srcUser: 'TUF\\jdoe',
  dstIp: '203.0.113.7',
  action: 'block-url',
  logClass: 'threat',
  logSubtype: 'url',
  hitDate: '2026-11-30',
  hitCount: 3,
  firstSeenAt: new Date('2026-11-30T01:02:03Z'),
  lastSeenAt: new Date('2026-11-30T04:05:06Z'),
};

const manyHits = (n) => Array.from({ length: n }, (_, i) => ({
  ...HIT, observedValue: `host-${i}.example.test`,
}));

// ── the loader ──────────────────────────────────────────────────────────────

describe('loadIndicatorRows — the statement', () => {
  it('selects ONLY id, indicator_type and value_normalised', () => {
    const m = flat(INDICATOR_SELECT_SQL).match(/^SELECT\s+(.+?)\s+FROM\s+threat_indicators\b/i);
    assert.ok(m, 'the loader must be a SELECT ... FROM threat_indicators');
    const cols = m[1].split(',').map((c) => c.trim());
    // ⛔ `value` is deliberately NOT selected. It is the operator's own
    // spelling, kept for display; only value_normalised may ever be compared,
    // which is the split ldap_role_mappings' group_dn/group_dn_normalised
    // exists to enforce. Selecting it would invite a caller to match on it.
    assert.deepEqual(cols, ['id', 'indicator_type', 'value_normalised']);
  });

  it('⛔ ORDERS DETERMINISTICALLY — the matcher\'s "first row wins" depends on it', () => {
    const sql = flat(INDICATOR_SELECT_SQL);
    // ⛔ `buildIndicatorIndex` resolves a duplicate match key by keeping the
    // FIRST row, and its comment says that is "stated rather than left to row
    // order". That is only a RULE if the rows arrive in a known order — and the
    // only reachable duplicate is two distinct stored spellings collapsing
    // under re-normalisation, which is two rows with DIFFERENT ids. Without
    // this clause PostgreSQL may return them either way round, so which
    // indicator a hit is attributed to could flip between two five-minute
    // refreshes, with nothing in the output saying it had changed. An
    // unordered query makes the matcher's rule an accident.
    assert.match(sql, /ORDER BY indicator_type, value_normalised\s*$/i);
    // The key the matcher dedupes on is (type, normalised value), so ordering
    // on anything else — `created_at`, `id` — would not make the winner
    // predictable FOR THAT KEY, only make the statement look ordered.
    const order = /ORDER BY\s+(.+?)\s*$/i.exec(sql);
    assert.ok(order, 'the loader must carry an ORDER BY');
    assert.deepEqual(order[1].split(',').map((c) => c.trim()), ['indicator_type', 'value_normalised']);
  });

  it('carries the is_enabled AND expires_at predicate, with an explicit ::timestamptz cast', () => {
    const sql = flat(INDICATOR_SELECT_SQL);
    // ⛔ THE PARENTHESES ARE LOAD-BEARING AND ARE ASSERTED AS A WHOLE CLAUSE.
    // `AND` binds tighter than `OR`, so dropping them turns the predicate into
    //   (is_enabled AND expires_at IS NULL) OR (expires_at > $1)
    // under which a DISABLED indicator with a future expiry MATCHES AGAIN —
    // i.e. `is_enabled = false`, the documented alternative to DELETE, would
    // silently stop working. A looser regex matching only the inner
    // `expires_at IS NULL OR ...` fragment accepts that mutation, which is how
    // this assertion was measured inert.
    assert.match(
      sql,
      /WHERE is_enabled = true AND \(expires_at IS NULL OR expires_at > \$1::timestamptz\)/i
    );
    // ⛔ Without the cast PostgreSQL answers "could not determine data type of
    // parameter $1" (CLAUDE.md) — a statement that never runs at all.
    assert.match(sql, /\$1::timestamptz/);
    assert.deepEqual(placeholders(sql), [1], 'exactly one bind parameter: the clock');
  });

  it('evaluates expiry from the PARAMETER, never from a clock in the SQL', () => {
    const sql = flat(INDICATOR_SELECT_SQL);
    // ⛔ A clock inside the statement would make the expiry untestable, which
    // is how an expiry that silently never fires survives.
    assert.doesNotMatch(sql, /\bnow\s*\(\s*\)/i);
    assert.doesNotMatch(sql, /current_timestamp|current_date|localtimestamp|clock_timestamp/i);
  });
});

describe('loadIndicatorRows — behaviour', () => {
  it('maps snake_case to the camelCase buildIndicatorIndex() expects', async () => {
    const pool = watchlistPool();
    const rows = await loadIndicatorRows(pool, NOW);
    assert.deepEqual(rows, [
      { id: 'i-domain', indicatorType: 'domain', valueNormalised: 'viewpoint3dearth.com' },
    ]);
    // No stray snake_case keys leaking through to the matcher.
    assert.deepEqual(Object.keys(rows[0]).sort(), ['id', 'indicatorType', 'valueNormalised']);
    assert.equal(pool.calls.length, 1);
    assert.equal(pool.calls[0].params.length, 1);
    // ⛔ Compared as an INSTANT, not by instance identity: a defensive copy of
    // the same moment is behaviourally identical, and an assertion that cried
    // wolf over one would get waived. What must hold is that the clock reaching
    // the driver is the caller's, and that it reaches it as a Date — a string
    // would be compared by PostgreSQL against `timestamptz` under whatever
    // session TimeZone happened to be set.
    assert.ok(pool.calls[0].params[0] instanceof Date, 'the clock must bind as a Date');
    assert.equal(pool.calls[0].params[0].getTime(), NOW.getTime());
  });

  it('excludes an indicator expired AS AT the supplied clock', async () => {
    const rows = await loadIndicatorRows(watchlistPool(), new Date('2026-11-30T09:00:00Z'));
    assert.deepEqual(rows.map((r) => r.id), ['i-domain']);
  });

  it('INCLUDES that same indicator when the supplied clock precedes its expiry', async () => {
    // ⛔ This is the direction that catches a hardcoded clock. An
    // implementation reading `new Date()` would exclude i-ip here (its expiry
    // is in the past in real time) and this test would go red, while the
    // "excludes" test above would still pass.
    const rows = await loadIndicatorRows(watchlistPool(), new Date('2026-01-01T00:00:00Z'));
    assert.deepEqual(rows.map((r) => r.id).sort(), ['i-domain', 'i-ip']);
  });

  it('excludes a disabled indicator at any clock', async () => {
    for (const when of [new Date('2026-01-01T00:00:00Z'), NOW]) {
      const rows = await loadIndicatorRows(watchlistPool(), when);
      assert.ok(!rows.some((r) => r.id === 'i-disabled'));
    }
  });

  it('⛔ REJECTS on a read failure — it must never resolve to []', async () => {
    // ⛔ THE CENTRAL RULE OF THIS FILE. `[]` is an INSTRUCTION: the collector
    // reads it as "match nothing". Catching this error and returning an empty
    // list would switch the entire watchlist off on a transient database blip,
    // with no error, no alert, no hit rows — and a surface that then reads as
    // a clean fleet. lib/ldapRoles.js's loadMappings throws for the same
    // reason, where `[]` would instead grant Administrator to a whole
    // directory. The caller keeps its PREVIOUS list; it can only do that
    // because the failure is reported.
    const pool = {
      calls: [],
      async query() { throw new Error('connection terminated unexpectedly'); },
    };
    await assert.rejects(() => loadIndicatorRows(pool, NOW), /connection terminated/);
  });

  it('⛔ REJECTS a result carrying no rows array — also a failed read', async () => {
    const pool = stubPool(() => ({ rowCount: 0 }));
    await assert.rejects(() => loadIndicatorRows(pool, NOW), /failed read/i);
  });

  it('⛔ REFUSES an absent or invalid clock rather than defaulting to now', async () => {
    // Defaulting here would mean an expired indicator keeps matching for ever
    // and no test could prove otherwise.
    for (const bad of [undefined, null, '2026-11-30', 1764493200000, new Date('nonsense'), {}]) {
      const pool = watchlistPool();
      await assert.rejects(
        () => loadIndicatorRows(pool, bad),
        /must be a valid Date/,
        `\`now\` = ${String(bad)} must be refused`
      );
      assert.equal(pool.calls.length, 0, 'a refused clock must not reach the database');
    }
  });

  it('⛔ REFUSES a missing pool (CLAUDE.md: never omit pool)', async () => {
    for (const bad of [undefined, null, {}, { query: 'nope' }]) {
      await assert.rejects(() => loadIndicatorRows(bad, NOW), /pool is required/);
    }
  });
});

// ── the upsert ──────────────────────────────────────────────────────────────

describe('HIT_COLUMNS', () => {
  it('names exactly the indicator_hits columns persistHits writes', () => {
    assert.deepEqual([...HIT_COLUMNS].sort(), [...EXPECTED_HIT_COLUMNS].sort());
    // `id` is absent on purpose: the row's identity is the grain constraint,
    // not its uuid default.
    assert.ok(!HIT_COLUMNS.includes('id'));
  });

  it('is frozen — the bind order is load-bearing', () => {
    assert.ok(Object.isFrozen(HIT_COLUMNS));
  });
});

describe('persistHits — chunking and counts', () => {
  it('issues NO QUERY AT ALL for an empty or non-array batch', async () => {
    // ⛔ This path runs every SYSLOG_FLUSH_MS (2s). Write cost on a clean
    // fleet is meant to be exactly zero, and a zero-row INSERT is a wasted
    // round trip, not a no-op.
    for (const empty of [[], undefined, null, 'nope', {}]) {
      const pool = stubPool();
      const res = await persistHits(pool, empty);
      assert.deepEqual(res, { written: 0, chunks: 0 });
      assert.equal(pool.calls.length, 0, `${JSON.stringify(empty)} must not reach the database`);
    }
  });

  it('⛔ REFUSES a missing pool even with nothing to write', async () => {
    // A feature wired with no pool would otherwise look perfectly healthy for
    // ever on a fleet with no hits, and surface only during an incident.
    await assert.rejects(() => persistHits(null, []), /pool is required/);
  });

  for (const [rows, chunks] of [[1, 1], [500, 1], [501, 2], [1200, 3]]) {
    it(`${rows} row(s) -> ${chunks} statement(s), ${rows} written`, async () => {
      const pool = stubPool();
      const res = await persistHits(pool, manyHits(rows));
      assert.deepEqual(res, { written: rows, chunks });
      assert.equal(pool.calls.length, chunks);
      // Every row is accounted for across the statements, once.
      const tupleCounts = pool.calls.map((c) => (flat(c.sql).match(/\(\$\d+::/g) || []).length);
      assert.equal(tupleCounts.reduce((a, b) => a + b, 0), rows);
      assert.ok(tupleCounts.every((n) => n <= 500), 'no statement may exceed 500 rows');
      // ⛔ A chunk of 1 would satisfy "all rows written" while issuing 1,200
      // statements per flush; the chunk count is what pins it.
      assert.equal(
        tupleCounts.reduce((a, b) => a + b, 0),
        pool.calls.reduce((a, c) => a + c.params.length / HIT_COLUMNS.length, 0)
      );
    });
  }

  it('every placeholder has a parameter, and the counts agree exactly', async () => {
    const pool = stubPool();
    await persistHits(pool, manyHits(501));
    for (const call of pool.calls) {
      const ps = placeholders(call.sql);
      assert.equal(ps.length, call.params.length, 'placeholder count must equal parameter count');
      assert.deepEqual(ps, ps.map((_, i) => i + 1), 'placeholders must be a dense 1..N run');
      assert.equal(call.params.length % HIT_COLUMNS.length, 0);
    }
  });
});

describe('persistHits — the generated statement', () => {
  async function generated(rows = [HIT]) {
    const pool = stubPool();
    await persistHits(pool, rows);
    return { sql: flat(pool.calls[0].sql), params: pool.calls[0].params };
  }

  it('inserts into indicator_hits in HIT_COLUMNS order', async () => {
    const { sql } = await generated();
    assert.match(sql, new RegExp(`INSERT INTO indicator_hits \\(${HIT_COLUMNS.join(',')}\\)`, 'i'));
  });

  it('⛔ casts EVERY parameter explicitly, with the right type per column', async () => {
    const { sql } = await generated();
    const tuple = sql.match(/VALUES \((.+?)\)/i);
    assert.ok(tuple, 'the statement must carry a parenthesised VALUES tuple');
    const slots = tuple[1].split(',').map((s) => s.trim());
    assert.equal(slots.length, HIT_COLUMNS.length);
    HIT_COLUMNS.forEach((col, i) => {
      // ⛔ Half of these columns are legitimately NULL on a given hit, and a
      // NULL in a multi-row VALUES list carries no type of its own — so an
      // uncast slot is not cosmetic, it is a statement that will not run.
      assert.equal(slots[i], `$${i + 1}::${EXPECTED_CAST[col]}`, `slot for ${col}`);
    });
  });

  it('⛔ conflicts on the grain CONSTRAINT by name', async () => {
    const { sql } = await generated();
    assert.match(sql, /ON CONFLICT ON CONSTRAINT indicator_hits_grain DO UPDATE SET/i);
  });

  it('⛔ every column assigned in DO UPDATE SET is a real indicator_hits column', async () => {
    const live = schemaColumns('indicator_hits');
    // A guard on the guard: a parse that found nothing would make every
    // assertion below pass vacuously.
    assert.ok(live.size >= 14, `schema parse found only ${live.size} columns of indicator_hits`);
    assert.ok(live.has('log_subtype') && live.has('hit_count'));

    const { sql } = await generated();
    const setBody = flat(sql).split(/DO UPDATE SET/i)[1];
    assert.ok(setBody, 'the statement must carry a DO UPDATE SET clause');

    // Split on top-level commas only — LEAST(a, b) carries its own.
    const assignments = [];
    let depth = 0;
    let cur = '';
    for (const ch of setBody) {
      if (ch === '(') depth += 1;
      else if (ch === ')') depth -= 1;
      if (ch === ',' && depth === 0) { assignments.push(cur); cur = ''; continue; }
      cur += ch;
    }
    assignments.push(cur);

    const assigned = assignments.map((a) => {
      const m = /^\s*([a-z_][a-z0-9_]*)\s*=/.exec(a);
      assert.ok(m, `unparseable assignment: ${a.trim()}`);
      return m[1];
    });

    // Every target exists, so a typo cannot wait for the first conflict.
    for (const col of assigned) {
      assert.ok(live.has(col), `${col} is assigned but is not a column of indicator_hits`);
    }
    // And the clause is exactly the intended set — nothing silently added and
    // nothing silently dropped. A conflict-KEY column appearing here would be
    // a no-op at best; a missing one is the gap this clause exists to close.
    assert.deepEqual(assigned, [
      'hit_count', 'first_seen_at', 'last_seen_at',
      'src_user', 'action', 'dst_ip', 'log_class', 'log_subtype',
    ]);
    // ⛔ The SET clause carries NO bind parameter, so adding to it can never
    // shift the placeholder numbering the VALUES tuples depend on. That is why
    // the v2.238.0 two-line edit left the parameter count untouched.
    assert.doesNotMatch(setBody, /\$\d/, 'the SET clause must bind no parameter');
  });

  it('⛔ increments hit_count and says nothing idempotent about it', async () => {
    const { sql } = await generated();
    assert.match(sql, /hit_count = indicator_hits\.hit_count \+ EXCLUDED\.hit_count/i);
    // A bare assignment would make a second flush in the same grain REPLACE
    // the count rather than add to it, silently under-reporting every hit.
    assert.doesNotMatch(sql, /hit_count = EXCLUDED\.hit_count/i);
  });

  it('⛔ LEAST on first_seen_at and GREATEST on last_seen_at — not the other way round', async () => {
    const { sql } = await generated();
    assert.match(sql, /first_seen_at = LEAST\(indicator_hits\.first_seen_at, EXCLUDED\.first_seen_at\)/i);
    assert.match(sql, /last_seen_at = GREATEST\(indicator_hits\.last_seen_at, EXCLUDED\.last_seen_at\)/i);
    // ⛔ Swapped, the window would walk inwards on every flush: first_seen
    // moving later and last_seen earlier. Both directions are refused
    // explicitly, because each is independently wrong and the pair of positive
    // matches above cannot catch a swap that keeps the names together.
    assert.doesNotMatch(sql, /first_seen_at = GREATEST/i);
    assert.doesNotMatch(sql, /last_seen_at = LEAST/i);
    // Assignment instead of either would destroy idempotency, so a spool
    // replay could move the window it reports.
    assert.doesNotMatch(sql, /first_seen_at = EXCLUDED\.first_seen_at/i);
    assert.doesNotMatch(sql, /last_seen_at = EXCLUDED\.last_seen_at/i);
  });

  // ⛔ ALL FIVE NON-KEY NULLABLE COLUMNS, DERIVED RATHER THAN TYPED OUT.
  // `log_class`/`log_subtype` were added to the clause in v2.238.0 and this
  // loop still listed three names, so a bare `EXCLUDED.log_class` was GREEN —
  // the 42 tests passing was not evidence about the two new fields, because
  // nothing referred to them. The set is now computed from HIT_COLUMNS minus
  // the conflict key and minus the three columns with their own rules above,
  // so a column added to the table later cannot be silently uncovered the same
  // way.
  const CONFLICT_KEY_COLUMNS = ['indicator_id', 'device_id', 'src_ip', 'matched_field', 'observed_value', 'hit_date'];
  const OWN_RULE_COLUMNS = ['hit_count', 'first_seen_at', 'last_seen_at'];
  const COALESCED = HIT_COLUMNS.filter(
    (c) => !CONFLICT_KEY_COLUMNS.includes(c) && !OWN_RULE_COLUMNS.includes(c)
  );

  it('the derived COALESCE set is the five non-key nullable columns', () => {
    // A guard on the guard: if the derivation came out empty, the loop below
    // would pass vacuously — the quietest way for a test to stop working.
    assert.deepEqual(COALESCED, ['src_user', 'dst_ip', 'action', 'log_class', 'log_subtype']);
  });

  it('⛔ COALESCE(EXCLUDED.x, existing) for every one of them — never a bare EXCLUDED.x', async () => {
    const { sql } = await generated();
    for (const col of COALESCED) {
      assert.match(
        sql,
        new RegExp(`${col} = COALESCE\\(EXCLUDED\\.${col}, indicator_hits\\.${col}\\)`, 'i'),
        `${col} must COALESCE`
      );
      // ⛔ The vpn_sessions rule: a field one event omits must not erase one an
      // earlier event reported. src_user is the sharpest case — NULL there
      // means "the vendor reported none", not "no user" — so a bare assignment
      // turns a known username into an unknown one on the next flush that
      // happens to carry no User-ID.
      assert.doesNotMatch(
        sql,
        new RegExp(`${col} = EXCLUDED\\.${col}\\b`, 'i'),
        `${col} must not be assigned bare`
      );
      // And the arguments must not be the other way round, which would make
      // the stored value permanent and ignore every later observation.
      assert.doesNotMatch(
        sql,
        new RegExp(`${col} = COALESCE\\(indicator_hits\\.${col}`, 'i'),
        `${col} COALESCE arguments are reversed`
      );
    }
  });
});

describe('persistHits — parameters', () => {
  async function paramsFor(row) {
    const pool = stubPool();
    await persistHits(pool, [row]);
    return pool.calls[0].params;
  }

  it('binds each field to its own column position', async () => {
    const p = await paramsFor(HIT);
    assert.equal(p.length, HIT_COLUMNS.length);
    assert.equal(p[at('indicator_id')], HIT.indicatorId);
    assert.equal(p[at('device_id')], HIT.deviceId);
    assert.equal(p[at('matched_field')], 'url_hostname');
    assert.equal(p[at('observed_value')], 'viewpoint3dearth.com');
    assert.equal(p[at('src_ip')], '10.1.2.3');
    assert.equal(p[at('src_user')], 'TUF\\jdoe');
    assert.equal(p[at('dst_ip')], '203.0.113.7');
    assert.equal(p[at('action')], 'block-url');
    assert.equal(p[at('log_class')], 'threat');
    assert.equal(p[at('log_subtype')], 'url');
    assert.equal(p[at('hit_date')], '2026-11-30');
    assert.equal(p[at('hit_count')], 3);
    assert.equal(p[at('first_seen_at')], HIT.firstSeenAt);
    assert.equal(p[at('last_seen_at')], HIT.lastSeenAt);
  });

  it('⛔ a null deviceId and a null srcIp are bound as REAL NULLs', async () => {
    // ⛔ `indicator_hits` uses UNIQUE NULLS NOT DISTINCT precisely so an
    // unattributed sender (device_id NULL — "never invent one") can increment
    // ONE row. A 'null' or '' sentinel is the fabricated-value pattern this
    // codebase bans, and here it would also split one grain into two: the
    // string would never equal the NULL the next flush produced.
    const p = await paramsFor({ ...HIT, deviceId: null, srcIp: null });
    assert.strictEqual(p[at('device_id')], null);
    assert.strictEqual(p[at('src_ip')], null);
    for (const slot of ['device_id', 'src_ip']) {
      assert.notEqual(p[at(slot)], 'null');
      assert.notEqual(p[at(slot)], '');
      assert.notEqual(p[at(slot)], undefined, 'undefined is not a bound NULL');
    }
  });

  it('⛔ an ABSENT optional field is a NULL, never a substituted value', async () => {
    // No empty-string user, no 0.0.0.0, no 'unknown'.
    const p = await paramsFor({
      indicatorId: HIT.indicatorId,
      matchedField: 'dst_ip',
      observedValue: '203.0.113.7',
      hitDate: '2026-11-30',
      hitCount: 1,
      firstSeenAt: HIT.firstSeenAt,
      lastSeenAt: HIT.lastSeenAt,
    });
    for (const col of ['device_id', 'src_ip', 'src_user', 'dst_ip', 'action', 'log_class', 'log_subtype']) {
      assert.strictEqual(p[at(col)], null, `${col} must be a real NULL`);
    }
    assert.equal(p[at('hit_count')], 1);
  });

  // ⛔ THE "COULD NOT MEASURE" CASE, and the one that regresses silently. A row
  // arriving without one of these is a fault in the MATCHER, and every obvious
  // repair here would launder it into a row that looks exactly like a real
  // observation: `hitCount || 1` (one contact), `hitDate || today`,
  // `firstSeenAt || new Date()`, `matchedField || 'unknown'`, or a zero UUID
  // for indicatorId — which would attribute a hit to an indicator that does not
  // exist. That is fabricated SECURITY EVIDENCE in a permanent table, and it is
  // strictly worse than the chunk rejecting loudly, which is what a NOT NULL
  // column does with a NULL.
  //
  // ⛔ EVERY NOT NULL COLUMN IS WALKED, not a representative one. Measured:
  // when this test supplied all but two of them, defaults on the other five
  // passed it — five inert assertions hiding behind two live ones.
  const REQUIRED = [
    ['indicator_id', 'indicatorId'],
    ['matched_field', 'matchedField'],
    ['observed_value', 'observedValue'],
    ['hit_date', 'hitDate'],
    ['hit_count', 'hitCount'],
    ['first_seen_at', 'firstSeenAt'],
    ['last_seen_at', 'lastSeenAt'],
  ];

  for (const [col, field] of REQUIRED) {
    it(`⛔ an ABSENT ${col} binds NULL — it is NOT repaired into a plausible row`, async () => {
      const row = { ...HIT };
      delete row[field];
      const p = await paramsFor(row);
      assert.strictEqual(p[at(col)], null, `${col} must be a real NULL, not a substitute`);
      // The rest of the row is untouched: the writer repairs nothing and
      // discards nothing.
      assert.equal(p.length, HIT_COLUMNS.length);
      assert.equal(p[at('observed_value')], col === 'observed_value' ? null : HIT.observedValue);
    });
  }

  it('⛔ an EMPTY deviceId reaches the uuid check — it is NOT repaired into a NULL', async () => {
    // ⛔ THE ONE COLUMN NEITHER OTHER TEST CAN SEE. `device_id`'s substitute
    // value IS null, so the absent-value walk cannot tell `orNull` from
    // `|| null` — and `|| null` also converts an empty string.
    //
    // ⛔ THE FAILURE DIRECTION IS WHY IT MATTERS. Bound as `''`, PostgreSQL
    // rejects it against `uuid` and the chunk fails LOUDLY, which is what
    // flattenHitRow's contract asks for: a matcher fault must not be laundered
    // here. Laundered to NULL it lands silently in the UNATTRIBUTED-SENDER
    // grain, indistinguishable from a real unmanaged firewall logging to us —
    // which this product treats as a finding, not as noise. So the quiet
    // mutation manufactures evidence about an unmanaged sender out of a bug.
    const p = await paramsFor({ ...HIT, deviceId: '' });
    assert.strictEqual(p[at('device_id')], '',
      'a matcher fault must reach the NOT NULL/uuid check, not be repaired into a NULL');
    // The same shape on the other hand-written reader of a nullable id column.
    const q = await paramsFor({ ...HIT, deviceId: 0 });
    assert.strictEqual(q[at('device_id')], 0);
  });

  it('⛔ a FALSY-but-real value survives — 0 is a count, not an absence', async () => {
    // `r.hitCount || 1` is the shape that converts a genuine 0 into a 1. The
    // upsert ADDS hit_count, so a fabricated 1 per flush would inflate a
    // permanent count that this product already warns is only "at least".
    const p = await paramsFor({ ...HIT, hitCount: 0, srcUser: '', action: '' });
    assert.strictEqual(p[at('hit_count')], 0);
    // An empty string is passed through as itself rather than being read as an
    // absence — the decision about whether '' is a username belongs to the
    // matcher, not to the writer, and silently rewriting it here would hide it.
    assert.strictEqual(p[at('src_user')], '');
    assert.strictEqual(p[at('action')], '');
  });

  it('a malformed address becomes NULL rather than aborting the chunk', async () => {
    // eventStore's documented contract, reused unchanged: a MAC address in
    // src_ip is exactly what a positional mis-parse produces, PostgreSQL
    // rejects it, and one such value would reject the whole 500-row chunk —
    // i.e. lose up to 500 permanent hit rows over one bad field.
    const p = await paramsFor({ ...HIT, srcIp: '00:11:22:33:44:55', dstIp: 'not-an-ip' });
    assert.strictEqual(p[at('src_ip')], null);
    assert.strictEqual(p[at('dst_ip')], null);
    // A real address still passes through untouched.
    const ok = await paramsFor({ ...HIT, srcIp: '192.0.2.1', dstIp: '2001:db8::1' });
    assert.equal(ok[at('src_ip')], '192.0.2.1');
    assert.equal(ok[at('dst_ip')], '2001:db8::1');
  });

  it('refuses a non-object row rather than binding a row of NULLs', async () => {
    const pool = stubPool();
    await assert.rejects(() => persistHits(pool, [HIT, null]), /not an object/);
  });
});

describe('persistHits — failure is never a success count', () => {
  it('⛔ REJECTS when a chunk fails, and does not report those rows as written', async () => {
    // ⛔ Counting a rejected chunk as written would make a watchlist that
    // persists nothing indistinguishable from a clean fleet — the same failure
    // the loader's throw-not-[] rule exists to prevent, one table over.
    const pool = stubPool((sql, params, calls) => {
      if (calls.length === 2) throw new Error('deadlock detected');
      return { rowCount: 500 };
    });
    await assert.rejects(() => persistHits(pool, manyHits(1200)), /deadlock detected/);
    assert.equal(pool.calls.length, 2, 'it must stop at the failing chunk, not plough on');
  });

  it('attaches what DID land to the error, as log context and never as a result', async () => {
    const pool = stubPool((sql, params, calls) => {
      if (calls.length === 2) throw new Error('deadlock detected');
      return { rowCount: 500 };
    });
    // The promise still REJECTS — the counts are reachable only through the
    // error, so no caller can mistake them for a success value.
    const err = await persistHits(pool, manyHits(1200)).then(
      () => { throw new Error('persistHits resolved over a failed chunk'); },
      (e) => e
    );
    assert.equal(err.written, 500, 'the first chunk genuinely committed');
    assert.equal(err.chunks, 1);
  });

  it('a first-chunk failure reports nothing written', async () => {
    const pool = stubPool(() => { throw new Error('connection terminated unexpectedly'); });
    const err = await persistHits(pool, manyHits(10)).then(
      () => { throw new Error('persistHits resolved over a failed chunk'); },
      (e) => e
    );
    assert.equal(err.written, 0);
    assert.equal(err.chunks, 0);
  });
});

// ─────────────────────────────────────────── what may reach the collector

describe('what the store is allowed to depend on', () => {
  // ⛔ COMMENTS STRIPPED THROUGH THE SHARED HELPER, for the two reasons
  // tests/stripComments.js records: this module's prose quotes the very things
  // it forbids (`lib/db.js`, `new Pool`), so a raw scan reads the warning as
  // the offence; and the stripping ORDER is its own trap — block-before-line
  // lets a `/*` inside a `//` comment eat everything to the next `*/`, which
  // tests/stripOrder.test.js fails the build over.
  const MODULE_PATH = path.join(__dirname, '..', 'lib', 'syslog', 'indicatorStore.js');
  const code = stripComments(fs.readFileSync(MODULE_PATH, 'utf8'));

  it('the stripper left real code behind (or these assertions prove nothing)', () => {
    // A guard on the guard: a stripper that returned '' would make every
    // negative assertion below pass vacuously.
    assert.match(code, /function flattenHitRow/);
    assert.match(code, /module\.exports/);
  });

  it('⛔ requires NOTHING but ./eventStore — this module\'s header says so and nothing enforced it', () => {
    // ⛔ THE HEADER CLAIMED THIS AND NOTHING CHECKED IT: adding
    // `require('fs')` stayed green. The sibling indicatorMatch.test.js has
    // exactly this scan; no repo-wide guard covers it
    // (tests/dbCheckHarness.test.js checks one specific file).
    const requires = [...code.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)].map((m) => m[1]);
    assert.deepEqual(requires, ['./eventStore'],
      'a second require here is a new dependency on the ingest hot path, which runs '
      + 'every SYSLOG_FLUSH_MS on every datagram the fleet sends');
  });

  it('⛔ never constructs a pool and never reaches for lib/db.js', () => {
    // CLAUDE.md's Critical Rule: one pool per process, passed as a parameter.
    // A `new Pool` here would be a second pool opened by the collector, and a
    // require of lib/db.js would make this module decide its own connection.
    assert.doesNotMatch(code, /new\s+Pool\s*\(/, 'new Pool( found');
    assert.doesNotMatch(code, /require\(\s*['"][^'"]*\/db['"]\s*\)/, 'lib/db.js required');
    assert.doesNotMatch(code, /\bpg\b\s*\)/, 'the pg module required directly');
  });

  it('⛔ every exported function takes `pool` as its first parameter', () => {
    // The structural half of "never omit pool": a function that resolved its
    // own pool would not need one.
    for (const fn of ['loadIndicatorRows', 'persistHits']) {
      assert.match(
        code,
        new RegExp(`async function ${fn}\\(pool\\b`),
        `${fn} must take pool as its first parameter`
      );
    }
  });

  it('⛔ the 14 fields map ONE-TO-ONE onto the 14 columns', async () => {
    // ⛔ A BIJECTION, which is stronger than the positional assertions above
    // and needs no internal exported. Every documented field gets a DISTINCT
    // sentinel, so: a column whose reader is missing throws (HIT_FIELDS[c] is
    // not a function); a column whose reader names the wrong field yields a
    // duplicate sentinel; and a field no column reads leaves its sentinel
    // absent. The positional tests only cover fields the shared fixture
    // happens to populate — this covers all fourteen at once.
    const sentinel = (k) => `S-${k}`;
    const row = {
      indicatorId: sentinel('indicatorId'),
      deviceId: sentinel('deviceId'),
      matchedField: sentinel('matchedField'),
      observedValue: sentinel('observedValue'),
      // The two INET readers coerce, so they get real addresses and are
      // checked by value rather than by sentinel.
      srcIp: '10.9.8.7',
      srcUser: sentinel('srcUser'),
      dstIp: '10.9.8.6',
      action: sentinel('action'),
      logClass: sentinel('logClass'),
      logSubtype: sentinel('logSubtype'),
      hitDate: sentinel('hitDate'),
      hitCount: sentinel('hitCount'),
      firstSeenAt: sentinel('firstSeenAt'),
      lastSeenAt: sentinel('lastSeenAt'),
    };
    const pool = stubPool();
    await persistHits(pool, [row]);
    const p = pool.calls[0].params;

    assert.equal(p.length, HIT_COLUMNS.length);
    for (let i = 0; i < p.length; i += 1) {
      assert.notEqual(p[i], undefined, `${HIT_COLUMNS[i]} produced undefined — no reader?`);
    }
    // Distinctness: no two columns read the same field.
    assert.equal(new Set(p).size, p.length, 'two columns read the same field');
    // And every sentinel that went in came out exactly once.
    const got = new Set(p);
    for (const [field, value] of Object.entries(row)) {
      if (field === 'srcIp' || field === 'dstIp') continue;
      assert.ok(got.has(value), `${field} is read by no column`);
    }
    assert.equal(p[at('src_ip')], '10.9.8.7');
    assert.equal(p[at('dst_ip')], '10.9.8.6');
  });

  it('⛔ the bind order is DERIVED from HIT_COLUMNS, not a hand-written literal', () => {
    // ⛔ THIS IS THE MECHANISM HIT_COLUMNS' DOCBLOCK NOW CREDITS, and until
    // v2.239.0 that credit was false: the column list and the casts were
    // generated from the array while flattenHitRow was a 14-element literal
    // that read it nowhere, so swapping two entries shifted every value one
    // slot in the real SQL. The positional assertions above caught it — but a
    // comment crediting the wrong mechanism is how someone later deletes the
    // test that is actually holding the invariant up, so the mechanism is now
    // real and pinned here.
    assert.match(code, /HIT_COLUMNS\.map\(/, 'flattenHitRow must map over HIT_COLUMNS');
    // And nothing may reintroduce a parallel literal of the same length.
    const flatten = /function flattenHitRow[\s\S]*?\n}/.exec(code);
    assert.ok(flatten, 'flattenHitRow must be findable');
    assert.doesNotMatch(flatten[0], /r\.indicatorId/,
      'flattenHitRow must read fields through HIT_FIELDS, not inline');
  });
});
