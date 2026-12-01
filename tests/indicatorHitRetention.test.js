'use strict';
// Pins lib/engines/indicatorHitRetention.js — retention for `indicator_hits`,
// the SECOND engine in SecVault that DELETES production data, and the first one
// that deletes customer SECURITY EVIDENCE rather than a near-duplicate
// snapshot.
//
// WHY THIS FILE EXISTS: `indicator_hits` is permanent by design (the hit row
// outlives the `syslog_events` partitions that produced it — that IS the
// feature) and appeared in no retention job at all. Harmless at the shipped
// scope (~4 MB/day across the whole hostname axis) and ~816 MB/day at the
// proposed `cidr` scope, which is why roadmap row 75 is blocked on row 74. The
// engine is only safe because of ONE protection — the newest row per
// (indicator_id, device_id) pair is never deleted at any age — which CLAUDE.md
// requires to be expressed TWICE, so a single careless edit cannot be the only
// thing between a run and "has anything ever contacted this indicator?"
// silently flipping from YES to NO.
//
// ⛔ NO DATABASE. `runIndicatorHitRetention(pool, options)` only ever calls
// `pool.query(sql, params)`, so every test hands it a stub that records the
// statements it was given and returns canned rows. That gives two independent
// things to pin: the SQL/params the engine constructs, and its interpretation of
// whatever comes back.
//
// ⛔ WHAT A STUB-POOL TEST CAN AND CANNOT PROVE, STATED RATHER THAN IMPLIED.
// It cannot EXECUTE SQL, so the SEMANTICS of the two protections were proven by
// running the real statements against the production database (read-only role,
// 2026-12-01, `SHOW TimeZone` = Asia/Bangkok, 0 indicator_hits rows):
//
//   - PARTITION BY (indicator_id, device_id) treats NULL device_id as ONE
//     group: three NULL-device rows of one indicator came back rn = 1/2/3, and
//     a second indicator's lone NULL row came back rn = 1.
//   - The outer EXISTS guard allows deletion of exactly the old,
//     not-newest-for-its-pair row and REFUSES the newest NULL-pair row, the
//     lone row of an attributed pair, and the lone row of a second NULL pair.
//   - With `n.device_id = t.device_id` instead of `IS NOT DISTINCT FROM`, the
//     outer guard refuses EVERY unattributed row, so the whole NULL axis
//     silently stops ageing.
//   - `COALESCE($2::date, CURRENT_DATE) - ($1)::int` resolves correctly for
//     both a NULL and a pinned 'YYYY-MM-DD' bind.
//
// ⛔ AND ALL THREE STATEMENTS WERE TAKEN FROM THE SHIPPING SOURCE AND PREPARED
// AGAINST THE LIVE SCHEMA, not hand-copied into a scratch file: the real
// exported function was driven with a stub pool, the statements it emitted were
// `PREPARE`d on production (parse analysis AND planning), and all three
// succeeded with parameter types {text,text}, {text,text} and
// {text,text,integer}. The DELETE was prepared and never executed — the role is
// read-only. That is the lesson CLAUDE.md records about
// `tests/fixedVersionFromRanges.test.js`: a test that reads a file's text is
// not testing the statement that runs.
//
// What THIS file guards is that those clauses cannot disappear or drift, and
// every behavioural claim about the engine's JS — above all its unmeasurable
// paths — is asserted by OUTCOME.
//
// ⛔ MUTATION-VERIFIED (37 mutations, 2026-12-01). Two findings came out of it
// and both are recorded in place rather than quietly patched:
//   - `readCount` used a bare `Number()`/`Number.isFinite` pair, so `null`,
//     `[]`, `''` and `false` all read as a measured 0 — it published a
//     fabricated deleted-match total for a destructive run. Fixed in the
//     engine.
//   - The formatter printed a PROVEN-zero and a LOWER-BOUND zero identically as
//     "nothing was deleted from this table". Fixed in the engine.
//   - `d >= cutoff` -> `d > cutoff` in the classify was INERT; the guard for it
//     is the "EXACT COMPLEMENT" test below.
//
// ⛔ EVERY SQL ASSERTION READS COMMENT-STRIPPED SQL. The engine's own SQL
// comments explain the PARTITION BY rule in prose that contains the phrase
// `PARTITION BY`, so a raw-text assertion would be satisfiable by the sentence
// describing the protection rather than by the protection — the prose-read-as-
// code trap this repo has met four times. `stripShared()` below both strips and
// PROVES it stripped.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { stripComments } = require('./stripComments');
const {
  runIndicatorHitRetention,
  formatIndicatorHitRetentionSummary,
  DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
  DEFAULT_MAX_ROWS_PER_RUN,
  MIN_INDICATOR_HIT_RETENTION_DAYS,
  DELETE_BATCH_SIZE,
} = require('../lib/engines/indicatorHitRetention');
const { MAX_EVIDENCE_WINDOW_DAYS } = require('../lib/engines/evidenceWindow');

// --------------------------------------------------------------------------
// Stub pool + helpers
// --------------------------------------------------------------------------

const isDelete = (sql) => /\bDELETE\s+FROM\b/i.test(String(sql));
const isLabelLookup = (sql) => /FROM\s+threat_indicators\b/i.test(String(sql));
const isCutoffProbe = (sql) => /\bto_char\s*\(/i.test(String(sql)) && !isDelete(sql);
const isClassify = (sql) =>
  /\bGROUP\s+BY\b/i.test(String(sql)) && /\bindicator_hits\b/.test(String(sql)) && !isDelete(sql);

// One row per bucket, so every branch of the summary's accumulator runs on a
// normal pass. Hit totals are deliberately not proportional to row counts: one
// row carries a whole day's hit_count for its grain, which is exactly why the
// engine reports both.
const CANNED_BUCKETS = [
  { bucket: 'newest', rows: 12, hits: '1200' },
  { bucket: 'within_window', rows: 400, hits: '90000' },
  { bucket: 'deletable', rows: 7, hits: '450' },
];

const CANNED_DELETED = [
  // ⛔ An unattributed row (device_id NULL) is in the canned set on purpose:
  // it is a real pair member, not an absence.
  { indicator_id: 'ind-1', device_id: null, hit_count: '5' },
  { indicator_id: 'ind-1', device_id: 'dev-1', hit_count: '3' },
];

function cannedResult(sql) {
  if (isDelete(sql)) return { rows: CANNED_DELETED.map((r) => ({ ...r })), rowCount: CANNED_DELETED.length };
  if (isLabelLookup(sql)) {
    return { rows: [{ id: 'ind-1', label: 'SleeperWidget C2', value: 'evil.example' }], rowCount: 1 };
  }
  if (isCutoffProbe(sql)) return { rows: [{ cutoff: '2025-12-01' }], rowCount: 1 };
  return { rows: CANNED_BUCKETS.map((b) => ({ ...b })), rowCount: CANNED_BUCKETS.length };
}

// Records every {sql, params}. `handler` may return a result object, or an
// Error instance meaning "reject with this".
function stubPool(handler) {
  const calls = [];
  return {
    calls,
    query(sql, params) {
      calls.push({ sql: String(sql), params });
      const result = handler ? handler(String(sql), params, calls.length) : undefined;
      if (result instanceof Error) return Promise.reject(result);
      return Promise.resolve(result === undefined ? cannedResult(sql) : result);
    },
  };
}

function findCall(pool, predicate, what) {
  const call = pool.calls.find((c) => predicate(c.sql));
  assert.ok(call, `expected ${what}`);
  return call;
}

const classifyCall = (pool) => findCall(pool, isClassify, 'a classification query against indicator_hits');
const deleteCall = (pool) => findCall(pool, isDelete, 'a DELETE against indicator_hits');

// ⛔ Strips SQL and JS comments with the SHARED stripper, then PROVES it worked
// on this exact text. The engine's CLASSIFY_SQL carries a `--` comment whose
// prose contains `PARTITION BY` and `NULLs as EQUAL`; if a reformat ever made
// that comment unreachable to the stripper, every assertion below would silently
// start reading prose. The marker check fails the build instead.
function stripShared(sql) {
  const out = stripComments(String(sql), { sqlInline: true });
  if (/Verified|EQUAL|REAL pair/.test(String(sql))) {
    assert.doesNotMatch(out, /Verified|EQUAL|REAL pair/, 'the shared stripper did not remove this SQL comment');
  }
  return out;
}

// The victims CTE is the first half of the DELETE; everything from the DELETE
// keyword on is the second, redundant half. Splitting them lets a test prove a
// protection appears in BOTH rather than once anywhere in the statement.
function splitDelete(sql) {
  const stripped = stripShared(sql);
  const idx = stripped.search(/\bDELETE\s+FROM\b/i);
  assert.ok(idx > -1, 'expected a DELETE keyword');
  return { victims: stripped.slice(0, idx), outer: stripped.slice(idx), whole: stripped };
}

// --------------------------------------------------------------------------
// A. THE PROTECTION — asserted in BOTH halves of the DELETE (the doubling rule)
// --------------------------------------------------------------------------

describe('indicatorHitRetention: the newest row per (indicator, firewall) pair is never deleted, at any age', () => {
  it('ranks per PAIR, and the pair key is exactly (indicator_id, device_id) in classify AND delete', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const windowRe = /row_number\(\)\s+OVER\s*\(\s*PARTITION BY\s+indicator_id,\s*device_id\s+ORDER BY\s+hit_date DESC,\s*id DESC\s*\)/i;
    // Same window in both, so the "kept" number reported to an operator is
    // derived from the DELETE's own logic rather than from an approximation.
    assert.match(stripShared(classifyCall(pool).sql), windowRe, 'classify lost or changed its per-pair ranking');
    assert.match(stripShared(deleteCall(pool).sql), windowRe, 'the DELETE window drifted from classify');
  });

  it('keys on the PAIR, never on indicator_id alone — both questions operators ask must survive', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    for (const sql of [classifyCall(pool).sql, deleteCall(pool).sql]) {
      // "has anything contacted this" AND "has THIS firewall contacted this".
      // Partitioning by indicator_id alone would keep one row fleet-wide and
      // silently lose the per-firewall answer.
      assert.doesNotMatch(
        stripShared(sql),
        /PARTITION BY\s+indicator_id\s+ORDER/i,
        'the pair key collapsed to indicator_id alone'
      );
    }
  });

  it('⛔ the NULL-device_id group is protected like any other pair — no IS NOT NULL filter anywhere', async () => {
    // An unattributed sender legitimately accumulates rows under a NULL
    // device_id (an unmanaged firewall, or one folded by deviceDeletion.js).
    // PostgreSQL's PARTITION BY treats NULLs as equal, which is what protects
    // that pair's last surviving row — verified against production. A
    // `device_id IS NOT NULL` filter or an extra partition key would make every
    // unattributed indicator's last row deletable.
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    for (const call of pool.calls) {
      if (isLabelLookup(call.sql)) continue;
      assert.doesNotMatch(
        stripShared(call.sql),
        /device_id\s+IS\s+NOT\s+NULL/i,
        'a device_id IS NOT NULL filter reached the retention SQL'
      );
      assert.doesNotMatch(
        stripShared(call.sql),
        /PARTITION BY[^)]*device_id\s+IS\s+/i,
        'device_id was turned into a boolean partition key'
      );
    }
  });

  it('excludes rn = 1 in the victims CTE (half one of the doubling)', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { victims } = splitDelete(deleteCall(pool).sql);
    assert.match(victims, /\brn\s*>\s*1\b/, 'the victims CTE lost its newest-per-pair exclusion');
  });

  it('⛔ restates newest-per-pair on the OUTER DELETE by a DIFFERENT mechanism (half two)', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { outer } = splitDelete(deleteCall(pool).sql);
    // A correlated "a strictly newer row exists for this pair" rather than a
    // second copy of the window: two copies of one expression drift together
    // under a careless edit, two mechanisms do not. Provably the same verdict —
    // the window ranks hit_date DESC, id DESC, so rn = 1 is exactly the row for
    // which no strictly greater (hit_date, id) exists in the pair.
    assert.match(outer, /\bEXISTS\s*\(/i, 'the outer DELETE lost its redundant newest-per-pair guard');
    assert.match(outer, /n\.indicator_id\s*=\s*t\.indicator_id/i, 'the outer guard no longer correlates on the indicator');
    assert.match(
      outer,
      /n\.hit_date\s*>\s*t\.hit_date/i,
      'the outer guard no longer tests for a strictly NEWER row in the pair'
    );
    assert.match(
      outer,
      /n\.id\s*>\s*t\.id/i,
      'the outer guard lost its id tie-break, so two rows on one day could both look newest'
    );
  });

  it('⛔ the outer guard correlates with IS NOT DISTINCT FROM, never = (the NULL trap)', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { outer } = splitDelete(deleteCall(pool).sql);
    // Measured on production: with a bare `=` the correlated test is NULL for
    // every unattributed row, so the outer guard refuses to delete any of them
    // and the whole NULL axis silently stops ageing. Fails safe, but it is a
    // guard quietly not doing its job.
    assert.match(
      outer,
      /n\.device_id\s+IS\s+NOT\s+DISTINCT\s+FROM\s+t\.device_id/i,
      'the outer guard no longer matches NULL device_id to NULL device_id'
    );
    assert.doesNotMatch(
      outer,
      /n\.device_id\s*=\s*t\.device_id/i,
      'the outer guard was downgraded to a bare = comparison'
    );
  });

  it('does not trust the candidate id list alone — the outer statement re-tests, it does not just join', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { outer } = splitDelete(deleteCall(pool).sql);
    assert.match(outer, /t\.id\s*=\s*v\.id/i, 'expected the victims join');
    // The join is the NARROWING; the two protections below it are the guarantee.
    const guards = [/t\.hit_date\s*<\s*\(/i, /\bEXISTS\s*\(/i];
    for (const g of guards) {
      assert.match(outer, g, 'the outer DELETE degenerated into a bare join on the candidate ids');
    }
  });
});

describe('indicatorHitRetention: the age test appears in BOTH halves of the DELETE', () => {
  it('bounds the victims CTE by the cutoff (half one)', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { victims } = splitDelete(deleteCall(pool).sql);
    assert.match(victims, /\bd\s*<\s*\(COALESCE\(\$2::date,\s*CURRENT_DATE\)\s*-\s*\(\$1\)::int\)/i, 'the victims CTE lost its age bound');
  });

  it('⛔ restates the age test against the real column on the OUTER DELETE (half two)', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { outer } = splitDelete(deleteCall(pool).sql);
    assert.match(
      outer,
      /t\.hit_date\s*<\s*\(COALESCE\(\$2::date,\s*CURRENT_DATE\)\s*-\s*\(\$1\)::int\)/i,
      'the outer DELETE lost its redundant age test'
    );
  });

  it('uses ONE cutoff expression everywhere, so the log line cannot disagree with the predicate', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const CUTOFF = /\(COALESCE\(\$2::date,\s*CURRENT_DATE\)\s*-\s*\(\$1\)::int\)/i;
    for (const call of pool.calls) {
      if (isLabelLookup(call.sql)) continue;
      assert.match(stripShared(call.sql), CUTOFF, 'a statement computes its cutoff differently from the others');
    }
  });

  it('⛔ the classify age branch is the EXACT COMPLEMENT of the DELETE age test', async () => {
    // Found by mutation: `d >= cutoff` -> `d > cutoff` in the classify left the
    // whole suite GREEN. It is not a data-loss bug — the DELETE still refuses
    // the boundary day — but it breaks the property this engine's own comment
    // claims, that "what is reported as kept is derived from the delete's own
    // logic rather than from a separate approximation free to drift from it".
    // A row dated exactly ON the cutoff would be counted as a candidate and
    // never deleted, so `candidates` would permanently over-report and
    // `capped` would be computed from a figure the DELETE does not agree with.
    //
    // `within_window` must be `>=` and the DELETE must be `<`, because those two
    // partition the day axis with no gap and no overlap.
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const classify = stripShared(classifyCall(pool).sql);
    const { victims, outer } = splitDelete(deleteCall(pool).sql);
    assert.match(classify, /WHEN\s+d\s*>=\s*\(COALESCE/i, 'the classify age branch is no longer >= the cutoff');
    assert.doesNotMatch(classify, /WHEN\s+d\s*>\s*\(COALESCE/i, 'the classify age branch drifted to a strict >');
    assert.match(victims, /\bd\s*<\s*\(COALESCE/i, 'the victims age bound is no longer a strict <');
    assert.doesNotMatch(victims, /\bd\s*<=\s*\(COALESCE/i, 'the victims age bound drifted to <=');
    assert.match(outer, /t\.hit_date\s*<\s*\(COALESCE/i);
    assert.doesNotMatch(outer, /t\.hit_date\s*<=\s*\(COALESCE/i, 'the outer age test drifted to <=');
  });

  it('classifies in PROTECTION ORDER: newest before the age branch', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const sql = stripShared(classifyCall(pool).sql);
    assert.match(sql, /WHEN\s+rn\s*=\s*1\s+THEN\s+'newest'/i, 'classify lost its newest-per-pair bucket');
    assert.ok(
      sql.indexOf("'newest'") < sql.indexOf("'within_window'"),
      'newest must be tested before any age branch, or an old sole row falls through to deletable'
    );
    assert.ok(sql.indexOf("'newest'") < sql.indexOf("'deletable'"));
  });

  it('orders victims oldest-first so a capped run always removes the oldest rows', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const { victims } = splitDelete(deleteCall(pool).sql);
    assert.match(victims, /ORDER BY\s+d\s+ASC,\s*id\s+ASC/i, 'victims ordering is no longer oldest-first');
    assert.match(victims, /LIMIT \$3/, 'the per-batch LIMIT was removed');
  });
});

// --------------------------------------------------------------------------
// B. THE DATE SIDE — the cutoff is PostgreSQL's, and no DATE is parsed in JS
// --------------------------------------------------------------------------

describe('indicatorHitRetention: the cutoff is computed by PostgreSQL in the server local zone', () => {
  it('binds NULL for the clock by default, so the statement uses CURRENT_DATE', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    // The writer derives hit_date through isoDay() in the SERVER'S local zone
    // and CURRENT_DATE is evaluated in the same zone; this is the one step in
    // that chain it would be easy to make disagree.
    assert.deepEqual(classifyCall(pool).params.slice(0, 2), [String(DEFAULT_INDICATOR_HIT_RETENTION_DAYS), null]);
    assert.deepEqual(deleteCall(pool).params.slice(0, 2), [String(DEFAULT_INDICATOR_HIT_RETENTION_DAYS), null]);
  });

  it('never interpolates the day count into the SQL text', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool, { retentionDays: 4242 });
    for (const call of pool.calls) {
      assert.doesNotMatch(call.sql, /4242/, 'a day count was interpolated into the SQL');
    }
    assert.equal(deleteCall(pool).params[0], '4242');
  });

  it('formats a supplied `now` as a plain day key and binds it, never as a Date object', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool, { now: '2026-12-01' });
    assert.equal(classifyCall(pool).params[1], '2026-12-01');
    assert.equal(deleteCall(pool).params[1], '2026-12-01');
    assert.equal(typeof deleteCall(pool).params[1], 'string');
  });

  it('⛔ uses LOCAL parts for a Date, never toISOString() — the v2.228.2 trap', async () => {
    // A Date at local 00:30 on 2026-12-01 is 2026-11-30T17:30:00Z under UTC+7,
    // so toISOString() would hand back the previous day and move the cutoff.
    const local = new Date(2026, 11, 1, 0, 30, 0);
    const pool = stubPool();
    await runIndicatorHitRetention(pool, { now: local });
    assert.equal(deleteCall(pool).params[1], '2026-12-01', 'the clock was formatted in UTC rather than local parts');
  });

  it('⛔ REFUSES the run when `now` cannot be placed on the calendar, rather than silently using today', async () => {
    for (const junk of ['not a date', 'tomorrow', {}, NaN, new Date('nonsense')]) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { now: junk });
      assert.equal(summary.ok, false, `now: ${String(junk)} must refuse`);
      assert.match(summary.error, /could not be placed on the calendar/);
      // The dangerous fallback would move the cutoff FORWARD relative to what
      // the caller asked for and delete more than it intended.
      assert.ok(!pool.calls.some((c) => isDelete(c.sql)), 'no DELETE may be issued without a readable clock');
      assert.equal(summary.deleted, null, 'an unmeasured deletion count is null, never 0');
      assert.equal(summary.candidates, null);
    }
  });

  it('reads the reported cutoff back as TEXT from the same expression the DELETE uses', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool);
    const probe = findCall(pool, isCutoffProbe, 'a cutoff probe');
    assert.match(stripShared(probe.sql), /to_char\(\s*\(COALESCE\(\$2::date/i, 'the cutoff is no longer read as text');
    assert.doesNotMatch(stripShared(probe.sql), /::date\s*AS\s+cutoff/i, 'the cutoff must not come back as a DATE for JS to parse');
    assert.equal(summary.cutoff, '2025-12-01');
  });

  it('degrades an unreadable cutoff probe to null and still completes the run', async () => {
    // Report-only: the DELETE computes its own cutoff in SQL. A failure here
    // must not fail a retention run that is otherwise fine, and it must not
    // produce a guessed date.
    const pool = stubPool((sql) => (isCutoffProbe(sql) ? new Error('probe blew up') : undefined));
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, true, 'a cosmetic probe failure must not fail the run');
    assert.equal(summary.cutoff, null, 'an unreadable cutoff must be null, never a guess');
    assert.equal(summary.deleted, 2);
    const [line] = formatIndicatorHitRetentionSummary(summary);
    assert.match(line, /unknown/, 'the log line must say the cutoff is unknown');
  });
});

// --------------------------------------------------------------------------
// C. THE FLOOR — derived, clamped, and not reachable from the environment
// --------------------------------------------------------------------------

describe('indicatorHitRetention: the retention floor', () => {
  it('is DERIVED from evidenceWindow MAX rather than written as a literal', () => {
    // The hit row must survive one FULL evidence window after the last window
    // in which its raw corroboration could have been measured, so the floor is
    // 2 x the widest window any engine here calls live evidence. Importing the
    // anchor means the floor cannot drift away from the number it came from.
    assert.equal(MAX_EVIDENCE_WINDOW_DAYS, 90);
    assert.equal(MIN_INDICATOR_HIT_RETENTION_DAYS, 2 * MAX_EVIDENCE_WINDOW_DAYS);
    assert.equal(MIN_INDICATOR_HIT_RETENTION_DAYS, 180);
  });

  it('clears every raw-syslog window this product has been observed running', () => {
    // SYSLOG_RETENTION_DAYS is 30 by code default and the reference deployment
    // actually runs 52 (1,232 GiB of 1,629 GB free, so ~60-70 is the practical
    // ceiling). A hit row's whole value is that it OUTLIVES those partitions.
    assert.ok(MIN_INDICATOR_HIT_RETENTION_DAYS > 30, 'the floor must clear the code-default raw window');
    assert.ok(MIN_INDICATOR_HIT_RETENTION_DAYS > 52, 'the floor must clear the raw window the reference fleet runs');
    assert.ok(MIN_INDICATOR_HIT_RETENTION_DAYS > 70, 'the floor must clear the volume-feasible raw ceiling');
  });

  it('⛔ CLAMPS a window below the floor rather than honouring it', async () => {
    for (const below of [1, 29, 30, 52, 90, 179]) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { retentionDays: below });
      assert.equal(
        deleteCall(pool).params[0],
        String(MIN_INDICATOR_HIT_RETENTION_DAYS),
        `retentionDays: ${below} was not clamped up to the floor`
      );
      assert.equal(classifyCall(pool).params[0], String(MIN_INDICATOR_HIT_RETENTION_DAYS));
      assert.equal(summary.retentionDays, MIN_INDICATOR_HIT_RETENTION_DAYS);
      assert.ok(summary.retentionDays >= MIN_INDICATOR_HIT_RETENTION_DAYS);
    }
  });

  it('accepts a legitimate window at or above the floor', async () => {
    for (const ok of [180, 181, 365, 730]) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { retentionDays: ok });
      assert.equal(deleteCall(pool).params[0], String(ok));
      assert.equal(summary.retentionDays, ok);
    }
  });

  it('⛔ falls back to the DEFAULT for junk, not to zero and not to the floor', async () => {
    // A 0/negative/unparseable window would otherwise mean "delete everything
    // older than today" on the one table holding permanent security evidence.
    const hostile = [
      ['zero', 0],
      ['a negative', -5],
      ['a large negative', -100000],
      ['null', null],
      ['undefined', undefined],
      ['NaN', NaN],
      ['a non-numeric string', 'forever'],
      ['an empty string', ''],
      ['a boolean', true],
      ['an object', {}],
      ['an array', []],
      ['Infinity', Infinity],
      ['a float', 12.5],
    ];
    for (const [label, value] of hostile) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { retentionDays: value });
      assert.equal(
        summary.retentionDays,
        DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
        `retentionDays: ${label} did not fall back to the default`
      );
      assert.equal(deleteCall(pool).params[0], String(DEFAULT_INDICATOR_HIT_RETENTION_DAYS));
      assert.ok(Number(deleteCall(pool).params[0]) >= MIN_INDICATOR_HIT_RETENTION_DAYS);
    }
  });

  it('is not reachable from the environment — it is a safety floor, not a tuning knob', async () => {
    const saved = process.env.MIN_INDICATOR_HIT_RETENTION_DAYS;
    process.env.MIN_INDICATOR_HIT_RETENTION_DAYS = '1';
    try {
      const pool = stubPool();
      await runIndicatorHitRetention(pool, { retentionDays: 30 });
      assert.equal(deleteCall(pool).params[0], String(MIN_INDICATOR_HIT_RETENTION_DAYS));
    } finally {
      if (saved === undefined) delete process.env.MIN_INDICATOR_HIT_RETENTION_DAYS;
      else process.env.MIN_INDICATOR_HIT_RETENTION_DAYS = saved;
    }
  });

  it('keeps the documented default window (365, matching VPN_SESSION_RETENTION_DAYS)', () => {
    assert.equal(DEFAULT_INDICATOR_HIT_RETENTION_DAYS, 365);
    assert.ok(DEFAULT_INDICATOR_HIT_RETENTION_DAYS > MIN_INDICATOR_HIT_RETENTION_DAYS);
  });
});

// --------------------------------------------------------------------------
// D. BATCHING — sized against the PROPOSED scope, and provably bounded
// --------------------------------------------------------------------------

describe('indicatorHitRetention: batching', () => {
  it('keeps the derived batch size and per-run cap as exported constants', () => {
    // 20,000 is deviceDeletion.js's own eventBatchSize, chosen there for rows
    // "each tiny"; an indicator_hits row is ~150 bytes, not device_configs'
    // 250-515 kB (where 5,000 is right).
    assert.equal(DELETE_BATCH_SIZE, 20000);
    // ⛔ SIZED AGAINST THE PROPOSED cidr SCOPE, NOT THE SHIPPED ONE. One
    // expiring day there is 5.4M rows; a DAILY job must clear one expiring day
    // per run or the backlog grows without bound, which is the failure this
    // engine exists to prevent. The job reaper's maxBatchesPerTable was 336x too
    // small for exactly this reason.
    assert.equal(DEFAULT_MAX_ROWS_PER_RUN, 12000000);
    assert.ok(DEFAULT_MAX_ROWS_PER_RUN >= 5400000, 'the cap cannot clear one expiring day at the proposed scope');
    assert.ok(DEFAULT_MAX_ROWS_PER_RUN >= 2 * 5400000, 'a missed daily tick must still be recoverable in one run');
    assert.equal(DEFAULT_MAX_ROWS_PER_RUN % DELETE_BATCH_SIZE, 0, 'the cap should be a whole number of batches');
    assert.equal(DEFAULT_MAX_ROWS_PER_RUN / DELETE_BATCH_SIZE, 600);
  });

  it('bounds each statement by the batch size, not by the per-run cap', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    assert.equal(deleteCall(pool).params[2], DELETE_BATCH_SIZE, 'one statement must not try to remove the whole cap');
  });

  it('stops on a SHORT batch — that, not the cap, is what ends a healthy loop', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.batches, 1, 'a short first batch means nothing is left');
    assert.equal(summary.deleted, 2);
    assert.equal(summary.capped, false);
  });

  it('loops while batches come back FULL, and never asks for more than the cap allows', async () => {
    // ⛔ Keyed on the DELETE's own ordinal, not on the stub's global call index:
    // calls 1 and 2 are the cutoff probe and the classify, so `n === 2` meant
    // "the classify" and the loop ended after one batch. The test passed its
    // own wrong expectation into the engine first time around.
    let deleteNo = 0;
    const pool = stubPool((sql, params) => {
      if (!isDelete(sql)) return undefined;
      deleteNo += 1;
      // First batch fills its limit, second comes back short.
      const limit = params[2];
      const rowCount = deleteNo === 1 ? limit : 5;
      return { rows: Array.from({ length: rowCount }, () => ({ ...CANNED_DELETED[0] })), rowCount };
    });
    const summary = await runIndicatorHitRetention(pool, { maxRowsPerRun: 40000 });
    const deletes = pool.calls.filter((c) => isDelete(c.sql));
    assert.equal(deletes.length, 2);
    assert.equal(summary.batches, 2);
    assert.equal(summary.deleted, DELETE_BATCH_SIZE + 5);
    for (const d of deletes) {
      assert.ok(d.params[2] <= DELETE_BATCH_SIZE, 'a statement exceeded the batch size');
      assert.ok(d.params[2] >= 1, 'a statement asked for a non-positive LIMIT');
    }
  });

  it('⛔ stops at the per-run cap and SAYS SO, rather than reporting a partial number as the whole job', async () => {
    const pool = stubPool((sql, params) => {
      if (!isDelete(sql)) {
        if (isCutoffProbe(sql)) return undefined;
        return { rows: [{ bucket: 'deletable', rows: 5400000, hits: '9000000' }], rowCount: 1 };
      }
      const rowCount = params[2];
      return { rows: Array.from({ length: rowCount }, () => ({ ...CANNED_DELETED[0] })), rowCount };
    });
    const summary = await runIndicatorHitRetention(pool, { maxRowsPerRun: 60000 });
    assert.equal(summary.deleted, 60000);
    assert.equal(summary.candidates, 5400000);
    assert.equal(summary.capped, true);
    const [line] = formatIndicatorHitRetentionSummary(summary);
    assert.match(line, /capped at 5400000 eligible/);
    assert.match(line, /remainder next run/);
  });

  it('reports capped in a dry run too, without issuing any statement that could delete', async () => {
    const pool = stubPool((sql) =>
      isDelete(sql) || isCutoffProbe(sql)
        ? undefined
        : { rows: [{ bucket: 'deletable', rows: 20000000, hits: '1' }], rowCount: 1 }
    );
    const summary = await runIndicatorHitRetention(pool, { dryRun: true });
    assert.equal(summary.capped, true);
    assert.equal(summary.candidates, 20000000);
    assert.ok(!pool.calls.some((c) => /\bDELETE\b/i.test(c.sql)));
  });

  it('falls back to the documented cap for junk maxRowsPerRun', async () => {
    for (const value of [0, -1, null, undefined, NaN, 'lots', {}, true, '']) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { maxRowsPerRun: value });
      assert.equal(summary.maxRowsPerRun, DEFAULT_MAX_ROWS_PER_RUN, `maxRowsPerRun: ${String(value)}`);
    }
  });
});

// --------------------------------------------------------------------------
// E. NO CANDIDATES => NO DELETE AT ALL
// --------------------------------------------------------------------------

describe('indicatorHitRetention: a run with nothing eligible issues no DELETE', () => {
  const nothingEligible = [
    { bucket: 'newest', rows: 12, hits: '1200' },
    { bucket: 'within_window', rows: 400, hits: '90000' },
  ];

  it('issues not one statement containing DELETE', async () => {
    const pool = stubPool((sql) =>
      isDelete(sql) || isCutoffProbe(sql) ? undefined : { rows: nothingEligible.map((b) => ({ ...b })), rowCount: 2 }
    );
    const summary = await runIndicatorHitRetention(pool);
    assert.deepEqual(
      pool.calls.filter((c) => /\bDELETE\b/i.test(c.sql)).map((c) => c.sql),
      [],
      'a destructive statement was issued to confirm something already known to remove nothing'
    );
    assert.equal(summary.batches, 0);
  });

  it('reports a MEASURED zero, which is a different fact from an unreadable classify', async () => {
    const pool = stubPool((sql) =>
      isDelete(sql) || isCutoffProbe(sql) ? undefined : { rows: nothingEligible.map((b) => ({ ...b })), rowCount: 2 }
    );
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, true);
    assert.equal(summary.error, null);
    assert.equal(summary.candidates, 0);
    assert.equal(summary.deleted, 0, 'the classify answered, so 0 is a measurement');
    assert.equal(summary.hits.deleted, 0);
    assert.equal(summary.keptNewestPerPair, 12);
    assert.equal(summary.keptWithinWindow, 400);
    assert.equal(summary.keptTotal, 412);
    assert.equal(summary.totalRows, 412);
    assert.deepEqual(summary.perIndicator, []);
    assert.equal(summary.capped, false);
  });

  it('is a clean no-op on a completely empty table', async () => {
    const pool = stubPool((sql) => (isCutoffProbe(sql) ? undefined : { rows: [], rowCount: 0 }));
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, true);
    assert.equal(summary.totalRows, 0);
    assert.equal(summary.candidates, 0);
    assert.equal(summary.deleted, 0);
    assert.ok(!pool.calls.some((c) => isDelete(c.sql)));
  });

  it('is idempotent: a second run over the same already-trimmed table deletes nothing', async () => {
    const handler = (sql) =>
      isDelete(sql) || isCutoffProbe(sql) ? undefined : { rows: nothingEligible.map((b) => ({ ...b })), rowCount: 2 };
    const first = await runIndicatorHitRetention(stubPool(handler));
    const second = await runIndicatorHitRetention(stubPool(handler));
    assert.equal(first.deleted, 0);
    assert.equal(second.deleted, 0);
    assert.deepEqual(
      { ...first, durationMs: 0 },
      { ...second, durationMs: 0 },
      'two runs over identical data must report identically'
    );
  });
});

// --------------------------------------------------------------------------
// F. ⛔ "WE COULD NOT MEASURE THIS" — null, never 0
//
// MANDATORY per CLAUDE.md's Testing section: nearly every bug in this codebase
// is a failed read recorded as an affirmative value, so these are the cases
// that regress silently — the wrong answer is a plausible number, not a crash.
// --------------------------------------------------------------------------

describe('indicatorHitRetention: ⛔ an unmeasurable count is null, NEVER 0', () => {
  const NULLABLE = ['totalRows', 'candidates', 'deleted', 'keptNewestPerPair', 'keptWithinWindow', 'keptTotal'];

  function assertAllUnmeasured(summary, label) {
    assert.equal(summary.ok, false, `${label}: must not report ok`);
    assert.ok(summary.error, `${label}: the failure must be reported`);
    for (const key of NULLABLE) {
      assert.equal(summary[key], null, `${label}: ${key} must be null`);
      assert.notEqual(summary[key], 0, `${label}: ${key} was recorded as a measured zero`);
    }
    assert.equal(summary.hits, null, `${label}: hits must be null, not three zeroes`);
  }

  it('a classify read that REJECTS leaves every count null', async () => {
    const pool = stubPool((sql) => (isClassify(sql) ? new Error('connection terminated unexpectedly') : undefined));
    const summary = await runIndicatorHitRetention(pool);
    assertAllUnmeasured(summary, 'rejected classify');
    assert.match(summary.error, /connection terminated/);
    assert.ok(!pool.calls.some((c) => isDelete(c.sql)), 'a table we could not measure must not be modified');
  });

  it('a classify read that THROWS SYNCHRONOUSLY leaves every count null (not every driver rejects)', async () => {
    const calls = [];
    const pool = {
      calls,
      query(sql, params) {
        calls.push({ sql: String(sql), params });
        throw new TypeError('pool is closed');
      },
    };
    const summary = await runIndicatorHitRetention(pool);
    assertAllUnmeasured(summary, 'synchronous throw');
    assert.match(summary.error, /pool is closed/);
  });

  const malformed = [
    ['a result with no rows property', { rowCount: 0 }],
    ['a result whose rows is not an array', { rows: 42, rowCount: 0 }],
    ['a result whose rows is null', { rows: null, rowCount: 0 }],
    ['a result whose rows is an object', { rows: {}, rowCount: 0 }],
    ['no result object at all', null],
    ['a bare number', 7],
    ['a string', 'ok'],
  ];
  for (const [label, result] of malformed) {
    it(`⛔ treats ${label} from the classify as a FAILED READ, not as zero rows`, async () => {
      const pool = stubPool((sql) => (isClassify(sql) ? result : undefined));
      const summary = await runIndicatorHitRetention(pool);
      assertAllUnmeasured(summary, label);
      assert.match(summary.error, /unreadable result|failed read/i);
      assert.ok(!pool.calls.some((c) => isDelete(c.sql)), `${label}: no DELETE may follow an unreadable classify`);
    });
  }

  it('⛔ treats a DELETE with no rows array as a failed read rather than a clean removal', async () => {
    const pool = stubPool((sql) => (isDelete(sql) ? { rowCount: 2 } : undefined));
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, false);
    assert.match(summary.error, /unreadable result/i);
    // The classify DID succeed, so those counts are real measurements and stay.
    assert.equal(summary.candidates, 7);
    assert.equal(summary.totalRows, 419);
    // But the deletion itself is unknown.
    assert.equal(summary.deleted, null, 'an unreadable DELETE must not be recorded as 0 removed');
  });

  it('⛔ a DELETE with a MALFORMED rowCount reports a LOWER BOUND, never a silent 0', async () => {
    for (const rowCount of [undefined, null, 'two', NaN, 2.5, {}]) {
      const pool = stubPool((sql) =>
        isDelete(sql) ? { rows: CANNED_DELETED.map((r) => ({ ...r })), rowCount } : undefined
      );
      const summary = await runIndicatorHitRetention(pool);
      assert.equal(summary.ok, false, `rowCount ${String(rowCount)}: must not report ok`);
      assert.match(summary.error, /no usable rowCount|unreadable/i);
      assert.equal(summary.deletedExact, false, `rowCount ${String(rowCount)}: must be flagged inexact`);
      // ⛔ 0 here is the PROVEN total of the readable batches (none), NOT a
      // measurement that nothing went: the unreadable batch may have removed up
      // to a full batch size. The formatter's first draft printed this
      // identically to a measured zero — a confident claim about a destructive
      // job built from a failed read.
      assert.equal(summary.deleted, 0, 'the proven total is 0 because no batch reported one');
      const [line] = formatIndicatorHitRetentionSummary(summary);
      assert.match(line, /FAILED/);
      assert.match(
        line,
        /not known whether any rows were removed/,
        'a zero that is only a lower bound must be reported as unknown'
      );
      assert.doesNotMatch(
        line,
        /nothing was deleted from this table/,
        'an unknown-rowCount batch must not be reported as having removed nothing'
      );
    }
  });

  it('⛔ a MEASURED zero and an UNKNOWN zero read differently on the failure line', () => {
    // Both carry `deleted: 0`. Only one of them is a measurement, and the
    // operator's next step differs: "retention removed nothing" vs "we cannot
    // say whether retention removed anything".
    const base = { ok: false, error: 'deadlock detected', deleted: 0 };
    const [measured] = formatIndicatorHitRetentionSummary({ ...base, deletedExact: true });
    const [unknown] = formatIndicatorHitRetentionSummary({ ...base, deletedExact: false });
    assert.match(measured, /nothing was deleted from this table/);
    assert.doesNotMatch(measured, /not known whether/);
    assert.match(unknown, /not known whether any rows were removed/);
    assert.doesNotMatch(unknown, /nothing was deleted from this table/);
    assert.notEqual(measured, unknown, 'the two must not print identically');
  });

  it('⛔ an ABSENT bucket count is a failed read, not an empty bucket', async () => {
    // `count(*)::int` cannot be NULL, so a null here means the result is not the
    // one this engine asked for. Coercing it to 0 would make an unreadable
    // classify look like a trimmed table.
    for (const rows of [null, undefined, '', [], {}, false, 'twelve', NaN]) {
      const pool = stubPool((sql) =>
        isDelete(sql) || isCutoffProbe(sql) ? undefined : { rows: [{ bucket: 'newest', rows }], rowCount: 1 }
      );
      const summary = await runIndicatorHitRetention(pool);
      assert.equal(summary.ok, false, `bucket rows: ${JSON.stringify(rows)} must not be read as a count`);
      assert.equal(summary.totalRows, null);
      assert.ok(!pool.calls.some((c) => isDelete(c.sql)));
    }
  });

  it('⛔ Number() IS NOT A MEASUREMENT TEST — null/[]/""/false must not read as 0 matches', async () => {
    // Number(null), Number([]), Number('') and Number(false) are ALL 0 and ALL
    // finite, so a bare Number.isFinite guard publishes four kinds of absence as
    // a confident zero. CLAUDE.md records this twice (maxDevices, readScore([])).
    for (const hits of [null, undefined, '', [], {}, false, 'lots']) {
      const pool = stubPool((sql) =>
        isDelete(sql) || isCutoffProbe(sql)
          ? undefined
          : { rows: [{ bucket: 'newest', rows: 3, hits }, { bucket: 'deletable', rows: 1, hits }], rowCount: 2 }
      );
      const summary = await runIndicatorHitRetention(pool);
      assert.equal(summary.hits, null, `hits: ${JSON.stringify(hits)} must not be read as a measured 0`);
      // The ROW counts beside them are real and must survive.
      assert.equal(summary.totalRows, 4);
      assert.equal(summary.candidates, 1);
    }
  });

  it('⛔ reports a LOWER BOUND when an EARLIER batch succeeded and a later one went unreadable', async () => {
    let deleteNo = 0;
    const pool = stubPool((sql, params) => {
      if (!isDelete(sql)) return undefined;
      deleteNo += 1;
      // Batch 1 removes a full batch; batch 2's result is unreadable.
      if (deleteNo === 1) {
        const rowCount = params[2];
        return { rows: Array.from({ length: rowCount }, () => ({ ...CANNED_DELETED[0] })), rowCount };
      }
      return { rows: [], rowCount: 'lots' };
    });
    const summary = await runIndicatorHitRetention(pool, { maxRowsPerRun: 40000 });
    assert.equal(summary.ok, false);
    assert.equal(summary.deleted, DELETE_BATCH_SIZE, 'the proven total from the readable batches must survive');
    assert.equal(summary.deletedExact, false);
    const [line] = formatIndicatorHitRetentionSummary(summary);
    assert.match(line, new RegExp(String(DELETE_BATCH_SIZE)), 'the operator must be told rows were already removed');
    assert.match(line, /LOWER BOUND/);
  });

  it('⛔ withholds the deleted-match total when RETURNING did not cover every removed row', async () => {
    // A partial tally would UNDERSTATE what a destructive job removed.
    const pool = stubPool((sql) => (isDelete(sql) ? { rows: [{ ...CANNED_DELETED[0] }], rowCount: 2 } : undefined));
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, true);
    assert.equal(summary.deleted, 2);
    assert.equal(summary.hits.deleted, null, 'the match total must be withheld, not under-reported');
    const [line] = formatIndicatorHitRetentionSummary(summary);
    assert.doesNotMatch(line, /recorded match\(es\)/, 'an unknown match total must not be printed at all');
  });

  it('⛔ withholds the deleted-match total when a removed row carried no hit_count', async () => {
    const pool = stubPool((sql) =>
      isDelete(sql)
        ? { rows: [{ indicator_id: 'ind-1', device_id: null, hit_count: null }, { ...CANNED_DELETED[1] }], rowCount: 2 }
        : undefined
    );
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.deleted, 2);
    assert.equal(summary.hits.deleted, null);
  });

  it('⛔ leaves hits null entirely when the classify carried no match totals', async () => {
    const pool = stubPool((sql) =>
      isDelete(sql) || isCutoffProbe(sql)
        ? undefined
        : { rows: [{ bucket: 'newest', rows: 3 }, { bucket: 'deletable', rows: 2 }], rowCount: 2 }
    );
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.hits, null, '"this read did not carry a match count" is not "zero matches"');
    assert.equal(summary.totalRows, 5);
    assert.equal(summary.candidates, 2);
  });

  it('resolves with "no pool supplied" rather than throwing, and reports no counts', async () => {
    for (const bad of [null, undefined, {}, 42, 'pool', { query: 'nope' }]) {
      const summary = await runIndicatorHitRetention(bad);
      assert.equal(summary.ok, false);
      assert.equal(summary.error, 'no pool supplied');
      assert.equal(summary.deleted, null);
      assert.equal(summary.candidates, null);
      // The window it WOULD have used is still reported, so the log line stays
      // diagnostic rather than blank.
      assert.equal(summary.retentionDays, DEFAULT_INDICATOR_HIT_RETENTION_DAYS);
    }
  });

  it('resolves when a null or junk options object is passed instead of an object', async () => {
    for (const options of [null, undefined, 42, 'opts']) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, options);
      assert.equal(summary.ok, true, `options: ${String(options)}`);
      assert.equal(summary.retentionDays, DEFAULT_INDICATOR_HIT_RETENTION_DAYS);
    }
  });

  it('⛔ NEVER THROWS — it shares a scheduled tick with the other retention jobs', async () => {
    const shapes = [
      () => new Error('deadlock detected'),
      () => {
        throw new RangeError('boom');
      },
      () => ({ rows: null }),
      () => undefined,
    ];
    for (const handler of shapes) {
      const pool = stubPool(handler);
      const summary = await runIndicatorHitRetention(pool);
      assert.equal(typeof summary, 'object');
      assert.equal(typeof summary.durationMs, 'number');
    }
  });

  it('degrades a failed indicator-label lookup to ids instead of failing the run', async () => {
    const pool = stubPool((sql) => (isLabelLookup(sql) ? new Error('label lookup blew up') : undefined));
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.ok, true, 'a cosmetic lookup failure must not fail the run');
    assert.equal(summary.deleted, 2);
    assert.deepEqual(summary.perIndicator, [{ indicatorId: 'ind-1', name: 'ind-1', deleted: 2 }]);
  });
});

// --------------------------------------------------------------------------
// G. Summary interpretation on a normal pass
// --------------------------------------------------------------------------

describe('indicatorHitRetention: a normal pass accounts for every row', () => {
  it('kept + candidates == totalRows, so a new bucket name cannot be silently dropped', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.totalRows, 419);
    assert.equal(summary.keptNewestPerPair, 12);
    assert.equal(summary.keptWithinWindow, 400);
    assert.equal(summary.keptTotal, 412);
    assert.equal(summary.candidates, 7);
    assert.equal(summary.keptTotal + summary.candidates, summary.totalRows);
  });

  it('counts an unattributed (NULL device_id) removal exactly like any other', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool);
    assert.equal(summary.deleted, 2);
    assert.equal(summary.indicators, 1);
    assert.deepEqual(summary.perIndicator, [{ indicatorId: 'ind-1', name: 'SleeperWidget C2', deleted: 2 }]);
  });

  it('reports matches alongside rows, because one row carries a whole day of hit_count', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool);
    assert.deepEqual(summary.hits, { total: 91650, candidates: 450, deleted: 8 });
  });

  it('binds the indicator ids as an array parameter rather than interpolating them', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    const lookup = findCall(pool, isLabelLookup, 'an indicator label lookup');
    assert.deepEqual(lookup.params, [['ind-1']]);
    assert.match(lookup.sql, /= ANY\(\$1::uuid\[\]\)/);
  });

  it('issues exactly cutoff + classify in a dry run, and nothing that could delete', async () => {
    const pool = stubPool();
    const summary = await runIndicatorHitRetention(pool, { dryRun: true });
    assert.equal(summary.dryRun, true);
    assert.equal(pool.calls.length, 2);
    assert.ok(isCutoffProbe(pool.calls[0].sql));
    assert.ok(isClassify(pool.calls[1].sql));
    assert.equal(summary.candidates, 7);
    assert.equal(summary.deleted, null, 'a dry run deleted nothing and measured nothing deleted');
    assert.equal(summary.batches, 0);
  });

  it('honours the STRING spellings of dryRun, because env vars have no booleans', async () => {
    for (const affirmative of [true, 'true', 'TRUE', ' yes ', '1', 'on', 'y']) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { dryRun: affirmative });
      assert.equal(summary.dryRun, true, `dryRun: ${JSON.stringify(affirmative)} must disarm the job`);
      assert.ok(!pool.calls.some((c) => isDelete(c.sql)));
    }
  });

  it('stays ARMED for an unrecognised dryRun value, so a typo cannot silently disable cleanup', async () => {
    for (const junk of ['nope', 'false', 0, 1, {}, null, undefined]) {
      const pool = stubPool();
      const summary = await runIndicatorHitRetention(pool, { dryRun: junk });
      assert.equal(summary.dryRun, false, `dryRun: ${JSON.stringify(junk)} must not disarm the job`);
      assert.ok(pool.calls.some((c) => isDelete(c.sql)));
    }
  });
});

// --------------------------------------------------------------------------
// H. formatIndicatorHitRetentionSummary — retention vs data loss, and the
//    engine-worker's own routing contract
// --------------------------------------------------------------------------

describe('formatIndicatorHitRetentionSummary: an operator must tell retention from data loss', () => {
  function summaryFor(overrides) {
    return Object.assign(
      {
        ok: true,
        dryRun: false,
        retentionDays: 365,
        cutoff: '2025-12-01',
        totalRows: 419,
        candidates: 7,
        deleted: 7,
        deletedExact: true,
        keptNewestPerPair: 12,
        keptWithinWindow: 400,
        keptTotal: 412,
        hits: { total: 91650, candidates: 450, deleted: 450 },
        batches: 1,
        capped: false,
        indicators: 2,
        perIndicator: [{ indicatorId: 'ind-1', name: 'SleeperWidget C2', deleted: 5 }],
        error: null,
        durationMs: 12,
      },
      overrides
    );
  }

  it('⛔ states what was KEPT and BY WHICH PROTECTION alongside what was deleted', () => {
    const [line] = formatIndicatorHitRetentionSummary(summaryFor());
    assert.match(line, /kept 412 of 419/, 'the kept total is the whole point of this line');
    assert.match(line, /12 newest-per-\(indicator,firewall\) pair/, 'the protection must be attributed by name');
    assert.match(line, /never deleted at any age/, 'the protection must state that it is unconditional');
    assert.match(line, /400 within the 365d window to 2025-12-01/);
    assert.match(line, /deleted 7 row\(s\)/);
    assert.match(line, /2 indicator\(s\)/);
    assert.match(line, /1 batch\(es\)/);
    assert.match(line, /450 of 91650 recorded match\(es\)/, 'rows alone understate what a removal costs');
  });

  it('⛔ contains the literal word FAILED on an error, which is what engine-worker routes on', () => {
    // services/engine-worker.js routes `line.includes('FAILED')` to
    // logger.error. Rewording this to "failure" sends a data-loss report to
    // logger.info.
    const [line] = formatIndicatorHitRetentionSummary(summaryFor({ ok: false, error: 'deadlock detected', deleted: 0 }));
    assert.ok(line.includes('FAILED'), 'the engine worker would route this to logger.info');
    assert.match(line, /deadlock detected/);
    assert.match(line, /nothing was deleted from this table/);
  });

  it('⛔ does NOT claim a clean run when the failure came AFTER rows were deleted', () => {
    const [line] = formatIndicatorHitRetentionSummary(
      summaryFor({ ok: false, error: 'connection terminated', deleted: 412 })
    );
    assert.ok(line.includes('FAILED'));
    assert.match(line, /412/, 'the operator must be told rows were already removed');
    assert.doesNotMatch(line, /nothing was deleted from this table/);
  });

  it('⛔ says the deletion count is UNKNOWN rather than zero when nothing could be read', () => {
    const [line] = formatIndicatorHitRetentionSummary(
      summaryFor({ ok: false, error: 'the DELETE returned an unreadable result', deleted: null })
    );
    assert.ok(line.includes('FAILED'));
    assert.match(line, /not known whether any rows were removed/);
    assert.doesNotMatch(line, /nothing was deleted/);
    assert.doesNotMatch(line, /deleted 0/);
  });

  it('⛔ prints "unknown", never 0, for an unmeasured count on the success path', () => {
    const [line] = formatIndicatorHitRetentionSummary(
      summaryFor({ totalRows: null, keptTotal: null, keptNewestPerPair: null, keptWithinWindow: null, hits: null })
    );
    assert.match(line, /kept unknown of unknown/);
    assert.match(line, /unknown newest-per-\(indicator,firewall\) pair/);
    assert.doesNotMatch(line, /kept 0 of 0/, 'an unmeasured count printed as 0 is the failed-read-as-a-fact bug');
  });

  it('prints an unknown cutoff as unknown rather than omitting the window entirely', () => {
    const [line] = formatIndicatorHitRetentionSummary(summaryFor({ cutoff: null }));
    assert.match(line, /within the 365d window to unknown/);
  });

  it('phrases a dry run as "would delete", never as a completed deletion', () => {
    const [line] = formatIndicatorHitRetentionSummary(summaryFor({ dryRun: true, deleted: null, perIndicator: [] }));
    assert.match(line, /would delete 7 row\(s\)/);
    assert.doesNotMatch(line, /^indicator_hits: deleted/);
    // A dry run reports the ELIGIBLE match total, not a deleted one.
    assert.match(line, /450 of 91650 recorded match\(es\)/);
  });

  it('truncates the per-indicator breakdown but says how many were hidden', () => {
    const perIndicator = Array.from({ length: 25 }, (_, i) => ({
      indicatorId: `ind-${i}`,
      name: `ioc-${i}`,
      deleted: 25 - i,
    }));
    const lines = formatIndicatorHitRetentionSummary(summaryFor({ perIndicator }));
    assert.equal(lines.length, 2);
    assert.match(lines[1], /\+5 more/, 'a truncated list must state what it truncated');
  });

  it('is pure, stable across repeated calls, and safe on a missing summary', () => {
    const summary = summaryFor();
    const before = JSON.stringify(summary);
    assert.deepEqual(formatIndicatorHitRetentionSummary(summary), formatIndicatorHitRetentionSummary(summary));
    assert.equal(JSON.stringify(summary), before, 'the formatter must not mutate its input');
    for (const bad of [null, undefined, 42, 'x']) {
      assert.deepEqual(formatIndicatorHitRetentionSummary(bad), ['indicator_hits retention produced no summary.']);
    }
  });

  it('names the table in every line, so engine.log stays greppable', () => {
    for (const s of [summaryFor(), summaryFor({ ok: false, error: 'x', deleted: 1 }), summaryFor({ dryRun: true })]) {
      for (const line of formatIndicatorHitRetentionSummary(s)) {
        assert.match(line, /^indicator_hits/);
      }
    }
  });
});

// --------------------------------------------------------------------------
// I. The SQL touches exactly one table (plus the cosmetic label lookup)
// --------------------------------------------------------------------------

describe('indicatorHitRetention: scope', () => {
  it('never issues a statement that could modify any other table', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    for (const call of pool.calls) {
      const sql = stripShared(call.sql);
      assert.doesNotMatch(sql, /\b(TRUNCATE|DROP|ALTER|UPDATE|INSERT)\b/i, `unexpected verb in: ${sql.slice(0, 80)}`);
      if (isDelete(call.sql)) {
        const targets = [...sql.matchAll(/DELETE\s+FROM\s+(\w+)/gi)].map((m) => m[1]);
        assert.deepEqual(targets, ['indicator_hits'], 'the DELETE must target indicator_hits and nothing else');
      }
    }
  });

  it('never touches syslog_events, threat_indicators (except the read) or any rollup', async () => {
    const pool = stubPool();
    await runIndicatorHitRetention(pool);
    for (const call of pool.calls) {
      const sql = stripShared(call.sql);
      assert.doesNotMatch(sql, /\bsyslog_\w+/i, 'retention here must never read or write a syslog table');
      if (!isLabelLookup(call.sql)) {
        assert.doesNotMatch(sql, /\bthreat_indicators\b/i);
      }
    }
  });
});
