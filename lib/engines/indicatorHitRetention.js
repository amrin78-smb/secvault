// lib/engines/indicatorHitRetention.js
//
// Retention for `indicator_hits` — the permanent evidence table of the
// ingest-time indicator (IOC) watchlist.
//
// ─────────────────────────────────────────────────────────────────────────
// WHY THIS EXISTS (roadmap row 74, found 2026-11-30 by the Phase 2 review)
// ─────────────────────────────────────────────────────────────────────────
// `indicator_hits` appeared in NO retention job anywhere. Grepped: outside the
// matcher the only reference in the repository was `lib/engines/
// deviceDeletion.js`'s fold. The table is PERMANENT by design — that is the
// whole point of the feature, because `syslog_events.url_hostname` dies with
// the partitions and has no rollup, so "has anything in my estate contacted
// this indicator?" becomes permanently unanswerable from raw logs.
//
// ⛔ THIS ENGINE EXISTS TO CONVERT AN UNBOUNDED LIABILITY INTO A BOUNDED ONE,
// AND THAT IS ITS WHOLE JUSTIFICATION. At the SHIPPED scope (Phase 1 + 2 —
// exact, `domain_suffix`, `hostname_prefix`) the entire hostname axis measures
// ~27,000 distinct grains/day ≈ **4 MB/day**, so retention here buys nothing
// today and this file is, correctly, almost a no-op on the reference fleet. At
// the PROPOSED `cidr` scope (roadmap row 75) the same table measures
// **~5.4M rows/day ≈ 816 MB/day ≈ 298 GB/year** on `dst_ip` alone — which
// consumes `E:`'s 1,629 GB free in about five years and never ages out. Row 75
// is deliberately blocked on row 74 so that, when `cidr` is budgeted, it has a
// KNOWN CONSTANT to budget against rather than an open-ended one.
//
// ⛔ Two second-order claims elsewhere rest on the sizing that row 75 falsifies,
// and they are NOT this file's to fix: `lib/schema.sql` justifies both
// `indicator_hits` indexes with "this table is sized by findings, not traffic",
// and `deviceDeletion.js` batches its fold at `rollupBatchSize: 5000` on the
// stated basis that populations are "hundreds to tens of thousands of rows per
// device". Both go stale in the same commit as the first row that makes them
// false — the same sizing assumption whose going stale cost the job reaper's
// `maxBatchesPerTable` incident (336x too small).
//
// ─────────────────────────────────────────────────────────────────────────
// ⛔ THE PROTECTION — this is the whole design, not a nicety
// ─────────────────────────────────────────────────────────────────────────
// THE NEWEST ROW PER (indicator_id, device_id) PAIR IS NEVER DELETED, AT ANY
// AGE.
//
// The question this feature exists to answer is "has anything in my estate
// EVER contacted this indicator?". The answer is computed from the PRESENCE of
// rows, so an absence of rows reads as "never seen". If plain age-based
// retention removed the only surviving row for an indicator that hit once 400
// days ago and never again, that answer silently flips from YES to NO — this
// codebase's signature bug (a failed read recorded as a fact) aimed at the one
// output this feature has. It is the direct analogue of configRetention.js's
// protection 2 ("the NEWEST row per device is NEVER deleted at any age"), and
// of the reasoning behind `indicator_hits.indicator_id`'s ON DELETE RESTRICT:
// "retention deleted the only copy" is strictly worse than a large database.
//
// ⛔ THE PAIR, NOT THE INDICATOR. Keying on (indicator_id, device_id) rather
// than indicator_id alone preserves BOTH questions operators actually ask —
// "has anything contacted this" and "has THIS firewall contacted this" — at a
// cost bounded by indicators x firewalls, which is tiny (a 200-indicator list
// over a 16-firewall fleet is ~3,400 permanently-retained rows ≈ 500 kB).
//
// ⛔ `device_id IS NULL` IS A REAL PAIR MEMBER, NOT AN ABSENCE. The grain is
// `UNIQUE NULLS NOT DISTINCT`, so an unattributed sender — a firewall SecVault
// does not manage, or one whose rows were FOLDED to NULL by deviceDeletion.js
// when the device was decommissioned — legitimately accumulates rows under a
// NULL device_id, and schema.sql says of exactly these "an unmanaged firewall
// whose traffic hits an indicator is a finding, not noise".
//   - In the window function this works FOR FREE because PostgreSQL's
//     `PARTITION BY` treats NULLs as EQUAL. Verified against production
//     2026-11-30 rather than asserted: three NULL-device rows for one indicator
//     rank 1/2/3 within a single partition, and a second indicator's lone NULL
//     row ranks 1 in its own. ⛔ THE WINDOW FUNCTION IS WHAT MAKES THIS WORK —
//     do not "fix" it into a `device_id IS NOT NULL` filter or an extra
//     partition key, which would make every unattributed indicator's last
//     surviving row deletable.
//   - In the outer DELETE's `EXISTS` restatement it needs
//     `IS NOT DISTINCT FROM`, and that is load-bearing. Measured on production:
//     with a bare `n.device_id = t.device_id` the correlated test is NULL for
//     every unattributed row, so the outer guard refuses to delete ANY of them
//     and the whole NULL axis silently never ages. That direction fails SAFE
//     (it keeps more) but it is still a guard quietly not doing its job.
//
// ⛔ EXPRESSED TWICE, BY TWO DIFFERENT MECHANISMS. configRetention.js doubles
// each of its four protections "once in the classification query, once in the
// DELETE predicate" precisely so a single mis-edited clause cannot be the only
// thing between a run and a data-loss incident. Here both the AGE test and the
// newest-per-pair exclusion appear in the victims CTE AND again on the outer
// DELETE — and the outer half restates newest-per-pair as a correlated
// `EXISTS (a strictly newer row for this pair)` rather than as a second copy of
// the same window function. That is deliberately a DIFFERENT mechanism reaching
// the same verdict: two copies of one expression drift together under a careless
// edit, two mechanisms do not. The two orderings are provably identical —
// the window ranks `hit_date DESC, id DESC`, so `rn = 1` is exactly the row for
// which no strictly greater `(hit_date, id)` exists in the pair.
//
// ⛔ THE DELETE NEVER TRUSTS THE CANDIDATE ID LIST ALONE. `victims` only
// narrows and orders; every row it nominates must independently fail the age
// test and the newest-per-pair test again on the outer statement.
//
// ─────────────────────────────────────────────────────────────────────────
// ⛔ THE DATE SIDE — `hit_date` is a pg `DATE` and that is a known trap here
// ─────────────────────────────────────────────────────────────────────────
// CLAUDE.md records at length (the complianceTrend section, v2.228.2) that
// `node-postgres` parses a `date` column — no time, no zone — into a JS Date at
// LOCAL MIDNIGHT, so on the reference deployment (Asia/Bangkok, UTC+7)
// `2026-11-13` arrives as `2026-11-12T17:00:00Z` and `toISOString()` hands back
// a day EARLY. `indicator_hits.hit_date` is written by the collector through
// the SHARED `isoDay()` for that reason.
//
// ⛔ THE SIDE CHOSEN HERE: THE CUTOFF IS COMPUTED BY POSTGRESQL, and no `DATE`
// value is ever parsed OUT of the database into JS at all.
//   - On the production path the cutoff is `CURRENT_DATE - $1::int`, i.e.
//     PostgreSQL's own date in the SERVER'S LOCAL ZONE — which is the same zone
//     the writer's `isoDay()` used and the same zone node-cron fires the
//     nightly job in. CLAUDE.md's Engine Worker section records that the tick
//     and the date agree precisely because both are local; this is the one step
//     in that chain that it would be easy to make disagree.
//   - `now` is supported so a test (or a caller pinning a clock) can move the
//     cutoff, and it is formatted with the SHARED `isoDay()` from
//     complianceTrend.js — never a third local-day implementation, which is
//     what CLAUDE.md requires of a third reader of a DATE column. It travels as
//     a 'YYYY-MM-DD' TEXT bind resolved by `::date` inside the statement, so it
//     is still PostgreSQL that does the arithmetic.
//   - ⛔ A `now` THAT CANNOT BE PLACED ON THE CALENDAR REFUSES THE RUN rather
//     than falling back to `CURRENT_DATE`. The fallback is the dangerous
//     direction: a caller pinning a clock in the past and silently getting
//     today's would have its cutoff moved FORWARD and delete more than it
//     asked for. A clock we could not read is not today's clock.
//   - The reported `cutoff` is read back as TEXT from the identical expression
//     the DELETE uses, so a log line can never disagree with the predicate it
//     describes.
//
// CommonJS — services/engine-worker.js require()s this under plain node.

'use strict';

const { isoDay } = require('./complianceTrend');
const { MAX_EVIDENCE_WINDOW_DAYS } = require('./evidenceWindow');

// ---------------------------------------------------------------------------
// ⛔ THE WINDOW. 365 days, matching VPN_SESSION_RETENTION_DAYS, and for the
// identical stated reason: these rows are "the durable index into evidence that
// is itself short-lived". A hit row is ~150 bytes; a year of the shipped
// hostname axis is ~1.5 GB and a year of the PROPOSED cidr axis is ~298 GB,
// which is the number row 75 now has to budget against.
// ---------------------------------------------------------------------------
const DEFAULT_INDICATOR_HIT_RETENTION_DAYS = 365;

// ---------------------------------------------------------------------------
// ⛔ THE FLOOR. 180 days, DERIVED, not chosen — and deliberately NOT an env
// var, the same call MIN_KEEP_CONFIGS makes: it is a safety floor, not a tuning
// knob, and exposing it invites setting it to something that defeats the
// feature.
//
// The derivation, from numbers that are already in this codebase:
//
//   1. A hit row's ENTIRE value proposition is that it OUTLIVES the raw
//      `syslog_events` partitions that produced it. So the floor must clear the
//      raw window by a real margin. `SYSLOG_RETENTION_DAYS` is 30 by code
//      default and the reference deployment actually runs **52** (measured
//      2026-11-15: 52 daily partitions, 1,232 GiB), i.e. 73% above the
//      default — so a floor derived from the default alone would already sit
//      below what one real installation keeps. The practical ceiling is not far
//      above it either: 52 days is 1,232 GiB against 1,629 GB free, so raw
//      retention cannot plausibly exceed ~60-70 days on this hardware.
//
//   2. The widest window ANY engine in this product treats as live, actionable
//      evidence is `evidenceWindow.js`'s MAX of 90 days — beyond a quarter,
//      "this rule is unused" rests on traffic too old to act on. Retention here
//      must not delete a hit while another engine is still measuring over the
//      same period.
//
//   3. The two STACK. A hit whose raw corroboration has already aged out (52
//      days) is still inside the 90-day horizon the rest of the product will
//      act on, so a hit must survive at least one FULL evidence window AFTER
//      the last window in which its raw evidence could have been measured.
//
// 2 x MAX_EVIDENCE_WINDOW_DAYS = **180** satisfies all three with room: it is
// 3.46x the 52 days of raw syslog actually retained, 6x the code default, and
// above every raw window the volume makes feasible. It is imported from
// `evidenceWindow.js` rather than written as a literal so the floor cannot
// drift away from the anchor it was derived from — if that MAX ever moves, this
// moves with it, deliberately.
//
// ⛔ 180 is also not a new number in this repository: seasonalBaseline.js reads
// 180 days of PERMANENT rollups for a related reason (a window long enough that
// the loss of a short-lived table does not erase the baseline).
// ---------------------------------------------------------------------------
const MIN_INDICATOR_HIT_RETENTION_DAYS = 2 * MAX_EVIDENCE_WINDOW_DAYS;

// ---------------------------------------------------------------------------
// ⛔ THE BATCH SIZE. 20,000 rows per statement.
//
// Sized by ROW SIZE, which is the thing that decides how much WAL and how long
// a lock one statement costs. configRetention uses 5,000 because a
// `device_configs` row is a TOASTed 250-515 kB config snapshot.
// deviceDeletion.js uses `rollupBatchSize: 5000` for small rollup rows and
// `eventBatchSize: 20000` for raw event rows "because each row change is tiny".
// An `indicator_hits` row is ~150 bytes — squarely in the second class, and
// 20,000 is a figure already proven against this production fleet for rows of
// that size.
// ---------------------------------------------------------------------------
const DELETE_BATCH_SIZE = 20000;

// ---------------------------------------------------------------------------
// ⛔ THE PER-RUN CAP. 12,000,000 rows — SIZED AGAINST THE PROPOSED SCOPE, NOT
// THE SHIPPED ONE, which is the entire lesson of the job reaper's
// `maxBatchesPerTable` (5,000 against a real 56,370 — 336x too small, and the
// throw was "a correct guard reporting an incorrect bound, which is the hardest
// kind of wrong to notice").
//
// The arithmetic:
//   - One expiring day at roadmap row 75's measured `cidr` scope is
//     **5,400,000 rows** (~816 MB) on `dst_ip`.
//   - This engine is wired into a DAILY job, so steady state requires one run
//     to clear one expiring day, or the backlog grows without bound — which is
//     precisely the failure this file exists to prevent. A cap below 5.4M would
//     make the guard the cause.
//   - 12,000,000 is **2.2x** that, so a run lost to a missed cron tick (and
//     CLAUDE.md records four permanently lost snapshot days from exactly that)
//     still clears two days of backlog in the next one.
//   - Expressed in batches: 12,000,000 / 20,000 = **600 statements**, each a
//     small transaction rather than one multi-gigabyte WAL burst.
//
// ⛔ A CAP IS A BACKSTOP AGAINST A LOOP THAT IS NOT PROGRESSING, NOT A BUDGET.
// What ends a HEALTHY loop is the short-batch early return below (a batch
// coming back with fewer rows than it asked for means nothing is left), exactly
// as in deviceDeletion.js. The cap only ever bounds a pathological run, and
// when it bites the summary says `capped: true` rather than reporting a partial
// number as if it were the whole job.
// ---------------------------------------------------------------------------
const DEFAULT_MAX_ROWS_PER_RUN = 12000000;

// The table and the pair key, named once. Both halves of every doubled
// predicate below read the same two columns.
const TABLE = 'indicator_hits';

function clampInt(value, fallback, min) {
  const n = typeof value === 'number' ? value : parseInt(value, 10);
  if (Number.isInteger(n) && n >= min) return n;
  return fallback;
}

// True for `true` and for the string spellings an env var or JSON config can
// produce. Everything else is false — so an unrecognised value leaves a
// scheduled cleanup ARMED, while any recognisable affirmative disarms it. Same
// asymmetry, and same reasoning, as configRetention's dryRun.
function isAffirmative(value) {
  if (value === true) return true;
  if (typeof value !== 'string') return false;
  return ['true', '1', 'yes', 'y', 'on'].includes(value.trim().toLowerCase());
}

// ---------------------------------------------------------------------------
// SQL
//
// $1 = retention days (bound as text, resolved by ::int — never interpolated)
// $2 = pinned 'YYYY-MM-DD' clock, or NULL meaning "use PostgreSQL's own
//      CURRENT_DATE in the server's local zone"
// $3 = this batch's LIMIT (DELETE only)
//
// `CUTOFF` is written out identically in all three statements on purpose: the
// reported cutoff, the classification and the deletion must be the SAME
// expression, or the "kept" numbers handed to an operator stop describing what
// the DELETE actually spared.
// ---------------------------------------------------------------------------
const CUTOFF = `(COALESCE($2::date, CURRENT_DATE) - ($1)::int)`;

// Read back as TEXT. ⛔ Never returned as a DATE for JS to parse — that is the
// `toISOString()` trap on the other side of the wire.
const CUTOFF_SQL = `SELECT to_char(${CUTOFF}, 'YYYY-MM-DD') AS cutoff`;

// Sorts every row into exactly one mutually-exclusive bucket, in PROTECTION
// ORDER, using the same window and the same cutoff as the DELETE — so what is
// reported as kept is derived from the delete's own logic rather than from a
// separate approximation free to drift from it. `deletable` is precisely the
// DELETE's target set.
//
// `hits` is summed because ONE ROW CAN STAND FOR MANY MATCHES: `hit_count` is
// incremented by the grain upsert all day, so reporting rows alone would
// understate what a removal costs. Same discipline as configRetention's
// `observation_count`.
const CLASSIFY_SQL = `
  WITH ranked AS (
    SELECT
      hit_date AS d,
      hit_count AS hits,
      -- PARTITION BY (indicator_id, device_id): a NULL device_id is a REAL pair
      -- member and PostgreSQL's PARTITION BY treats NULLs as EQUAL, which is
      -- what protects an unattributed sender's last surviving row. Verified
      -- against production rather than assumed.
      row_number() OVER (PARTITION BY indicator_id, device_id ORDER BY hit_date DESC, id DESC) AS rn
    FROM ${TABLE}
  )
  SELECT
    CASE
      WHEN rn = 1 THEN 'newest'
      WHEN d >= ${CUTOFF} THEN 'within_window'
      ELSE 'deletable'
    END AS bucket,
    count(*)::int AS rows,
    sum(hits)::bigint AS hits
  FROM ranked
  GROUP BY 1`;

// ⛔ BOTH PROTECTIONS, TWICE, BY TWO MECHANISMS.
//
// Inner half (`victims`): the window function excludes rn = 1 and the cutoff
// excludes anything inside the window. Oldest-first so a capped run always
// removes the oldest rows; `id` breaks ties so repeat runs are deterministic.
//
// Outer half (the DELETE itself): the age test is restated against the real
// column, and newest-per-pair is restated as "a strictly newer row exists for
// this pair" — a correlated EXISTS, which is a DIFFERENT mechanism reaching the
// same verdict, not a second copy of the window. A row must therefore fail both
// protections TWICE, in two different ways, to be removed.
//
// ⛔ `n.device_id IS NOT DISTINCT FROM t.device_id`, never `=`. Measured on
// production: with `=` the correlated test is NULL for every unattributed row,
// so the outer guard refuses to delete any of them and the whole NULL axis
// silently stops ageing.
const DELETE_SQL = `
  WITH ranked AS (
    SELECT
      id,
      hit_date AS d,
      row_number() OVER (PARTITION BY indicator_id, device_id ORDER BY hit_date DESC, id DESC) AS rn
    FROM ${TABLE}
  ),
  victims AS (
    SELECT id
    FROM ranked
    WHERE rn > 1
      AND d < ${CUTOFF}
    ORDER BY d ASC, id ASC
    LIMIT $3
  )
  DELETE FROM ${TABLE} t
  USING victims v
  WHERE t.id = v.id
    AND t.hit_date < ${CUTOFF}
    AND EXISTS (
      SELECT 1
      FROM ${TABLE} n
      WHERE n.indicator_id = t.indicator_id
        AND n.device_id IS NOT DISTINCT FROM t.device_id
        AND (n.hit_date > t.hit_date OR (n.hit_date = t.hit_date AND n.id > t.id))
    )
  RETURNING t.indicator_id, t.device_id, t.hit_count`;

const LABEL_SQL = `SELECT id, label, value FROM threat_indicators WHERE id = ANY($1::uuid[])`;

/**
 * ⛔ EVERY COUNT STARTS `null`, NOT `0`. A count that could not be read is
 * UNMEASURABLE, and this codebase's most-repeated bug is recording that as an
 * affirmative value. On a retention engine a fabricated `0` reads as "nothing
 * needed deleting", i.e. as a clean run over a table nobody measured.
 */
function emptySummary(retentionDays) {
  return {
    ok: false,
    dryRun: false,
    retentionDays,
    minRetentionDays: MIN_INDICATOR_HIT_RETENTION_DAYS,
    maxRowsPerRun: DEFAULT_MAX_ROWS_PER_RUN,
    batchSize: DELETE_BATCH_SIZE,
    cutoff: null,
    totalRows: null,
    candidates: null,
    deleted: null,
    // False once any batch's result could not be read: `deleted` then holds
    // only what was PROVEN removed and understates the real figure, which on a
    // destructive job is the direction a log line must never hide.
    deletedExact: true,
    keptNewestPerPair: null,
    keptWithinWindow: null,
    keptTotal: null,
    hits: null,
    batches: 0,
    capped: false,
    indicators: 0,
    perIndicator: [],
    error: null,
    durationMs: 0,
  };
}

// ⛔ `Number()` IS NOT A MEASUREMENT TEST, AND THIS FUNCTION'S FIRST DRAFT USED
// IT BARE. `Number(null)` is 0, `Number([])` is 0, `Number('')` is 0, and
// `Number(false)` is 0 — all finite, so a bare `Number.isFinite` guard turns
// four different kinds of ABSENCE into a confident zero. That is the exact trap
// CLAUDE.md records twice: `Number(null)` turning "this licence does not state a
// count" into "this licence covers no firewalls", and `readScore([])` reporting
// an empty array as a measured 0% compliance. Caught here by this engine's own
// tests, on `hit_count: null` from a RETURNING row — which would have published
// a fabricated deleted-match total for a destructive run.
//
// Only a finite number, or a string that parses to one, is a measurement. pg
// returns bigint as a string, which is why the string branch exists at all.
function readCount(value) {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (trimmed === '') return null;
  const n = Number(trimmed);
  return Number.isFinite(n) ? n : null;
}

// A driver result is usable only if it is an object carrying a real rows ARRAY.
// ⛔ `{ rowCount: 0 }` and `{ rows: null }` are FAILED READS, not empty tables —
// treating them as zero rows is the same substitution as `getRules()` returning
// `[]` on a retrieval failure.
function rowsOf(result, what) {
  if (!result || typeof result !== 'object' || !Array.isArray(result.rows)) {
    throw new Error(`${what} returned an unreadable result (no rows array) — treating it as a failed read, not as zero rows`);
  }
  return result.rows;
}

/**
 * Run retention over `indicator_hits`.
 *
 * Idempotent and safe to re-run: it removes only rows that are SIMULTANEOUSLY
 * older than the cutoff and not the newest row for their
 * (indicator, firewall) pair. A second run immediately after the first removes
 * nothing.
 *
 * ⛔ NEVER THROWS. It is called from the engine worker's daily retention tick
 * alongside other jobs, and one table's failure must neither crash the service
 * nor skip its neighbours. Every failure is captured in the returned summary.
 *
 * @param {import('pg').Pool} pool
 * @param {{retentionDays?:number|string, maxRowsPerRun?:number|string,
 *          now?:Date|string, dryRun?:boolean|string}} [options]
 * @returns {Promise<object>} summary
 */
async function runIndicatorHitRetention(pool, options = {}) {
  const start = Date.now();
  const opts = options && typeof options === 'object' ? options : {};

  // ⛔ Clamped to the DERIVED floor, and an unusable value falls back to the
  // DEFAULT rather than to the floor or to zero. A 0/negative/junk window would
  // otherwise mean "delete everything older than today", which on the one table
  // holding permanent security evidence is the worst available misreading of a
  // typo.
  const retentionDays = Math.max(
    clampInt(opts.retentionDays, DEFAULT_INDICATOR_HIT_RETENTION_DAYS, 1),
    MIN_INDICATOR_HIT_RETENTION_DAYS
  );
  const maxRowsPerRun = clampInt(opts.maxRowsPerRun, DEFAULT_MAX_ROWS_PER_RUN, 1);
  const dryRun = isAffirmative(opts.dryRun);

  const summary = emptySummary(retentionDays);
  summary.dryRun = dryRun;
  summary.maxRowsPerRun = maxRowsPerRun;

  if (!pool || typeof pool.query !== 'function') {
    summary.error = 'no pool supplied';
    summary.durationMs = Date.now() - start;
    return summary;
  }

  // ⛔ A pinned clock that cannot be placed on the calendar REFUSES the run.
  // Falling back to CURRENT_DATE would move the cutoff FORWARD relative to what
  // the caller asked for and delete more than it intended.
  let pinnedDay = null;
  if (opts.now !== undefined && opts.now !== null) {
    pinnedDay = isoDay(opts.now);
    if (pinnedDay === null) {
      summary.error =
        'the supplied `now` could not be placed on the calendar, so no cutoff could be computed — refusing to delete anything';
      summary.durationMs = Date.now() - start;
      return summary;
    }
  }

  const params = [String(retentionDays), pinnedDay];

  try {
    // ── The cutoff, read back as text ─────────────────────────────────────
    // ⛔ COSMETIC AND NON-FATAL. It is a report-only value — the DELETE and the
    // classify each compute their own cutoff in SQL and depend on this not at
    // all — so a failure here degrades the log line to `unknown` rather than
    // failing a retention run that is otherwise fine. It stays null, never a
    // guessed date.
    try {
      const cutoffRows = rowsOf(await pool.query(CUTOFF_SQL, params), 'the cutoff probe');
      if (cutoffRows.length > 0 && cutoffRows[0] && typeof cutoffRows[0].cutoff === 'string') {
        summary.cutoff = cutoffRows[0].cutoff;
      }
    } catch (_err) {
      /* report-only — fall through with cutoff null */
    }

    // ── Classify ──────────────────────────────────────────────────────────
    const classified = rowsOf(await pool.query(CLASSIFY_SQL, params), 'the classification query');

    let totalRows = 0;
    let newest = 0;
    let withinWindow = 0;
    let candidates = 0;
    const hits = { total: 0, candidates: 0, deleted: null };
    let sawHits = false;
    // ⛔ ONE unreadable hit sum disqualifies the whole tally — see the loop.
    let hitsReadable = true;

    for (const row of classified) {
      // ⛔ A bucket whose count cannot be read is a FAILED READ, not an empty
      // bucket. `count(*)::int` cannot be NULL, so a null here means the result
      // is not the one this engine asked for — and coercing it to 0 would make
      // an unreadable classify look like a trimmed table, which is precisely
      // the substitution this whole file is written against.
      const n = readCount(row && row.rows);
      if (n === null) {
        throw new Error('the classification query returned a row with an unreadable count — treating it as a failed read, not as an empty bucket');
      }
      totalRows += n;
      if (row && row.bucket === 'newest') newest += n;
      else if (row && row.bucket === 'within_window') withinWindow += n;
      else if (row && row.bucket === 'deletable') candidates += n;
      else {
        // ⛔ A BUCKET THIS ENGINE CANNOT NAME IS A FAILED READ, exactly like an
        // unreadable count five lines up. The old chain added `n` to
        // `totalRows` and to NO bucket, so `keptTotal + candidates` silently
        // stopped reconciling with `totalRows` — in the one log line whose
        // stated purpose is "so an operator can tell retention from data
        // loss". Measured: a single row bucketed `something_else` with 11 rows
        // reported "would delete 0 row(s) … kept 0 of 11 (0 newest-per-pair —
        // never deleted at any age)", i.e. a confident claim that the
        // never-deleted protection held over a table it had not classified.
        // `CLASSIFY_SQL`'s CASE emits only the three names today, so this is
        // unreachable until somebody edits it — which is exactly when a silent
        // mis-tally would be most expensive.
        throw new Error(
          `the classification query returned an unrecognised bucket (${String(row && row.bucket)}) `
          + '— treating it as a failed read, because a bucket this engine cannot name is counted '
          + 'in no protection and would make the kept/deleted tally stop reconciling',
        );
      }

      // ⛔ ONE UNREADABLE HIT SUM MAKES BOTH FIGURES null, NEVER A SHORT SUM.
      // This used to keep adding across buckets while skipping the unreadable
      // ones, so a classify returning `{deletable: 5 rows, hits: null}` beside
      // `{newest: 3 rows, hits: 99}` reported "would delete 5 row(s) [0 of 99
      // recorded match(es)]" — and BOTH halves were wrong: 99 omitted the
      // deletable bucket entirely, and the 0 asserted those 5 rows carry no
      // matches when their sum was the thing that could not be read. Every
      // other figure in this file refuses on one bad member; this one summed
      // past it. Latent in practice — `hit_count` is `BIGINT NOT NULL`, so
      // `sum()` over a non-empty group cannot be NULL — and fixed anyway,
      // because "cannot happen" is not the standard a retention log is held to.
      const h = readCount(row && row.hits);
      if (h === null) hitsReadable = false;
      else {
        sawHits = true;
        hits.total += h;
        if (row && row.bucket === 'deletable') hits.candidates += h;
      }
    }

    summary.totalRows = totalRows;
    summary.keptNewestPerPair = newest;
    summary.keptWithinWindow = withinWindow;
    summary.keptTotal = newest + withinWindow;
    summary.candidates = candidates;
    // ⛔ null, not three zeroes, when the query returned no hit totals at all —
    // "this read did not carry a match count" is not "zero matches" — and also
    // null when ANY bucket's sum was unreadable, because a sum over the buckets
    // that happened to parse is a short total wearing a complete one's clothes.
    if (sawHits && hitsReadable) summary.hits = hits;

    if (dryRun) {
      summary.capped = candidates > maxRowsPerRun;
      summary.ok = true;
      summary.durationMs = Date.now() - start;
      return summary;
    }

    // ⛔ NO CANDIDATES => NO DELETE STATEMENT AT ALL. The overwhelmingly common
    // run on a real fleet is a no-op, and a destructive statement issued to
    // confirm it is already known to remove nothing is pure risk. `deleted`
    // becomes a MEASURED 0 here — the classify answered — which is a different
    // fact from the `null` an unreadable classify leaves.
    if (candidates === 0) {
      summary.deleted = 0;
      if (summary.hits) summary.hits.deleted = 0;
      summary.ok = true;
      summary.durationMs = Date.now() - start;
      return summary;
    }

    // ── Delete, in batches ────────────────────────────────────────────────
    // Provably bounded: every iteration either removes a FULL batch (so the
    // running total grows by `limit` and reaches the cap in at most
    // ceil(cap / batchSize) iterations) or returns short and breaks. The
    // explicit ceiling below is a backstop against a future edit breaking that
    // property, not the thing that ends a healthy loop.
    const maxBatches = Math.ceil(maxRowsPerRun / DELETE_BATCH_SIZE) + 1;
    const byIndicator = new Map();
    let deleted = 0;
    let deletedHits = 0;
    let everyRowCarriedACount = true;
    let returningCoveredEveryRow = true;

    while (deleted < maxRowsPerRun) {
      if (summary.batches >= maxBatches) {
        throw new Error(
          `the delete loop reached its batch ceiling (${maxBatches}) without finishing — it is not making progress`
        );
      }
      const limit = Math.min(DELETE_BATCH_SIZE, maxRowsPerRun - deleted);
      const result = await pool.query(DELETE_SQL, [...params, limit]);
      summary.batches += 1;

      // ⛔ An unreadable DELETE result is a FAILED READ, and `deleted` must not
      // absorb it as 0: we do not know whether that batch removed anything, so
      // the proven total understates by up to `limit`. Marked inexact and
      // reported, never silently rounded down.
      const returned = rowsOf(result, 'the DELETE');
      if (!Number.isInteger(result.rowCount)) {
        summary.deleted = deleted;
        summary.deletedExact = false;
        throw new Error(
          'the DELETE returned no usable rowCount, so the number of rows removed in the final batch is unknown'
        );
      }

      deleted += result.rowCount;
      summary.deleted = deleted;
      if (returned.length !== result.rowCount) returningCoveredEveryRow = false;

      for (const row of returned) {
        const key = row && row.indicator_id;
        byIndicator.set(key, (byIndicator.get(key) || 0) + 1);
        const h = readCount(row && row.hit_count);
        if (h === null) everyRowCarriedACount = false;
        else deletedHits += h;
      }

      // A short batch means nothing matched the protections' complement any
      // more. This, not the cap, is what ends a healthy loop.
      if (result.rowCount < limit) break;
    }

    summary.capped = deleted >= maxRowsPerRun && candidates > maxRowsPerRun;
    summary.indicators = byIndicator.size;

    // ⛔ The deleted match total is claimed only when EVERY removed row
    // accounted for itself — both that RETURNING covered the whole rowCount and
    // that each of its rows carried a count. A partial tally would UNDERSTATE
    // what a destructive job removed, which is the wrong direction to be wrong.
    if (summary.hits && everyRowCarriedACount && returningCoveredEveryRow) {
      summary.hits.deleted = deletedHits;
    }

    if (byIndicator.size > 0) {
      // ⛔ Labels are looked up AFTER the fact rather than joined into the
      // DELETE, and a failure here degrades to the id. An indicator row could
      // in principle be removed between the two statements, and a missing label
      // must never turn a completed retention run into a reported failure.
      let labels = new Map();
      try {
        const rows = rowsOf(await pool.query(LABEL_SQL, [[...byIndicator.keys()]]), 'the indicator label lookup');
        labels = new Map(rows.map((r) => [r.id, r.label || r.value]));
      } catch (_err) {
        /* labels are cosmetic — fall through to ids */
      }
      summary.perIndicator = [...byIndicator.entries()]
        .map(([indicatorId, count]) => ({
          indicatorId,
          name: labels.get(indicatorId) || indicatorId,
          deleted: count,
        }))
        .sort((a, b) => b.deleted - a.deleted);
    }

    summary.ok = true;
  } catch (err) {
    // ⛔ Never rethrown. The caller is a scheduled job sharing a tick with other
    // retention work.
    summary.ok = false;
    summary.error = err && err.message ? err.message : String(err);
  }

  summary.durationMs = Date.now() - start;
  return summary;
}

/**
 * Human summary for engine.log. ⛔ It states what was KEPT AND BY WHICH
 * PROTECTION alongside what was deleted, so an operator can tell retention from
 * data loss — the one thing this log line exists for.
 *
 * ⛔ The failure line contains the literal word FAILED, because
 * services/engine-worker.js routes on `line.includes('FAILED')` to
 * `logger.error`. Do not reword it to "failure" or "error".
 *
 * @param {object} summary - the object returned by runIndicatorHitRetention()
 * @returns {string[]} lines
 */
function formatIndicatorHitRetentionSummary(summary) {
  if (!summary || typeof summary !== 'object') {
    return ['indicator_hits retention produced no summary.'];
  }

  // ⛔ `unknown`, never 0, for a count that was never measured. A log line
  // printing "deleted 0" over a run whose read failed is the failed-read-as-a
  // -fact bug in the one place an operator goes to check.
  const num = (v) => (Number.isFinite(v) ? String(v) : 'unknown');
  const cutoff = summary.cutoff || 'unknown';
  const lines = [];

  if (summary.error) {
    // ⛔ Report what was already removed, never assume zero. `deleted` is
    // assigned per batch BEFORE the loop can fail, so a failure mid-run leaves a
    // summary carrying both a real deletion count and an error — and printing
    // "nothing was deleted" over the top of it understates what a destructive
    // job did.
    const removed = Number.isFinite(summary.deleted) ? summary.deleted : null;
    // ⛔ A ZERO THAT IS A LOWER BOUND IS NOT A MEASURED ZERO, AND THE FIRST
    // DRAFT OF THIS BRANCH PRINTED BOTH THE SAME WAY — caught by this engine's
    // own tests. When the very first batch's result is unreadable, `deleted` is
    // 0 because nothing was PROVEN removed, while that batch may have removed
    // up to a full batch size. "nothing was deleted from this table" is then a
    // confident claim built from a failed read, on the log line an operator
    // reads to decide whether a destructive job lost data.
    const exact = summary.deletedExact !== false;
    let what;
    if (removed === null || (removed === 0 && !exact)) {
      what = 'it is not known whether any rows were removed';
    } else if (removed > 0) {
      what =
        `${removed} row(s) had already been deleted before it failed` +
        (exact ? '' : ', and that figure is a LOWER BOUND');
    } else what = 'nothing was deleted from this table';
    lines.push(`indicator_hits: FAILED — ${summary.error} (${what}).`);
    return lines;
  }

  const action = summary.dryRun
    ? `would delete ${num(summary.candidates)} row(s)`
    : `deleted ${num(summary.deleted)} row(s) across ${num(summary.indicators)} indicator(s) in ${num(summary.batches)} batch(es)`;
  const capped = summary.capped
    ? ` [capped at ${num(summary.candidates)} eligible — remainder next run]`
    : '';
  // Rows understate the loss: one row carries a whole day's hit_count for its
  // grain. Appended, never substituted, so the row counts an operator already
  // reads stay where they were.
  let matched = '';
  if (summary.hits) {
    const n = summary.dryRun ? summary.hits.candidates : summary.hits.deleted;
    if (Number.isFinite(n)) matched = ` [${n} of ${num(summary.hits.total)} recorded match(es)]`;
  }

  lines.push(
    `indicator_hits: ${action}${capped}${matched}; kept ${num(summary.keptTotal)} of ${num(summary.totalRows)} ` +
      `(${num(summary.keptNewestPerPair)} newest-per-(indicator,firewall) pair — never deleted at any age, ` +
      `${num(summary.keptWithinWindow)} within the ${num(summary.retentionDays)}d window to ${cutoff}).`
  );

  if (Array.isArray(summary.perIndicator) && summary.perIndicator.length > 0) {
    const shown = summary.perIndicator.slice(0, 20).map((d) => `${d.name}=${d.deleted}`);
    const more =
      summary.perIndicator.length > shown.length ? `, +${summary.perIndicator.length - shown.length} more` : '';
    lines.push(`indicator_hits per indicator: ${shown.join(', ')}${more}.`);
  }

  return lines;
}

module.exports = {
  // ── the frozen contract ───────────────────────────────────────────────
  runIndicatorHitRetention,
  formatIndicatorHitRetentionSummary,
  DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
  DEFAULT_MAX_ROWS_PER_RUN,
  // ── additive, so the derived safety floor and the batch size can be
  // ASSERTED by a test rather than only described in a comment. A floor that
  // no test can reach is the guard-that-cannot-fire shape this repo names most
  // often.
  MIN_INDICATOR_HIT_RETENTION_DAYS,
  DELETE_BATCH_SIZE,
};
