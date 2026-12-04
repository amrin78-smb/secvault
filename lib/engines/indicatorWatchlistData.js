'use strict';

// lib/engines/indicatorWatchlistData.js
//
// The PLUMBING half of the indicator (IOC) watchlist's operator surface: the
// reads `/indicators` renders and the three writes it offers. The JUDGEMENT —
// what a hit may be claimed to mean, whether an input is storable, whether a
// delete is allowed — lives in the pure `lib/engines/indicatorWatchlist.js`,
// the same split `coverageRegister`/`coverageRegisterData`,
// `segmentation`/`segmentationData` and `changeOutcome`/`changeOutcomeData`
// already use. Nothing here decides anything: it queries, it shapes, and it
// reports what it could not read.
//
// ⛔ `pool` IS ALWAYS A PARAMETER and this file never constructs one and never
//    requires lib/db.js (CLAUDE.md Critical Rule). It is the FIRST parameter in
//    every signature, which is the house order — `loadIndicatorRows(pool, now)`,
//    `persistHits(pool, rows)`, `getChangeOutcomes(pool, opts)` — and the order
//    the frozen contract all four agents code against specifies.
//
// ⛔ PARAMETERIZED SQL ONLY. Nothing here interpolates a value, and nothing
//    interpolates an identifier either: every table and column name in this
//    file is a literal in the source. The only thing built at run time is the
//    SHAPE of a WHERE clause, from a fixed set of branches.
//
// ⛔ EVERY BIND PARAMETER CARRIES AN EXPLICIT CAST, for the reason
//    indicatorStore.js gives: without one PostgreSQL answers "could not
//    determine data type of parameter $N", and that is reachable rather than
//    hypothetical here because half of these filters are legitimately absent.
//
// ── ⛔ WHAT THIS FILE MUST GET RIGHT ────────────────────────────────────────
//
// 1. ⛔ NO SCHEMA CHANGE IS PERMITTED IN THIS PHASE, so every FILTERED read
//    here is served by one of the three indexes that already exist — and the
//    two WHOLE-TABLE aggregates (`listIndicatorSources`, `getHitTotals`) are
//    deliberately sequential scans, because an aggregate with no predicate
//    cannot use an index and `indicator_hits` is sized by FINDINGS rather than
//    by traffic (404 rows on the reference fleet). Do NOT add an index for
//    them: the write cost would land on the collector's flush, which is the
//    trade logSearch.js already refuses on `src_ip`. The three:
//      * `idx_indicator_hits_recent (last_seen_at DESC)`     — the unfiltered
//        "what is new" list;
//      * `idx_indicator_hits_indicator (indicator_id, hit_date DESC)` — the
//        per-indicator list AND the per-indicator roll-up in `listIndicators`;
//      * `idx_indicator_hits_device (device_id, hit_date DESC)
//         WHERE device_id IS NOT NULL` — the per-firewall list.
//    The partial index is why there is NO "unattributed only" filter: nothing
//    serves `device_id IS NULL`, and inventing an index is out of scope. Those
//    rows are reached through the UNFILTERED list, whose index has no WHERE
//    clause, so they are never unreachable.
//
// 2. ⛔ A `device_id IS NULL` HIT IS A REAL GRAIN MEMBER, not a bug — an
//    unmanaged firewall logging to us whose traffic matched an indicator is a
//    FINDING. So every join onto `devices` is a LEFT JOIN. An inner join would
//    silently drop exactly the rows about the senders we know least about, and
//    the list would then read as cleaner than the fleet is. `attributed` is
//    derived from `device_id`, never from whether a name came back: a device
//    row with an empty name is still an attribution.
//
// 3. ⛔ A FAILED READ IS NOT A MEASUREMENT. Every read returns `ok:false` with
//    an `error` and NEVER an empty list dressed as a result; every count
//    returns `null` rather than 0. On this feature that distinction is the
//    whole product: zero hit rows is the ordinary healthy state, so "we read
//    the table and it was empty" and "we could not read the table" produce the
//    same screen unless they are told apart here.
//
// 4. ⛔ A TRUNCATED LIST MUST SAY SO. `listRecentHits` and `listIndicators`
//    both carry a LIMIT and both report `truncated`, following
//    `PER_SOURCE_CAP`'s precedent: a truncated list that looks complete is the
//    more insidious failure, because the operator works to the bottom of it and
//    believes they are finished.
//
//    ⛔ AND IT HAPPENED. `listIndicators` measured `truncated` from the day it
//    was written and the page never read the field, so a 1,267-row watchlist
//    was shown as 500 rows with nothing on screen saying so — a guard that
//    could not fire, in the function whose own comment is the paragraph above.
//    The answer is not a bigger bound: the list is PAGED, and `total` is an
//    EXACT count carried on the SAME statement as the rows.
//
// 7. ⛔ A COUNT AND THE ROWS IT DESCRIBES COME FROM ONE STATEMENT. `total` is
//    `count(*) OVER ()`, never a second `SELECT count(*)`: two statements can
//    be served two different snapshots, and the page would then print "1-25 of
//    1,267" above a set of rows drawn from a different 1,268 — a disagreement
//    no reader can resolve and nothing in the product would report. The cost is
//    stated rather than hidden: a window function rides on a ROW, so a page
//    PAST THE END carries no count at all, and `resolveWindowTotal` answers
//    UNKNOWN there rather than 0.
//
// 5. ⛔ `created_by` COMES FROM THE SESSION, NEVER THE REQUEST BODY — the rule
//    saved views follow for `user_id` and compliance exceptions follow for
//    `accepted_by`. A body-supplied author would let any caller attribute a
//    watchlist entry to a colleague, and on a curation table the author is the
//    one column an auditor reads.
//
// 6. ⛔ AN UPDATE NEVER REWRITES `created_by`. The column records who ADDED the
//    indicator; an editor is a different person and overwriting it would
//    destroy the original attribution with no error anywhere. `threat_indicators`
//    carries no `updated_by` column and this phase may not add one, so the
//    EDITOR's identity goes to `activity_log` from the route — which is where
//    every other operator action in this product is recorded.
//
// ── ⛔ THE TWO CONSTRAINT VIOLATIONS THAT ARE NOT ERRORS ───────────────────
//
// Both are told apart BY NAME, never by code alone and never by a substring
// test, exactly as `indicatorStore.isDeviceFkViolation` does it — and for the
// same reason: the names overlap as substrings, and the two cases need
// opposite handling.
//
//   * ⛔ 23503 naming `indicator_hits_indicator_id_fkey` on a DELETE is
//     `ON DELETE RESTRICT` doing its job. The hits are evidence that CANNOT be
//     rebuilt: `syslog_events` ages out with its partitions, so once the raw
//     lines are gone a hit row is the only remaining record that this indicator
//     was ever seen on this fleet. That is a 409 offering `is_enabled = false`,
//     which the schema itself names as the alternative — never a 500 naming an
//     internal table.
//
//   * ⛔ 23505 naming `uq_threat_indicators` on an INSERT or UPDATE is a
//     DUPLICATE VALUE: this indicator type already holds that normalised value.
//     A 409 naming the existing row, not a 500. Note the duplicate is detected
//     on `value_normalised`, so two different SPELLINGS of one indicator
//     collide here — which is the point of the split column, and why the
//     message has to name the row that already holds it rather than the text
//     the operator typed.
//
// A violation of the SAME code naming a DIFFERENT constraint is NOT either of
// these cases and is re-thrown untouched. `threat_indicators_pkey` can raise
// 23505 too, and reporting a uuid collision as "that value is already on the
// watchlist" would be a confident wrong answer to a question nobody asked.

const {
  INDICATOR_SELECT_SQL,
} = require('../syslog/indicatorStore');
const {
  MATCHED_FIELDS,
  INDICATOR_TYPES,
} = require('../syslog/indicatorMatch');
const {
  INDICATOR_TYPE_META,
  validateIndicatorInput,
  validateIndicatorPatch,
  deleteRefusal,
  NO_SOURCE: ENGINE_NO_SOURCE,
} = require('./indicatorWatchlist');
// ⛔ THE RETENTION WINDOW IS IMPORTED, NEVER RESTATED AS 365. It is the ceiling
// on how far back a day series may honestly be drawn — see
// `MATCH_SERIES_MAX_DAYS` below for why that is a correctness bound rather than
// a performance one — and a second literal would drift the day the window moves,
// silently, in the direction that plots days retention has already emptied.
// This module is pure CommonJS with no pool of its own, so the require adds no
// cycle: `indicatorHitRetention` reaches only `complianceTrend` and
// `evidenceWindow`, neither of which reaches back here.
const {
  DEFAULT_INDICATOR_HIT_RETENTION_DAYS,
} = require('./indicatorHitRetention');
// ⛔ THE SHARED LOCAL-DAY READER, AND THE ONLY ONE THIS FILE MAY USE. A pg
// `DATE` arrives in node at LOCAL MIDNIGHT, so `toISOString()` names the day
// BEFORE — the defect that drew every point of the compliance trend chart a day
// early on this UTC+7 deployment. CLAUDE.md requires a third reader of a `DATE`
// column to reuse one of the two existing implementations rather than write
// another, and this is one of the two. `indicatorHitRetention.js` and the
// collector's own `hit_date` derivation already go through it, so the key this
// file reads back is the key the collector wrote.
const { isoDay } = require('./complianceTrend');

// ── error codes and constraint names ────────────────────────────────────────

const FK_VIOLATION = '23503';
const UNIQUE_VIOLATION = '23505';

// ⛔ READ OFF THE LIVE DATABASE, not inferred. `indicator_hits`' FK is unnamed
// in schema.sql so it carries PostgreSQL's default `<table>_<column>_fkey`
// (confirmed against production's pg_constraint on 2026-12-01 and recorded in
// indicatorStore.js); `uq_threat_indicators` IS named in the DDL.
const HIT_INDICATOR_FK = 'indicator_hits_indicator_id_fkey';
const INDICATOR_UNIQUE = 'uq_threat_indicators';

/** Explicit, never `undefined` in a message. */
const UNREPORTED_CONSTRAINT = '(constraint not reported)';

/**
 * ⛔ EQUALITY ON THE NAME, AND BOTH HALVES REQUIRED. An absent or unrecognised
 * `err.constraint` is NOT this constraint — `undefined === '...'` is false,
 * which is the whole point. A substring or regex test would be actively worse
 * than a guess here: `indicator_hits_indicator_id_fkey` CONTAINS
 * `indicator_hits_`, and `indicator_hits_device_id_fkey` shares that prefix, so
 * a loose test would report the device FK as the evidence refusal and offer the
 * operator a remedy for a fault they do not have.
 */
function isConstraintViolation(err, code, constraint) {
  return !!err && err.code === code && err.constraint === constraint;
}

/** True only for RESTRICT-on-evidence. */
function isHitEvidenceRestriction(err) {
  return isConstraintViolation(err, FK_VIOLATION, HIT_INDICATOR_FK);
}

/** True only for a duplicate (indicator_type, value_normalised). */
function isDuplicateIndicator(err) {
  return isConstraintViolation(err, UNIQUE_VIOLATION, INDICATOR_UNIQUE);
}

/** The constraint an error names, or an explicit stand-in — never `undefined`. */
function constraintNameOf(err) {
  const name = err && typeof err.constraint === 'string' ? err.constraint.trim() : '';
  return name || UNREPORTED_CONSTRAINT;
}

// ── shared helpers ──────────────────────────────────────────────────────────

// ⛔ The message names no internal document — tests/noInternalRefs.test.js
// fails the build on a source-file reference inside a string, and an error
// message is user-visible even when it describes a wiring fault.
function assertPool(pool, fn) {
  if (!pool || typeof pool.query !== 'function') {
    throw new Error(`${fn}: a database pool is required and must never be omitted`);
  }
}

/**
 * ⛔ `null`, NEVER 0, for a count that did not arrive. This is the only thing
 * standing between "this indicator has never matched" and "we could not read
 * whether it has", and `Number(null)` is 0 — finite, in range, and completely
 * wrong. A `bigint` arrives from node-postgres as a STRING, so the conversion
 * is real rather than defensive.
 */
function countOrNull(v) {
  if (v === null || v === undefined || v === '') return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

/** A trimmed non-empty string, or null. Never `''`, never `undefined`. */
function textOrNull(v) {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return t || null;
}

/**
 * The clock an expiry is evaluated against.
 *
 * ⛔ IT REACHES THE SQL AS A PARAMETER AND NEVER AS `now()`, for the reason
 * `INDICATOR_SELECT_SQL` gives: a parameter is PINNABLE, so a test can prove an
 * expired indicator is reported expired. `now()` inside the statement would make
 * that test impossible to write, which is how an expiry that silently never
 * fires survives.
 *
 * ⛔ It DOES default to the current time, which deliberately diverges from
 * `loadIndicatorRows`' refusal to default. There the fallback would mean an
 * expired indicator keeps MATCHING for ever; here the same figure is a label on
 * a screen, and refusing to render the list because the caller did not pass a
 * clock would be a worse outcome than reading the real one. An INVALID date is
 * still refused rather than silently replaced.
 */
function resolveNow(now, fn) {
  if (now === undefined || now === null) return new Date();
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw new Error(`${fn}: \`now\` must be a valid Date when supplied`);
  }
  return now;
}

/**
 * The ARMED predicate: enabled, and not lapsed as at $1.
 *
 * ⛔ THIS IS THE LOADER'S OWN WHERE CLAUSE, SPELLED ONCE. The collector decides
 * what it matches with exactly this test inside `INDICATOR_SELECT_SQL`, so a
 * surface using a different one would report an indicator as armed that the
 * matcher ignores — or, worse, report one as lapsed while it is still firing.
 * `tests/indicatorsRoute.test.js` normalises both strings and asserts the
 * loader's statement still contains this predicate, so the two cannot drift
 * apart silently; they are not shared as one constant because the loader's is a
 * whole statement with no alias and this one has to qualify its columns.
 */
const ARMED_PREDICATE_SQL = 'i.is_enabled = true AND (i.expires_at IS NULL OR i.expires_at > $1::timestamptz)';

/**
 * Has this indicator's own date passed? A PURE lapsed test, independent of
 * `is_enabled`.
 *
 * ⛔ DELIBERATELY NOT `NOT (armed)`: a DISABLED indicator is not an expired
 * one, and conflating them would mark every switched-off row as lapsed and send
 * the operator to renew a date they never set. This is the right question for a
 * table cell — "is this past its date" — which is why it ignores `is_enabled`.
 */
const EXPIRED_PREDICATE_SQL = 'i.expires_at IS NOT NULL AND i.expires_at <= $1::timestamptz';

/**
 * How many of the ENABLED indicators have lapsed.
 *
 * ⛔ A DIFFERENT QUESTION FROM THE ONE ABOVE, AND THE DISTINCTION IS WHAT MAKES
 * THE COUNTS CONSISTENT. `describeArmedState` derives `armed = enabled -
 * expired` and treats `expired > enabled` as a CONTRADICTION — correctly, since
 * two figures that cannot both be true mean one of the reads is wrong. So the
 * `expired` it is given has to be a SUBSET of the `enabled` it is given, or a
 * watchlist holding four lapsed-and-disabled rows beside two enabled ones would
 * report `unknown` and claim the list could not be read. Measured against the
 * real engine before this was written: `{total: 6, enabled: 2, expired: 3}`
 * answers `unknown`, which is why the pure predicate above is not the one the
 * count uses.
 *
 * ⛔ AND THE SUBTRACTION THEN LANDS EXACTLY ON THE LOADER'S OWN PREDICATE:
 * `is_enabled` minus `is_enabled AND lapsed` is `is_enabled AND NOT lapsed`,
 * which is `ARMED_PREDICATE_SQL` term for term. A test asserts the two agree on
 * live-shaped fixtures, so the derived figure and the measured one cannot drift.
 */
const EXPIRED_AMONG_ENABLED_SQL = `i.is_enabled = true AND ${EXPIRED_PREDICATE_SQL}`;

// Generous ceilings. Not env vars: these are disclosure bounds on a page, not
// tuning knobs, and both report `truncated` when they bite.
const DEFAULT_HIT_LIMIT = 200;
const MAX_HIT_LIMIT = 1000;
const INDICATOR_LIMIT = 500;

function clampLimit(v, dflt, max) {
  const n = Number(v);
  if (!Number.isFinite(n)) return dflt;
  const i = Math.floor(n);
  if (i < 1) return 1;
  return i > max ? max : i;
}

/**
 * ⛔ AN UNREADABLE OFFSET IS 0 — THE FIRST PAGE — NEVER A GUESS. A NaN reaching
 * `OFFSET` is both a broken page and a planner problem, and skipping an
 * arbitrary number of rows would silently hide the top of the list, which on
 * this list is whatever has MATCHED (see the ORDER BY below).
 */
/**
 * The largest OFFSET a statement in this module can carry.
 *
 * ⛔ THIS IS int4's CEILING, NOT A TASTE, AND `Number.MAX_SAFE_INTEGER` IS THE
 * WRONG BOUND. Every paged read here binds `OFFSET $n::int`, and `int` in
 * PostgreSQL is int4 — so an offset above 2,147,483,647 does not return an
 * empty page, it raises 22003 `value out of range for type integer`, which this
 * module's catch then reports as a READ FAILURE. Measured before this existed:
 *   • `GET /api/indicators?offset=3000000000` answered **200** with
 *     `{ok:false, rows:[], total:null, error:'value out of range for type
 *     integer'}` — the watchlist rendering a fault banner for what is plainly
 *     bad input the route meant to refuse with a 400.
 *   • `?page=99999999999999999999` reached `OFFSET '2.5e+21'::int` and the page
 *     said "the watchlist could not be read" over a healthy 1,266-row
 *     watchlist, with NO stale-page note — because the recovery path in
 *     `indicatorWindow.js` requires the first read to have SUCCEEDED, and it
 *     never did. Any `?page=` at or above ~85,899,347 did this at the default
 *     page size.
 * The route's old comment claimed `MAX_SAFE_INTEGER` was "the only bound that is
 * about arithmetic rather than about the data". The arithmetic bound is int4's.
 */
const OFFSET_CEILING = 2147483647;

function clampOffset(v) {
  const n = Number(v);
  if (!Number.isFinite(n)) return 0;
  const i = Math.floor(n);
  if (i <= 0) return 0;
  // ⛔ CLAMPED DOWN TO THE BIND'S OWN CEILING rather than passed through.
  // `Number.isFinite(2.5e21)` is true, so this used to hand the statement a
  // value it could only fail on. A clamp is right here because the page past
  // the end is ALREADY a resolved case (`indicatorWindow.js` re-reads and
  // clamps); turning it into a read failure is not.
  return i > OFFSET_CEILING ? OFFSET_CEILING : i;
}

// ── the filter vocabulary, and the sentinel it shares with the pure engine ───

/**
 * The URL sentinel standing for `source IS NULL`.
 *
 * ⛔ THE ENGINE'S VALUE, WITH NO LOCAL FALLBACK AT ALL. A null source is a real
 * and common grain member — it is what an indicator typed into the form by hand
 * carries — so it has to be SELECTABLE, and a query string cannot carry a null.
 * The pure module owns what that sentinel is CALLED on screen; this file only
 * has to bind the same token to `IS NULL`.
 *
 * ⛔ A SECOND LITERAL HERE WOULD BE DEAD CODE FREE TO DRIFT, and the failure it
 * would produce is silent: a sources-panel link carrying one token against a
 * data layer expecting another binds `'__none__'` as TEXT, matches nothing, and
 * reads as "no indicator was added by hand" — false on this fleet, which holds
 * exactly one. So the import is the only definition and its absence THROWS AT
 * MODULE LOAD, the one deliberate exception `indicatorWatchlist.js` already
 * makes for `buildTypeMeta` and for the same reason: a wiring fault that cannot
 * be noticed is worse than one that cannot be ignored.
 */
const NO_SOURCE = ENGINE_NO_SOURCE;
if (typeof NO_SOURCE !== 'string' || !NO_SOURCE.trim()) {
  throw new Error(
    'indicatorWatchlistData: the pure watchlist engine must export NO_SOURCE — '
    + 'the token standing for "this indicator has no source" has to be the SAME '
    + 'on both sides of the query string, and a local copy would drift silently'
  );
}

/**
 * ⛔ THE STATE FILTER REUSES THE PREDICATES ABOVE AND SPELLS NONE OF THEM
 * AGAIN. `armed` is the collector's own WHERE clause; `expired` is the
 * ENABLED-AND-LAPSED count, deliberately not the pure lapsed test, so that
 * filtering to `expired` yields exactly the rows the headline `expired` figure
 * counted — two spellings would eventually disagree and the operator would be
 * shown a figure with a list under it that does not add up to it.
 *
 * ⛔ `disabled` IS NOT `NOT armed`. A lapsed-but-enabled indicator is not a
 * disabled one, and collapsing the two would file every switched-off row as
 * expired and send somebody to renew a date they never set.
 */
const STATE_PREDICATES = Object.freeze({
  armed: `(${ARMED_PREDICATE_SQL})`,
  expired: `(${EXPIRED_AMONG_ENABLED_SQL})`,
  disabled: 'i.is_enabled = false',
});

/** Has this indicator ever been seen? Read off the per-indicator roll-up. */
const MATCHED_PREDICATES = Object.freeze({
  matched: 'h.hit_rows > 0',
  unmatched: 'h.hit_rows = 0',
});

/**
 * ⛔ AN UNRECOGNISED FILTER VALUE MATCHES NOTHING, NEVER EVERYTHING, and it is
 * applied rather than dropped. A dropped filter returns the WHOLE list looking
 * as though it had been narrowed — the rule the existing `type` branch already
 * states, the one `/work`'s filters follow, and the reason this is a literal
 * `FALSE` clause rather than an absent one (the same shape `deviceScope`'s
 * `AND FALSE` takes for an unknown scope).
 */
const NEVER_MATCHES_SQL = 'FALSE';

/**
 * A free-text pattern for ILIKE, with the operator's own wildcards NEUTRALISED.
 *
 * ⛔ THIS IS THE LOAD-BEARING HALF OF THE SEARCH BOX. `%` and `_` are wildcards
 * to ILIKE and ordinary characters to the person typing: `192.168.%` unescaped
 * matches every address in the fleet while APPEARING to narrow the list to one
 * prefix, and `_` quietly matches any character inside a hostname. A filter
 * that widens its result while reading as a narrowing is the same class of lie
 * as a truncated list presented as complete. `\` is escaped FIRST by virtue of
 * being handled in the same single pass, so the escape character we add can
 * never itself be re-escaped.
 */
const LIKE_SPECIALS = /[\\%_]/g;
function likePattern(text) {
  return `%${String(text).replace(LIKE_SPECIALS, (ch) => `\\${ch}`)}%`;
}

/** A predicate from a frozen table, or the always-false one. Never a lookup
 *  that could reach `constructor`/`__proto__` — `?state=constructor` is user
 *  input, and `TABLE[key]` on a prototype property would put a Function into a
 *  WHERE clause. */
function predicateFor(table, key) {
  return Object.prototype.hasOwnProperty.call(table, key) ? table[key] : NEVER_MATCHES_SQL;
}

// ── listIndicators ──────────────────────────────────────────────────────────

/**
 * The watchlist itself, each row carrying its own evidence roll-up.
 *
 * ⛔ THE ROLL-UP IS A LATERAL PROBE PER INDICATOR, which is what keeps it on
 * `idx_indicator_hits_indicator (indicator_id, hit_date DESC)`: one bounded
 * index range per indicator rather than one aggregate pass over the whole hit
 * table. The watchlist is operator-curated, so the outer row count is small by
 * construction — and the LIMIT below bounds it even if somebody bulk-loads a
 * feed.
 *
 * ⛔ TWO DIFFERENT COUNTS, BOTH CARRIED, BECAUSE THEY ANSWER DIFFERENT
 * QUESTIONS AND ONE OF THEM IS NOT EXACT. `hitRows` is the number of grain rows
 * — (firewall, source, field, observed value, day) — and is what the FK
 * restricts a delete on. `hitCount` is the SUM of `hit_count`, i.e. total
 * matches, and the schema records that a spool replay over-counts it in exactly
 * one direction, so it reads as "at least this many". Collapsing them into one
 * figure would make a delete refusal unexplainable (a 1-row indicator with
 * 40,000 matches) and would present an approximate number where an exact one
 * exists.
 *
 * ⛔ `disabled` ROWS ARE INCLUDED BY DEFAULT, and that is the point of the
 * feature: `is_enabled = false` is the schema's own documented alternative to
 * DELETE, so an operator who disabled an indicator rather than destroying its
 * evidence must still be able to see it. Hiding them would make the recommended
 * remedy look like it deleted the row.
 *
 * ⛔ IT IS PAGINATED AND THE TOTAL IS EXACT, WHICH IS WHAT FIXED A LIST THAT
 * WAS SILENTLY SHOWING 500 OF 1,267 ROWS. `total` rides on the SAME statement
 * as the rows, as `count(*) OVER ()`: a second `SELECT count(*)` could be
 * served a different snapshot, and the page would then print a count that
 * disagrees with the rows printed beneath it — a disagreement no reader can
 * resolve and nothing in the product would report.
 *
 * ⛔ THE ORDER IS INTEREST-FIRST AND FULLY DETERMINISTIC. Anything that has
 * matched, then most recently seen, then `(indicator_type, value_normalised)` —
 * which is the UNIQUE constraint, so the sort has no ties left. That last pair
 * is not decoration: an unstable sort under LIMIT/OFFSET silently DROPS some
 * rows and REPEATS others across pages, and an operator working to the bottom
 * of a curated watchlist would never see what was missing.
 *
 * @param {{query: Function}} pool
 * @param {{type?: string, now?: Date, limit?: number, offset?: number,
 *          q?: string, state?: string, source?: string, matched?: string}} [opts]
 * @returns {Promise<{ok: boolean, rows: object[], error: string|null,
 *                    truncated: boolean, limit: number, offset: number,
 *                    total: number|null}>}
 */
async function listIndicators(pool, opts = {}) {
  assertPool(pool, 'listIndicators');
  const now = resolveNow(opts.now, 'listIndicators');
  const limit = clampLimit(opts.limit, INDICATOR_LIMIT, INDICATOR_LIMIT);
  const offset = clampOffset(opts.offset);

  const params = [now];
  const where = [];

  // ⛔ AN UNRECOGNISED TYPE MATCHES NOTHING, never everything. The caller is
  // expected to have refused it already; if one reaches here it is still
  // applied as a filter rather than dropped, because a dropped filter returns
  // the WHOLE list looking as though it had been narrowed.
  const type = textOrNull(opts.type);
  if (type) {
    params.push(type);
    where.push(`i.indicator_type = $${params.length}::text`);
  }

  // ⛔ ONE PARAMETER, THREE COLUMNS. `value` is what the operator typed,
  // `value_normalised` is what the collector matches on, and they differ — the
  // split column exists precisely because two spellings are one indicator — so
  // searching only one of them would hide a row from somebody who typed the
  // other spelling of its own value. `label` is included because that is where
  // a bulk feed puts the only human-readable thing about a row. A NULL label
  // makes its ILIKE NULL rather than false, which WHERE treats as not matched;
  // the OR therefore needs no COALESCE.
  const q = textOrNull(opts.q);
  if (q) {
    params.push(likePattern(q));
    const p = `$${params.length}::text`;
    where.push(
      `(i.value ILIKE ${p} ESCAPE '\\'`
      + ` OR i.value_normalised ILIKE ${p} ESCAPE '\\'`
      + ` OR i.label ILIKE ${p} ESCAPE '\\')`
    );
  }

  const state = textOrNull(opts.state);
  if (state) where.push(predicateFor(STATE_PREDICATES, state));

  // ⛔ THE SENTINEL IS A PREDICATE, NOT A VALUE. `source = '__none__'` would
  // match nothing at all and read as "no indicator was added by hand", which is
  // false on this fleet (production holds exactly one such row) — so the
  // sentinel is translated into `IS NULL` here and never bound as text.
  const source = textOrNull(opts.source);
  if (source) {
    if (source === NO_SOURCE) {
      where.push('i.source IS NULL');
    } else {
      params.push(source);
      where.push(`i.source = $${params.length}::text`);
    }
  }

  const matched = textOrNull(opts.matched);
  if (matched) where.push(predicateFor(MATCHED_PREDICATES, matched));

  // ⛔ ONE FRAGMENT FOR THE WHOLE WINDOW, AND IT CARRIES BOTH SLOTS —
  // `$<limit>::int OFFSET $<offset>::int`. LIMIT and OFFSET are not two
  // independent settings; `pageWindow()` in lib/pagination.js returns them as a
  // single answer, and building them together is what lets the OFFSET be bound
  // FIRST so the probe bound stays the LAST bind parameter. Parameter NUMBERS
  // need not follow the order their clauses appear in, and the bound's position
  // is pinned by a test because it is the one parameter whose VALUE carries a
  // guarantee (`limit + 1`) rather than a preference.
  params.push(offset);
  const offsetSlot = params.length;
  // +1 so truncation is DETECTED rather than inferred from a full page. It
  // remains the INDEPENDENT witness now that an exact total exists: the probe
  // still works when the count cannot be read.
  params.push(limit + 1);
  const limitParam = `$${params.length}::int OFFSET $${offsetSlot}::int`;

  const sql = `
    SELECT i.id,
           i.indicator_type,
           i.value,
           i.value_normalised,
           i.label,
           i.source,
           i.reference,
           i.severity,
           i.is_enabled,
           i.expires_at,
           i.created_by,
           i.created_at,
           (${ARMED_PREDICATE_SQL}) AS is_armed,
           (${EXPIRED_PREDICATE_SQL}) AS is_expired,
           h.hit_rows,
           h.total_matches,
           h.distinct_firewalls,
           h.unattributed_rows,
           h.last_seen_at,
           count(*) OVER () AS total_rows
      FROM threat_indicators i
      LEFT JOIN LATERAL (
        SELECT count(*) AS hit_rows,
               sum(x.hit_count) AS total_matches,
               count(DISTINCT x.device_id) AS distinct_firewalls,
               count(*) FILTER (WHERE x.device_id IS NULL) AS unattributed_rows,
               max(x.last_seen_at) AS last_seen_at
          FROM indicator_hits x
         WHERE x.indicator_id = i.id
      ) h ON TRUE
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
     ORDER BY (h.hit_rows > 0) DESC,
              h.last_seen_at DESC NULLS LAST,
              i.indicator_type,
              i.value_normalised
     LIMIT ${limitParam}`;

  try {
    const result = await pool.query(sql, params);
    // ⛔ A RESULT WITH NO `rows` ARRAY IS A FAILED READ, not an empty
    // watchlist — the same refusal `loadIndicatorRows` makes. Returning `[]`
    // for a malformed driver result is the fabricated emptiness this whole
    // file exists to avoid.
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        rows: [],
        error: 'the watchlist query returned no rows array — treating this as a failed read, not an empty watchlist',
        truncated: false,
        limit,
        offset,
        total: null,
      };
    }
    const overProbe = result.rows.length > limit;
    const pageRows = overProbe ? result.rows.slice(0, limit) : result.rows;
    const rows = pageRows.map(shapeIndicatorRow);
    const total = resolveWindowTotal(result.rows, offset);
    // ⛔ TWO INDEPENDENT WITNESSES THAT MORE ROWS EXIST, AND EITHER IS ENOUGH.
    // The probe row proves it even when the count did not read; the exact total
    // proves it even where the probe cannot (it never is, but the two are not
    // the same statement's property). Failing toward DISCLOSING truncation is
    // the safe direction: the cost of a spurious "there is more" is a sentence,
    // and the cost of a missed one is an operator who believes they have read
    // the whole watchlist.
    const beyondTotal = total !== null && total > offset + rows.length;
    return { ok: true, rows, error: null, truncated: overProbe || beyondTotal, limit, offset, total };
  } catch (err) {
    return {
      ok: false,
      rows: [],
      error: err && err.message ? err.message : String(err),
      truncated: false,
      limit,
      offset,
      total: null,
    };
  }
}

/**
 * The exact size of the FILTERED set, as `count(*) OVER ()` reported it.
 *
 * ⛔ IT RIDES ON A ROW, SO AN EMPTY PAGE CARRIES NO COUNT — and the two ways of
 * having an empty page are OPPOSITE facts. At `offset 0` the statement ran from
 * the start of the result set and returned nothing, so the filtered set is
 * genuinely EMPTY: a MEASURED zero, and reporting null there would say "we
 * could not count the watchlist" about a watchlist we read perfectly. Past the
 * first page there is no such inference available — "the list is empty" and
 * "this page is past the end" produce the identical empty result — so the
 * answer is `null`, UNKNOWN, and never 0. `pageWindow` in lib/pagination.js is
 * what keeps a caller off that branch: it clamps a bookmarked page to the last
 * one rather than asking for an offset past the end.
 *
 * ⛔ NEVER 0 ON AN UNREADABLE VALUE either: `countOrNull` is what stands
 * between "the watchlist holds nothing" and "we could not read how much it
 * holds", and on this page the first renders as an all-clear.
 */
function resolveWindowTotal(rows, offset) {
  if (rows.length) return countOrNull(rows[0].total_rows);
  return offset === 0 ? 0 : null;
}

function shapeIndicatorRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  return {
    id: r.id,
    type: r.indicator_type,
    value: r.value,
    valueNormalised: r.value_normalised,
    label: r.label === undefined ? null : r.label,
    source: r.source === undefined ? null : r.source,
    reference: r.reference === undefined ? null : r.reference,
    // ⛔ NULL MEANS UNRATED and is never defaulted — the schema says so in
    // terms. An invented severity is the `hit_count DEFAULT 0` bug in a column
    // nobody would think to check.
    severity: r.severity === undefined ? null : r.severity,
    isEnabled: r.is_enabled === true,
    expiresAt: r.expires_at === undefined ? null : r.expires_at,
    createdBy: r.created_by === undefined ? null : r.created_by,
    createdAt: r.created_at === undefined ? null : r.created_at,
    // ⛔ `=== true`, never truthy: the SQL returns a real boolean, and a
    // missing column (a projection that forgot it) must read as NOT armed
    // rather than as armed. Failing toward "not armed" over-reports a gap,
    // which is the safe direction on a watchlist.
    isArmed: r.is_armed === true,
    isExpired: r.is_expired === true,
    hitRows,
    // ⛔ `matchSum`, NOT A BLANKET `countOrNull` — AND THIS SHAPER WAS THE ONE
    // THAT DID NOT USE IT. The LATERAL roll-up is an aggregate with no GROUP
    // BY, so an indicator that has never matched arrives as
    // `hit_rows = 0, total_matches = NULL`: `sum()` over no rows is NULL, and
    // `indicator_hits.hit_count` is `BIGINT NOT NULL`, so the row count beside
    // it proves that NULL is a measured zero rather than an unreadable value.
    // `countOrNull` turned it into null, which this product renders as
    // `NotMeasured` — so 1,261 of production's 1,266 indicators printed "SecVault
    // could not read this count" in the cell next to `TimeAgo empty="No match"`,
    // and the detail page drew the v2.200.0 dashed could-not-measure border over
    // a perfectly readable "no matches yet". On a clean fleet that is EVERY row:
    // the state this watchlist is normally in read as a fleet-wide read failure.
    // `matchSum`'s own docblock named this defect ("a blanket `countOrNull`
    // would print an em-dash beside a perfectly readable 'no matches yet'") and
    // every sibling shaper here already called it.
    // ⛔ AND AN ABSENT PROJECTION STAYS null: `updateIndicator`'s RETURNING row
    // carries no roll-up at all, so `hitRows` is null there — not 0 — and
    // `matchSum` correctly declines to call that a measured zero.
    hitCount: matchSum(r.total_matches, hitRows),
    distinctFirewalls: countOrNull(r.distinct_firewalls),
    unattributedRows: countOrNull(r.unattributed_rows),
    lastSeenAt: r.last_seen_at === undefined ? null : r.last_seen_at,
  };
}

// ── listIndicatorSources ────────────────────────────────────────────────────

/**
 * The watchlist at the grain CURATION ACTUALLY HAPPENS AT: one row per `source`.
 *
 * ⛔ THIS IS THE COLLAPSE, AND THE GRAIN IS THE WHOLE ARGUMENT. Production
 * holds 1,267 indicators in THREE sources, 1,265 of them one bulk Tor exit
 * list. Nobody manages 1,265 exit nodes individually — they manage "the Tor
 * exit list" as a set — so a per-source row is the unit an operator actually
 * decides about, and 1,267 scroll positions become 3. It is a different VIEW of
 * the same rows, never a filter over them: nothing is hidden, and the list
 * itself is still reachable in full.
 *
 * ⛔ `count(DISTINCT i.id)`, NOT `count(*)`, AND THE JOIN IS WHY. One indicator
 * with three hit rows arrives as THREE joined rows, so `count(*)` would report
 * a source holding one indicator as holding three — a fabricated figure, and
 * the direction that makes a watchlist look bigger than it is. Every
 * indicator-grain count below therefore counts DISTINCT ids, and every
 * hit-grain count counts the hit rows.
 *
 * ⛔ A PLAIN JOIN RATHER THAN A LATERAL ROLL-UP, because `distinctFirewalls` is
 * not summable. Two indicators in one source matched on the same firewall is
 * ONE firewall; adding their per-indicator distinct counts would report two.
 * That is the error `applicationView` refuses when it will not union volumes
 * across devices, one table over.
 *
 * ⛔ A LEFT JOIN, so a source whose indicators have never matched still has a
 * row. An inner join would drop exactly the feeds that are watching and finding
 * nothing — which is most of them, and which is the state the panel exists to
 * report rather than to omit.
 *
 * ⛔ `source` IS LEFT NULL AND IS NOT LABELLED HERE. A null source means the
 * operator typed the indicator into the form; what that is CALLED on screen is
 * the pure module's decision (`describeSourceGroup`), and inventing a sentinel
 * string here would both lose the distinction and put a fabricated value in a
 * column somebody will later group on.
 *
 * @param {{query: Function}} pool
 * @param {{now?: Date}} [opts]
 * @returns {Promise<{ok: boolean, rows: object[], error: string|null}>}
 */
async function listIndicatorSources(pool, opts = {}) {
  assertPool(pool, 'listIndicatorSources');
  const now = resolveNow(opts.now, 'listIndicatorSources');

  const sql = `
    SELECT i.source,
           count(DISTINCT i.id) AS indicators,
           count(DISTINCT i.id) FILTER (WHERE ${ARMED_PREDICATE_SQL}) AS armed,
           count(DISTINCT i.id) FILTER (WHERE i.is_enabled = false) AS disabled,
           count(DISTINCT i.id) FILTER (WHERE ${EXPIRED_AMONG_ENABLED_SQL}) AS expired,
           count(DISTINCT h.indicator_id) AS matched_indicators,
           count(h.id) AS hit_rows,
           sum(h.hit_count) AS total_matches,
           count(DISTINCT h.device_id) AS distinct_firewalls,
           max(h.last_seen_at) AS last_seen_at
      FROM threat_indicators i
      LEFT JOIN indicator_hits h ON h.indicator_id = i.id
     GROUP BY i.source
     ORDER BY count(DISTINCT i.id) DESC, i.source`;

  try {
    const result = await pool.query(sql, [now]);
    // ⛔ A MALFORMED RESULT IS A FAILED READ, NEVER AN EMPTY GROUPING. `[]` here
    // renders as "no indicator has a source", which on this fleet is false for
    // 1,266 of 1,267 rows — and a panel reporting no feeds at all reads as a
    // watchlist nobody has armed.
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        rows: [],
        error: 'the indicator source grouping returned no rows array — treating this as a failed read, not an absence of sources',
      };
    }
    return { ok: true, rows: result.rows.map(shapeSourceRow), error: null };
  } catch (err) {
    return { ok: false, rows: [], error: err && err.message ? err.message : String(err) };
  }
}

/**
 * ⛔ `sum()` OVER NO ROWS IS NULL, AND THAT IS A MEASURED ZERO HERE RATHER THAN
 * AN UNREADABLE VALUE. `indicator_hits.hit_count` is `BIGINT NOT NULL`, so the
 * only way the sum comes back NULL is that there was nothing to sum — which the
 * row count beside it states exactly. So a source with no hits reports 0
 * matches (true, and what the operator needs to read), while a source WITH hit
 * rows and no readable sum reports null (genuinely unreadable). A blanket
 * COALESCE would collapse the second into the first, which is this file's
 * signature bug; a blanket `countOrNull` would print an em-dash beside a
 * perfectly readable "no matches yet".
 */
function matchSum(sumValue, hitRows) {
  if (hitRows === 0) return 0;
  return countOrNull(sumValue);
}

function shapeSourceRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  return {
    // Verbatim, including null. The pure module names it.
    source: r.source === undefined ? null : r.source,
    indicators: countOrNull(r.indicators),
    armed: countOrNull(r.armed),
    disabled: countOrNull(r.disabled),
    expired: countOrNull(r.expired),
    matchedIndicators: countOrNull(r.matched_indicators),
    hitRows,
    totalMatches: matchSum(r.total_matches, hitRows),
    distinctFirewalls: countOrNull(r.distinct_firewalls),
    // ⛔ NULL HERE MEANS NEVER MATCHED, and `matchedIndicators` is what makes
    // that readable rather than ambiguous: `max()` over no rows is NULL, so the
    // timestamp alone cannot tell a source that has never been seen from one
    // whose timestamp did not read. The pair can.
    lastSeenAt: r.last_seen_at === undefined ? null : r.last_seen_at,
  };
}

// ── listRecentHits ──────────────────────────────────────────────────────────

/**
 * The hit list, most recent first, bounded and disclosing its bound.
 *
 * ⛔ WHICH INDEX SERVES WHICH SHAPE, and the ORDER BY is chosen to match:
 *   * no filter          → `ORDER BY h.last_seen_at DESC` → idx_indicator_hits_recent
 *   * `indicatorId`      → `WHERE indicator_id = $n` + `hit_date DESC` → idx_indicator_hits_indicator
 *   * `deviceId`         → `WHERE device_id = $n` + `hit_date DESC` → idx_indicator_hits_device
 * The device index is PARTIAL (`WHERE device_id IS NOT NULL`), which a filter
 * naming a concrete uuid always satisfies. There is deliberately no
 * "unattributed only" filter: nothing indexes `device_id IS NULL`, and those
 * rows are reached through the unfiltered list instead.
 *
 * ⛔ BOTH JOINS ARE LEFT JOINS. `devices` must be, or every hit from an
 * unmanaged sender vanishes — the rows about the firewalls we can name least
 * well, dropped from a security list that would then read as cleaner than the
 * fleet is. `threat_indicators` is too, although the FK and NOT NULL make the
 * row's existence certain: a label is decoration, and no decoration may ever
 * cost a piece of evidence.
 *
 * @param {{query: Function}} pool
 * @param {{indicatorId?: string, deviceId?: string, limit?: number}} [opts]
 * @returns {Promise<{ok: boolean, rows: object[], error: string|null,
 *                    truncated: boolean, limit: number}>}
 */
async function listRecentHits(pool, opts = {}) {
  assertPool(pool, 'listRecentHits');
  const limit = clampLimit(opts.limit, DEFAULT_HIT_LIMIT, MAX_HIT_LIMIT);

  const params = [];
  const where = [];
  const indicatorId = textOrNull(opts.indicatorId);
  const deviceId = textOrNull(opts.deviceId);
  if (indicatorId) {
    params.push(indicatorId);
    where.push(`h.indicator_id = $${params.length}::uuid`);
  }
  if (deviceId) {
    params.push(deviceId);
    where.push(`h.device_id = $${params.length}::uuid`);
  }
  // ⛔ The ordering follows the index the predicate can use. With a filter the
  // leading column is already pinned, so `hit_date DESC` is the index's own
  // second column; with none, `last_seen_at DESC` is the only ordered index
  // available and is also the honest meaning of "recent".
  const orderBy = where.length
    ? 'ORDER BY h.hit_date DESC, h.last_seen_at DESC'
    : 'ORDER BY h.last_seen_at DESC';

  params.push(limit + 1);
  const limitParam = `$${params.length}::int`;

  const sql = `
    SELECT h.id,
           h.indicator_id,
           h.device_id,
           h.matched_field,
           h.observed_value,
           h.src_ip,
           h.src_user,
           h.dst_ip,
           h.action,
           h.log_class,
           h.log_subtype,
           h.hit_date,
           h.hit_count,
           h.first_seen_at,
           h.last_seen_at,
           d.name AS device_name,
           i.indicator_type,
           i.value AS indicator_value,
           i.label AS indicator_label,
           i.severity AS indicator_severity
      FROM indicator_hits h
      LEFT JOIN devices d ON d.id = h.device_id
      LEFT JOIN threat_indicators i ON i.id = h.indicator_id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
     ${orderBy}
     LIMIT ${limitParam}`;

  try {
    const result = await pool.query(sql, params);
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        rows: [],
        error: 'the hit query returned no rows array — treating this as a failed read, not an absence of hits',
        truncated: false,
        limit,
      };
    }
    const truncated = result.rows.length > limit;
    const rows = (truncated ? result.rows.slice(0, limit) : result.rows).map(shapeHitRow);
    return { ok: true, rows, error: null, truncated, limit };
  } catch (err) {
    return { ok: false, rows: [], error: err && err.message ? err.message : String(err), truncated: false, limit };
  }
}

function shapeHitRow(r) {
  const deviceId = r.device_id === undefined ? null : r.device_id;
  return {
    id: r.id,
    indicatorId: r.indicator_id,
    indicatorType: r.indicator_type === undefined ? null : r.indicator_type,
    indicatorValue: r.indicator_value === undefined ? null : r.indicator_value,
    indicatorLabel: r.indicator_label === undefined ? null : r.indicator_label,
    indicatorSeverity: r.indicator_severity === undefined ? null : r.indicator_severity,
    deviceId,
    deviceName: r.device_name === undefined ? null : r.device_name,
    // ⛔ DERIVED FROM `device_id`, NEVER FROM THE NAME. A managed firewall with
    // an empty name is still an attribution, and reading the name would file it
    // under "not attributed to a managed firewall" — a wrong answer about which
    // of two very different findings this row is.
    attributed: deviceId !== null && deviceId !== undefined,
    matchedField: r.matched_field,
    observedValue: r.observed_value,
    srcIp: r.src_ip === undefined ? null : r.src_ip,
    // ⛔ NULL means the vendor reported no user, NOT "no user". Measured on
    // production: src_user was NULL on 0 of 22,765 Palo Alto URL rows, i.e. on
    // exactly the rows this feature matches most often — so a NULL here is
    // worth reading as a reporting gap rather than an anonymous request.
    srcUser: r.src_user === undefined ? null : r.src_user,
    dstIp: r.dst_ip === undefined ? null : r.dst_ip,
    action: r.action === undefined ? null : r.action,
    logClass: r.log_class === undefined ? null : r.log_class,
    logSubtype: r.log_subtype === undefined ? null : r.log_subtype,
    hitDate: r.hit_date === undefined ? null : r.hit_date,
    hitCount: countOrNull(r.hit_count),
    firstSeenAt: r.first_seen_at === undefined ? null : r.first_seen_at,
    lastSeenAt: r.last_seen_at === undefined ? null : r.last_seen_at,
  };
}

// ── getIndicatorCounts ──────────────────────────────────────────────────────

/**
 * The three figures `describeArmedState` reads.
 *
 * ⛔ `null` PER FIGURE ON A FAILED READ, NEVER 0. `total: null` is what makes
 * the engine answer `'unknown'`, and `'unknown'` and `'empty'` are OPPOSITE
 * facts: "nobody has added an indicator" is a thing to act on, "we could not
 * read the list" is a thing to investigate. A zero here would render the second
 * as the first, which is this codebase's most-repeated bug pointed at the one
 * signal that says whether the watchlist is doing anything at all.
 *
 * ⛔ THE THREE FIGURES ARE NESTED, NOT DISJOINT, AND THAT IS WHAT THE CONSUMER
 * REQUIRES: `expired` ⊆ `enabled` ⊆ `total`. `describeArmedState` derives
 * `armed = enabled - expired` and refuses the pair outright when `expired >
 * enabled`, so handing it a fleet-wide lapsed count — which legitimately
 * includes rows that are also switched off — would make a perfectly readable
 * watchlist report `unknown`. `EXPIRED_AMONG_ENABLED_SQL`'s own note records the
 * measurement that proved it.
 *
 * ⛔ `armed` IS CARRIED AS A FOURTH, MEASURED FIGURE rather than left to be
 * derived. It is the loader's own predicate counted directly, so a consumer that
 * wants the number the collector actually matches against does not have to
 * reproduce the subtraction — and a test asserts the measured figure equals
 * `enabled - expired`, which is a real cross-check on both predicates rather
 * than a restatement of one.
 *
 * @param {{query: Function}} pool
 * @param {{now?: Date}} [opts]
 * @returns {Promise<{total: number|null, enabled: number|null, expired: number|null,
 *                    armed: number|null, error: string|null}>}
 */
async function getIndicatorCounts(pool, opts = {}) {
  assertPool(pool, 'getIndicatorCounts');
  const now = resolveNow(opts.now, 'getIndicatorCounts');

  const sql = `
    SELECT count(*) AS total,
           count(*) FILTER (WHERE i.is_enabled = true) AS enabled,
           count(*) FILTER (WHERE ${EXPIRED_AMONG_ENABLED_SQL}) AS expired,
           count(*) FILTER (WHERE ${ARMED_PREDICATE_SQL}) AS armed
      FROM threat_indicators i`;

  try {
    const result = await pool.query(sql, [now]);
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) {
      return { total: null, enabled: null, expired: null, armed: null, error: 'the indicator count query returned no row' };
    }
    return {
      total: countOrNull(row.total),
      enabled: countOrNull(row.enabled),
      expired: countOrNull(row.expired),
      armed: countOrNull(row.armed),
      error: null,
    };
  } catch (err) {
    return {
      total: null,
      enabled: null,
      expired: null,
      armed: null,
      error: err && err.message ? err.message : String(err),
    };
  }
}

// ── getHitTotals ────────────────────────────────────────────────────────────

/**
 * The hit table's whole-table figures, measured rather than sampled.
 *
 * ⛔ THIS EXISTS BECAUSE THE HEADLINE TILES WERE COMPUTED FROM A SAMPLE AND
 * PRINTED AS TOTALS. `listRecentHits` is bounded at 200 rows by design — it is
 * a "what is new" list — and the page was feeding that bounded read into
 * "Indicators that matched", "Firewalls with a match" and "Matches recorded".
 * Measured on production 2026-12-02: 404 hit rows, 5 indicators, 9 firewalls
 * and 5,511 matches, of which the newest 200 rows can only ever describe a
 * part. Those are WHOLE-TABLE questions, so they get a whole-table aggregate:
 * no LIMIT, no sample, one statement.
 *
 * ⛔ IT IS A SEQUENTIAL SCAN AND MUST NOT BE GIVEN AN INDEX. `indicator_hits`
 * is sized by FINDINGS, not by traffic (404 rows on this fleet), and an
 * aggregate with no predicate cannot use an index anyway — adding one would put
 * a write cost on the collector's flush to speed up a scan of a few hundred
 * rows, which is the trade `logSearch.js` refuses on `src_ip` for the same
 * reason.
 *
 * ⛔ `distinctFirewalls` COUNTS DISTINCT `device_id`, WHICH EXCLUDES NULL IN
 * PostgreSQL, AND THAT IS CORRECT — we cannot name an unmanaged sender's
 * firewall, so it cannot enter a count OF firewalls. It is DISCLOSED rather
 * than folded in: `unattributed` carries the hit rows those nulls represent, so
 * a surface can say "plus N matches not attributed to a managed firewall"
 * instead of quietly under-reporting reach. Folding them in would invent a
 * firewall; dropping them silently would make the fleet look cleaner than it is.
 *
 * ⛔ EVERY FIGURE NULL ON FAILURE, NEVER 0. Zero hits is this feature's
 * ordinary healthy state, so an unreadable table and a clean fleet produce the
 * same tiles unless they are told apart here — and the clean-fleet reading is
 * the one an operator acts on by doing nothing.
 *
 * @param {{query: Function}} pool
 * @returns {Promise<{hitRows: number|null, totalMatches: number|null,
 *                    distinctIndicators: number|null, distinctFirewalls: number|null,
 *                    unattributed: number|null, error: string|null}>}
 */
async function getHitTotals(pool, opts = {}) {
  assertPool(pool, 'getHitTotals');
  // ⛔ SCOPED WHEN ASKED, WHOLE-TABLE OTHERWISE — AND IT USED TO IGNORE THE
  // SCOPE ENTIRELY. `GET /api/indicators?indicatorId=X` scopes `hits` and
  // `coverageNote` and echoes `filters.indicatorId` back, while this read
  // answered over the WHOLE table: production's 5 indicators / 9 firewalls /
  // 5,511 matches reported under one indicator's heading. That is a whole-table
  // question answered as a slice — the v2.242.0 defect reflected, where three
  // headline tiles were a 200-row sample printed as a total.
  // ⛔ ABSENT MEANS FLEET-WIDE, which is what the page needs and why the
  // parameter is optional rather than required: the four headline tiles are
  // computed over the UNFILTERED set by design, and this page states that on
  // screen when a filter is narrowing the table beneath them.
  // `textOrNull`, the same reader `listRecentHits` and `getHitCoverage` use, so
  // one spelling of "was a scope asked for" serves all three.
  const indicatorId = textOrNull(opts && opts.indicatorId);

  const unreadable = (error) => ({
    hitRows: null,
    totalMatches: null,
    distinctIndicators: null,
    distinctFirewalls: null,
    unattributed: null,
    error,
  });

  // ⛔ TWO COMPLETE STATEMENTS, NOT ONE WITH AN INTERPOLATED CLAUSE. The first
  // draft of this scope built ` WHERE h.indicator_id = $1::uuid` into a
  // template, and `tests/indicatorsRoute.test.js`'s interpolation guard refused
  // it — correctly. That guard carries an explicit allow-list of the names
  // that may reach a statement, and widening it for one more clause is how a
  // guard protecting the parameterisation of a watchlist query stops being a
  // guard. Two literal statements cost a few lines and keep the rule absolute;
  // `getHitCoverage` already runs two statements for its own reasons.
  const sql = indicatorId === null
    ? `
    SELECT count(*) AS hit_rows,
           sum(h.hit_count) AS total_matches,
           count(DISTINCT h.indicator_id) AS distinct_indicators,
           count(DISTINCT h.device_id) AS distinct_firewalls,
           count(*) FILTER (WHERE h.device_id IS NULL) AS unattributed
      FROM indicator_hits h`
    : `
    SELECT count(*) AS hit_rows,
           sum(h.hit_count) AS total_matches,
           count(DISTINCT h.indicator_id) AS distinct_indicators,
           count(DISTINCT h.device_id) AS distinct_firewalls,
           count(*) FILTER (WHERE h.device_id IS NULL) AS unattributed
      FROM indicator_hits h
     WHERE h.indicator_id = $1::uuid`;
  const params = indicatorId === null ? [] : [indicatorId];

  try {
    const result = await pool.query(sql, params);
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    // An aggregate with no GROUP BY always returns exactly one row, so no row
    // at all is a failed read rather than an empty table.
    if (!row) return unreadable('the hit totals query returned no row');
    const hitRows = countOrNull(row.hit_rows);
    return {
      hitRows,
      // Same NOT NULL reasoning as the source grouping: `sum()` is NULL only
      // when there was nothing to sum, which an empty table states exactly.
      totalMatches: matchSum(row.total_matches, hitRows),
      distinctIndicators: countOrNull(row.distinct_indicators),
      distinctFirewalls: countOrNull(row.distinct_firewalls),
      unattributed: countOrNull(row.unattributed),
      error: null,
    };
  } catch (err) {
    return unreadable(err && err.message ? err.message : String(err));
  }
}

// ── getHitCoverage ──────────────────────────────────────────────────────────

// ⛔ DERIVED FROM `MATCHED_FIELDS`, never typed out. The matcher owns the
// vocabulary; a field added there and not partitioned here would be counted as
// NEITHER kind of coverage and silently disappear from both figures — which is
// precisely the subset bug `indicatorMatch.js`'s own BUCKET_PROPERTY header
// records (B1). The leftover count below is what makes that visible instead.
const HOSTNAME_FIELDS = Object.freeze([MATCHED_FIELDS.URL_HOSTNAME]);
const IP_FIELDS = Object.freeze([MATCHED_FIELDS.DST_IP, MATCHED_FIELDS.SRC_IP]);

/**
 * How far the watchlist's two kinds of matching have actually reached.
 *
 * ⛔ THE TWO FIGURES ARE RETURNED SEPARATELY AND MUST NEVER BE AVERAGED. The
 * proposal measured hostname matching reaching ONE firewall and IP matching
 * THREE in the same window — a 3x difference — so a single blended coverage
 * number would be reassuring about the weaker half. The engine's
 * `coverageNote().blended` is permanently `null` for that reason and this
 * function supplies nothing it could be computed from.
 *
 * ⛔ TWO STATEMENTS, DELIBERATELY, so a failure is PER FIGURE rather than
 * total. The denominator (`devices`) and the numerator (`indicator_hits`) are
 * unrelated reads, and an unreadable hit table must not also erase the fleet
 * size — a reader can still be told "we could not measure how far this reached,
 * out of 16 firewalls".
 *
 * ⛔ `count(DISTINCT device_id)` SKIPS NULLS, which is correct — we cannot name
 * an unmanaged sender's firewall, so it cannot enter a count OF firewalls — and
 * it is DISCLOSED rather than left to be discovered: `hostnameUnattributed` and
 * `ipUnattributed` carry the hit rows those nulls represent, so the surface can
 * say "plus N matches not attributed to a managed firewall" instead of quietly
 * under-reporting reach.
 *
 * @param {{query: Function}} pool
 * @param {{indicatorId?: string, since?: Date}} [opts]
 */
async function getHitCoverage(pool, opts = {}) {
  assertPool(pool, 'getHitCoverage');

  const out = {
    hostnameDevices: null,
    ipDevices: null,
    totalDevices: null,
    hostnameUnattributed: null,
    ipUnattributed: null,
    otherFieldRows: null,
    errors: [],
  };

  const params = [HOSTNAME_FIELDS, IP_FIELDS];
  const where = [];
  const indicatorId = textOrNull(opts.indicatorId);
  if (indicatorId) {
    params.push(indicatorId);
    where.push(`h.indicator_id = $${params.length}::uuid`);
  }
  if (opts.since !== undefined && opts.since !== null) {
    const since = resolveNow(opts.since, 'getHitCoverage');
    params.push(since);
    // Bounded on `last_seen_at`, which is the column
    // `idx_indicator_hits_recent` orders on.
    where.push(`h.last_seen_at >= $${params.length}::timestamptz`);
  }

  const hitSql = `
    SELECT count(DISTINCT h.device_id) FILTER (WHERE h.matched_field = ANY($1::text[])) AS hostname_devices,
           count(DISTINCT h.device_id) FILTER (WHERE h.matched_field = ANY($2::text[])) AS ip_devices,
           count(*) FILTER (WHERE h.matched_field = ANY($1::text[]) AND h.device_id IS NULL) AS hostname_unattributed,
           count(*) FILTER (WHERE h.matched_field = ANY($2::text[]) AND h.device_id IS NULL) AS ip_unattributed,
           count(*) FILTER (WHERE NOT (h.matched_field = ANY($1::text[]) OR h.matched_field = ANY($2::text[]))) AS other_field_rows
      FROM indicator_hits h
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}`;

  try {
    const result = await pool.query(hitSql, params);
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) {
      out.errors.push('the hit coverage query returned no row');
    } else {
      out.hostnameDevices = countOrNull(row.hostname_devices);
      out.ipDevices = countOrNull(row.ip_devices);
      out.hostnameUnattributed = countOrNull(row.hostname_unattributed);
      out.ipUnattributed = countOrNull(row.ip_unattributed);
      out.otherFieldRows = countOrNull(row.other_field_rows);
    }
  } catch (err) {
    out.errors.push(err && err.message ? err.message : String(err));
  }

  // ⛔ THE DENOMINATOR IS THE ACTIVE FLEET, driven from `devices` and never from
  // the hit table. Counting distinct devices seen in `indicator_hits` would make
  // coverage 100% of whatever happened to match — a ratio of a set against
  // itself, which can never report a gap.
  try {
    const result = await pool.query('SELECT count(*) AS total FROM devices WHERE active = true');
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) out.errors.push('the fleet size query returned no row');
    else out.totalDevices = countOrNull(row.total);
  } catch (err) {
    out.errors.push(err && err.message ? err.message : String(err));
  }

  return out;
}

// ── the visualisation aggregates (v2.243.0) ─────────────────────────────────
//
// Six reads added for the trend chart, the two breakdowns and the per-indicator
// drill-down. Nothing here judges anything: `lib/engines/indicatorWatchlist.js`
// turns these rows into a day series with its three day-states and into a
// labelled axis breakdown. What this half owes is the MEASUREMENT, and an
// honest account of what it could not measure.
//
// ⛔ NO SCHEMA CHANGE AND NO NEW INDEX — the same constraint the rest of this
//    file is under. Which existing index serves which read:
//      * every `indicatorId`-SCOPED read (`getMatchSeries` with an indicator,
//        `getMatchesByFirewall`, `getMatchesByField`, `getObservedValues`) is
//        served by `idx_indicator_hits_indicator (indicator_id, hit_date DESC)`:
//        the leading column is pinned by an equality, so it is one bounded
//        index range — and in `getMatchSeries` the day bound rides on that
//        index's own second column.
//      * the UNSCOPED aggregates are SEQUENTIAL SCANS of `indicator_hits`, and
//        that is the right answer rather than a tolerated one: an aggregate
//        with no predicate cannot use an index at all, and this table is sized
//        by FINDINGS and bounded by `INDICATOR_HIT_RETENTION_DAYS` (9 rows on
//        production on 2026-12-02; 404 the day before, when a plant was still
//        in place).
//        ⛔ DO NOT ADD AN INDEX FOR THEM HERE. An index on this table costs the
//        collector's flush, which is the trade `logSearch.js` refuses on
//        `src_ip`, and the flush is what stands between a datagram and
//        permanent loss. The one change that makes this table's cost shape
//        traffic-sized rather than findings-sized is a `cidr` indicator
//        (~5.4M rows/day on `dst_ip`, measured), which is deferred behind a
//        prefix floor and a row budget — the index is THAT work's to derive,
//        together with both existing ones, as the schema's own note requires.
//      * `getArmedCounts` scans `threat_indicators` ONCE, grouped by creation
//        day, and joins that small result to at most 365 generated day rows. Its
//        cost is therefore set by the number of DAYS indicators were added on,
//        not by how many indicators there are — which matters, because a bulk
//        feed already contributes 1,265 of production's 1,266 rows on ONE day.
//        `idx_threat_indicators_enabled` cannot serve it (partial on
//        `is_enabled`, keyed on `indicator_type`) and it needs no help.
//
// ⛔ THERE IS STILL NO "UNATTRIBUTED ONLY" FILTER, for the reason the file
//    header gives: `idx_indicator_hits_device` is PARTIAL (`WHERE device_id IS
//    NOT NULL`), so nothing serves `device_id IS NULL` and inventing an index is
//    out of scope. Those rows are not unreachable — they arrive as their OWN
//    GROUP from `getMatchesByFirewall`, which is where a surface reads them.
//
// ⛔ EVERY DAY KEY IS DERIVED BY THE SHARED `isoDay()`, AND BY NOTHING ELSE.
//    A pg `DATE` arrives in node at LOCAL MIDNIGHT, so `toISOString()` names
//    the day BEFORE — the defect that drew every point of the compliance trend
//    chart a day early on this UTC+7 deployment, both ends of its caption with
//    them. CLAUDE.md's rule is that a third reader of a `DATE` column reuses one
//    of the two existing implementations rather than writing another, so this is
//    `complianceTrend.js`'s own function, imported, on both `hit_date` and
//    `created_at::date`.
//
// ⛔ THE DAY GRID IS BUILT IN JS AND THE RUNNING TOTAL IS SUMMED IN JS, AND
//    THAT WAS FORCED RATHER THAN CHOSEN — with a by-product worth keeping. The
//    natural shape is a SQL `generate_series` with `date_trunc('day', ...)` and
//    `interval '1 day'`, which is what `loadDailyVolumes` does one engine over.
//    This module may not: `tests/indicatorsRoute.test.js` scans every statement
//    in this file for a single-quoted literal and refuses one, on the grounds
//    that a quoted string in a statement HERE would be an interpolated value or
//    a sentinel — and this module uses neither. A date format string is neither
//    either, but a guard that is narrowed to admit one exception stops being a
//    guard, and the one it protects is the parameterisation of a watchlist
//    query. So the grid moved to `dayGrid()` and the cumulative count to
//    `buildArmedSeries()` — both PURE, which means the arithmetic that decides
//    the chart's coverage ramp is now testable with no database at all, where
//    inside a `generate_series` it could only have been asserted as source text.
//    ⛔ Do NOT "simplify" either back into SQL.
//
// ⛔ THE TWO SIDES AGREE BECAUSE THEY ARE THE SAME MACHINE. `(i.created_at)::date`
//    and `($1::timestamptz)::date` are evaluated in the DATABASE session's
//    TimeZone; `isoDay` and `dayGrid` work in the NODE process's local zone;
//    `hit_date` was written by the collector in that same node zone. This is the
//    alignment `CURRENT_DATE` and every fixed-HH:MM cron job in this product
//    already rely on, and CLAUDE.md's rule is that if one moves, both move.

/**
 * How far back a day series may be drawn.
 *
 * ⛔ IT IS A CORRECTNESS BOUND, NOT A PERFORMANCE ONE, and that is why it is a
 * hard clamp rather than a default. `lib/engines/indicatorHitRetention.js`
 * NEVER deletes the newest row for an (indicator, firewall) pair at any age, so
 * BEYOND the retention window a day holds survivor rows only: it would render
 * as a measured low day when the truth is that the rest was deleted. Under-
 * reporting that looks like a measurement is this codebase's signature bug, and
 * a chart is the one place nobody re-checks the arithmetic.
 *
 * ⛔ TAKEN FROM THE RETENTION ENGINE'S OWN CONSTANT, never typed as 365 here.
 * A second literal would drift the day the window moves, and it would drift
 * SILENTLY in the direction that plots deleted days.
 */
const MATCH_SERIES_MAX_DAYS = DEFAULT_INDICATOR_HIT_RETENTION_DAYS;

/**
 * The window a caller gets when it asks for none.
 *
 * ⛔ DELIBERATELY NOT THE MAXIMUM. Production holds TWO days of hits, so a
 * 365-column chart would be 363 columns of "not watched" around two of
 * evidence; the shorter default is what keeps the first screenshot legible. A
 * caller wanting more asks for it, and is clamped at the bound above.
 */
const DEFAULT_MATCH_SERIES_DAYS = 30;

/** The ceiling on distinct observed values one indicator may report at once. */
const DEFAULT_OBSERVED_LIMIT = 200;
const MAX_OBSERVED_LIMIT = 1000;

/**
 * ⛔ SHARED BY BOTH DAY READS SO THE TWO SERIES CANNOT DISAGREE ABOUT THEIR OWN
 * WINDOW. `getArmedCounts` is the honesty input for `getMatchSeries` — it says
 * how many indicators EXISTED on each day — so a chart built from a 30-day match
 * series and a 29-day armed series would carry a coverage figure for the wrong
 * day on every column, and nothing on screen could reveal it.
 *
 * ⛔ `truncatedToRetention` IS REPORTED RATHER THAN APPLIED SILENTLY. A caller
 * that asked for 400 days got 365, and a caption saying "the last 400 days" over
 * 365 days of data is a false denominator. The field name is the one
 * `buildMatchSeries` carries, so it travels through the pure engine unchanged.
 */
function resolveSeriesWindow(value) {
  const days = clampLimit(value, DEFAULT_MATCH_SERIES_DAYS, MATCH_SERIES_MAX_DAYS);
  const asked = Number(value);
  const truncatedToRetention = Number.isFinite(asked) && Math.floor(asked) > MATCH_SERIES_MAX_DAYS;
  return { days, truncatedToRetention };
}

// ── getMatchSeries ──────────────────────────────────────────────────────────

/**
 * Matches per LOCAL day, optionally for one indicator.
 *
 * ⛔ THIS FUNCTION RETURNS ONLY THE DAYS THAT HAVE ROWS, AND THAT IS THE
 * CONTRACT RATHER THAN AN OMISSION. Filling the gaps is `buildMatchSeries`'
 * job, because the FILL IS A JUDGEMENT: a day absent from this result is a
 * MEASURED ZERO if it falls after the indicator (or the watchlist) existed, and
 * `not_watched` — NO VALUE AT ALL — if it falls before. Those are opposite
 * facts, a gridded zero here would have erased the distinction before the pure
 * engine could draw it, and zero plotted as a bar standing on the axis reads as
 * "nothing happened" on a day SecVault was not looking.
 *
 * ⛔ THE BOUND IS INCLUSIVE OF TODAY AND EXCLUSIVE AT THE FAR END:
 * `hit_date > today - days` spans exactly `days` calendar days ending today. A
 * `>=` would quietly span one more and the caption's denominator would be wrong
 * by a day — small, and exactly the kind of error a chart cannot show.
 *
 * ⛔ TODAY IS INCLUDED AND IS PARTIAL. A chart drawn at 09:00 shows a short
 * final column; `loadDailyVolumes` excludes today for the opposite reason (it
 * compares days against each other and a partial day would read as a collapse),
 * and this does not, because an operator watching a live watchlist needs to see
 * a hit that landed an hour ago. The partialness is the renderer's to state.
 *
 * ⛔ `sum(hit_count)` AND `count(*)` ARE BOTH CARRIED AND MEAN DIFFERENT
 * THINGS. `matches` is the total number of matched events and the schema records
 * that a spool replay over-counts it in exactly one direction, so it reads as
 * "at least this many". `hitRows` is the number of grain rows — (firewall,
 * source, field, observed value, day) — and is EXACT. Collapsing them would
 * present an approximate figure where an exact one exists.
 *
 * @param {{query: Function}} pool
 * @param {{days?: number, indicatorId?: string, now?: Date}} [opts]
 * @returns {Promise<{ok: boolean, rows: Array<{day: string|null, matches: number|null,
 *                    hitRows: number|null}>, error: string|null, days: number,
 *                    truncatedToRetention: boolean}>}
 */
async function getMatchSeries(pool, opts = {}) {
  assertPool(pool, 'getMatchSeries');
  const now = resolveNow(opts.now, 'getMatchSeries');
  const { days, truncatedToRetention } = resolveSeriesWindow(opts.days);

  const params = [now, days];
  // The day bound is ALWAYS present, so the WHERE clause is never empty and an
  // unbounded scan of a permanent table is unreachable from here.
  const where = ['h.hit_date > ($1::timestamptz)::date - $2::int'];

  const indicatorId = textOrNull(opts.indicatorId);
  if (indicatorId) {
    params.push(indicatorId);
    where.push(`h.indicator_id = $${params.length}::uuid`);
  }

  const sql = `
    SELECT h.hit_date AS day,
           sum(h.hit_count) AS matches,
           count(*) AS hit_rows
      FROM indicator_hits h
     WHERE ${where.join(' AND ')}
     GROUP BY h.hit_date
     ORDER BY h.hit_date`;

  const failed = (error) => ({ ok: false, rows: [], error, days, truncatedToRetention });

  try {
    const result = await pool.query(sql, params);
    // ⛔ A MALFORMED DRIVER RESULT IS A FAILED READ, NOT AN EMPTY SERIES. `[]`
    // here reaches `buildMatchSeries` as "no match was recorded in this
    // window", which on a watchlist page is the reassuring reading and the one
    // an operator acts on by doing nothing.
    if (!result || !Array.isArray(result.rows)) {
      return failed('the match series query returned no rows array — treating this as a failed read, not an absence of matches');
    }
    return { ok: true, rows: result.rows.map(shapeSeriesRow), error: null, days, truncatedToRetention };
  } catch (err) {
    return failed(err && err.message ? err.message : String(err));
  }
}

function shapeSeriesRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  return {
    // ⛔ THROUGH THE SHARED `isoDay`, which reads LOCAL parts. A pg `date`
    // arrives at local midnight, so `toISOString()` here would name the day
    // before on every row — the compliance-trend defect, in the one place this
    // feature cannot afford it, since the day key is what the chart plots
    // against. An unreadable date is `null`, never a fabricated key.
    day: isoDay(r.day === undefined ? null : r.day),
    matches: matchSum(r.matches, hitRows),
    hitRows,
  };
}

// ── getArmedCounts ──────────────────────────────────────────────────────────

/**
 * How many indicators EXISTED on each day of the window.
 *
 * ⛔ THIS IS THE HONESTY INPUT FOR THE WHOLE TREND CHART AND IT IS NOT
 * DECORATION. The watchlist GREW: production's 1,266 indicators were all
 * created inside two hours on 2026-12-01, and the first hit ever recorded
 * arrived three minutes after the last of them. Without a per-day count of what
 * was on the list, a rise in matches caused purely by a BIGGER WATCHLIST reads
 * as a rise in THREAT — a confident, plausible, wrong conclusion drawn from a
 * chart, which is the hardest kind to catch because nobody re-derives a
 * picture. So the series carries the figure and the caption is required to
 * state it.
 *
 * ⛔ IT COUNTS EXISTENCE, NOT ARMEDNESS, AND THE DIFFERENCE IS STATED RATHER
 * THAN PAPERED OVER. Per-day armedness is NOT RECONSTRUCTABLE from this schema
 * and no amount of SQL changes that: `is_enabled` is a current flag with no
 * history at all, and `expires_at` is a mutable current value, so "was this
 * indicator armed on 3 November" has no answer in the database. What IS a
 * durable historical fact is `created_at`. The count is therefore an UPPER
 * BOUND on how many indicators were watching that day, and a caller must say
 * "on the watchlist", never "armed". The field keeps the frozen contract's name
 * (`armed`); this paragraph is what stops it being read as more than it is.
 *
 * ⛔ A MEASURED ZERO IS CORRECT AND LOAD-BEARING HERE. A day before the first
 * indicator was ever added genuinely had nothing on the watchlist, and that 0
 * is exactly what lets `buildMatchSeries` mark the day `not_watched` instead of
 * plotting a match count of zero. So `coalesce(sum(...), 0)` is deliberate on
 * the SQL side — and `countOrNull` still guards the JS side, so a projection
 * that lost the column reads as UNKNOWN rather than as "nothing was watching".
 * The two are not in tension: the first is an answer the database gave, the
 * second is the absence of one.
 *
 * ⛔ ONE GROUPED SCAN OF THE WATCHLIST, AND NOTHING PER-DAY IN SQL AT ALL. The
 * obvious shape — join every indicator to every generated day — is 1,266 x 365
 * today and grows with the FEED, which Phase 5 is about to multiply. The
 * statement returns one row per DAY INDICATORS WERE ADDED ON, which for a
 * curated list plus a handful of bulk loads is tiny: on production it is ONE.
 * `dayGrid()` and `buildArmedSeries()` turn that into the window.
 *
 * ⛔ A DAY BEFORE THE WINDOW OPENED STILL COUNTS, and that is the half a naive
 * implementation loses. An indicator created three months ago was on the
 * watchlist for every day of a 30-day window, so the walk below starts from the
 * rows at or before the first day rather than from zero — otherwise the ramp
 * would restart at 0 on day one of every window and the chart would report a
 * long-standing watchlist as freshly armed.
 *
 * @param {{query: Function}} pool
 * @param {{days?: number, now?: Date}} [opts]
 * @returns {Promise<{ok: boolean, rows: Array<{day: string, armed: number|null}>,
 *                    error: string|null, days: number, truncatedToRetention: boolean}>}
 */
async function getArmedCounts(pool, opts = {}) {
  assertPool(pool, 'getArmedCounts');
  const now = resolveNow(opts.now, 'getArmedCounts');
  const { days, truncatedToRetention } = resolveSeriesWindow(opts.days);

  // ⛔ `(i.created_at)::date`, NOT `date_trunc` — a cast needs no quoted field
  // name, which is what keeps this statement inside the no-literals rule the
  // module header explains. It is evaluated in the database session's zone and
  // read back through `isoDay`, which reads local parts: the same alignment
  // every other local-day key in this product depends on.
  const sql = `
    SELECT (i.created_at)::date AS created_day,
           count(*) AS added
      FROM threat_indicators i
     GROUP BY (i.created_at)::date
     ORDER BY (i.created_at)::date`;

  const failed = (error) => ({ ok: false, rows: [], error, days, truncatedToRetention });

  try {
    const result = await pool.query(sql);
    // ⛔ A FAILED READ HERE IS NOT "NOTHING WAS WATCHING". `[]` would make every
    // day of the chart `not_watched`, i.e. a chart that silently refuses to
    // report the matches it HAS — and a caller cannot tell that from a
    // watchlist nobody has armed yet unless this says so.
    if (!result || !Array.isArray(result.rows)) {
      return failed('the armed-count query returned no rows array — treating this as a failed read, not an empty watchlist');
    }
    return {
      ok: true,
      rows: buildArmedSeries(result.rows, dayGrid(now, days)),
      error: null,
      days,
      truncatedToRetention,
    };
  } catch (err) {
    return failed(err && err.message ? err.message : String(err));
  }
}

const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * The window's day keys, oldest first, ending on TODAY.
 *
 * ⛔ THE ONLY LOCAL-ZONE STEP IS `isoDay(now)`, which is the shared
 * implementation. After that the walk is pure KEY ARITHMETIC anchored at UTC
 * midnight — `complianceTrend.js`'s own `addDays` mechanism — so there is no
 * second local-day derivation here and no zone to get wrong. The UTC parts are
 * read explicitly rather than through `toISOString()`, because that call is the
 * banned one three lines from a comment explaining why, and the next reader
 * should not have to work out that it happens to be safe over a key that was
 * built at UTC midnight on purpose.
 *
 * ⛔ AN UNREADABLE CLOCK YIELDS AN EMPTY GRID, never a guessed day. `resolveNow`
 * has already refused an invalid Date, so this is the defensive branch — and an
 * empty grid reads as "no day could be placed", where one fabricated day would
 * be a column on a chart standing for nothing.
 */
function dayGrid(now, days) {
  const today = isoDay(now);
  if (!today) return [];
  const anchor = Date.parse(`${today}T00:00:00Z`);
  if (!Number.isFinite(anchor)) return [];
  const out = [];
  for (let i = days - 1; i >= 0; i -= 1) {
    const d = new Date(anchor - i * MS_PER_DAY);
    const y = d.getUTCFullYear();
    const m = String(d.getUTCMonth() + 1).padStart(2, '0');
    const day = String(d.getUTCDate()).padStart(2, '0');
    out.push(`${y}-${m}-${day}`);
  }
  return out;
}

/**
 * The running count of indicators on the watchlist, one figure per day.
 *
 * ⛔ PURE, AND EXPORTED, which is the whole reason this arithmetic is in JS. It
 * decides the chart's coverage ramp — the figure that stops a bigger watchlist
 * reading as more threat — and inside a SQL `generate_series` it could only have
 * been asserted as source text, which is the shape of guard this repo has twice
 * watched pass over an inverted one.
 *
 * ⛔ AN UNREADABLE ROW POISONS THE DAYS AT OR AFTER IT, AND SAYS SO WITH `null`.
 * A cumulative sum is only as good as its weakest input: dropping a row whose
 * `added` could not be read would silently LOWER the ramp from that day on, and
 * a flatter ramp understates coverage growth — which is the direction that makes
 * a coverage-driven rise in matches read as a rise in THREAT. So it degrades to
 * UNKNOWN rather than to a smaller number.
 *
 * ⛔ AN UNREADABLE DAY POISONS THE WHOLE SERIES, because an indicator we cannot
 * place could belong to any day in the window, including the first. Narrowing
 * that to "the days after it" would require knowing which day it was, which is
 * exactly what failed.
 *
 * ⛔ A MEASURED ZERO IS CORRECT AND LOAD-BEARING. A day before the first
 * indicator was ever added genuinely had nothing on the watchlist, and that 0 is
 * what lets `buildMatchSeries` mark the day `not_watched` instead of plotting a
 * match count of zero. It is not in tension with the nulls above: 0 is an answer
 * the database gave, `null` is the absence of one.
 */
function buildArmedSeries(rows, grid) {
  const entries = [];
  let unplaceable = false;
  for (const r of Array.isArray(rows) ? rows : []) {
    const day = isoDay(r && r.created_day !== undefined ? r.created_day : null);
    if (!day) {
      unplaceable = true;
      continue;
    }
    // ⛔ `countOrNull`, never `Number(...)`. `Number(null)` is 0 — finite, in
    // range, and completely wrong: it would report a creation day as having
    // added no indicators, which lowers every later day's figure.
    entries.push({ day, added: countOrNull(r.added) });
  }
  entries.sort((a, b) => (a.day < b.day ? -1 : a.day > b.day ? 1 : 0));

  let i = 0;
  let running = 0;
  let broken = unplaceable;
  const out = [];
  for (const day of Array.isArray(grid) ? grid : []) {
    while (i < entries.length && entries[i].day <= day) {
      if (entries[i].added === null) broken = true;
      else running += entries[i].added;
      i += 1;
    }
    out.push({ day, armed: broken ? null : running });
  }
  return out;
}

// ── getMatchesByFirewall ────────────────────────────────────────────────────

/**
 * Which firewalls the matches were seen on — INCLUDING the ones we cannot name.
 *
 * ⛔ THE `device_id IS NULL` GROUP IS THE POINT, NOT AN EDGE CASE. An unmanaged
 * firewall logging to SecVault whose traffic matched an indicator is a FINDING:
 * it is the sender we know least about, and it is the one an inner join would
 * silently drop. `GROUP BY h.device_id` over a LEFT JOIN gives it its own row
 * with `deviceId: null`, which `summariseMatchAxis` carries as `unattributed`
 * and may never drop. Production reports 0 such rows today; that is a
 * measurement of this fleet on one afternoon, not a property of the feature.
 *
 * ⛔ THE JOIN IS LEFT FOR A SECOND, INDEPENDENT REASON TOO. `indicator_hits.
 * device_id` is `ON DELETE SET NULL`, so retiring a firewall turns its hits into
 * unattributed ones rather than destroying them — exactly the rows that must
 * still be reported.
 *
 * ⛔ `deviceName` IS DECORATION AND `deviceId` IS THE FACT. A managed firewall
 * with an empty name is still an attribution, so nothing downstream may derive
 * "unattributed" from the name — the rule `shapeHitRow` already states.
 *
 * ⛔ THE ORDER IS FULLY DETERMINISTIC, ending on the group key itself. An
 * unstable order would reshuffle a bar chart between two loads of the same page
 * for no reason an operator could explain, and `NULLS LAST` keeps the
 * unattributed group out of first place purely on sort mechanics rather than on
 * its size.
 *
 * ⛔ UNBOUNDED IN TIME, bounded by retention. There is no `days` here because
 * the question is "where has this indicator ever been seen", and the table's own
 * retention is the window.
 *
 * @param {{query: Function}} pool
 * @param {{indicatorId?: string}} [opts]
 * @returns {Promise<{ok: boolean, rows: Array<{deviceId: string|null, deviceName: string|null,
 *                    matches: number|null, hitRows: number|null}>, error: string|null}>}
 */
async function getMatchesByFirewall(pool, opts = {}) {
  assertPool(pool, 'getMatchesByFirewall');

  const params = [];
  const where = [];
  const indicatorId = textOrNull(opts.indicatorId);
  if (indicatorId) {
    params.push(indicatorId);
    where.push(`h.indicator_id = $${params.length}::uuid`);
  }

  const sql = `
    SELECT h.device_id,
           d.name AS device_name,
           sum(h.hit_count) AS matches,
           count(*) AS hit_rows
      FROM indicator_hits h
      LEFT JOIN devices d ON d.id = h.device_id
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
     GROUP BY h.device_id, d.name
     ORDER BY sum(h.hit_count) DESC NULLS LAST,
              count(*) DESC,
              d.name ASC NULLS LAST,
              h.device_id ASC NULLS LAST`;

  try {
    const result = await pool.query(sql, params);
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        rows: [],
        error: 'the by-firewall breakdown returned no rows array — treating this as a failed read, not an absence of matches',
      };
    }
    return { ok: true, rows: result.rows.map(shapeFirewallRow), error: null };
  } catch (err) {
    return { ok: false, rows: [], error: err && err.message ? err.message : String(err) };
  }
}

function shapeFirewallRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  const deviceId = r.device_id === undefined ? null : r.device_id;
  return {
    deviceId,
    deviceName: r.device_name === undefined ? null : r.device_name,
    matches: matchSum(r.matches, hitRows),
    hitRows,
  };
}

// ── getMatchesByField ───────────────────────────────────────────────────────

/**
 * Which MATCHING AXIS actually produced evidence.
 *
 * ⛔ THIS IS THE MOST VALUABLE BREAKDOWN ON THE PAGE AND THE REASON IS HONESTY,
 * NOT CURIOSITY. Only 7 of 17 firewalls send hostname-bearing logs, and Palo
 * Alto logs no plain-allow URL row at all — so a watchlist full of DOMAINS over
 * a fleet that logs no hostnames produces SILENCE THAT LOOKS LIKE SAFETY. This
 * read is what says which axis the silence came from. Measured on production
 * 2026-12-02: `src_ip` 14 matches over 8 rows, `url_hostname` 1 over 1, `dst_ip`
 * ZERO.
 *
 * ⛔ A FIELD WITH NO ROWS DOES NOT APPEAR, BY CONSTRUCTION, AND A CONSUMER MUST
 * NOT READ ITS ABSENCE AS UNMEASURED. `GROUP BY` emits only groups that exist,
 * so on `ok: true` an absent `dst_ip` is a MEASURED ZERO — nothing matched on
 * that axis. Completing the vocabulary is the pure engine's job, because the
 * vocabulary is `MATCHED_FIELDS` and belongs with the matcher; inventing zero
 * rows here would make an unreadable table and a clean axis identical, which is
 * the one distinction this file exists to preserve.
 *
 * ⛔ `indicators` COUNTS DISTINCT INDICATOR IDS, which is only interesting
 * UNSCOPED: with an `indicatorId` filter it is 1 wherever the axis fired at all.
 * It is carried in both shapes rather than conditionally, because a field that
 * appears and disappears with the filter is how a renderer ends up with
 * `undefined` in a tooltip.
 *
 * ⛔ THE TWO COVERAGE FIGURES THIS FEEDS MAY NEVER BE AVERAGED.
 * `coverageNote().blended` is permanently `null` and a test pins it; hostname
 * matching reached ONE firewall and IP matching THREE in the same window, so a
 * single blended number would be reassuring about the weaker half. Nothing here
 * supplies anything a blend could be computed from, and a chart must not add
 * one.
 *
 * @param {{query: Function}} pool
 * @param {{indicatorId?: string}} [opts]
 * @returns {Promise<{ok: boolean, rows: Array<{matchedField: string|null, matches: number|null,
 *                    hitRows: number|null, indicators: number|null}>, error: string|null}>}
 */
async function getMatchesByField(pool, opts = {}) {
  assertPool(pool, 'getMatchesByField');

  const params = [];
  const where = [];
  const indicatorId = textOrNull(opts.indicatorId);
  if (indicatorId) {
    params.push(indicatorId);
    where.push(`h.indicator_id = $${params.length}::uuid`);
  }

  const sql = `
    SELECT h.matched_field,
           sum(h.hit_count) AS matches,
           count(*) AS hit_rows,
           count(DISTINCT h.indicator_id) AS indicators
      FROM indicator_hits h
      ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
     GROUP BY h.matched_field
     ORDER BY sum(h.hit_count) DESC NULLS LAST,
              count(*) DESC,
              h.matched_field ASC`;

  try {
    const result = await pool.query(sql, params);
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        rows: [],
        error: 'the by-field breakdown returned no rows array — treating this as a failed read, not an absence of matches',
      };
    }
    return { ok: true, rows: result.rows.map(shapeFieldRow), error: null };
  } catch (err) {
    return { ok: false, rows: [], error: err && err.message ? err.message : String(err) };
  }
}

function shapeFieldRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  return {
    matchedField: r.matched_field === undefined ? null : r.matched_field,
    matches: matchSum(r.matches, hitRows),
    hitRows,
    indicators: countOrNull(r.indicators),
  };
}

// ── getIndicatorById ────────────────────────────────────────────────────────

/**
 * One indicator, shaped EXACTLY as the list shapes it.
 *
 * ⛔ IT GOES THROUGH `shapeIndicatorRow` AND CARRIES THE SAME ROLL-UP, so the
 * detail page and the list row are the same object. A detail page built from a
 * thinner projection would make `isArmed`, `isExpired` or `hitRows` read as
 * absent on the one screen an operator opens to check them — and
 * `shapeIndicatorRow`'s `=== true` guards fail toward NOT armed, so a forgotten
 * column would quietly report an armed indicator as disarmed.
 *
 * ⛔ `ok: true` WITH `row: null` IS "NO SUCH INDICATOR"; `ok: false` IS "WE
 * COULD NOT LOOK". Those are the two answers the page needs to tell apart: the
 * first is an EmptyState saying the indicator is not on the watchlist (the
 * precedent `/compliance/controls/[slug]` sets — a curated list legitimately
 * loses entries while links to them survive), and the second is a read-failure
 * banner. Collapsing them would tell an operator a watched indicator had been
 * removed because a query timed out.
 *
 * ⛔ A MALFORMED ID IS REPORTED AS UNREADABLE, NOT AS ABSENT, and that is
 * deliberate. `$2::uuid` on a non-uuid raises 22P02, which lands in the catch
 * and returns `ok: false` — the same thing `deleteIndicator` does with a blank
 * id. The alternative is a uuid-shape test in JS answering "definitely not on
 * the watchlist" without asking the database, and this file does not
 * manufacture verdicts it did not measure. The visible cost is that a typo'd
 * URL reads as a read failure rather than as a missing indicator; the direction
 * is the safe one.
 *
 * ⛔ THE CLOCK IS A PARAMETER, exactly as the list's is, so `is_armed` and
 * `is_expired` are pinnable — the reason `INDICATOR_SELECT_SQL` takes one, and
 * the only way a test can prove an expired indicator reports as expired.
 *
 * @param {{query: Function}} pool
 * @param {string} id
 * @param {{now?: Date}} [opts]
 * @returns {Promise<{ok: boolean, row: object|null, error: string|null}>}
 */
async function getIndicatorById(pool, id, opts = {}) {
  assertPool(pool, 'getIndicatorById');
  const now = resolveNow(opts.now, 'getIndicatorById');

  if (typeof id !== 'string' || !id.trim()) {
    // ⛔ NOT `row: null` WITH `ok: true`. An absent id is a wiring fault in the
    // caller, and answering "that indicator is not on the watchlist" would send
    // an operator looking for a row that was never asked for.
    return { ok: false, row: null, error: 'an indicator id is required' };
  }

  const sql = `
    SELECT i.id,
           i.indicator_type,
           i.value,
           i.value_normalised,
           i.label,
           i.source,
           i.reference,
           i.severity,
           i.is_enabled,
           i.expires_at,
           i.created_by,
           i.created_at,
           (${ARMED_PREDICATE_SQL}) AS is_armed,
           (${EXPIRED_PREDICATE_SQL}) AS is_expired,
           h.hit_rows,
           h.total_matches,
           h.distinct_firewalls,
           h.unattributed_rows,
           h.last_seen_at
      FROM threat_indicators i
      LEFT JOIN LATERAL (
        SELECT count(*) AS hit_rows,
               sum(x.hit_count) AS total_matches,
               count(DISTINCT x.device_id) AS distinct_firewalls,
               count(*) FILTER (WHERE x.device_id IS NULL) AS unattributed_rows,
               max(x.last_seen_at) AS last_seen_at
          FROM indicator_hits x
         WHERE x.indicator_id = i.id
      ) h ON TRUE
     WHERE i.id = $2::uuid`;

  try {
    const result = await pool.query(sql, [now, id.trim()]);
    if (!result || !Array.isArray(result.rows)) {
      return {
        ok: false,
        row: null,
        error: 'the indicator lookup returned no rows array — treating this as a failed read, not a missing indicator',
      };
    }
    const row = result.rows[0];
    // ⛔ NO ROW IS A MEASURED ABSENCE: the statement ran against a primary key
    // and matched nothing, which is a fact about the ID rather than about the
    // database.
    if (!row) return { ok: true, row: null, error: null };
    return { ok: true, row: shapeIndicatorRow(row), error: null };
  } catch (err) {
    return { ok: false, row: null, error: err && err.message ? err.message : String(err) };
  }
}

// ── getObservedValues ───────────────────────────────────────────────────────

/**
 * The distinct values one indicator actually matched.
 *
 * ⛔ BOUNDED, AND THE BOUND IS NOT A PRECAUTION — IT IS THE MEASURED REASON THE
 * INEXACT TYPES WERE A SEPARATE PHASE. One `domain_suffix` indicator matches
 * every subdomain beneath its apex, so a single DGA domain can produce thousands
 * of distinct observed values; production's `google.com` suffix already reached
 * 4 distinct subdomains over 74 matches, and a `clients` prefix reached 4 across
 * TWO parent domains. An unbounded DISTINCT here is a page that gets slower the
 * more interesting the indicator is.
 *
 * ⛔ AND THE BOUND IS DISCLOSED. `truncated` is computed from a `limit + 1`
 * PROBE — a row we asked for, never showed, and used only as evidence that more
 * exist. `PER_SOURCE_CAP`'s rule: a truncated list that looks complete is the
 * more insidious failure, because the operator works to the bottom of it and
 * believes they are finished. On a list of what an indicator matched, that
 * belief is "these are all the hosts involved".
 *
 * ⛔ `indicatorId` IS REQUIRED, which is both a correctness and a cost
 * decision. Unscoped, this is a DISTINCT over every observed value the whole
 * fleet ever matched — unbounded cardinality, a sequential scan, and an answer
 * nobody asked: the question "which values did THIS indicator match" is the only
 * one the grain supports. Scoped, it is one bounded range of
 * `idx_indicator_hits_indicator`.
 *
 * ⛔ THE UNATTRIBUTED COUNT RIDES ALONG RATHER THAN BEING FOLDED IN.
 * `count(DISTINCT device_id)` skips NULLs in PostgreSQL, which is correct — we
 * cannot name an unmanaged sender's firewall, so it cannot enter a count OF
 * firewalls — so `unattributedRows` carries what those nulls represent and a
 * surface can say "plus N not attributed to a managed firewall" instead of
 * quietly under-reporting reach.
 *
 * @param {{query: Function}} pool
 * @param {{indicatorId?: string, limit?: number}} [opts]
 * @returns {Promise<{ok: boolean, rows: object[], error: string|null,
 *                    truncated: boolean, limit: number}>}
 */
async function getObservedValues(pool, opts = {}) {
  assertPool(pool, 'getObservedValues');
  const limit = clampLimit(opts.limit, DEFAULT_OBSERVED_LIMIT, MAX_OBSERVED_LIMIT);

  const failed = (error) => ({ ok: false, rows: [], error, truncated: false, limit });

  const indicatorId = textOrNull(opts.indicatorId);
  if (!indicatorId) {
    // ⛔ REFUSED, NOT WIDENED. Dropping the filter would return the whole
    // fleet's observed values under a heading naming one indicator, which is a
    // filter that reads as a narrowing while answering a different question.
    return failed('an indicator id is required — this read is deliberately per-indicator, never fleet-wide');
  }

  const params = [indicatorId, limit + 1];

  const sql = `
    SELECT h.observed_value,
           h.matched_field,
           sum(h.hit_count) AS matches,
           count(*) AS hit_rows,
           count(DISTINCT h.device_id) AS distinct_firewalls,
           count(*) FILTER (WHERE h.device_id IS NULL) AS unattributed_rows,
           min(h.first_seen_at) AS first_seen_at,
           max(h.last_seen_at) AS last_seen_at
      FROM indicator_hits h
     WHERE h.indicator_id = $1::uuid
     GROUP BY h.observed_value, h.matched_field
     ORDER BY sum(h.hit_count) DESC NULLS LAST,
              count(*) DESC,
              h.observed_value ASC,
              h.matched_field ASC
     LIMIT $2::int`;

  try {
    const result = await pool.query(sql, params);
    if (!result || !Array.isArray(result.rows)) {
      return failed('the observed-value query returned no rows array — treating this as a failed read, not an absence of matches');
    }
    // ⛔ MEASURED FROM THE PROBE, never hardcoded and never inferred from a page
    // that happens to be full. The probe row is dropped before shaping, so it
    // can never be rendered.
    const truncated = result.rows.length > limit;
    const rows = (truncated ? result.rows.slice(0, limit) : result.rows).map(shapeObservedRow);
    return { ok: true, rows, error: null, truncated, limit };
  } catch (err) {
    return failed(err && err.message ? err.message : String(err));
  }
}

function shapeObservedRow(r) {
  const hitRows = countOrNull(r.hit_rows);
  return {
    observedValue: r.observed_value === undefined ? null : r.observed_value,
    // ⛔ GROUPED WITH THE VALUE, because `matched_field` is part of the grain:
    // `clients2.google.com` was recorded under TWO indicators and the same
    // hostname can arrive on more than one axis. Collapsing the pair would sum
    // two different measurements into one row.
    matchedField: r.matched_field === undefined ? null : r.matched_field,
    matches: matchSum(r.matches, hitRows),
    hitRows,
    distinctFirewalls: countOrNull(r.distinct_firewalls),
    unattributedRows: countOrNull(r.unattributed_rows),
    firstSeenAt: r.first_seen_at === undefined ? null : r.first_seen_at,
    lastSeenAt: r.last_seen_at === undefined ? null : r.last_seen_at,
  };
}

// ── the one performance ceiling this layer owns ──────────────────────────────
//
// ⛔ `hostname_prefix` IS THE ONE TYPE WHOSE COST IS LINEAR IN THE LIST LENGTH.
// It is not a set lookup and cannot be made into one, so every hostname-bearing
// event is tested against EVERY armed prefix. `lib/syslog/indicatorMatch.js`
// states the arithmetic and the maximum: 910k hostname-bearing events/day
// against 500 prefixes is ~91 s CPU/day (~0.1% of one core); 5,000 is ~15
// minutes, at which point what degrades is per-flush LATENCY, and the flush is
// what stands between a datagram and permanent loss.
//
// ⛔ THE MATCHER DELIBERATELY DOES NOT ENFORCE IT, and says where enforcement
// belongs: "in the store's creation-time validation, where the operator is
// standing and can be told". Disarming an indicator somebody already entered
// would be a silent FALSE NEGATIVE — the failure that whole module exists to
// avoid — so the refusal has to happen at the door, once, to a person who can
// act on it. This is that door.
const PREFIX_CEILING = 500;

// ⛔ FROM THE MATCHER'S OWN VOCABULARY, never a typed literal. A type renamed
// there and spelled out here would silently stop counting, and the ceiling
// would become a guard that cannot fire.
const HOSTNAME_PREFIX_TYPE = INDICATOR_TYPES.HOSTNAME_PREFIX;

/**
 * Would this new prefix indicator push the armed list past its stated maximum?
 *
 * ⛔ IT COUNTS **ARMED** PREFIXES, not all of them, and it uses the shared
 * predicate to decide. The collector only loads armed rows, so a disabled or
 * lapsed prefix costs the hot path nothing and must not count against a budget
 * it does not spend — otherwise an operator who correctly disabled ten old
 * prefixes would still be refused the eleventh.
 *
 * ⛔ IT COUNTS ONLY `hostname_prefix`. The other three types are set lookups
 * whose cost does not grow with the list, so a fleet-wide indicator count would
 * refuse an exact `domain` for a cost nothing incurs.
 *
 * ⛔ **IT FAILS OPEN.** An unreadable count returns `null` and the caller
 * proceeds. This is an ingest-COST guard, not a security boundary: wrongly
 * allowing one indicator over a soft ceiling costs a fraction of a core, and
 * wrongly refusing one means an operator cannot add an IOC during an incident.
 * The licence guard one file over makes the same call for the same reason, and
 * the RBAC guard beside it makes the opposite one — the difference is whether
 * the question is "may you" or "what does it cost".
 *
 * ⛔ The clock is a PARAMETER, never `now()`, so a test can prove a lapsed
 * prefix stops counting — the same reason `INDICATOR_SELECT_SQL` takes one.
 * Served by `idx_threat_indicators_enabled (indicator_type) WHERE is_enabled`.
 */
async function countArmedPrefixes(pool, now) {
  try {
    const result = await pool.query(
      `SELECT count(*) AS armed_prefixes
         FROM threat_indicators i
        WHERE i.indicator_type = $2::text
          AND ${ARMED_PREDICATE_SQL}`,
      [now, HOSTNAME_PREFIX_TYPE]
    );
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    return row ? countOrNull(row.armed_prefixes) : null;
  } catch {
    return null;
  }
}

// ── createIndicator ─────────────────────────────────────────────────────────

// The three fields a storable indicator cannot do without, named as the
// validator names them.
//
// ⛔ ASSERTED BEFORE THE INSERT, so a validator whose shape changed is a
// readable refusal rather than a PostgreSQL 23502 naming a column the caller
// never typed. All three are NOT NULL in the schema, so the failure would be
// loud either way — what this buys is a message that says which field went
// missing, which is the difference between a five-minute fix and a session
// spent reading SQL.
//
// ⛔ `indicatorType`, NOT `type` — the INPUT field is `type` (that is what the
// form posts and what an unknown value is refused by name for), and the
// validator's NORMALISED output renames it to match the column. The two are
// deliberately not assumed to agree: this was verified by calling the real
// validator rather than inferred from the input shape, and getting it wrong
// would have bound NULL into `indicator_type`.
const REQUIRED_NORMALISED = Object.freeze(['indicatorType', 'value', 'valueNormalised']);

/**
 * Add one indicator.
 *
 * ⛔ VALIDATION IS THE ENGINE'S, NOT A SECOND OPINION. `validateIndicatorInput`
 * reuses the matcher's own `normaliseIndicatorValue`, so a value this accepts is
 * a value the collector can actually match. A second normaliser here is how an
 * indicator gets stored, counted as armed, and never fires — armed-and-inert,
 * which is the worst state this feature has, because the screen says it is
 * watching.
 *
 * ⛔ `created_by` IS `who`, FROM THE SESSION. The route passes it; this function
 * never reads an author out of `input`, and a test pins that the INSERT's
 * parameters do not come from the body for that column.
 *
 * @param {{query: Function}} pool
 * @param {object} input       the form's fields
 * @param {string|null} who    session identity — NEVER from the request body
 * @returns {Promise<{ok: boolean, id: string|null, error: string|null,
 *                    conflict: boolean, errors: object|null, existing: object|null}>}
 */
async function createIndicator(pool, input, who, opts = {}) {
  assertPool(pool, 'createIndicator');
  const now = resolveNow(opts.now, 'createIndicator');

  const verdict = validateIndicatorInput(input, { types: allowedTypes() });
  if (!verdict || !verdict.ok) {
    return {
      ok: false,
      id: null,
      error: 'this indicator cannot be stored as entered',
      conflict: false,
      errors: (verdict && verdict.errors) || null,
      existing: null,
    };
  }
  const n = verdict.normalised;
  const shortfall = missingNormalised(n);
  if (shortfall) {
    // ⛔ LOUD, and it names the fields. A normalised object missing one of
    // these would otherwise bind NULL into a NOT NULL column and surface as a
    // 23502 about `value_normalised`, which tells the operator nothing and the
    // next session even less.
    return {
      ok: false,
      id: null,
      error: `this indicator could not be prepared for storage (missing: ${shortfall.join(', ')})`,
      conflict: false,
      errors: null,
      existing: null,
    };
  }

  // ⛔ THE CEILING IS CHECKED AFTER VALIDATION AND BEFORE THE INSERT. After,
  // because spending a COUNT on input that was never storable is waste; before,
  // because the alternative to refusing at the door is disarming an indicator
  // later, silently.
  //
  // ⛔ ONLY WHEN THE NEW ROW WOULD BE ARMED. An operator adding a prefix
  // switched off — to enable during a maintenance window — spends none of the
  // collector's budget. A new row carrying a past `expiresAt` IS counted, which
  // over-states by exactly one and is the direction that refuses rather than
  // mis-measures; the armed-ness of the EXISTING rows is decided in SQL against
  // the parameter, never in node.
  if (n.indicatorType === HOSTNAME_PREFIX_TYPE && n.isEnabled !== false) {
    const armedPrefixes = await countArmedPrefixes(pool, now);
    if (armedPrefixes !== null && armedPrefixes >= PREFIX_CEILING) {
      return {
        ok: false,
        id: null,
        error: `This build matches at most ${PREFIX_CEILING} hostname prefixes at once, and `
          + `${armedPrefixes} are already armed. Prefix matching tests every hostname-bearing `
          + 'event against every prefix on the list, so past this point what suffers is the '
          + 'collector\'s flush latency — and a slow flush is how a datagram is lost rather than '
          + 'stored. Disable or let a prefix expire to make room; nothing already found is '
          + 'affected.',
        conflict: false,
        errors: { type: `at the ${PREFIX_CEILING}-prefix maximum (${armedPrefixes} armed)` },
        existing: null,
      };
    }
  }

  const sql = `
    INSERT INTO threat_indicators
      (indicator_type, value, value_normalised, label, source, reference, severity, is_enabled, expires_at, created_by)
    VALUES ($1::text, $2::text, $3::text, $4::text, $5::text, $6::text, $7::text, $8::boolean, $9::timestamptz, $10::text)
    RETURNING id`;
  const params = [
    n.indicatorType,
    n.value,
    n.valueNormalised,
    textOrNull(n.label),
    textOrNull(n.source),
    textOrNull(n.reference),
    // ⛔ `severity` passes through as given, including null. NULL MEANS UNRATED
    // and the schema says never to default it: an IOC list frequently publishes
    // no severity, and inventing one is a fabricated fact in a column nobody
    // would think to check.
    n.severity === undefined ? null : n.severity,
    // An absent `isEnabled` arms the indicator, which matches the column's own
    // DEFAULT TRUE: somebody adding an indicator means it to watch. Only an
    // explicit `false` disarms it.
    n.isEnabled === false ? false : true,
    n.expiresAt === undefined ? null : n.expiresAt,
    textOrNull(who),
  ];

  try {
    const result = await pool.query(sql, params);
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row || !row.id) {
      return {
        ok: false,
        id: null,
        error: 'the indicator was not returned after insert — treating this as a failed write',
        conflict: false,
        errors: null,
        existing: null,
      };
    }
    return { ok: true, id: row.id, error: null, conflict: false, errors: null, existing: null };
  } catch (err) {
    if (!isDuplicateIndicator(err)) {
      return {
        ok: false,
        id: null,
        error: describeWriteFailure(err),
        conflict: false,
        errors: null,
        existing: null,
      };
    }
    // ⛔ THE CONFLICT IS ON `value_normalised`, SO THE MESSAGE HAS TO NAME THE
    // ROW RATHER THAN THE TEXT. Two spellings of one indicator collide here —
    // that is what the split column is for — so telling the operator "that
    // value already exists" when they typed something different reads as a
    // bug. The lookup is BEST EFFORT: if it fails we still return the conflict,
    // because degrading a 409 into a 500 to protest a failed label read would
    // be the worse answer.
    const existing = await findByNormalised(pool, n.indicatorType, n.valueNormalised);
    return {
      ok: false,
      id: null,
      error: existing
        ? `this ${n.indicatorType} is already on the watchlist as "${existing.value}"`
        : `this ${n.indicatorType} is already on the watchlist`,
      conflict: true,
      errors: null,
      existing,
    };
  }
}

function allowedTypes() {
  // ⛔ FROM THE ENGINE'S OWN ORDERED META, which is itself derived by iterating
  // the matcher's INDICATOR_TYPES. Passing an explicit list makes this call site
  // independent of the engine's default, and `cidr` is absent there because it
  // was measured and refused — ~5.4M rows/day on `dst_ip` — so it cannot be
  // smuggled in from here.
  return Array.isArray(INDICATOR_TYPE_META) ? INDICATOR_TYPE_META.map((m) => m && m.type).filter(Boolean) : [];
}

function missingNormalised(n) {
  if (!n || typeof n !== 'object') return [...REQUIRED_NORMALISED];
  const missing = REQUIRED_NORMALISED.filter((f) => typeof n[f] !== 'string' || !n[f].trim());
  return missing.length ? missing : null;
}

/** Never leaks an `undefined` into a user-visible sentence. */
function describeWriteFailure(err) {
  const msg = err && err.message ? err.message : String(err);
  if (err && err.code) return `${msg} (database error ${err.code}, constraint ${constraintNameOf(err)})`;
  return msg;
}

async function findByNormalised(pool, type, valueNormalised) {
  try {
    const result = await pool.query(
      `SELECT id, indicator_type, value, label, is_enabled
         FROM threat_indicators
        WHERE indicator_type = $1::text AND value_normalised = $2::text`,
      [type, valueNormalised]
    );
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) return null;
    return {
      id: row.id,
      type: row.indicator_type,
      value: row.value,
      label: row.label === undefined ? null : row.label,
      isEnabled: row.is_enabled === true,
    };
  } catch {
    // ⛔ Swallowed ON PURPOSE and ONLY here. This read exists to improve a
    // refusal message that is already correct without it; the caller is told
    // `conflict: true` either way, so nothing about the verdict depends on it.
    return null;
  }
}

// ── updateIndicator ─────────────────────────────────────────────────────────

// Patchable columns, and nothing else. `created_by`, `created_at`,
// `value_normalised` and `id` are absent deliberately — see below.
//
// ⛔ THIS TABLE DECIDES WHICH COLUMNS MAY MOVE. IT DOES NOT JUDGE VALUES, AND
// IT USED TO BE THE ONLY THING IN THE PATH THAT LOOKED AT THEM AT ALL — with
// per-field `read` coercions that quietly accepted whatever arrived: a bad
// severity stored verbatim past the allow-list, an unreadable expiry handed
// straight to a `::timestamptz` bind (a 500 carrying the driver's message), and
// `v === true` DISARMING an indicator on `"true"` while reporting success. The
// values are now judged by `validateIndicatorPatch` in the pure engine, which
// is the create path's own validator, so POST and PATCH cannot disagree about
// what a severity or an expiry is. `read` is gone: the normalised value is
// taken as given, because a coercion here would be a second opinion over the
// one that just ran.
const PATCHABLE = Object.freeze({
  label: { column: 'label', cast: 'text' },
  source: { column: 'source', cast: 'text' },
  reference: { column: 'reference', cast: 'text' },
  severity: { column: 'severity', cast: 'text' },
  isEnabled: { column: 'is_enabled', cast: 'boolean' },
  expiresAt: { column: 'expires_at', cast: 'timestamptz' },
});

/**
 * Enable, disable or edit one indicator.
 *
 * ⛔ `is_enabled = false` IS THE HEADLINE USE AND IS THE SCHEMA'S OWN
 * ALTERNATIVE TO DELETE, because `indicator_hits.indicator_id` is ON DELETE
 * RESTRICT and the evidence outlives the tidy-up. The collector filters on this
 * column at load time, so disabling takes effect on its next refresh with no
 * evidence destroyed.
 *
 * ⛔ THE VALUE ITSELF IS NOT PATCHABLE HERE, and that is a refusal rather than
 * an omission. Changing `value` means re-deriving `value_normalised` through the
 * matcher's normaliser, and the rows in `indicator_hits` already attributed to
 * this id were found by matching the OLD value — so an in-place edit would
 * silently re-label existing evidence as having matched something it never did.
 * A different value is a different indicator: add it, and disable this one.
 *
 * ⛔ `created_by` IS NEVER IN THE SET LIST. It records who ADDED the indicator;
 * an editor is a different person, and overwriting it would destroy the original
 * attribution with no error anywhere. `threat_indicators` has no `updated_by`
 * column and this phase may not add one, so `who` is accepted — the signature is
 * frozen and a caller must not be able to believe attribution is being stored
 * here — and is NOT written. The editor's identity is recorded in `activity_log`
 * by the route, which is where every other operator action in this product goes.
 *
 * @param {{query: Function}} pool
 * @param {string} id
 * @param {object} patch
 * @param {string|null} who   accepted, deliberately NOT stored — see above
 * @returns {Promise<{ok: boolean, row: object|null, error: string|null,
 *                    notFound: boolean, conflict: boolean, changed: string[]}>}
 */
async function updateIndicator(pool, id, patch, who) {
  assertPool(pool, 'updateIndicator');
  // `who` is intentionally unused for storage. Referenced so that neither a
  // linter nor a reader can mistake the parameter for dead weight.
  void who;

  if (typeof id !== 'string' || !id.trim()) {
    return { ok: false, row: null, error: 'an indicator id is required', notFound: false, conflict: false, changed: [] };
  }
  const body = patch && typeof patch === 'object' && !Array.isArray(patch) ? patch : null;
  if (!body) {
    return { ok: false, row: null, error: 'a patch object is required', notFound: false, conflict: false, changed: [] };
  }

  // ⛔ WHICH COLUMNS MAY MOVE IS DECIDED FIRST, and separately from whether
  // their VALUES are acceptable, because the two refusals send the operator to
  // different places: one says "that field cannot be changed here", the other
  // says "that value is not a date". Judging the shape first also means a
  // typo'd key can never be reported as a bad value.
  const rejected = [];
  for (const key of Object.keys(body)) {
    if (!Object.prototype.hasOwnProperty.call(PATCHABLE, key)) {
      // ⛔ AN UNKNOWN FIELD IS REFUSED BY NAME, never ignored. Silently dropping
      // it reports success over a change that did not happen — and on this
      // table the field somebody will try is `value`, whose refusal above is
      // the one that protects existing evidence from being re-labelled.
      rejected.push(key);
    }
  }
  if (rejected.length) {
    return {
      ok: false,
      row: null,
      error: `these fields cannot be changed on an existing indicator: ${rejected.join(', ')}`,
      notFound: false,
      conflict: false,
      changed: [],
      errors: null,
    };
  }

  // ⛔ THE VALUES ARE JUDGED BY THE CREATE PATH'S OWN VALIDATOR, AND UNTIL NOW
  // THEY WERE NOT JUDGED AT ALL. `errors` is the same per-field object
  // `validateIndicatorInput` returns, so the route can answer a named 400 by
  // testing for its PRESENCE rather than by sniffing substrings out of an error
  // sentence — which is how an unreadable expiry used to reach a 500 carrying
  // the driver's own message.
  const judged = validateIndicatorPatch(body);
  if (!judged.ok) {
    return {
      ok: false,
      row: null,
      error: 'one or more values could not be accepted',
      notFound: false,
      conflict: false,
      changed: [],
      errors: judged.errors,
    };
  }

  const sets = [];
  const params = [];
  const changed = [];
  for (const key of Object.keys(body)) {
    const spec = PATCHABLE[key];
    // The NORMALISED value, taken as given: a coercion here would be a second
    // opinion over the judgement that just ran.
    params.push(judged.normalised[key]);
    sets.push(`${spec.column} = $${params.length}::${spec.cast}`);
    changed.push(key);
  }
  if (!sets.length) {
    return { ok: false, row: null, error: 'no changeable field was supplied', notFound: false, conflict: false, changed: [], errors: null };
  }

  params.push(id);
  const sql = `
    UPDATE threat_indicators
       SET ${sets.join(', ')}
     WHERE id = $${params.length}::uuid
    RETURNING id, indicator_type, value, value_normalised, label, source, reference,
              severity, is_enabled, expires_at, created_by, created_at`;

  try {
    const result = await pool.query(sql, params);
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) {
      // ⛔ NO ROW IS `notFound`, NOT A FAILED WRITE. The UPDATE ran and matched
      // nothing, which is a fact about the id — a 404, not a 500.
      return { ok: false, row: null, error: 'no such indicator', notFound: true, conflict: false, changed: [] };
    }
    return { ok: true, row: shapeIndicatorRow(row), error: null, notFound: false, conflict: false, changed };
  } catch (err) {
    if (isDuplicateIndicator(err)) {
      // Reachable in principle — the unique constraint covers
      // (indicator_type, value_normalised) and neither is patchable here, so
      // nothing this function writes can collide today. Handled anyway, because
      // "not reachable today" is not the standard a 500-vs-409 decision is held
      // to, and the patchable set may grow.
      return {
        ok: false,
        row: null,
        error: 'another indicator already holds that type and value',
        notFound: false,
        conflict: true,
        changed: [],
      };
    }
    return { ok: false, row: null, error: describeWriteFailure(err), notFound: false, conflict: false, changed: [] };
  }
}

// ── deleteIndicator ─────────────────────────────────────────────────────────

/**
 * Remove one indicator — or refuse, by name, because its evidence is permanent.
 *
 * ⛔ IT MUST NOT 500, AND THE GUARD IS THE CATCH RATHER THAN A PRE-CHECK. A
 * `SELECT count(*)` before the DELETE is check-then-act: the collector flushes
 * every two seconds, so a hit can land between the count and the statement, and
 * the operator would then get the raw FK error the count was supposed to
 * prevent. The DELETE is attempted and the named 23503 IS the answer, so there
 * is no window at all. The count is read only AFTER the refusal, to say how much
 * evidence is at stake.
 *
 * ⛔ THE DATABASE'S REFUSAL IS FINAL, AND THE ENGINE ONLY SUPPLIES THE
 * SENTENCE. `restricted: true` is a LITERAL here, not a derivation:
 * `deleteRefusal` is asked for the wording and is structurally unable to return
 * a verdict (see `refusalSentenceFor`). It legitimately answers `allowed: true`
 * for `hitCount: 0`, which is reachable the moment the post-refusal count fails
 * or reads zero — and letting a derived opinion overrule an EXECUTED statement
 * is how a guard that fired gets reported as a guard that passed.
 *
 * ⛔ A 23503 NAMING A DIFFERENT CONSTRAINT IS NOT THIS CASE and is reported as
 * an ordinary failure. `indicator_hits_device_id_fkey` shares a prefix with the
 * one that matters, so the comparison is equality on the full name.
 *
 * @param {{query: Function}} pool
 * @param {string} id
 * @returns {Promise<{ok: boolean, error: string|null, notFound: boolean,
 *                    restricted: boolean, offer: string|null, hitRows: number|null}>}
 */
async function deleteIndicator(pool, id) {
  assertPool(pool, 'deleteIndicator');
  if (typeof id !== 'string' || !id.trim()) {
    return { ok: false, error: 'an indicator id is required', notFound: false, restricted: false, offer: null, hitRows: null, hitCount: null };
  }

  // ── HALF ONE: ASK BEFORE ACTING ──────────────────────────────────────────
  //
  // ⛔ THIS HALF EXISTS FOR THE CASE THE CATCH CANNOT SEE: an UNREADABLE count.
  // `deleteRefusal({hitCount: null})` answers `allowed: false` — it will not
  // destroy evidence on a figure nobody could read — and the database would not
  // make that refusal, because RESTRICT fires on rows EXISTING, not on our
  // ability to count them. So a failed count plus genuinely zero hits would
  // otherwise delete successfully, on an irreversible action against the one
  // store that cannot be rebuilt. Fail CLOSED here, deliberately, which is the
  // opposite of the ceiling guard above — the difference is that one is a cost
  // and this is permanent evidence.
  //
  // ⛔ `restricted` HERE IS **DERIVED**, and that is correct on this branch: no
  // statement has run, so the only verdict available is the engine's. In the
  // catch below it is a LITERAL, because the database has spoken.
  const pre = await countHitsFor(pool, id);
  const preVerdict = deleteRefusal({ hitRows: pre.rows, hitMatches: pre.matches });
  if (!preVerdict || preVerdict.allowed !== true) {
    const sentence = refusalSentenceFor({ hitRows: pre.rows, hitMatches: pre.matches });
    return {
      ok: false,
      error: sentence.reason || defaultRestrictionSentence(pre.rows),
      notFound: false,
      restricted: true,
      offer: sentence.offer || 'disable',
      hitRows: pre.rows,
      hitCount: pre.matches,
    };
  }

  // ── HALF TWO: AND STILL CATCH THE CONSTRAINT BY NAME ─────────────────────
  //
  // ⛔ THE CHECK ABOVE CANNOT STAND ALONE, AND THE RACE IS NOT HYPOTHETICAL.
  // The collector flushes every two seconds, so a hit can land between that
  // count and this statement — the window IS the window the matcher runs in. A
  // pre-check alone would then hand the operator the raw foreign-key error it
  // was written to replace. Both halves, and this one is authoritative.
  try {
    const result = await pool.query(
      'DELETE FROM threat_indicators WHERE id = $1::uuid RETURNING id, indicator_type, value',
      [id]
    );
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) {
      return { ok: false, error: 'no such indicator', notFound: true, restricted: false, offer: null, hitRows: null, hitCount: null };
    }
    return { ok: true, error: null, notFound: false, restricted: false, offer: null, hitRows: null, hitCount: null };
  } catch (err) {
    if (!isHitEvidenceRestriction(err)) {
      return { ok: false, error: describeWriteFailure(err), notFound: false, restricted: false, offer: null, hitRows: null, hitCount: null };
    }

    // ⛔ `null`, NEVER 0, if this count cannot be read. The refusal stands
    // either way; what a null costs is the number in the sentence, and a 0
    // would claim no evidence exists inside the refusal raised BECAUSE it does.
    const post = await countHitsFor(pool, id);
    const hitRows = post.rows;
    const sentence = refusalSentenceFor({ hitRows: post.rows, hitMatches: post.matches });
    return {
      ok: false,
      // ⛔ The sentence prefers the engine's wording so the refusal reads the
      // same here as it does on screen, and falls back to a complete sentence
      // of its own rather than to an empty string — never an `undefined`
      // reaching an operator.
      error: sentence.reason || defaultRestrictionSentence(hitRows),
      notFound: false,
      restricted: true,
      offer: sentence.offer || 'disable',
      hitRows,
      hitCount: post.matches,
    };
  }
}

/**
 * The engine's refusal SENTENCE, with its own failure contained.
 *
 * ⛔ IT RETURNS NO VERDICT AT ALL, AND THAT IS THE GUARD. An earlier draft
 * returned `allowed: false` here to document that the engine cannot loosen the
 * refusal — but the caller never read the field, so the property was asserted
 * in a value nothing consulted: a guard that cannot fire, in the function
 * written to prevent one. There is now nothing to overrule. The database has
 * already refused by the time this runs, so the only open question is what to
 * SAY, and `deleteIndicator`'s `restricted: true` is a literal rather than a
 * derivation.
 *
 * ⛔ `deleteRefusal({hitCount: 0})` LEGITIMATELY ANSWERS `allowed: true` —
 * measured against the real engine — which is exactly the verdict that must
 * never reach this path. It will not, because this function cannot carry it.
 */
function refusalSentenceFor(arg) {
  let v = null;
  try {
    v = deleteRefusal(arg);
  } catch {
    v = null;
  }
  const reason = v && typeof v.reason === 'string' && v.reason.trim() ? v.reason.trim() : null;
  const offer = v && typeof v.offer === 'string' && v.offer.trim() ? v.offer.trim() : null;
  return { reason, offer };
}

/** Said in full here so a failed engine call still produces a usable refusal. */
function defaultRestrictionSentence(hitRows) {
  const how = hitRows === null || hitRows === undefined
    ? 'recorded matches'
    : `${hitRows} recorded match${hitRows === 1 ? '' : 'es'}`;
  return `This indicator cannot be deleted: it holds ${how}, and that evidence cannot be rebuilt — `
    + 'the raw firewall logs behind it have already expired. Disable it instead, which stops it '
    + 'matching and keeps what it found.';
}

async function countHitsFor(pool, id) {
  try {
    // Serves `idx_indicator_hits_indicator (indicator_id, hit_date DESC)` —
    // the leading column is pinned, so this is one bounded index range.
    //
    // ⛔ BOTH UNITS, FROM ONE STATEMENT. This used to return `count(*)` alone,
    // which `deleteRefusal` then printed as "N recorded matches" — a row count
    // wearing the match count's words. The sum costs nothing extra here (the
    // rows are already being scanned) and `matchSum` is what tells a measured
    // zero from an unreadable one, so a never-matched indicator reports 0
    // matches rather than an em-dash.
    const result = await pool.query(
      'SELECT count(*) AS hit_rows, sum(hit_count) AS total_matches'
      + ' FROM indicator_hits WHERE indicator_id = $1::uuid',
      [id]
    );
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    if (!row) return { rows: null, matches: null };
    const rows = countOrNull(row.hit_rows);
    return { rows, matches: matchSum(row.total_matches, rows) };
  } catch {
    // ⛔ BOTH null, NEVER zero: an unreadable count is what HALF ONE of
    // `deleteIndicator` fails closed on, and a 0 here would let it through.
    return { rows: null, matches: null };
  }
}

/**
 * The collector's own newest record of whether the watchlist is armed.
 *
 * ⛔ FAILS TO `{ok:false}` AND NEVER TO A ROW. An unreadable state table must
 * not render as "no record", which `indicatorIngestVerdict` would correctly
 * report as `unknown` — right for an absent row, wrong for a failed read, and
 * the two send a reader to different places. The caller banners the error.
 *
 * ⛔ 42P01 IS NOT AN ERROR HERE. A server that has not run migrate.js since
 * this table shipped has no row and no table, which is exactly `unknown`:
 * the collector will write one when it next restarts. Reporting a hard failure
 * for it would put a red banner on every page of an install that is merely
 * mid-upgrade.
 */
async function getIndicatorIngestState(pool) {
  try {
    const { rows } = await pool.query(
      `SELECT state, armed, rejected, duplicates, loaded_at, detail, recorded_at
         FROM syslog_indicator_state
        ORDER BY recorded_at DESC, id DESC
        LIMIT 1`
    );
    return { ok: true, row: rows && rows.length ? rows[0] : null };
  } catch (err) {
    if (err && err.code === '42P01') return { ok: true, row: null, pending: true };
    return { ok: false, row: null, error: err.message };
  }
}

module.exports = {
  // the frozen API
  listIndicators,
  listIndicatorSources,
  listRecentHits,
  getIndicatorCounts,
  getHitTotals,
  getHitCoverage,
  // the visualisation aggregates (v2.243.0)
  getMatchSeries,
  getArmedCounts,
  getMatchesByFirewall,
  getMatchesByField,
  getIndicatorById,
  getObservedValues,
  createIndicator,
  updateIndicator,
  deleteIndicator,
  // exported for the tests and for the drift guard against INDICATOR_SELECT_SQL
  NO_SOURCE,
  STATE_PREDICATES,
  MATCHED_PREDICATES,
  NEVER_MATCHES_SQL,
  likePattern,
  clampOffset,
  OFFSET_CEILING,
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
  // ⛔ EXPORTED SO THE PURE ENGINE'S `MATCH_SERIES_MAX_DAYS` CAN BE CHECKED
  // AGAINST IT RATHER THAN RESTATED. Two copies of a retention-derived bound is
  // how one of them ends up plotting days the other knows are gone.
  MATCH_SERIES_MAX_DAYS,
  DEFAULT_MATCH_SERIES_DAYS,
  DEFAULT_OBSERVED_LIMIT,
  MAX_OBSERVED_LIMIT,
  resolveSeriesWindow,
  // ⛔ EXPORTED BECAUSE THEY ARE THE ARITHMETIC BEHIND THE COVERAGE RAMP. Both
  // are pure; inside a SQL `generate_series` neither could have been asserted
  // except as source text, which is the shape of guard this repo has twice
  // watched pass over an inverted one.
  dayGrid,
  buildArmedSeries,
  HIT_INDICATOR_FK,
  INDICATOR_UNIQUE,
  isHitEvidenceRestriction,
  isDuplicateIndicator,
  // re-exported so a test can assert the two predicates against the statement
  // the collector really runs, without a second require of indicatorStore.
  INDICATOR_SELECT_SQL,
  getIndicatorIngestState,
};
