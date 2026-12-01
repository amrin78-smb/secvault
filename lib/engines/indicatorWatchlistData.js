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
// 1. ⛔ NO SCHEMA CHANGE IS PERMITTED IN THIS PHASE, so every read here is
//    served by one of the three indexes that already exist:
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
  deleteRefusal,
} = require('./indicatorWatchlist');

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
 * @param {{query: Function}} pool
 * @param {{type?: string, now?: Date, limit?: number}} [opts]
 * @returns {Promise<{ok: boolean, rows: object[], error: string|null,
 *                    truncated: boolean, limit: number}>}
 */
async function listIndicators(pool, opts = {}) {
  assertPool(pool, 'listIndicators');
  const now = resolveNow(opts.now, 'listIndicators');
  const limit = clampLimit(opts.limit, INDICATOR_LIMIT, INDICATOR_LIMIT);

  const params = [now];
  let typeClause = '';
  // ⛔ AN UNRECOGNISED TYPE MATCHES NOTHING, never everything. The caller is
  // expected to have refused it already; if one reaches here it is still
  // applied as a filter rather than dropped, because a dropped filter returns
  // the WHOLE list looking as though it had been narrowed.
  const type = textOrNull(opts.type);
  if (type) {
    params.push(type);
    typeClause = `WHERE i.indicator_type = $${params.length}::text`;
  }
  // +1 so truncation is DETECTED rather than inferred from a full page.
  params.push(limit + 1);
  const limitParam = `$${params.length}::int`;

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
      ${typeClause}
     ORDER BY i.indicator_type, i.value_normalised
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
      };
    }
    const truncated = result.rows.length > limit;
    const rows = (truncated ? result.rows.slice(0, limit) : result.rows).map(shapeIndicatorRow);
    return { ok: true, rows, error: null, truncated, limit };
  } catch (err) {
    return { ok: false, rows: [], error: err && err.message ? err.message : String(err), truncated: false, limit };
  }
}

function shapeIndicatorRow(r) {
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
    hitRows: countOrNull(r.hit_rows),
    hitCount: countOrNull(r.total_matches),
    distinctFirewalls: countOrNull(r.distinct_firewalls),
    unattributedRows: countOrNull(r.unattributed_rows),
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
const PATCHABLE = Object.freeze({
  label: { column: 'label', cast: 'text', read: (v) => textOrNull(v) },
  source: { column: 'source', cast: 'text', read: (v) => textOrNull(v) },
  reference: { column: 'reference', cast: 'text', read: (v) => textOrNull(v) },
  severity: { column: 'severity', cast: 'text', read: (v) => (v === null || v === undefined ? null : v) },
  isEnabled: { column: 'is_enabled', cast: 'boolean', read: (v) => v === true },
  expiresAt: { column: 'expires_at', cast: 'timestamptz', read: (v) => (v === undefined ? null : v) },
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

  const sets = [];
  const params = [];
  const changed = [];
  const rejected = [];
  for (const key of Object.keys(body)) {
    if (!Object.prototype.hasOwnProperty.call(PATCHABLE, key)) {
      // ⛔ AN UNKNOWN FIELD IS REFUSED BY NAME, never ignored. Silently dropping
      // it reports success over a change that did not happen — and on this
      // table the field somebody will try is `value`, whose refusal above is
      // the one that protects existing evidence from being re-labelled.
      rejected.push(key);
      continue;
    }
    const spec = PATCHABLE[key];
    params.push(spec.read(body[key]));
    sets.push(`${spec.column} = $${params.length}::${spec.cast}`);
    changed.push(key);
  }
  if (rejected.length) {
    return {
      ok: false,
      row: null,
      error: `these fields cannot be changed on an existing indicator: ${rejected.join(', ')}`,
      notFound: false,
      conflict: false,
      changed: [],
    };
  }
  if (!sets.length) {
    return { ok: false, row: null, error: 'no changeable field was supplied', notFound: false, conflict: false, changed: [] };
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
    return { ok: false, error: 'an indicator id is required', notFound: false, restricted: false, offer: null, hitRows: null };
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
  const preCount = await countHitsFor(pool, id);
  const preVerdict = deleteRefusal({ hitCount: preCount });
  if (!preVerdict || preVerdict.allowed !== true) {
    const sentence = refusalSentenceFor({ hitCount: preCount });
    return {
      ok: false,
      error: sentence.reason || defaultRestrictionSentence(preCount),
      notFound: false,
      restricted: true,
      offer: sentence.offer || 'disable',
      hitRows: preCount,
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
      return { ok: false, error: 'no such indicator', notFound: true, restricted: false, offer: null, hitRows: null };
    }
    return { ok: true, error: null, notFound: false, restricted: false, offer: null, hitRows: null };
  } catch (err) {
    if (!isHitEvidenceRestriction(err)) {
      return { ok: false, error: describeWriteFailure(err), notFound: false, restricted: false, offer: null, hitRows: null };
    }

    // ⛔ `null`, NEVER 0, if this count cannot be read. The refusal stands
    // either way; what a null costs is the number in the sentence, and a 0
    // would claim no evidence exists inside the refusal raised BECAUSE it does.
    const hitRows = await countHitsFor(pool, id);
    const sentence = refusalSentenceFor({ hitCount: hitRows });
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
    const result = await pool.query(
      'SELECT count(*) AS hit_rows FROM indicator_hits WHERE indicator_id = $1::uuid',
      [id]
    );
    const row = result && Array.isArray(result.rows) ? result.rows[0] : null;
    return row ? countOrNull(row.hit_rows) : null;
  } catch {
    return null;
  }
}

module.exports = {
  // the frozen API
  listIndicators,
  listRecentHits,
  getIndicatorCounts,
  getHitCoverage,
  createIndicator,
  updateIndicator,
  deleteIndicator,
  // exported for the tests and for the drift guard against INDICATOR_SELECT_SQL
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
  // re-exported so a test can assert the two predicates against the statement
  // the collector really runs, without a second require of indicatorStore.
  INDICATOR_SELECT_SQL,
};
