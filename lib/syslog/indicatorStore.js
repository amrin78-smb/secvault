// lib/syslog/indicatorStore.js
//
// The two database halves of the indicator (IOC) watchlist: LOADING the list
// the collector matches against, and PERSISTING the hits it found.
//
// The judgement — "does this event match an indicator" — is NOT here. It lives
// in the pure lib/syslog/indicatorMatch.js, for the reason
// .ai-codex/indicator-watchlist-proposal.md gives: services/collector.js binds
// sockets at module load (tests/moduleLoad.test.js lists it parse-only), so a
// decision left inside it can only be asserted against its SOURCE TEXT, and
// this repo has twice watched that shape of assertion pass over an inverted
// guard. This file is the other half of that split: the SQL, and nothing that
// decides anything.
//
// CommonJS — services/collector.js loads it under plain node.
//
// ⛔ `pool` IS ALWAYS A PARAMETER, never module-global, and this file never
//    constructs one and never requires lib/db.js (CLAUDE.md Critical Rule).
// ⛔ PARAMETERIZED QUERIES ONLY. Nothing here interpolates a value into SQL,
//    and nothing here interpolates an identifier either — unlike
//    eventStore.js, which has to build a partition name, this module's only
//    identifiers are literals in the source.
// ⛔ EVERY BIND PARAMETER CARRIES AN EXPLICIT CAST. Without one PostgreSQL
//    answers "could not determine data type of parameter $N" (CLAUDE.md), and
//    the failure is reachable here rather than hypothetical: half of these
//    columns are legitimately NULL on a given hit, and a NULL in a multi-row
//    VALUES list carries no type of its own at all.

'use strict';

// ── one definition, not a second opinion ─────────────────────────────────────
// `toInetOrNull` is eventStore's, reused UNCHANGED. Its documented contract is
// exactly the hazard this file faces: "an INET column will reject a malformed
// address and abort the whole batch, so a firewall that logs a hostname where
// an IP belongs must yield NULL, not a dropped batch and not 0.0.0.0". A hit
// row is PERMANENT and the chunk it rides in is all-or-nothing, so a MAC
// address arriving in src_ip must cost that one field, never the evidence.
// Writing a second address validator here is how the two eventually disagree,
// and the one that disagrees loosely destroys a chunk of security evidence.
const { chunk, toInetOrNull } = require('./eventStore');

/**
 * The loader's statement, exported so a test and scripts/dbCheck.js can see
 * the real thing rather than a copy of it.
 *
 * ⛔ ONLY THREE COLUMNS. `buildIndicatorIndex()` needs the id (to attribute a
 * hit), the type (to pick which set to look in) and the normalised value (the
 * only thing that may ever be compared — the operator's own `value` spelling
 * is for display and must never reach a match). Selecting the rest would
 * invite a caller to match on `value`, which is the drift
 * `ldap_role_mappings`' group_dn/group_dn_normalised split exists to prevent.
 *
 * ⛔ EXPIRY IS EVALUATED HERE, AT LOAD TIME, FROM A PARAMETER — never `now()`
 * in the SQL and never a cron job. Two reasons, and both matter:
 *   * no job can forget to run (the `compliance_exceptions` rule: expiry is a
 *     read-time property, not a stored state), and
 *   * a parameter is PINNABLE, so a test can prove an expired indicator stops
 *     matching. `now()` inside the statement would make that test impossible
 *     to write, which is how an expiry that silently never fires survives.
 *
 * ⛔ `is_enabled = false` is the documented alternative to DELETE, because
 * `indicator_hits.indicator_id` is ON DELETE RESTRICT — the evidence outlives
 * the tidy-up. So a disabled indicator must be filtered HERE or disabling one
 * would do nothing.
 */
const INDICATOR_SELECT_SQL = `SELECT id, indicator_type, value_normalised
       FROM threat_indicators
      WHERE is_enabled = true
        AND (expires_at IS NULL OR expires_at > $1::timestamptz)
      ORDER BY indicator_type, value_normalised`;

/**
 * The `indicator_hits` columns persistHits writes, in bind order.
 *
 * ⛔ ORDER IS LOAD-BEARING: it is the order of the column list, of the cast
 * slots, AND of the parameters flattenHitRow emits. All three are now
 * GENERATED from this one array, so they cannot drift apart.
 *
 * ⛔ AND THAT SENTENCE WAS A LIE UNTIL v2.239.0 — IT CREDITED A MECHANISM THAT
 * DID NOT EXIST. The column list and the casts were generated from here;
 * `flattenHitRow` was a hand-written 14-element literal that read this array
 * nowhere. Swapping two entries shifted every value one slot in the real SQL,
 * so a hostname would have been stored in `src_ip` and a username in
 * `observed_value`. The TESTS caught it (the positional assertions), not the
 * construction — and a comment crediting the wrong mechanism is how someone
 * later deletes the test that is actually holding the invariant up. The fix
 * was to make the comment true rather than to soften it, so reordering this
 * array now reorders the values with it and the misalignment is impossible
 * instead of merely detected. What the tests still protect is the FIELD
 * MAPPING below, which is hand-written and can still name the wrong field.
 *
 * Frozen because a caller mutating it would silently misalign every row.
 *
 * `id` and the PRIMARY KEY default are deliberately absent — the row's
 * identity is `indicator_hits_grain`, not its uuid.
 */
const HIT_COLUMNS = Object.freeze([
  'indicator_id',
  'device_id',
  'matched_field',
  'observed_value',
  'src_ip',
  'src_user',
  'dst_ip',
  'action',
  'log_class',
  'log_subtype',
  'hit_date',
  'hit_count',
  'first_seen_at',
  'last_seen_at',
]);

/**
 * The cast each column's parameter carries. Keyed off HIT_COLUMNS so a column
 * added without a decision about its type is a loud failure rather than an
 * untyped NULL.
 */
const HIT_CASTS = Object.freeze({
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
});

// 14 columns x 500 rows = 7,000 parameters, comfortably inside PostgreSQL's
// 65,535-parameter wire limit, and the same 500 eventStore.js uses so the two
// hot-path writers behave alike under load. Not an env var: it is a protocol
// bound, not a tuning knob.
const MAX_ROWS_PER_UPSERT = 500;

// ── the two foreign keys, and what a violation of each one MEANS ─────────────
//
// ⛔ THE CONSTRAINT NAMES WERE READ OFF THE LIVE DATABASE, not inferred from
// the DDL and not taken from prose. Neither FK is given a name in schema.sql,
// so both carry PostgreSQL's default `<table>_<column>_fkey` — confirmed
// against production's `pg_constraint` on 2026-12-01:
//
//   indicator_hits_device_id_fkey     FOREIGN KEY (device_id)
//       REFERENCES devices(id) ON DELETE SET NULL
//   indicator_hits_indicator_id_fkey  FOREIGN KEY (indicator_id)
//       REFERENCES threat_indicators(id) ON DELETE RESTRICT
//
// Both are `convalidated` and neither is `condeferrable`, so an INSERT checks
// them at statement time and raises 23503 naming the one it broke; the driver
// copies the server's constraint field onto `err.constraint`.
//
// ⛔ `ON DELETE SET NULL` GOVERNS DELETES OF THE PARENT, NOT INSERTS. A hit row
// naming a device that has just been deleted is a plain 23503 — and the window
// is known rather than theoretical: the collector refreshes its IP->device map
// every five minutes, so for up to five minutes after any device deletion it
// keeps attributing events to an id that no longer exists. `indicator_id` has
// the same race in the other direction (ON DELETE RESTRICT only stops the
// delete while a hit EXISTS; a flush racing one raises 23503 too), and the two
// cases need OPPOSITE handling — so they are told apart by NAME, never guessed
// at.
const FK_VIOLATION = '23503';
const DEVICE_FK_CONSTRAINT = 'indicator_hits_device_id_fkey';

// ⛔ EXPLICIT, never `undefined` in a log line. A rejection whose constraint
// the server did not report (a 22P02 on a malformed uuid, say) still has to
// name itself as something an operator can read, or the one count that says
// evidence was dropped arrives describing nothing.
const UNREPORTED_CONSTRAINT = '(constraint not reported)';

/**
 * Is this the DEVICE foreign key, specifically?
 *
 * ⛔ BOTH HALVES ARE REQUIRED AND THE NAME IS COMPARED FOR EQUALITY. An absent
 * or unrecognised `err.constraint` is NOT this FK — `undefined === '...'` is
 * false, which is the whole point — because the only action available on this
 * branch is to blank a column, and blanking one on a guess is the fabricated
 * attribution this module's own field readers refuse. A substring or regex test
 * would be worse than a guess: `indicator_hits_indicator_id_fkey` contains the
 * string `indicator_hits_`, and the indicator FK must never be reattributed.
 */
function isDeviceFkViolation(err) {
  return !!err && err.code === FK_VIOLATION && err.constraint === DEVICE_FK_CONSTRAINT;
}

/** The constraint an error names, or an explicit stand-in — never `undefined`. */
function constraintNameOf(err) {
  const name = err && typeof err.constraint === 'string' ? err.constraint.trim() : '';
  return name || UNREPORTED_CONSTRAINT;
}

/**
 * The ON CONFLICT body. Pulled out as a constant so the three rules it encodes
 * are readable in one place.
 *
 * ⛔ `COALESCE(EXCLUDED.x, indicator_hits.x)`, NEVER a bare `EXCLUDED.x` —
 * CLAUDE.md records this as the `vpn_sessions` upsert rule: a field one event
 * omits must not erase one an earlier event reported. `src_user` is the
 * sharpest case, because NULL there means "the vendor reported none", not "no
 * user", so a bare assignment would turn a known username into an unknown one
 * on the next flush that happened to carry no User-ID.
 *
 * ⛔ `LEAST`/`GREATEST`, not assignment, and they are NOT interchangeable:
 * first_seen_at only ever moves EARLIER and last_seen_at only ever LATER. That
 * makes both IDEMPOTENT, so a spool replay — which this collector deliberately
 * prefers over losing a datagram — cannot move the window it reports.
 *
 * ⛔ `hit_count` is DELIBERATELY NOT IDEMPOTENT and must not be presented as
 * exact. A replay over-counts by exactly as much as it duplicates rows in
 * `syslog_events` itself, which is already that table's documented behaviour
 * ("storing evidence twice beats losing it once"). Said here rather than
 * hidden, because the honest reading of the column is "at least this many".
 *
 * ⛔ `log_class` AND `log_subtype` WERE ABSENT FROM THIS LIST UNTIL v2.238.0,
 * AND THIS COMMENT WENT ON SAYING SO AFTER THEY WERE ADDED — two lines above
 * the clause that contradicted it. They belong here for the same reason the
 * three above them do: both are nullable, the vendor omits them on plenty of
 * events, and neither is part of the conflict key, so without the COALESCE a
 * grain kept whatever the FIRST event to create it reported and a later event
 * could never fill in the gap. The remaining columns ARE part of the conflict
 * key and cannot differ by construction, which is why they are not here.
 */
const HIT_CONFLICT_SQL = `ON CONFLICT ON CONSTRAINT indicator_hits_grain DO UPDATE SET
        hit_count = indicator_hits.hit_count + EXCLUDED.hit_count,
        first_seen_at = LEAST(indicator_hits.first_seen_at, EXCLUDED.first_seen_at),
        last_seen_at = GREATEST(indicator_hits.last_seen_at, EXCLUDED.last_seen_at),
        src_user = COALESCE(EXCLUDED.src_user, indicator_hits.src_user),
        action = COALESCE(EXCLUDED.action, indicator_hits.action),
        dst_ip = COALESCE(EXCLUDED.dst_ip, indicator_hits.dst_ip),
        log_class = COALESCE(EXCLUDED.log_class, indicator_hits.log_class),
        log_subtype = COALESCE(EXCLUDED.log_subtype, indicator_hits.log_subtype)`;

/** Multi-row parameterized upsert for `rowCount` rows. */
function buildHitUpsertSql(rowCount) {
  if (!Number.isInteger(rowCount) || rowCount < 1) {
    throw new Error(`buildHitUpsertSql needs a positive row count, got ${rowCount}`);
  }
  const tuples = [];
  let p = 1;
  for (let r = 0; r < rowCount; r += 1) {
    const slots = HIT_COLUMNS.map((c) => `$${p++}::${HIT_CASTS[c]}`);
    tuples.push(`(${slots.join(',')})`);
  }
  return `INSERT INTO indicator_hits (${HIT_COLUMNS.join(',')})\n      VALUES ${tuples.join(',')}\n      ${HIT_CONFLICT_SQL}`;
}

/**
 * One aggregated hit -> bind parameters, in HIT_COLUMNS order.
 *
 * ⛔ NOTHING HERE SUBSTITUTES A VALUE FOR A MISSING ONE. An absent `hitCount`
 * is not 1, an absent `hitDate` is not today, and an absent `deviceId` is a
 * real NULL — `indicator_hits` uses UNIQUE NULLS NOT DISTINCT precisely so an
 * unattributed sender can increment one row instead of needing an `'unknown'`
 * sentinel, which is the fabricated-value pattern this codebase bans. A row
 * genuinely missing a NOT NULL field therefore REJECTS its chunk loudly rather
 * than being quietly repaired into a wrong row: the matcher produced it, and a
 * fault in the matcher must not be laundered here.
 *
 * The one exception is the two INET columns, for the reason given at the top of
 * this file: a malformed ADDRESS is a field this product already chooses to
 * drop, because the alternative is dropping the whole chunk of evidence.
 */

/** `undefined` -> NULL, and NOTHING ELSE CHANGES. Never `|| null`, which would
 *  also swallow `0`, `''` and `false` — see the device_id note below. */
function orNull(v) {
  return v === undefined ? null : v;
}

/**
 * One reader per COLUMN, keyed by column name.
 *
 * ⛔ THIS MAP IS WHAT MAKES HIT_COLUMNS' "cannot drift apart" TRUE. The bind
 * order is `HIT_COLUMNS.map(...)` below, so the values follow the column list
 * by construction and a reordered column list reorders its own parameters.
 * What remains hand-written — and what the positional tests still protect — is
 * which FIELD each column reads: nothing here stops `device_id` being pointed
 * at `r.srcUser`.
 *
 * ⛔ `device_id` USES `orNull`, NEVER `|| null`, AND THE DIFFERENCE IS THE
 * DIRECTION OF THE FAILURE. Its substitute value IS null, so the
 * absent-value tests cannot see the difference — but `|| null` also converts
 * an EMPTY STRING or a 0. An empty `deviceId` is a matcher fault, and bound as
 * `''` PostgreSQL rejects it against `uuid` and the chunk fails LOUDLY, which
 * is what the contract above asks for. Laundered to NULL it lands silently in
 * the UNATTRIBUTED-SENDER grain, where it is indistinguishable from a real
 * unmanaged firewall logging to us — a fabricated attribution, and the one
 * reading of a NULL `device_id` that this product treats as a finding.
 */
const HIT_FIELDS = Object.freeze({
  indicator_id: (r) => orNull(r.indicatorId),
  device_id: (r) => orNull(r.deviceId),
  matched_field: (r) => orNull(r.matchedField),
  observed_value: (r) => orNull(r.observedValue),
  src_ip: (r) => toInetOrNull(r.srcIp),
  src_user: (r) => orNull(r.srcUser),
  dst_ip: (r) => toInetOrNull(r.dstIp),
  action: (r) => orNull(r.action),
  log_class: (r) => orNull(r.logClass),
  log_subtype: (r) => orNull(r.logSubtype),
  hit_date: (r) => orNull(r.hitDate),
  hit_count: (r) => orNull(r.hitCount),
  first_seen_at: (r) => orNull(r.firstSeenAt),
  last_seen_at: (r) => orNull(r.lastSeenAt),
});

// ⛔ CHECKED AT MODULE LOAD, so a column added to one of the two and not the
// other is a startup failure rather than `undefined is not a function` on the
// collector's flush path — or, worse, a silently short parameter list. This is
// the half that makes the derivation above a guarantee instead of a
// convention.
(function assertHitFieldsCoverColumns() {
  const missing = HIT_COLUMNS.filter((c) => typeof HIT_FIELDS[c] !== 'function');
  const extra = Object.keys(HIT_FIELDS).filter((c) => !HIT_COLUMNS.includes(c));
  if (missing.length || extra.length) {
    throw new Error(
      'indicatorStore: the hit column list and its field readers disagree'
      + `${missing.length ? ` (no reader for: ${missing.join(', ')})` : ''}`
      + `${extra.length ? ` (reader for unknown column: ${extra.join(', ')})` : ''}`
    );
  }
}());

function flattenHitRow(r, index) {
  if (!r || typeof r !== 'object') {
    throw new Error(`indicatorStore: upsert row ${index} is not an object`);
  }
  return HIT_COLUMNS.map((c) => HIT_FIELDS[c](r));
}

// ⛔ The message names no internal document. tests/noInternalRefs.test.js
// fails the build on a source-file or CLAUDE.md reference inside a string,
// because an error message is user-visible even when it describes a wiring
// fault. The rule it stands for — never omit `pool` — is in the comments
// above, where it belongs.
function assertPool(pool, fn) {
  if (!pool || typeof pool.query !== 'function') {
    throw new Error(`${fn}: a database pool is required and must never be omitted`);
  }
}

/**
 * Load the indicators that are live as at `now`.
 *
 * @param {{query: Function}} pool
 * @param {Date} now  the clock to evaluate `expires_at` against
 * @returns {Promise<Array<{id: string, indicatorType: string, valueNormalised: string}>>}
 *          camelCase, ready for indicatorMatch.buildIndicatorIndex()
 *
 * ⛔ THIS THROWS ON A READ FAILURE AND MUST NEVER CATCH-AND-RETURN `[]`.
 * `[]` is an INSTRUCTION here, not an absence: the collector reads an empty
 * list as "match nothing", so swallowing a transient database error would
 * switch the entire watchlist off with every signal still green — no error, no
 * alert, no hit rows, and a surface that then reads as a clean fleet. That is
 * this codebase's most-repeated bug (a failed read recorded as a fact) aimed
 * at a security feature whose whole output is the absence or presence of rows.
 *
 * lib/ldapRoles.js's `loadMappings` is the precedent and has the same
 * reasoning written out for the same shape of empty-means-something table:
 * there, returning `[]` for a database blip would grant Administrator to the
 * whole directory. The caller is what tolerates the failure —
 * services/collector.js keeps the PREVIOUS list on a failed refresh, exactly
 * as `buildDeviceMap`'s refresh keeps the previous map rather than blanking it
 * — and tolerating a failure is only possible if the failure is REPORTED.
 *
 * ⛔ AN ABSENT OR INVALID `now` IS REFUSED, never defaulted to the current
 * time. This deliberately diverges from eventStore's `ensurePartitions`, which
 * does fall back to `new Date()`: there a partition boundary is wrong by a day
 * at worst, here the fallback would mean an expired indicator keeps matching
 * for ever and no test could prove otherwise, because the function would be
 * reading a clock nobody can set.
 *
 * ⛔ A RESULT WITH NO `rows` ARRAY IS ALSO A FAILED READ. Returning `[]` for a
 * malformed driver result is the same fabricated emptiness as catching the
 * error.
 */
async function loadIndicatorRows(pool, now) {
  assertPool(pool, 'loadIndicatorRows');
  if (!(now instanceof Date) || Number.isNaN(now.getTime())) {
    throw new Error(
      'loadIndicatorRows: `now` must be a valid Date — expiry is evaluated at '
      + 'load time and must never fall back to a clock the caller did not supply'
    );
  }
  // ⛔ NO try/catch. See the contract above: the rejection IS the feature.
  const result = await pool.query(INDICATOR_SELECT_SQL, [now]);
  if (!result || !Array.isArray(result.rows)) {
    throw new Error('loadIndicatorRows: query returned no rows array — treating as a failed read, not an empty watchlist');
  }
  return result.rows.map((r) => ({
    id: r.id,
    indicatorType: r.indicator_type,
    valueNormalised: r.value_normalised,
  }));
}

/**
 * One chunk that failed on a FOREIGN KEY, re-driven ONE ROW AT A TIME.
 *
 * ⛔ WHY THIS EXISTS. A chunk is one statement, so ONE row naming a deleted
 * device rejected all 500 of them — and because the error propagated,
 * services/collector.js's hook caught it and logged a single WARN, so EVERY
 * indicator hit in that flush was lost. At a 2s flush the five-minute
 * device-map staleness window is ~150 flushes of fleet-wide hits behind one
 * log line per flush. The row that is genuinely unwritable is the exception;
 * before this it took the batch with it.
 *
 * ⛔ RE-DRIVING IS ONLY SOUND BECAUSE THE FAILED CHUNK COMMITTED NOTHING. A
 * multi-row INSERT is a single statement in an implicit transaction, so a
 * 23503 leaves zero rows applied. If any part of it HAD landed, re-driving
 * would double-apply `hit_count = hit_count + EXCLUDED.hit_count` and inflate
 * a permanent count. Do not reuse this shape for a multi-statement failure.
 *
 * ⛔ THE SINGLE-ROW STATEMENT COMES FROM `buildHitUpsertSql(1)`, never a second
 * hand-written INSERT. A second spelling of this statement is a thing that can
 * drift from the one the tests pin — and it is the conflict clause that would
 * drift silently, failing only on the first CONFLICTING hit.
 *
 * ⛔ THE COST IS BOUNDED AT TWO QUERIES PER ROW, which is why the caller arms
 * this on 23503 ALONE. On a dropped connection every row would fail, so a
 * blanket re-drive would issue up to 1,000 doomed queries on the flush path
 * whose timer must not be starved.
 *
 * @returns {{written: number, reattributed: number, rejected: number,
 *            rejectedConstraints: Set<string>}}
 */
async function redriveChunkRowByRow(pool, group, base) {
  const sql = buildHitUpsertSql(1);
  let written = 0;
  let reattributed = 0;
  let rejected = 0;
  const rejectedConstraints = new Set();

  for (let i = 0; i < group.length; i += 1) {
    const row = group[i];
    // Flattened OUTSIDE the try, deliberately: a throw from flattenHitRow is a
    // malformed ROW and must keep rejecting loudly, not be miscounted as a
    // database rejection. It cannot throw here anyway — the caller already
    // flattened every row in this group — and that is exactly why catching it
    // would be a guard nobody could reach.
    const params = flattenHitRow(row, base + i);
    let firstErr = null;
    try {
      await pool.query(sql, params);
      written += 1;
    } catch (err) {
      firstErr = err;
    }
    if (!firstErr) continue;

    if (!isDeviceFkViolation(firstErr)) {
      // ⛔ The indicator FK, an unreported constraint, and anything else all
      // land HERE. Dropped, and COUNTED — never silently, and never
      // reattributed on a guess. The indicator FK in particular must not be
      // "repaired": `indicator_id` is NOT NULL, there is nothing honest to put
      // in it, and a hit attributed to an indicator that does not exist is
      // fabricated security evidence in a permanent table.
      rejected += 1;
      rejectedConstraints.add(constraintNameOf(firstErr));
      continue;
    }

    // ── the device FK, and ONE retry with device_id NULL ───────────────────
    //
    // ⛔ THIS LOOKS LIKE THE THING THIS FILE BANS, AND IT IS NOT. The field
    // readers above refuse to launder a bad `device_id` into a NULL, and that
    // ban is about an EMPTY STRING or a 0 — a MATCHER fault, where NULL would
    // invent an unattributed sender out of a bug and land it in the one grain
    // this product reads as a finding. Such a row never reaches here: it fails
    // the uuid cast with 22P02, which is not 23503, so it is REJECTED above.
    //
    // ⛔ A 23503 ON THIS FK IS A DIFFERENT AND FULLY ESTABLISHED FACT: the
    // device provably no longer exists. And NULL is not our invention for it —
    // `lib/engines/deviceDeletion.js`'s fold (FOLDING_HIT_TABLE) already
    // re-files EVERY one of that device's historical hits into exactly the
    // `device_id IS NULL` grain, because "once the device row is gone, this
    // device's hits and an unmanaged sender's hits mean the same thing (a
    // sender we can no longer name saw this)". So this row is stored in the
    // same representation the deletion path chose for its siblings, seconds
    // apart. The alternative is destroying the evidence that arrived during the
    // race — and `syslog_events` ages out, so nothing could reconstruct it.
    //
    // ⛔ BUILT FROM THE ROW, NEVER BY EDITING THE PARAMETER ARRAY BY INDEX. A
    // positional edit is the precise failure HIT_COLUMNS' derivation exists to
    // prevent: it would blank whichever column happens to sit at that offset
    // today. A shallow copy re-flattened through `HIT_COLUMNS.map(...)` keeps
    // the column/parameter correspondence generated, so every other column is
    // byte-identical by construction. The copy also leaves the caller's row
    // untouched.
    //
    // ⛔ ONCE. Not a loop, not a budget — structurally one attempt, because the
    // only thing this retry changes is already changed, so a second attempt
    // could only repeat the same failure on the collector's flush path.
    const nullDeviceParams = flattenHitRow({ ...row, deviceId: null }, base + i);
    try {
      await pool.query(sql, nullDeviceParams);
      reattributed += 1;
    } catch (retryErr) {
      rejected += 1;
      rejectedConstraints.add(constraintNameOf(retryErr));
    }
  }

  return { written, reattributed, rejected, rejectedConstraints };
}

/**
 * Upsert aggregated hits, chunked to stay inside the bind-parameter limit.
 *
 * @param {{query: Function}} pool
 * @param {Array<object>} upsertRows  indicatorMatch.aggregateHits().rows
 * @returns {Promise<{written: number, chunks: number, reattributed: number,
 *                    rejected: number, rejectedConstraints: string[]}>}
 *
 * ⛔ `written` AND `chunks` KEEP THEIR MEANINGS EXACTLY, and the three row
 * counters are DISJOINT — `written + reattributed + rejected` is always the
 * number of rows handed in. So `written` is "persisted AS GIVEN", which is
 * what it has always been: a row persisted with its device attribution blanked
 * was not persisted as given, and folding it into `written` would make the one
 * count that could have reported the loss of an attribution silent about it.
 * A caller logging only `written` therefore UNDER-reports rows stored, never
 * over-reports them — the safe direction, and the reason these are additive
 * fields rather than a redefinition.
 *
 * ⛔ A RE-DRIVEN CHUNK STILL COUNTS AS ONE CHUNK. The statement did not
 * complete, but the chunk was dealt with rather than abandoned; not counting it
 * would report rows written under zero statements, which is incoherent. On the
 * RE-THROW path `err.chunks` keeps its old meaning untouched: chunks that
 * completed BEFORE the failing one.
 *
 * ⛔ IT THROWS ON A CHUNK FAILURE AND NEVER REPORTS THOSE ROWS AS WRITTEN. The
 * caller (doFlush) logs and continues, because a lost hit must not be allowed
 * to strand a spool file full of events that did land — but "continues" is
 * only safe while the failure is visible. Counting a rejected chunk as written
 * would make a watchlist that persists nothing indistinguishable from a clean
 * fleet, which is the exact failure the loader's contract above is about.
 *
 * ⛔ WITH ONE EXCEPTION, AND IT IS NARROW ON PURPOSE: a chunk that failed on
 * 23503 is re-driven row by row, so the row that is genuinely unwritable costs
 * ITSELF and not the other 499. Every other error code re-throws UNCHANGED.
 * Widening the trigger would put up to 1,000 doomed queries on the flush path
 * the moment the connection dropped — the one failure where every row fails —
 * and that path's timer must not be starved.
 *
 * ⛔ AND THE EXCEPTION IS REPORTED, NEVER SILENT. A re-driven chunk resolves,
 * so without the three extra counters a flush that dropped evidence would be
 * indistinguishable from a clean one: the whole defect this fixes, rebuilt
 * inside its own fix. `rejectedConstraints` is de-duplicated and sorted so the
 * caller's log line is stable rather than ordered by whichever row failed
 * first.
 *
 * ⛔ Rows from EARLIER chunks have genuinely committed when a later one fails,
 * and that count is attached to the thrown error (`err.written`/`err.chunks`)
 * rather than discarded. It is CONTEXT FOR A LOG LINE, not a success value:
 * the promise still rejects, so no caller can mistake it for one.
 *
 * ⛔ An empty batch issues NO QUERY AT ALL — this path runs every
 * SYSLOG_FLUSH_MS (2s) and write cost on a clean fleet is meant to be exactly
 * zero. The pool check runs FIRST, though, deliberately: a feature wired with
 * no pool would otherwise look perfectly healthy for ever on a fleet with no
 * hits, and surface only during an incident.
 */
async function persistHits(pool, upsertRows) {
  assertPool(pool, 'persistHits');
  if (!Array.isArray(upsertRows) || upsertRows.length === 0) {
    return { written: 0, chunks: 0, reattributed: 0, rejected: 0, rejectedConstraints: [] };
  }

  let written = 0;
  let chunks = 0;
  let base = 0;
  let reattributed = 0;
  let rejected = 0;
  const rejectedConstraints = new Set();

  for (const group of chunk(upsertRows, MAX_ROWS_PER_UPSERT)) {
    const sql = buildHitUpsertSql(group.length);
    const params = [];
    for (let i = 0; i < group.length; i += 1) params.push(...flattenHitRow(group[i], base + i));
    try {
      await pool.query(sql, params);
      written += group.length;
    } catch (err) {
      // ⛔ THE TRIGGER IS THE CODE, AND ONLY THIS CODE. Everything else is
      // re-thrown unchanged, with the two counts saying what DID land.
      if (!err || err.code !== FK_VIOLATION) {
        // ⛔ A thrown NON-OBJECT (`throw null`) cannot carry the counts, and
        // attaching to it would raise a TypeError that REPLACED the original
        // throw — a cause nobody could then read off the log line. It is
        // re-thrown as itself instead, which is strictly more information than
        // the substitute.
        if (err) {
          err.written = written;
          err.chunks = chunks;
        }
        throw err;
      }
      const outcome = await redriveChunkRowByRow(pool, group, base);
      written += outcome.written;
      reattributed += outcome.reattributed;
      rejected += outcome.rejected;
      for (const name of outcome.rejectedConstraints) rejectedConstraints.add(name);
      // ⛔ NO THROW, EVEN IF EVERY ROW WAS REJECTED. The facts those rows
      // represent — an indicator or a device that is gone — are real, and a
      // throw here would discard the SUCCESSFUL work of every other chunk and
      // hand the whole hook back to its catch, which is the behaviour being
      // fixed. The `rejected` count is what keeps it visible.
    }
    chunks += 1;
    base += group.length;
  }
  return {
    written,
    chunks,
    reattributed,
    rejected,
    // Sorted so a log line is stable rather than ordered by whichever row
    // happened to fail first.
    rejectedConstraints: [...rejectedConstraints].sort(),
  };
}

module.exports = {
  INDICATOR_SELECT_SQL,
  HIT_COLUMNS,
  loadIndicatorRows,
  persistHits,
};
