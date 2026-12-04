// lib/engines/deviceDeletion.js
//
// Deleting a device, staged so that it can actually finish and so that log
// ingestion is not held hostage while it runs.
//
// ⛔ WHY THIS FILE EXISTS. Both problems were hit live on 2026-09-09 and both
// are reproduced from app-error.log / pg_locks, not inferred:
//
// 1. THE OLD DELETE COULD NEVER SUCCEED. `DELETE FROM devices WHERE id = $1`
//    fired every ON DELETE SET NULL FK, including this one:
//
//      UPDATE ONLY "syslog_rollup_hourly" SET "device_id" = NULL WHERE $1 = "device_id"
//      ERROR 23505  unique_violation
//      constraint: uq_syslog_rollup_hourly
//      detail: Key (bucket_hour, source_ip, device_id, vendor, action, severity, log_class)
//              = (2026-09-09 10:00, 10.204.6.1, null, fortinet, blocked, 4, utm) already exists
//
//    Two deliberate, individually correct decisions are mutually incompatible:
//    the FK is SET NULL, and the unique key is UNIQUE NULLS NOT DISTINCT (the
//    choice CLAUDE.md documents precisely so grouping keys can stay honestly
//    nullable rather than carrying 'unknown' sentinel strings). A device_id
//    NULL row for that same bucket ALREADY EXISTS — written from events that
//    arrived before the sender was matched to a device — so NULLing collides
//    with it. Every attempt rolled the whole four-minute transaction back.
//    The delete was not slow. It was IMPOSSIBLE.
//
// 2. WHILE FAILING, IT BLOCKED INGESTION. The same transaction rewrote every
//    `syslog_events` row the device owned — 3,352,437 rows across 47 GB of
//    partitions for one device — holding an exclusive lock on the `devices`
//    row throughout. The collector needs a KEY SHARE lock on that same row to
//    INSERT any event for the device, so `INSERT INTO syslog_events` was seen
//    waiting on the DELETE in pg_locks. Four minutes of deaf collector, then a
//    rollback, then nothing to show for it.
//
// ─────────────────────────────────────────────────────────────────────────
// THE ORDER, AND WHY EACH STAGE MUST PRECEDE THE NEXT
//
//   Stage 1 — DELETE the derived hourly rollup rows, in bounded batches, each
//             its own transaction.
//             ⛔ DELETE, never NULL. Two reasons, and the second is the one
//             that matters even if 23505 did not exist:
//               a) it is what makes the collision impossible — there is no
//                  NULLing left for the FK to do at stage 3;
//               b) NULLing would MERGE this device's traffic into the
//                  "unmatched sender" bucket, which is the exact population
//                  `discovered_devices` reads to find unmanaged firewalls.
//                  A deleted device's history would resurface as a phantom
//                  unmanaged device. Rollups are DERIVED aggregates,
//                  reconstructible from raw events by rollups.js; a rollup row
//                  for a device that no longer exists is not a fact anyone
//                  needs.
//             This also empties the ON DELETE CASCADE rollups ahead of time,
//             which is what keeps stage 3's lock window short.
//
//   Stage 2 — Batch-NULL `syslog_events.device_id`, bounded batches with a
//             short pause between them.
//             ⛔ The raw events are FORENSIC EVIDENCE and are NOT deleted. The
//             device record goes; the logs stay. NULL is exactly right here
//             and cannot collide: `syslog_events` has no unique constraint at
//             all beyond its PRIMARY KEY (received_at, id), verified against
//             the live database — device_id appears in no unique index.
//             Setting a FK column to NULL takes no lock on `devices`, so the
//             collector keeps inserting throughout this stage. The pause exists
//             so the per-batch row locks and the WAL burst never queue up
//             behind ingest for long.
//
//   Stage 3 — DELETE the device row, in ONE short transaction.
//             By now every large child population is already gone or already
//             unlinked, so the exclusive lock on the `devices` row is held for
//             milliseconds instead of four minutes.
//
// ⛔ HOW STAGE 3 MAKES 23505 IMPOSSIBLE BY CONSTRUCTION, not by luck. Stage 1
// runs minutes before stage 3, and the collector's rollup sweep runs every few
// minutes — so a fresh `syslog_rollup_hourly` row for this device can appear in
// the gap and re-arm the exact same collision. Stage 3 therefore, inside one
// transaction and in this order:
//     SELECT ... FROM devices WHERE id = $1 FOR UPDATE
//     DELETE FROM syslog_rollup_hourly WHERE device_id = $1
//     DELETE FROM devices WHERE id = $1
// FOR UPDATE conflicts with the FOR KEY SHARE lock that any INSERT/UPDATE
// referencing this device must take, so from that moment nothing new can
// reference the device. The mop-up DELETE then removes anything that landed in
// the gap, and only then does the device row go. There is no window in which a
// referencing rollup row can exist when the SET NULL fires.
//
// ⛔ RESUMABLE AND IDEMPOTENT. Every stage is `WHERE device_id = $1` and
// converges to zero rows, so re-running a failed job re-does only what is left.
// Stage 3 finding the device already absent is reported as such — the desired
// end state, reached by an earlier attempt — never as a fresh deletion.
//
// ⛔ NEVER REPORTS SUCCESS IT DID NOT OBSERVE. A stage that throws aborts the
// job with a message that names the stage AND states exactly what had already
// completed, so a partial delete reads as a partial delete. The engine never
// swallows an error to reach the end of the function.
//
// The table names below are hardcoded module constants, never anything derived
// from a request; every VALUE is parameterized. SQL cannot parameterize an
// identifier, so a constant list is the only way to express "these eleven
// tables" — that is why the list is frozen and why adding to it is a code
// change, not configuration.
//
// CommonJS — services/engine-worker.js require()s this under plain node.

'use strict';

const { scopesEmptiedByDeviceDeletion } = require('../deviceScope');

// ── The derived hourly rollups, ALL of them ───────────────────────────────
// Ten of these eleven are ON DELETE CASCADE and would clean themselves up at
// stage 3; only `syslog_rollup_hourly` is SET NULL and only it can raise
// 23505. They are all listed anyway, deliberately: emptying them in bounded
// batches BEFORE the device row goes is what keeps stage 3's exclusive lock on
// the `devices` row short, which is problem 2 above. A cascade that deletes
// 256,000 rows while holding that lock is the same outage in a different
// costume.
//
// ⛔ `syslog_rollup_hourly` is FIRST on purpose. It is the one that can fail
// the whole delete, so it is the one that gets done while there is the most
// time left to notice.
const ROLLUP_TABLES = [
  'syslog_rollup_hourly',
  'syslog_rule_hits_hourly',
  'syslog_talker_hourly',
  'syslog_app_hourly',
  'syslog_blocked_dst_hourly',
  'syslog_device_inbound_hourly',
  'syslog_country_hourly',
  'syslog_user_hourly',
  'syslog_urlcat_hourly',
  'syslog_vpn_auth_hourly',
  'syslog_threat_hourly',
];

// ⛔ The ONE table whose FK is SET NULL *and* whose unique key is NULLS NOT
// DISTINCT — i.e. the one that produced the 23505. Named separately because
// stage 3's in-transaction mop-up must target exactly it, and because a future
// table joining this club needs to be added here as well as above.
const COLLIDING_ROLLUP_TABLE = 'syslog_rollup_hourly';

// ⛔ `indicator_hits` IS IN THE SAME CLUB AND MUST NOT BE TREATED THE SAME WAY.
// It is SET NULL + UNIQUE NULLS NOT DISTINCT on device_id, so it can raise the
// identical 23505 — but the mop-up above is a DELETE, and deleting these rows
// would destroy EVIDENCE. A hit row is the permanent record that an internal
// host contacted a known indicator on a given day; `syslog_events` has already
// aged out by then, so there is nothing left to reconstruct it from.
// Decommissioning a firewall must not erase what it saw.
//
// ⛔ So this one is FOLDED, not deleted: a colliding row's counts and
// timestamps are merged into the already-unattributed row for the same grain
// and only the folded duplicate is removed. That is semantically honest rather
// than merely convenient — once the device row is gone, this device's hits and
// an unmanaged sender's hits mean the same thing ("a sender we can no longer
// name saw this"), which is exactly what a NULL device_id already means.
//
// ⛔ The non-colliding majority is left to the FK's own SET NULL. Folding is
// only about the subset that would violate the unique key.
const FOLDING_HIT_TABLE = 'indicator_hits';

const DEFAULTS = {
  // Bounded so no single statement can take a long lock or a long WAL burst.
  // Rollup populations measured live are hundreds to tens of thousands of rows
  // per device, so these finish in a handful of iterations.
  //
  // ⛔ THIS COMMENT USED TO CLAIM IT COVERED `indicator_hits` TOO, AND THAT
  // CLAIM WAS FALSE FOR AS LONG AS IT STOOD (roadmap row 87b, fixed v2.244.4).
  // Nothing applied `rollupBatchSize` to the fold: the fold was ONE UNBOUNDED
  // STATEMENT inside stage 3's transaction, after the `FOR UPDATE`, so it held
  // the exclusive `devices` row lock -- the one the collector needs a FOR KEY
  // SHARE on to insert ANY event for ANY device -- for however long it took.
  // The sentence naming the batch class is exactly how that stayed hidden; the
  // defect was the fold, and the comment was its cover. `foldIndicatorHits`
  // below now does the bulk of it in bounded batches at stage 1b, and stage 3
  // keeps only the mop-up.
  //
  // ⛔ SO THE SIZING BELOW IS ABOUT THE ROLLUPS, AND IT STILL NAMES ITS OWN
  // EXPIRY. The fold reuses this batch size, which is sound now that it is
  // batched at all -- but the figure that justifies the ROLLUP populations
  // ("hundreds to tens of thousands per device") holds for the hit table only
  // while the watchlist carries hostname/IP indicator types (the whole hostname
  // axis is ~4 MB/day on this fleet). A `cidr` indicator on `dst_ip` measures
  // ~5.4M rows/day, so one device's share of ONE expiring day exceeds "tens of
  // thousands" by orders of magnitude. That no longer threatens the LOCK, which
  // is what row 87b was about -- it threatens only how many iterations stage 1b
  // runs for, which is bounded and interruptible.
  //
  // ⛔ This is exactly the shape of the maxBatchesPerTable incident below:
  // a cap justified in its own comment by a measurement of the busiest device
  // at the time, left alone while the table grew underneath it, and found 336x
  // too small. A sizing claim that names what would falsify it is the only kind
  // that survives the table it describes.
  rollupBatchSize: 5000,
  // Raw events are the big one (3.35M for a single device, measured). Batches
  // are larger because each row change is tiny, and the pause below is what
  // actually yields to the collector.
  eventBatchSize: 20000,
  eventPauseMs: 200,
  // A hard stop on the loop so a bug that fails to make progress cannot spin
  // forever against production.
  //
  // ⛔ RE-DERIVED 2026-11-15, AND THE OLD FIGURE WAS 336x TOO SMALL. The comment
  // here read "Generous: 3.35M events / 20k = 168 iterations" — 3.35M was the
  // busiest device when this was written (2026-09-09). Measured on production
  // now, over syslog_rollup_hourly: TUM(TUTH1) holds **1,127,384,476** events,
  // i.e. **56,370 batches** at this batch size. ITC-SK (1.008B), SMT (935M) and
  // OKF(F2) (509M) are in the same class. At 5,000 the loop THREW on four live
  // firewalls — and the throw is a correct guard reporting an incorrect bound,
  // which is the hardest kind of wrong to notice.
  //
  // ⛔ A CAP IS A BACKSTOP AGAINST A LOOP THAT IS NOT PROGRESSING, NOT A BUDGET.
  // Sized at ~2.6x the busiest device so ordinary fleet growth cannot trip it
  // again; the thing that actually stops a non-progressing loop is the
  // `n < batchSize` early return above, which fires the moment a batch comes
  // back short.
  //
  // ⛔ WHAT THIS DOES NOT FIX, STATED SO NOBODY READS THE CAP AS A SOLUTION: at
  // 200ms per batch, 56,370 batches is **~3.1 HOURS OF PURE SLEEP** for that one
  // device, and `jobQueueInFlight` is held throughout, so no Collect Now
  // anywhere on the fleet can be claimed while it runs. Raising eventBatchSize
  // or lowering eventPauseMs would shorten it and both trade directly against
  // the collector's disk — the pause exists so its inserts and the rollup sweep
  // get the disk to themselves — and that trade cannot be measured without
  // rewriting a billion live rows. It is recorded in the roadmap rather than
  // guessed at here.
  maxBatchesPerTable: 150000,
  // Exact COUNT(*) on syslog_events for one device does NOT complete in 8
  // seconds on this fleet (measured 2026-09-09 against the busiest device, 20.8M
  // events). The job may spend longer than a page load can; the UI must not.
  exactCountTimeoutMs: 60000,
};

/** Thrown by runDeviceDeleteJob. `.summary` carries what HAD completed. */
class DeviceDeleteError extends Error {
  constructor(message, { stage, summary, cause } = {}) {
    super(message);
    this.name = 'DeviceDeleteError';
    this.stage = stage || null;
    this.summary = summary || null;
    if (cause) this.cause = cause;
  }
}

// ──────────────────────────────────────────────────────────────────────────
// ⛔ MAY THIS FIREWALL BE DELETED AT ALL? — the per-account access question
// ──────────────────────────────────────────────────────────────────────────
//
// ⛔ DELETING A FIREWALL CAN SILENTLY WIDEN SOMEBODY ELSE'S ACCESS.
// `user_device_scopes.device_id` is ON DELETE CASCADE, and in SecVault ZERO
// scope rows for an account means UNSCOPED — the whole fleet. So removing the
// LAST firewall from an account's scope does not narrow that account to
// nothing, it promotes it to everything, as a side effect of retiring an
// unrelated device, with nothing on screen.
//
// ⛔ THIS LIVES HERE BECAUSE THERE ARE NOW THREE DELETE PATHS AND TWO OF THEM
// ARE MINE. `app/api/devices/[id]/route.js` and `app/(dashboard)/devices/page.js`
// each carried their own copy of the decision; a THIRD path — the device detail
// page's `enqueueDeleteAction` — was added with NO check at all, and nothing
// downstream (this engine, backgroundJobs.js, engine-worker.js) checked either,
// so that path was unguarded END TO END. CLAUDE.md had predicted exactly this
// ("A THIRD delete path would need the same call"). One sentence and one verdict
// shared by the enqueue and the executor rather than a third and fourth copy:
// two implementations of "would this widen someone's access" eventually
// disagree, and the wrong one is the one that lets the delete through.
//
// ⛔ ONLY THE EMPTYING CASE IS REFUSED. Shrinking a scope from three firewalls
// to two is exactly right — the device is gone and so is the grant.
//
// ⛔ A FAILED READ REFUSES. `scopesEmptiedByDeviceDeletion` THROWS rather than
// returning `[]` precisely because `[]` here means "go ahead"; a delete is
// irreversible, so the only safe answer to "we could not tell" is "not yet".
// This is the opposite call from the licence guard, and for the opposite
// reason: that one is billing, this one is authorisation.
//
// ⛔ REFUSED, NEVER REPAIRED. Rewriting the scope on the account's behalf means
// guessing which firewalls it should have had, and nothing here can know.

const SCOPE_BLOCK_LAST_DEVICE = 'scope_last_device';
const SCOPE_BLOCK_UNREADABLE = 'scope_check_failed';

/**
 * Would deleting this firewall leave any account with no device scope at all?
 *
 * @param {object} pool     pg pool
 * @param {string} deviceId
 * @param {{deviceName?: string}} [opts] a name for the sentence; the id is
 *   never printed, because an operator cannot act on a UUID.
 * @returns {Promise<{ok: boolean, reason?: string, accounts?: string[], message?: string}>}
 *   `{ok: true}` to proceed. ⛔ NEVER THROWS — every caller must get a verdict
 *   it can render, and a throw here would land in a generic error boundary (on
 *   the page) or an unexplained job failure (in the worker).
 */
async function deviceDeleteScopeRefusal(pool, deviceId, opts = {}) {
  const subject = (opts && typeof opts.deviceName === 'string' && opts.deviceName) || 'This firewall';
  let emptied;
  try {
    emptied = await scopesEmptiedByDeviceDeletion(pool, deviceId);
  } catch (err) {
    return {
      ok: false,
      reason: SCOPE_BLOCK_UNREADABLE,
      accounts: [],
      message:
        'Not deleted. SecVault could not check whether any account is restricted to this '
        + 'firewall, and a deletion cannot be undone. Try again; if it keeps happening, this is '
        + `a fault to report. (${(err && err.message) || 'unknown error'})`,
    };
  }
  // ⛔ A non-array answer is treated as unreadable, not as "nobody is
  // affected". `.length` on a non-array is undefined, and `undefined > 0` is
  // false — i.e. a malformed answer would quietly PASS a bare length test.
  //
  // ⛔ AND THIS BRANCH IS AN EQUIVALENT MUTANT TODAY — MEASURED, NOT ASSUMED,
  // and recorded as such rather than presented as a working guard (the
  // convention `isInRange`'s min-side check already follows). The shared query
  // ends in `rows.map(...)`, so it either returns a real array or THROWS, and
  // every malformed shape reaches the `catch` above instead. Deleting it goes
  // green. It is kept because it is the only thing standing between a future
  // change to that return type and a silent pass on the deletion path, and
  // because the defensive branch is where "default it to fine" survives
  // review. `tests/deviceDeletion.test.js` pins the OUTCOME (a malformed
  // answer refuses) rather than which of the two arms produced it.
  if (!Array.isArray(emptied)) {
    return {
      ok: false,
      reason: SCOPE_BLOCK_UNREADABLE,
      accounts: [],
      message:
        'Not deleted. The device-scope check returned something SecVault could not read, so the '
        + 'deletion was not attempted.',
    };
  }
  if (emptied.length === 0) return { ok: true };
  return {
    ok: false,
    reason: SCOPE_BLOCK_LAST_DEVICE,
    accounts: emptied,
    message:
      `Not deleted. ${subject} is the only firewall granted to ${emptied.join(', ')}, and an `
      + 'account with no firewalls granted sees EVERY firewall in SecVault. Grant those accounts '
      + 'a different firewall (or change their access) first, then delete this one.',
  };
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function toCount(value) {
  if (value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

// ──────────────────────────────────────────────────────────────────────────
// Sizing — what the operator is told BEFORE they commit
// ──────────────────────────────────────────────────────────────────────────

/**
 * Exact per-table counts of the derived rollup rows that will be DELETED.
 *
 * These are small and indexed, so an exact answer is affordable and the
 * operator gets a real number rather than an estimate. A table that fails to
 * count (most plausibly because it has not been migrated onto this server yet)
 * records `null` for itself and sets `partial` — ⛔ never 0, which would read
 * as "nothing to delete here" and understate an irreversible action.
 */
async function countRollupRows(pool, deviceId) {
  const perTable = {};
  let total = 0;
  let partial = false;
  for (const table of ROLLUP_TABLES) {
    try {
      const { rows } = await pool.query(
        `SELECT count(*)::bigint AS n FROM ${table} WHERE device_id = $1`,
        [deviceId]
      );
      const n = toCount(rows && rows[0] ? rows[0].n : null);
      perTable[table] = n;
      if (n === null) partial = true;
      else total += n;
    } catch (err) {
      perTable[table] = null;
      partial = true;
    }
  }
  return { total: partial ? null : total, countedTotal: total, perTable, partial };
}

/**
 * How many raw syslog events this device owns.
 *
 * ⛔ TRI-STATE, and the `exact` flag is load-bearing. An exact COUNT(*) over the
 * partitioned raw table was measured at OVER 8 SECONDS (statement timeout, did
 * not complete) for a device with 20.8M events, so:
 *   - `exact: true`  — a real COUNT(*) came back inside the budget.
 *   - `exact: false` — derived by summing `syslog_rollup_hourly.event_count`,
 *                      which is the aggregate of the same events. It covers ALL
 *                      history while the raw table keeps ~30 days, so it is an
 *                      UPPER bound, not a measurement. Every caller must render
 *                      it as approximate.
 *   - `value: null`  — neither worked. NOT zero. "We could not count this" is
 *                      not "there is nothing to count".
 *
 * `timeoutMs <= 0` skips the exact attempt entirely — what a page render passes,
 * because no dialog may stall eight seconds on a count.
 */
async function countSyslogEvents(pool, deviceId, options = {}) {
  const timeoutMs = options.timeoutMs === undefined ? DEFAULTS.exactCountTimeoutMs : options.timeoutMs;

  if (timeoutMs > 0 && typeof pool.connect === 'function') {
    let client;
    try {
      client = await pool.connect();
      await client.query('BEGIN');
      // SET LOCAL so the budget dies with the transaction and can never leak
      // onto the next borrower of this pooled connection.
      await client.query(`SET LOCAL statement_timeout = ${Number(timeoutMs) | 0}`);
      const { rows } = await client.query(
        'SELECT count(*)::bigint AS n FROM syslog_events WHERE device_id = $1',
        [deviceId]
      );
      await client.query('COMMIT');
      const n = toCount(rows && rows[0] ? rows[0].n : null);
      if (n !== null) return { value: n, exact: true, source: 'syslog_events' };
    } catch (err) {
      try {
        if (client) await client.query('ROLLBACK');
      } catch (_) {
        /* the transaction is already gone; the fallback below is what matters */
      }
    } finally {
      if (client && typeof client.release === 'function') client.release();
    }
  }

  try {
    const { rows } = await pool.query(
      `SELECT sum(event_count)::bigint AS n FROM ${COLLIDING_ROLLUP_TABLE} WHERE device_id = $1`,
      [deviceId]
    );
    const n = toCount(rows && rows[0] ? rows[0].n : null);
    // sum() over zero rows is NULL, which genuinely means "no rollup coverage",
    // so it stays null rather than becoming 0.
    if (n !== null) return { value: n, exact: false, source: COLLIDING_ROLLUP_TABLE };
  } catch (err) {
    /* fall through to unknown */
  }

  return { value: null, exact: false, source: null };
}

/**
 * Everything the confirm dialog must state before an irreversible action.
 * Never throws: a sizing failure must not stop an operator from being able to
 * delete a device, it must only stop us claiming a size we do not have.
 */
async function estimateDeleteImpact(pool, deviceId, options = {}) {
  const [rollupRows, syslogEvents] = await Promise.all([
    countRollupRows(pool, deviceId).catch(() => ({
      total: null,
      countedTotal: 0,
      perTable: {},
      partial: true,
    })),
    countSyslogEvents(pool, deviceId, {
      // Default for a UI caller: do not attempt the exact count.
      timeoutMs: options.exactCountTimeoutMs === undefined ? 0 : options.exactCountTimeoutMs,
    }).catch(() => ({ value: null, exact: false, source: null })),
  ]);
  return { rollupRows, syslogEvents };
}

// ──────────────────────────────────────────────────────────────────────────
// The stages
// ──────────────────────────────────────────────────────────────────────────

/**
 * Stage 1 — delete this device's rows from one derived rollup table, in
 * bounded batches. Returns the number of rows deleted.
 *
 * Every rollup here has an `id BIGSERIAL PRIMARY KEY`, so the batch is bounded
 * by selecting ids rather than by a LIMIT on the DELETE (which PostgreSQL does
 * not support).
 */
async function deleteRollupRows(pool, table, deviceId, batchSize, maxBatches, onBatch) {
  let deleted = 0;
  for (let i = 0; i < maxBatches; i += 1) {
    const { rowCount } = await pool.query(
      `DELETE FROM ${table}
             WHERE id IN (SELECT id FROM ${table} WHERE device_id = $1 ORDER BY id LIMIT $2)`,
      [deviceId, batchSize]
    );
    const n = rowCount || 0;
    deleted += n;
    if (onBatch) await onBatch(deleted);
    if (n < batchSize) return deleted;
  }
  throw new Error(
    `${table}: still returning full batches after ${maxBatches} iterations — stopped rather than looping against production`
  );
}

// ⛔ The lowest UUID, as the keyset cursor's starting point. `indicator_hits.id`
// is a UUID and NOT the `BIGSERIAL` every ROLLUP_TABLES row carries, so the
// `ORDER BY id LIMIT` form `deleteRollupRows` uses cannot be copied here and a
// numeric 0 is not a valid starting value. uuid has a total order in
// PostgreSQL, which is all a cursor needs; that the order is meaningless
// (gen_random_uuid is random) does not matter, only that it is stable.
const MIN_UUID = '00000000-0000-0000-0000-000000000000';

/**
 * Stage 1b — fold this device's COLLIDING indicator hits into the already
 * unattributed row for the same grain, in bounded batches. Returns
 * { folded, scanned }.
 *
 * ⛔ THIS IS A PRE-FOLD, NOT THE GUARANTEE. Stage 3 still folds inside its
 * transaction, and that is what makes the 23505 impossible; this exists so that
 * statement has almost nothing left to do while it holds the device row's
 * exclusive lock. It is the same division of labour ROLLUP_TABLES already uses:
 * empty the bulk in bounded batches first, then mop up the gap under the lock.
 *
 * ⛔ BECAUSE IT IS NOT THE GUARANTEE, IT MAY RACE, and that is deliberate
 * rather than tolerated. A hit inserted for this device after a batch has
 * passed over it is simply left for stage 3's mop-up. Making this half
 * race-free would mean taking the device lock here, which is the thing being
 * avoided.
 *
 * ⛔ THE LOOP TERMINATES ON ROWS SCANNED, NEVER ON ROWS FOLDED, and getting
 * that backwards is the trap this shape invites. Most of a batch does not
 * collide, so `folded < batchSize` is true on almost every first batch --
 * `deleteRollupRows`' own `n < batchSize` early return, copied here, would have
 * folded the first batch and then declared itself finished with the rest of the
 * table untouched. The statement therefore reports `scanned` alongside `folded`
 * and only `scanned` decides whether to continue.
 *
 * ⛔ A KEYSET CURSOR, NOT A BARE LIMIT. Folded rows are deleted and
 * non-colliding rows are not, so a plain `LIMIT` would re-read the same
 * surviving rows for ever and never finish. `id > $2` always advances past what
 * was examined, so progress is guaranteed whether or not anything was folded.
 */
async function foldIndicatorHits(pool, deviceId, batchSize, maxBatches, onBatch) {
  let cursor = MIN_UUID;
  let folded = 0;
  let scanned = 0;
  for (let i = 0; i < maxBatches; i += 1) {
    const { rows } = await pool.query(
      `WITH src AS (
           SELECT id, indicator_id, matched_field, observed_value, hit_date, src_ip,
                  hit_count, first_seen_at, last_seen_at, src_user, action, dst_ip,
                  log_class, log_subtype
             FROM ${FOLDING_HIT_TABLE}
            WHERE device_id = $1 AND id > $2
            ORDER BY id
            LIMIT $3
       ), collided AS (
           UPDATE ${FOLDING_HIT_TABLE} t
              SET hit_count     = t.hit_count + s.hit_count,
                  first_seen_at = LEAST(t.first_seen_at, s.first_seen_at),
                  last_seen_at  = GREATEST(t.last_seen_at, s.last_seen_at),
                  src_user      = COALESCE(t.src_user, s.src_user),
                  action        = COALESCE(t.action, s.action),
                  dst_ip        = COALESCE(t.dst_ip, s.dst_ip),
                  log_class     = COALESCE(t.log_class, s.log_class),
                  log_subtype   = COALESCE(t.log_subtype, s.log_subtype)
             FROM src s
            WHERE t.device_id IS NULL
              AND t.indicator_id   = s.indicator_id
              AND t.matched_field  = s.matched_field
              AND t.observed_value = s.observed_value
              AND t.hit_date       = s.hit_date
              AND t.src_ip IS NOT DISTINCT FROM s.src_ip
          RETURNING s.id
       ), gone AS (
           DELETE FROM ${FOLDING_HIT_TABLE} WHERE id IN (SELECT id FROM collided) RETURNING id
       )
       SELECT (SELECT count(*) FROM src)  AS scanned,
              (SELECT max(id)  FROM src)  AS max_id,
              (SELECT count(*) FROM gone) AS folded`,
      [deviceId, cursor, batchSize]
    );
    const row = rows && rows[0] ? rows[0] : {};
    const inBatch = Number(row.scanned || 0);
    folded += Number(row.folded || 0);
    scanned += inBatch;
    if (onBatch) await onBatch(folded, scanned);
    // ⛔ An empty or short batch is the end of the table. Checked BEFORE the
    // cursor advance, because `max_id` is NULL on an empty batch and assigning
    // it would send the next iteration back to the start of the table.
    if (inBatch < batchSize) return { folded, scanned };
    cursor = row.max_id;
    // ⛔ A full batch that reported no cursor cannot be advanced past, so
    // looping again would re-read it for ever. Refuse rather than spin.
    if (!cursor) {
      throw new Error(
        `${FOLDING_HIT_TABLE}: a full batch returned no cursor — stopped rather than re-reading it`
      );
    }
  }
  throw new Error(
    `${FOLDING_HIT_TABLE}: still returning full batches after ${maxBatches} iterations — stopped rather than looping against production`
  );
}

/**
 * Stage 2 — unlink raw events from the device, in bounded batches.
 *
 * ⛔ UPDATE, not DELETE. See the header: the logs outlive the device record.
 */
async function unlinkSyslogEvents(pool, deviceId, opts) {
  const { batchSize, pauseMs, maxBatches, onBatch } = opts;
  let updated = 0;
  for (let i = 0; i < maxBatches; i += 1) {
    const { rowCount } = await pool.query(
      `WITH batch AS (
           SELECT received_at, id FROM syslog_events WHERE device_id = $1 LIMIT $2
       )
       UPDATE syslog_events e
          SET device_id = NULL
         FROM batch b
        WHERE e.received_at = b.received_at AND e.id = b.id`,
      [deviceId, batchSize]
    );
    const n = rowCount || 0;
    updated += n;
    if (onBatch) await onBatch(updated);
    if (n < batchSize) return updated;
    // Yield. Each batch is its own transaction, so this is the window in which
    // the collector's inserts and the rollup sweep get the disk to themselves.
    if (pauseMs > 0) await sleep(pauseMs);
  }
  throw new Error(
    `syslog_events: still returning full batches after ${maxBatches} iterations — stopped rather than looping against production`
  );
}

/**
 * Stage 3 — the device row itself, in one short transaction that closes the
 * 23505 window for good. See the header for why the three statements are in
 * this order and why FOR UPDATE is not optional.
 *
 * Returns { deleted: boolean, moppedUp: number }. `deleted:false` means the row
 * was ALREADY gone — the end state we wanted, reached by an earlier attempt.
 * It is reported as such and never dressed up as a fresh deletion.
 */
async function deleteDeviceRow(pool, deviceId) {
  if (typeof pool.connect !== 'function') {
    throw new Error('deleteDeviceRow requires a pool that can check out a client (pool.connect)');
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // 1. Take the exclusive row lock FIRST. FOR UPDATE conflicts with the FOR
    //    KEY SHARE that any new referencing insert must take, so from here
    //    nothing can add a row pointing at this device.
    const locked = await client.query('SELECT id FROM devices WHERE id = $1 FOR UPDATE', [deviceId]);
    if (locked.rowCount === 0) {
      await client.query('COMMIT');
      return { deleted: false, moppedUp: 0 };
    }
    // 2. Mop up anything that landed in the gap since stage 1. This is the
    //    statement that makes the unique violation impossible rather than
    //    unlikely.
    const mop = await client.query(`DELETE FROM ${COLLIDING_ROLLUP_TABLE} WHERE device_id = $1`, [
      deviceId,
    ]);
    // 2b. Fold the indicator hits that WOULD collide, rather than deleting
    //     them. See FOLDING_HIT_TABLE above for why this one is different.
    //
    //     ⛔ THIS IS THE MOP-UP, AND SINCE v2.244.4 IT IS ONLY THE MOP-UP.
    //     `foldIndicatorHits` has already folded the bulk at stage 1b in
    //     bounded batches, so what is left here is whatever arrived in the gap
    //     since then -- small by construction, exactly as the rollup mop-up
    //     above it is. It is deliberately still UNBOUNDED and still inside the
    //     transaction: this statement is the GUARANTEE that the 23505 cannot
    //     happen, and a bounded guarantee is not one. Moving it out, or
    //     capping it, would trade a certainty for a probability.
    //
    //     ⛔ At most ONE source row can match any one target row: both sides of
    //     this join are unique on the same six-column grain, so the
    //     non-deterministic `UPDATE ... FROM` hazard (several `s` rows for one
    //     `t` row) cannot arise here. If the grain ever changes, re-check that.
    //
    //     ⛔ `IS NOT DISTINCT FROM` on src_ip, never `=`: the column is
    //     nullable and the unique key is NULLS NOT DISTINCT, so two NULL
    //     src_ips DO collide and `=` would silently miss exactly the rows this
    //     statement exists to find.
    //
    //     ⛔ Inside the transaction and AFTER the FOR UPDATE above, so nothing
    //     can insert a new hit for this device in the gap — the same reasoning
    //     that makes the mop-up a guarantee rather than a probability.
    const folded = await client.query(
      `WITH collided AS (
         UPDATE ${FOLDING_HIT_TABLE} t
            SET hit_count     = t.hit_count + s.hit_count,
                first_seen_at = LEAST(t.first_seen_at, s.first_seen_at),
                last_seen_at  = GREATEST(t.last_seen_at, s.last_seen_at),
                src_user      = COALESCE(t.src_user, s.src_user),
                action        = COALESCE(t.action, s.action),
                dst_ip        = COALESCE(t.dst_ip, s.dst_ip),
                log_class     = COALESCE(t.log_class, s.log_class),
                log_subtype   = COALESCE(t.log_subtype, s.log_subtype)
           FROM ${FOLDING_HIT_TABLE} s
          WHERE s.device_id = $1
            AND t.device_id IS NULL
            AND t.indicator_id   = s.indicator_id
            AND t.matched_field  = s.matched_field
            AND t.observed_value = s.observed_value
            AND t.hit_date       = s.hit_date
            AND t.src_ip IS NOT DISTINCT FROM s.src_ip
        RETURNING s.id
       )
       DELETE FROM ${FOLDING_HIT_TABLE} WHERE id IN (SELECT id FROM collided)`,
      [deviceId]
    );
    // 3. Only now the device row. Remaining cascades are small by construction.
    const del = await client.query('DELETE FROM devices WHERE id = $1', [deviceId]);
    await client.query('COMMIT');
    return {
      deleted: (del.rowCount || 0) > 0,
      moppedUp: mop.rowCount || 0,
      hitsFolded: folded.rowCount || 0,
    };
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch (_) {
      /* the connection is already broken; the original error is the one to report */
    }
    throw err;
  } finally {
    if (typeof client.release === 'function') client.release();
  }
}

// ──────────────────────────────────────────────────────────────────────────
// The job
// ──────────────────────────────────────────────────────────────────────────

function describeSummary(summary) {
  const parts = [];
  parts.push(
    summary.rollupRowsDeleted === null
      ? 'rollup rows: not reached'
      : `${summary.rollupRowsDeleted.toLocaleString('en-US')} rollup rows deleted`
  );
  // ⛔ The hit table is the one store here whose rows are EVIDENCE rather than
  // derived data, so the sentence says "folded (kept)" and never "deleted". A
  // folded row's counts survive on the unattributed row for the same grain.
  parts.push(
    summary.hitsFolded === null
      ? 'indicator hits: not reached'
      : `${summary.hitsFolded.toLocaleString('en-US')} indicator hits folded (kept)`
  );
  parts.push(
    summary.eventsUnlinked === null
      ? 'raw events: not reached'
      : `${summary.eventsUnlinked.toLocaleString('en-US')} raw events unlinked (kept)`
  );
  if (summary.deviceRowDeleted === true) parts.push('device row deleted');
  else if (summary.deviceRowDeleted === false) parts.push('device row was already absent');
  else parts.push('device row: not reached');
  return parts.join('; ');
}

/**
 * Run a `device_delete` job to completion.
 *
 * ⛔ THIS IS THE INTEGRATION SEAM for services/engine-worker.js. The worker
 * claims the job (backgroundJobs.claimNextJob), calls this, and then — and only
 * then — writes the terminal status itself:
 *
 *   const job = await claimNextJob(pool, ['device_delete']);
 *   try {
 *     const summary = await runDeviceDeleteJob(pool, job, {
 *       onProgress: (p) => reportProgress(pool, job.id, p),
 *     });
 *     await finishJob(pool, job.id, 'succeeded', { detail: summary.detail });
 *   } catch (err) {
 *     await finishJob(pool, job.id, 'failed', { error: err.message });
 *   }
 *
 * This engine deliberately does NOT call finishJob itself: the worker owns the
 * claim, so the worker owns the close-out, and nothing else may write
 * 'succeeded'. `err.message` on failure already names the stage AND states what
 * had completed, so even the naive catch above is truthful about a partial
 * delete.
 *
 * @param {object} pool     pg pool (needs .query and .connect)
 * @param {object} job      the claimed background_jobs row ({ id, device_id })
 * @param {object} options  { onProgress({current,total,detail}), ...batch overrides }
 * @returns {Promise<object>} summary
 * @throws {DeviceDeleteError} with .stage and .summary on any stage failure
 */
async function runDeviceDeleteJob(pool, job, options = {}) {
  const deviceId = job && (job.device_id || job.deviceId);
  if (!deviceId) throw new Error('runDeviceDeleteJob: job has no device_id');

  // ── Stage 0 ──────────────────────────────────────────────────────────────
  // ⛔ THE EXECUTOR CHECKS TOO, AND THAT IS A DELIBERATE DOUBLING RATHER THAN
  // BELT-AND-BRACES FOR ITS OWN SAKE.
  //
  // The decision is already made at every ENQUEUE site. It is re-made here
  // because enqueue and execution are SEPARATED IN TIME — the job sits
  // `queued` until the worker's next job tick claims it, and far longer than
  // that if SecVault-Engine is restarted by a deploy or is down. A scope
  // granted inside that gap (an administrator restricting an account to
  // exactly this firewall) is invisible to the enqueue-time answer, and the
  // delete would then widen that account to the whole fleet with every signal
  // green. This is also the only place the ON DELETE CASCADE actually fires,
  // which is where a guard belongs — the same reason config retention
  // expresses each of its delete protections twice.
  //
  // ⛔ AND A REFUSAL HERE DOES REACH AN OPERATOR, which is what makes it worth
  // doing rather than a dead end: it is returned to engine-worker.js as a
  // DeviceDeleteError, written to `background_jobs.error`, and rendered by
  // deleteJobPanel() on the device's Manage tab with a "Try again" link. It is
  // asynchronous, not silent.
  //
  // ⛔ STAGE 0, BEFORE STAGE 1 — THE POSITION IS THE WHOLE SAFETY OF IT.
  // Stages 1 and 2 permanently delete the derived rollups and unlink the raw
  // events; refusing after either has run would leave a half-deleted firewall
  // to protest a scope problem, which is worse than the widening. So the check
  // is the first thing the job does, while nothing is yet irreversible.
  //
  // ⛔ THE RESIDUAL IS STATED, NOT CLOSED. A scope granted DURING the delete
  // (which can run for hours on the busiest device) still slips through,
  // because by then there is nothing left to refuse. Narrowing it further
  // would need a database-level constraint, and ON DELETE RESTRICT on
  // `user_device_scopes` is refused elsewhere for its own reason: it fails an
  // ordinary deletion with a foreign-key error naming an internal table.
  const scopeVerdict = await deviceDeleteScopeRefusal(pool, deviceId);
  if (!scopeVerdict.ok) {
    throw new DeviceDeleteError(
      `${scopeVerdict.message} Nothing was deleted and nothing was changed.`,
      { stage: 'device_scope', summary: { deviceId, detail: 'nothing was attempted' } }
    );
  }

  const cfg = { ...DEFAULTS, ...options };
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : null;
  const report = async (payload) => {
    if (!onProgress) return;
    // ⛔ A progress-reporting failure must never fail a delete that is working.
    try {
      await onProgress(payload);
    } catch (_) {
      /* progress is a courtesy; the work is the contract */
    }
  };

  const summary = {
    deviceId,
    rollupRowsDeleted: null,
    rollupPerTable: {},
    // ⛔ null until stage 1b runs, never 0 — "we folded none" and "we never
    // got there" are different facts and describeSummary prints them apart.
    hitsFolded: null,
    hitsScanned: null,
    moppedUpHitRows: 0,
    eventsUnlinked: null,
    deviceRowDeleted: null,
    moppedUpRollupRows: 0,
    eventTotal: null,
    eventTotalExact: false,
    detail: null,
  };

  // ── Stage 1 ──────────────────────────────────────────────────────────────
  await report({ current: null, total: null, detail: 'Removing derived rollup data…' });
  let rollupDeleted = 0;
  for (const table of ROLLUP_TABLES) {
    // ⛔ Partial progress within a table counts. If the sixth table throws
    // halfway, the five before it and that table's own completed batches are
    // already committed, and the failure message has to say so.
    let inTable = 0;
    try {
      const n = await deleteRollupRows(
        pool,
        table,
        deviceId,
        cfg.rollupBatchSize,
        cfg.maxBatchesPerTable,
        (done) => {
          inTable = done;
          summary.rollupRowsDeleted = rollupDeleted + done;
        }
      );
      summary.rollupPerTable[table] = n;
      rollupDeleted += n;
      summary.rollupRowsDeleted = rollupDeleted;
      await report({
        current: null,
        total: null,
        detail: `Removing derived rollup data… ${rollupDeleted.toLocaleString('en-US')} rows removed`,
      });
    } catch (err) {
      summary.rollupPerTable[table] = inTable;
      summary.rollupRowsDeleted = rollupDeleted + inTable;
      summary.detail = describeSummary(summary);
      throw new DeviceDeleteError(
        `Delete stopped while clearing ${table}: ${err.message}. The device was NOT deleted. Completed so far — ${summary.detail}. Re-running the delete resumes from here.`,
        { stage: 'rollups', summary, cause: err }
      );
    }
  }

  // ── Stage 1b ─────────────────────────────────────────────────────────────
  // ⛔ BEFORE the device lock, for the same reason stage 1 is: this is the
  // work that must not happen while that lock is held. See foldIndicatorHits.
  await report({ current: null, total: null, detail: 'Folding threat-indicator hits…' });
  try {
    summary.hitsFolded = 0;
    summary.hitsScanned = 0;
    const foldResult = await foldIndicatorHits(
      pool,
      deviceId,
      cfg.rollupBatchSize,
      cfg.maxBatchesPerTable,
      async (done, seen) => {
        // Each batch is its own committed statement, so these are facts on
        // disk and stay in the summary even if a later batch throws.
        summary.hitsFolded = done;
        summary.hitsScanned = seen;
        await report({
          current: null,
          total: null,
          detail: `Folding threat-indicator hits… ${done.toLocaleString('en-US')} folded`,
        });
      }
    );
    summary.hitsFolded = foldResult.folded;
    summary.hitsScanned = foldResult.scanned;
  } catch (err) {
    summary.detail = describeSummary(summary);
    throw new DeviceDeleteError(
      `Delete stopped while folding threat-indicator hits: ${err.message}. The device was NOT deleted. Completed so far — ${summary.detail}. Re-running the delete resumes from here.`,
      { stage: 'indicator_hits', summary, cause: err }
    );
  }

  // ── Stage 2 ──────────────────────────────────────────────────────────────
  // Size it first so the progress bar can be real. ⛔ A total we could not
  // measure stays NULL — backgroundJobs.reportProgress treats NULL as "not
  // known yet", and a bar that renders unknown as 0/0 reads as finished.
  const counted = await countSyslogEvents(pool, deviceId, { timeoutMs: cfg.exactCountTimeoutMs }).catch(
    () => ({ value: null, exact: false, source: null })
  );
  summary.eventTotal = counted.value;
  summary.eventTotalExact = counted.exact;
  const total = counted.exact ? counted.value : null;
  await report({
    current: 0,
    total,
    detail: counted.exact
      ? `Unlinking ${counted.value.toLocaleString('en-US')} raw syslog events (the events are kept)…`
      : 'Unlinking raw syslog events (the events are kept; the exact total could not be counted cheaply)…',
  });

  try {
    summary.eventsUnlinked = 0;
    summary.eventsUnlinked = await unlinkSyslogEvents(pool, deviceId, {
      batchSize: cfg.eventBatchSize,
      pauseMs: cfg.eventPauseMs,
      maxBatches: cfg.maxBatchesPerTable,
      onBatch: async (done) => {
        // Each batch is its own committed transaction, so this count is a fact
        // on disk, not an intention — it stays in the summary even if a later
        // batch throws.
        summary.eventsUnlinked = done;
        await report({
          current: done,
          total,
          detail: `Unlinking raw syslog events… ${done.toLocaleString('en-US')} done (the events are kept)`,
        });
      },
    });
  } catch (err) {
    summary.detail = describeSummary(summary);
    throw new DeviceDeleteError(
      `Delete stopped while unlinking raw syslog events: ${err.message}. The device was NOT deleted and its remaining events still point at it. Completed so far — ${summary.detail}. Re-running the delete resumes from here.`,
      { stage: 'events', summary, cause: err }
    );
  }

  // ── Stage 3 ──────────────────────────────────────────────────────────────
  await report({ current: null, total, detail: 'Removing the device record…' });
  try {
    const result = await deleteDeviceRow(pool, deviceId);
    summary.deviceRowDeleted = result.deleted;
    summary.moppedUpRollupRows = result.moppedUp;
    // ⛔ deleteDeviceRow has ALWAYS returned hitsFolded and nothing ever read
    // it, so the one number saying how much the pre-fold missed was computed
    // and thrown away — the same shape as a coverage read awaited into a
    // variable no widget references. A large value here means stage 1b is
    // racing more than expected, which is only visible if it is recorded.
    summary.moppedUpHitRows = result.hitsFolded || 0;
  } catch (err) {
    summary.detail = describeSummary(summary);
    throw new DeviceDeleteError(
      `Delete stopped while removing the device record: ${err.message}. Its syslog history has already been cleared, but the device record REMAINS. Completed so far — ${summary.detail}. Re-running the delete finishes the job.`,
      { stage: 'device', summary, cause: err }
    );
  }

  summary.detail = describeSummary(summary);
  return summary;
}

module.exports = {
  FOLDING_HIT_TABLE,
  ROLLUP_TABLES,
  COLLIDING_ROLLUP_TABLE,
  DEFAULTS,
  DeviceDeleteError,
  SCOPE_BLOCK_LAST_DEVICE,
  SCOPE_BLOCK_UNREADABLE,
  deviceDeleteScopeRefusal,
  countRollupRows,
  countSyslogEvents,
  estimateDeleteImpact,
  deleteRollupRows,
  foldIndicatorHits,
  MIN_UUID,
  unlinkSyslogEvents,
  deleteDeviceRow,
  describeSummary,
  runDeviceDeleteJob,
};
