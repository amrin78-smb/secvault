'use strict';

// ACKNOWLEDGING A CONFIG CHANGE — one definition, two callers.
//
// ⛔ IT WAS INLINE IN ONE ROUTE AND ROADMAP 89e NEEDED A SECOND CALLER.
// /work's bulk action acknowledges config diffs from the queue, and the
// obvious implementation — a second `UPDATE config_diffs SET acknowledged_at`
// in the new route — is the duplication this codebase records the cost of
// over and over (two copies of `scoreColor` drew 55% red in one widget and
// yellow in its neighbour; two work-item label maps had each already lost
// entries the other had). An acknowledgement decides whether a real,
// unreviewed firewall change stays on the queue, so two implementations
// drifting means one of them silently stops clearing work or clears work it
// should not.
//
// ⛔ THE SQL IS CARRIED OVER UNCHANGED from app/api/devices/[id]/diffs/
// [diffId]/route.js, including its column list and its device_id predicate.
// The predicate is not redundant: it means a diff id from one firewall cannot
// be acknowledged against another, so a caller holding a stale or guessed id
// gets a miss rather than a write.

/**
 * Acknowledge one or many config diffs.
 *
 * ⛔ `actor` COMES FROM THE SESSION AND IS NEVER TAKEN FROM A REQUEST BODY.
 * It feeds `acknowledged_by` and the activity trail, so a client-supplied
 * value would let anyone sign somebody else's name to a sign-off.
 *
 * ⛔ A MISS IS REPORTED, NEVER COUNTED AS A SUCCESS. An id whose (diff, device)
 * pair matched no row comes back in `notFound`. Reporting every requested id as
 * acknowledged would tell an operator that fifteen changes were signed off when
 * twelve were, which on a change-review backlog is the failed-read-as-a-fact
 * bug with a signature attached.
 *
 * ⛔ "MATCHED NO ROW" MEANS WRONG DEVICE OR DELETED — **NOT** "already
 * acknowledged", AND THAT DISTINCTION IS A STATED RESIDUAL RATHER THAN A BUG.
 * There is deliberately NO `AND cd.acknowledged_at IS NULL` predicate here,
 * because this statement is carried over verbatim from the per-diff route it
 * was extracted from, which has behaved this way on every deployed server for
 * its whole life; adding one would turn a double-click there into a 404 reading
 * "Diff not found" about a diff that plainly exists. Measured against a real
 * Postgres: re-acknowledging an already-acknowledged diff returns it in
 * `acknowledged`, not in `notFound`.
 *
 * ⛔ THE COST IS NARROW, NAMED, AND NOT AN EVIDENCE LOSS. Between a /work
 * render and a bulk click, another operator can acknowledge one of the selected
 * diffs; this then rewrites that row's `acknowledged_by`/`_at`/`_note` to the
 * second operator's. **`activity_log` still holds BOTH acknowledgements with
 * their own actors and timestamps**, so who signed off first is recoverable —
 * what changes is only the denormalised latest value on `config_diffs`. If a
 * caller ever needs first-writer-wins, add the predicate HERE and give the
 * per-diff route a message that names the real cause, in the same commit.
 *
 * @param {object} pool
 * @param {Array<{deviceId:string, diffId:string}>} pairs
 * @param {string} actor
 * @param {string|null} [note]
 * @returns {Promise<{acknowledged:Array, notFound:Array<{deviceId:string,diffId:string}>}>}
 */
async function acknowledgeConfigDiffs(pool, pairs, actor, note) {
  const list = (Array.isArray(pairs) ? pairs : []).filter(
    (p) => p && typeof p.deviceId === 'string' && typeof p.diffId === 'string',
  );
  if (list.length === 0) return { acknowledged: [], notFound: [] };

  const by = typeof actor === 'string' && actor.trim() ? actor.trim() : 'unknown';
  const theNote = typeof note === 'string' && note.trim() ? note.trim() : null;

  // ⛔ `cd.*`, NOT A NARROWED COLUMN LIST. The pre-existing per-diff route
  // returned `RETURNING *` and its two clients (AcknowledgeButton,
  // AlertAckControl) receive that body, so trimming the columns while
  // extracting this function would have been a silent API change made for a
  // refactor's convenience.
  //
  // ⛔ AND THIS COMMENT IS A **JS** COMMENT ON PURPOSE. Its first draft sat
  // inside the template literal as a SQL `--` comment, and the backticks in it
  // CLOSED THE TEMPLATE LITERAL — a hard syntax error that `node --check`
  // cannot see (it is a no-op on any file with a top-level import, and this
  // module is required from ESM routes). tests/jsxSyntax.test.js, which parses
  // every file with SWC, is what caught it. Never put a backtick in SQL that
  // lives in a template literal.
  const r = await pool.query(
    `UPDATE config_diffs cd
        SET acknowledged_at = now(), acknowledged_by = $1, acknowledged_note = $2
       FROM unnest($3::uuid[], $4::uuid[]) AS w(diff_id, device_id)
      WHERE cd.id = w.diff_id AND cd.device_id = w.device_id
      RETURNING cd.*`,
    [by, theNote, list.map((p) => p.diffId), list.map((p) => p.deviceId)],
  );

  const done = new Set(((r && r.rows) || []).map((x) => `${x.device_id}:${x.id}`));
  return {
    acknowledged: (r && r.rows) || [],
    notFound: list.filter((p) => !done.has(`${p.deviceId}:${p.diffId}`)),
  };
}

module.exports = { acknowledgeConfigDiffs };
