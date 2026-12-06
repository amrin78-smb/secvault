'use strict';

// Reading and writing work_item_state. The plumbing half of roadmap 89e —
// every JUDGEMENT lives in the pure lib/engines/workOwnership.js.
//
// ⛔ THIS MODULE IS NOT REACHED FROM lib/engines/workQueueData.js, AND THAT IS
// THE SAFETY PROPERTY RATHER THAN AN ACCIDENT OF LAYOUT. `gatherWorkQueue()`
// is what the 15-minute `work_act_now` dispatch poll calls, and
// notification_dispatch_log's natural key for that alert type is literally
// 'work:' + an item's key. If a snooze or an owner could reach the gather, an
// item dropped or re-keyed there would make the dispatcher's reconcile step
// read a live alert as RESOLVED, clear it, and raise it again later — so a
// person parking a task would silently resolve a security alert. The ownership
// layer is applied by app/(dashboard)/work/page.js, after the gather, and
// tests/workOwnership.test.js asserts the gather never imports this file.

const { MAX_SNOOZE_DAYS } = require('./workOwnership');
// ⛔ THE SAME ONE READER THE ENGINE USES. See shapeRow below for why a raw pg
// DATE must never leave this module in an API response.
const { isoDay } = require('./complianceTrend');

// ⛔ THE KEY PREFIXES EVERY SOURCE ACTUALLY EMITS. This is an allow-list for a
// WRITE, so it has to be complete or an operator cannot assign a real item,
// and it has to be closed or the table accumulates rows for keys no source
// will ever produce (invisible rows are harmless but unauditable, and a typo
// in a client would look like a silent success).
//
// ⛔ DERIVED BY A TEST, NOT MAINTAINED BY HAND.
// tests/workOwnership.test.js parses every `key:` template literal out of
// lib/engines/workQueueData.js and fails the build on a prefix missing here
// AND on one here that nothing emits — the same both-ends shape
// tests/workQueueTypeLabels.test.js already uses for the label map, and for
// the same reason: eighteen hand-copied strings would be correct today and
// wrong at the next source.
const KEY_PREFIXES = [
  'app',
  'cleanup',
  'collection',
  'compliance',
  'coverage',
  'coverage-stale',
  'coverage-unchecked',
  'cve',
  'diff',
  'ingest',
  'licence',
  'licence-unknown',
  'monitoring-only',
  'os_lifecycle',
  'seg',
  'tunnel',
  'tunnel-stale',
  'tunnel-unknown',
];

// A key is '<prefix>:<suffix>'. The suffix is a device UUID, a CVE id, a check
// slug, a zone pair ('Ext->Int') or a bare word ('silent'), so the charset has
// to admit '>' and '-' while staying far away from anything that could carry a
// control character into a log line or an activity-trail entry.
const KEY_RE = /^[a-z_-]+:[A-Za-z0-9._:>()\- ]{1,160}$/;
const MAX_KEY_LENGTH = 200;
// ⛔ A CEILING ON ONE WRITE. Bulk assignment is the point of this feature, but
// an unbounded key array is an unbounded statement; the queue's own
// PER_SOURCE_CAP is 50 per source across ~18 sources, so 500 is comfortably
// above any real selection and still bounded.
const MAX_KEYS_PER_WRITE = 500;
const MAX_OWNER_LENGTH = 120;
const MAX_REASON_LENGTH = 500;

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * A stored row, with its DATE columns rendered as plain 'YYYY-MM-DD'.
 *
 * ⛔ A RAW pg DATE MUST NOT LEAVE THIS MODULE IN AN HTTP RESPONSE. `pg` parses
 * a `date` into a JS Date at LOCAL midnight, so `JSON.stringify` emits
 * `2026-12-19T17:00:00.000Z` for a stored `2026-12-20` on this deployment
 * (UTC+7) — and any consumer doing the obvious `.slice(0, 10)` reads back THE
 * DAY BEFORE. Measured against the real route before this was added.
 *
 * ⛔ IT IS A LATENT TRAP RATHER THAN A LIVE BUG TODAY, and it is fixed anyway:
 * the only current consumer is the bulk bar, which ignores the dates in the
 * response and calls `router.refresh()` so every figure comes from one
 * server-side read. The next consumer would not know that. CLAUDE.md records
 * this exact off-by-one mislabelling all 100 compliance snapshots and both ends
 * of their caption, and the rule it drew from it is that a DATE is read through
 * one of the two blessed readers — so the response goes through the same
 * `isoDay` the engine uses, not a second conversion.
 */
function shapeStateRow(row) {
  if (!row) return row;
  return {
    ...row,
    due_on: isoDay(row.due_on),
    snooze_until: isoDay(row.snooze_until),
  };
}

class WorkOwnershipError extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'WorkOwnershipError';
    this.status = status || 400;
  }
}

/**
 * Is this a key some source could actually have produced?
 */
function isValidItemKey(key) {
  if (typeof key !== 'string') return false;
  if (key.length === 0 || key.length > MAX_KEY_LENGTH) return false;
  if (!KEY_RE.test(key)) return false;
  const prefix = key.slice(0, key.indexOf(':'));
  // ⛔ LONGEST-PREFIX IS NOT NEEDED AND WOULD BE WRONG HERE: the prefix is
  // everything before the FIRST colon, exactly as the sources build it, so
  // 'coverage-stale:x' is its own prefix and never 'coverage'. A startsWith()
  // test would accept 'coverage-anything:x'.
  return KEY_PREFIXES.includes(prefix);
}

/**
 * Validate and normalise a write.
 *
 * ⛔ TRI-STATE PER FIELD, AND THE THREE ARE GENUINELY DIFFERENT INSTRUCTIONS:
 * absent means LEAVE IT ALONE, null means CLEAR IT, a value means SET IT.
 * Collapsing absent into null is what would make "assign to Amrin" silently
 * wipe a due date somebody else set — a bulk action quietly destroying work.
 *
 * @returns {{setOwner:boolean, owner:string|null,
 *            setDue:boolean, dueOn:string|null,
 *            setSnooze:boolean, snoozeUntil:string|null, snoozeReason:string|null}}
 */
function normalisePatch(patch, now) {
  const p = patch && typeof patch === 'object' ? patch : {};
  const out = {
    setOwner: false, owner: null,
    setDue: false, dueOn: null,
    setSnooze: false, snoozeUntil: null, snoozeReason: null,
  };

  if ('owner' in p) {
    out.setOwner = true;
    if (p.owner === null || p.owner === '') {
      out.owner = null;
    } else if (typeof p.owner !== 'string') {
      throw new WorkOwnershipError('owner must be a string, or null to clear it');
    } else {
      const v = p.owner.trim();
      if (v.length > MAX_OWNER_LENGTH) {
        throw new WorkOwnershipError(`owner must be ${MAX_OWNER_LENGTH} characters or fewer`);
      }
      // ⛔ Not validated against `users`, on purpose and at a stated cost: an
      // LDAP or Entra account has no `users` row, and requiring one would make
      // assignment unusable on a directory-authenticated install — which is
      // the common case for this product. See lib/schema.sql's note.
      out.owner = v || null;
    }
  }

  if ('dueOn' in p) {
    out.setDue = true;
    if (p.dueOn === null || p.dueOn === '') {
      out.dueOn = null;
    } else if (typeof p.dueOn !== 'string' || !DAY_RE.test(p.dueOn.trim())) {
      throw new WorkOwnershipError('dueOn must be a YYYY-MM-DD date, or null to clear it');
    } else {
      const v = p.dueOn.trim();
      // ⛔ REJECTED HERE RATHER THAN LET POSTGRES DECIDE: '2026-02-31' passes
      // the regex and Postgres raises a 22008 that would surface as a 500.
      const d = new Date(`${v}T00:00:00Z`);
      if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v) {
        throw new WorkOwnershipError(`dueOn is not a real date: ${v}`);
      }
      out.dueOn = v;
      // ⛔ A PAST DUE DATE IS DELIBERATELY ALLOWED. "Overdue" is a real and
      // useful state, and refusing it would stop somebody recording a deadline
      // that has already slipped — which is exactly when they most need to.
    }
  }

  if ('snoozeUntil' in p || 'snoozeReason' in p) {
    // ⛔ THE TWO MOVE TOGETHER, ALWAYS. The table's CHECK constraint requires a
    // non-blank reason whenever a date is set, so updating one column without
    // the other could violate it from a perfectly reasonable-looking patch.
    // Binding them to one flag makes that unreachable rather than guarded.
    out.setSnooze = true;
    const until = p.snoozeUntil;
    if (until === null || until === undefined || until === '') {
      out.snoozeUntil = null;
      out.snoozeReason = null;
    } else {
      if (typeof until !== 'string' || !DAY_RE.test(until.trim())) {
        throw new WorkOwnershipError('snoozeUntil must be a YYYY-MM-DD date, or null to clear it');
      }
      const v = until.trim();
      const d = new Date(`${v}T00:00:00Z`);
      if (Number.isNaN(d.getTime()) || d.toISOString().slice(0, 10) !== v) {
        throw new WorkOwnershipError(`snoozeUntil is not a real date: ${v}`);
      }
      const reason = typeof p.snoozeReason === 'string' ? p.snoozeReason.trim() : '';
      // ⛔ A SNOOZE WITHOUT A REASON IS REFUSED BY NAME. Six months on, an item
      // parked for no recorded reason is one nobody dares un-park, so the
      // queue rots quietly. Doubled: here, and as a CHECK on the table.
      if (!reason) {
        throw new WorkOwnershipError(
          'A snooze needs a reason. Without one, nobody later can tell whether the item '
          + 'was parked deliberately or forgotten.',
        );
      }
      if (reason.length > MAX_REASON_LENGTH) {
        throw new WorkOwnershipError(`snoozeReason must be ${MAX_REASON_LENGTH} characters or fewer`);
      }
      // ⛔ A CEILING, because "parked until 2099" deletes an item using a
      // control that does not say delete. It cannot be a CHECK: Postgres
      // requires an IMMUTABLE expression and CURRENT_DATE is not one.
      const ref = now instanceof Date ? now : new Date(now || Date.now());
      const maxMs = ref.getTime() + MAX_SNOOZE_DAYS * 86400000;
      if (d.getTime() > maxMs) {
        throw new WorkOwnershipError(
          `A snooze may not run more than ${MAX_SNOOZE_DAYS} days ahead. Parking work `
          + 'indefinitely removes it in all but name.',
        );
      }
      out.snoozeUntil = v;
      out.snoozeReason = reason;
    }
  }

  if (!out.setOwner && !out.setDue && !out.setSnooze) {
    throw new WorkOwnershipError('Nothing to change: supply owner, dueOn or snoozeUntil');
  }
  return out;
}

/**
 * Validate a key list for a write.
 */
function normaliseKeys(keys) {
  const list = Array.isArray(keys) ? keys : [keys];
  if (list.length === 0) throw new WorkOwnershipError('No items selected');
  if (list.length > MAX_KEYS_PER_WRITE) {
    throw new WorkOwnershipError(`At most ${MAX_KEYS_PER_WRITE} items in one request`);
  }
  const seen = [...new Set(list)];
  const bad = seen.filter((k) => !isValidItemKey(k));
  if (bad.length) {
    // ⛔ NAMES the offending key rather than failing vaguely — a client with a
    // key no source emits needs to see which one.
    throw new WorkOwnershipError(`Not a work-queue item key: ${bad.slice(0, 3).join(', ')}`);
  }
  return seen;
}

/**
 * Stored state for the keys the queue currently holds.
 *
 * ⛔ RETURNS null ON A FAILED READ, NEVER AN EMPTY MAP. The two are opposite
 * claims: an empty Map says "nobody has assigned anything", null says "we do
 * not know". Returning `{}` for a database blip would render every item as
 * unowned — a failed read presented as a fact, on the screen an operator uses
 * to decide what to do next. applyOwnership() turns null into an explicit
 * "unavailable" state that the page states on screen.
 *
 * ⛔ IT NEVER THROWS, because this is an overlay on somebody else's page: a
 * failed ownership read must cost the ownership strip and not the queue.
 *
 * @returns {Promise<Map<string,object>|null>}
 */
async function loadWorkItemState(pool, keys) {
  const wanted = (Array.isArray(keys) ? keys : []).filter((k) => typeof k === 'string' && k);
  if (wanted.length === 0) return new Map();
  try {
    const r = await pool.query(
      `SELECT item_key, owner, due_on, snooze_until, snooze_reason, assigned_by, updated_at
         FROM work_item_state
        WHERE item_key = ANY($1::text[])`,
      [wanted],
    );
    const map = new Map();
    for (const row of (r && r.rows) || []) map.set(row.item_key, row);
    return map;
  } catch (err) {
    console.warn(`[work ownership] state read failed: ${err.message}`);
    return null;
  }
}

/**
 * Every distinct owner on record, for the filter control.
 *
 * ⛔ FROM THE TABLE, NOT FROM THE RENDERED QUEUE. An owner whose only item is
 * currently filtered out must still be offerable, or the control empties as it
 * is used. Returns null on a failed read — the caller omits the control rather
 * than offering an empty one that looks like "nobody owns anything".
 */
async function loadOwners(pool) {
  try {
    const r = await pool.query(
      `SELECT DISTINCT owner FROM work_item_state
        WHERE owner IS NOT NULL AND btrim(owner) <> ''
        ORDER BY owner`,
    );
    return ((r && r.rows) || []).map((x) => x.owner);
  } catch (err) {
    console.warn(`[work ownership] owner list read failed: ${err.message}`);
    return null;
  }
}

/**
 * Apply one patch to one or many items.
 *
 * ⛔ A ROW THAT ENDS UP EMPTY IS DELETED. Clearing the owner, the due date and
 * the snooze leaves nothing worth storing, and keeping the husk would make
 * `loadOwners` and any future audit read step over rows that say nothing. The
 * delete runs as a SECOND statement in the same transaction because a CTE
 * cannot see its sibling INSERT's effect — within one statement every arm
 * reads the same snapshot, so a `WITH up AS (INSERT ...), gone AS (DELETE ...)`
 * would delete against the PRE-insert state and quietly keep the husks.
 *
 * @param {object} pool
 * @param {string[]|string} keys
 * @param {object} patch   {owner?, dueOn?, snoozeUntil?, snoozeReason?}
 * @param {string} actor   from the SESSION, never from the request body
 * @param {Date} [now]
 */
async function setWorkItemState(pool, keys, patch, actor, now) {
  const itemKeys = normaliseKeys(keys);
  const p = normalisePatch(patch, now);
  const by = typeof actor === 'string' && actor.trim() ? actor.trim() : 'unknown';

  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const up = await client.query(
      `INSERT INTO work_item_state
         (item_key, owner, due_on, snooze_until, snooze_reason, assigned_by, updated_at)
       SELECT k, $2, $3::date, $4::date, $5, $6, now()
         FROM unnest($1::text[]) AS k
       ON CONFLICT (item_key) DO UPDATE SET
         owner         = CASE WHEN $7 THEN EXCLUDED.owner         ELSE work_item_state.owner         END,
         due_on        = CASE WHEN $8 THEN EXCLUDED.due_on        ELSE work_item_state.due_on        END,
         snooze_until  = CASE WHEN $9 THEN EXCLUDED.snooze_until  ELSE work_item_state.snooze_until  END,
         snooze_reason = CASE WHEN $9 THEN EXCLUDED.snooze_reason ELSE work_item_state.snooze_reason END,
         assigned_by   = EXCLUDED.assigned_by,
         updated_at    = now()
       RETURNING item_key, owner, due_on, snooze_until, snooze_reason, assigned_by, updated_at`,
      [itemKeys, p.owner, p.dueOn, p.snoozeUntil, p.snoozeReason, by,
        p.setOwner, p.setDue, p.setSnooze],
    );
    const gone = await client.query(
      `DELETE FROM work_item_state
        WHERE item_key = ANY($1::text[])
          AND owner IS NULL AND due_on IS NULL AND snooze_until IS NULL
        RETURNING item_key`,
      [itemKeys],
    );
    await client.query('COMMIT');
    const cleared = new Set(((gone && gone.rows) || []).map((x) => x.item_key));
    return {
      changed: itemKeys.length,
      rows: ((up && up.rows) || [])
        .filter((r) => !cleared.has(r.item_key))
        .map(shapeStateRow),
      clearedKeys: [...cleared],
    };
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch (_e) { /* the throw below is the real news */ }
    throw err;
  } finally {
    client.release();
  }
}

module.exports = {
  WorkOwnershipError,
  shapeStateRow,
  KEY_PREFIXES,
  MAX_KEYS_PER_WRITE,
  MAX_OWNER_LENGTH,
  MAX_REASON_LENGTH,
  isValidItemKey,
  normalisePatch,
  normaliseKeys,
  loadWorkItemState,
  loadOwners,
  setWorkItemState,
};
