'use strict';

// THE WORK QUEUE'S OWNERSHIP LAYER (roadmap 89e) — who owns an item, when it
// is due, and whether it has been deliberately parked.
//
// PURE. No pool, no queries, no clock of its own — `now` is always an
// argument. workOwnershipData.js does the reading and writing; this file holds
// every judgement, which is what makes the judgements testable.
//
// ⛔ ═══ WHY THIS EXISTS AT ALL, AND WHAT IT IS NOT ══════════════════════
// The external UI review's sharpest surviving complaint was "work nobody can
// own": /work ranks everything correctly and then offers no way to say "mine,
// by Friday". The refusal that stood in its place was CORRECT at the time and
// is recorded in CLAUDE.md — a control backed by component state forgets what
// was typed on the screen used to decide what to do next — so the fix was
// never a UI addition. It was a column. This is the column.
//
// ⛔ ═══ THE THREE THINGS OWNERSHIP MAY NEVER DO ════════════════════════
//
// 1. IT MAY NEVER MOVE A BAND. An overdue due date does not promote an item
//    into `act_now`. That band means "MEASURED evidence that something is
//    exposed or broken now", and a date somebody typed is not evidence about
//    a firewall — it is evidence about a plan. Promoting on it would put the
//    whole backlog in `act_now` the moment a few dates slipped, which is the
//    "a queue where everything is urgent has no prioritisation left" failure
//    CLAUDE.md records from the rejected `log_hit` definition.
//
// 2. IT MAY NEVER REMOVE AN ITEM. A snooze sorts a row down and tints it.
//    That is the whole behaviour. Two separate things break if it hides:
//    the page's own all-clear ("Nothing is outstanding across any engine")
//    is gated on the queue being EMPTY, so a snooze that shortened the list
//    would walk the product's strongest claim into being false; and a key
//    absent from gatherWorkQueue()'s output makes notificationDispatch's
//    reconcile step read it as RESOLVED — clearing a live security alert and
//    re-raising it when the snooze elapses.
//
// 3. IT MAY NEVER BE WHAT THE DISPATCHER SEES. applyOwnership() is called by
//    app/(dashboard)/work/page.js and by nothing inside
//    lib/engines/workQueueData.js, so the 15-minute `work_act_now` poll
//    cannot observe an owner, a due date or a snooze even by accident. That
//    is a STRUCTURAL guarantee rather than a careful one, and
//    tests/workOwnership.test.js asserts it from both ends.
//
// ⛔ ═══ EVERY UNREADABLE VALUE DEGRADES TOWARD VISIBLE ═══════════════════
// A snooze date that cannot be read is NOT a snooze — the item stays exactly
// as prominent as it was, and the unreadable date is REPORTED. The opposite
// default would let one corrupt row silently park a critical item for ever,
// which is this codebase's signature bug (a failed read recorded as a fact)
// aimed at its own triage screen. The same rule gives a due date an explicit
// `unreadable` state rather than quietly dropping it.

// ⛔ ONE READER FOR A pg `DATE` COLUMN, IMPORTED NEVER REIMPLEMENTED.
// CLAUDE.md: "a third reader of a DATE column must reuse one of them rather
// than write a third." pg parses a `date` (no time, no zone) into a JS Date
// at LOCAL MIDNIGHT, so on the reference deployment (Asia/Bangkok, UTC+7)
// `2026-12-15` arrives as `2026-12-14T17:00:00Z` and `toISOString()` hands
// back the PREVIOUS DAY. That exact mistake mislabelled all 100 compliance
// snapshots and both ends of their caption before v2.228.2 fixed it.
const { isoDay } = require('./complianceTrend');

// ⛔ THE BANDS COME FROM THE ENGINE THAT OWNS THEM, NOT FROM A LOCAL COPY.
// sortByOwnership has to know the band ORDER to keep its re-sort inside a
// band, and a second ['act_now','scheduled','verify'] here would be free to
// drift from the one rankItems uses — at which point an operator's park could
// cross a band boundary again. No cycle: workQueue.js imports nothing.
const { WORK_BANDS, bandFor } = require('./workQueue');

// Snooze states.
const SNOOZE_NONE = 'none';            // nothing parked
const SNOOZE_ACTIVE = 'active';        // parked, and the date has not arrived
const SNOOZE_ELAPSED = 'elapsed';      // was parked; the date has passed
const SNOOZE_UNREADABLE = 'unreadable'; // a date is stored and cannot be read

// Due states.
const DUE_NONE = 'none';
const DUE_UPCOMING = 'upcoming';
const DUE_TODAY = 'today';
const DUE_OVERDUE = 'overdue';
const DUE_UNREADABLE = 'unreadable';

// ⛔ THE ACK POLICY AND THE SNOOZE CEILING LIVE IN lib/workItemAck.js AND ARE
// RE-EXPORTED HERE. That file has ZERO IMPORTS so the bulk bar — a client
// component — can load the same policy this server-side engine enforces; this
// module cannot be client-loaded because of the isoDay import above. One
// definition, two bundles. Same arrangement lib/licenceBanner.js has with the
// licence tone, and for the identical reason: a second copy of a refusal beside
// the UI drifts from the route that enforces it.
const {
  ACK_SUPPORTED_TYPES,
  ACK_REFUSAL,
  MAX_SNOOZE_DAYS,
  ackSupport,
} = require('../workItemAck');

// ⛔ WHAT OWNERSHIP CLAIMS, STATED ONCE. A test rejects the words that would
// overclaim — nothing here is evidence about a firewall.
const OWNERSHIP_CLAIM =
  'An owner, a due date and a snooze record what a person decided. They never '
  + 'change an item\'s band, its severity, its evidence grade, or whether it is '
  + 'alerted on.';

/**
 * 'YYYY-MM-DD' for today, in the SERVER's local zone.
 *
 * ⛔ LOCAL, to agree with the DATE columns. Postgres evaluates CURRENT_DATE in
 * the server's own zone and that is what the route writes, so comparing
 * against a UTC "today" would call an item overdue a day early on this
 * deployment for the seven hours either side of midnight.
 */
function todayKey(now) {
  const d = now instanceof Date ? now : new Date(now || Date.now());
  if (Number.isNaN(d.getTime())) return null;
  return isoDay(d);
}

/**
 * Compare two 'YYYY-MM-DD' keys. Lexicographic comparison is exact for this
 * format and needs no Date arithmetic, so it cannot drift across a zone or a
 * DST boundary.
 */
function dayCmp(a, b) {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * The snooze state of one stored row.
 *
 * ⛔ AN UNREADABLE DATE IS NOT A SNOOZE. It returns `unreadable`, the caller
 * treats the item as fully visible, and the fault is reported. Reading it as
 * `active` would let one corrupt row park a critical item indefinitely with
 * nothing on screen saying why.
 */
function snoozeState(row, now) {
  if (!row || row.snooze_until === null || row.snooze_until === undefined) {
    return { state: SNOOZE_NONE, until: null, reason: null };
  }
  const until = isoDay(row.snooze_until);
  const today = todayKey(now);
  const reason = typeof row.snooze_reason === 'string' && row.snooze_reason.trim()
    ? row.snooze_reason.trim()
    : null;

  // ⛔ A STORED SNOOZE WITH NO REASON IS ALSO UNREADABLE, not a silent park.
  // The CHECK constraint makes it unwritable through this product, so reaching
  // here means a hand-edited row — and parking an item on one is exactly what
  // the constraint exists to prevent.
  if (!until || !reason) {
    return { state: SNOOZE_UNREADABLE, until: until || null, reason };
  }
  if (!today) return { state: SNOOZE_UNREADABLE, until, reason };

  // Inclusive: the vendor-expiry rule in deviceHealth.js and this product's
  // support-end comparison both treat the stored day as the LAST day it
  // applies. An exclusive test un-parks an item a day early.
  return dayCmp(today, until) <= 0
    ? { state: SNOOZE_ACTIVE, until, reason }
    : { state: SNOOZE_ELAPSED, until, reason };
}

/**
 * The due state of one stored row.
 */
function dueState(row, now) {
  if (!row || row.due_on === null || row.due_on === undefined) {
    return { state: DUE_NONE, on: null };
  }
  const on = isoDay(row.due_on);
  const today = todayKey(now);
  if (!on || !today) return { state: DUE_UNREADABLE, on: on || null };
  const c = dayCmp(today, on);
  if (c === 0) return { state: DUE_TODAY, on };
  return c < 0 ? { state: DUE_UPCOMING, on } : { state: DUE_OVERDUE, on };
}

/**
 * Attach ownership to already-ranked items.
 *
 * @param {Array} items  ranked queue items
 * @param {Map<string,object>|null} state  item_key -> stored row, or NULL when
 *        the read FAILED. ⛔ null and an empty Map are DIFFERENT ANSWERS and
 *        must never be collapsed: an empty Map means "nobody has assigned
 *        anything", null means "we do not know". Rendering a failed read as
 *        "unowned" is the failed-read-as-a-fact bug, so a null leaves
 *        `ownership` null on every item and the page says the layer is
 *        unavailable.
 * @param {Date} now
 * @returns {Array} NEW array, same length, same order, bands untouched.
 */
function applyOwnership(items, state, now) {
  const list = Array.isArray(items) ? items : [];
  // ⛔ NOTHING BELOW MAY WRITE TO AN INPUT OBJECT. Both branches build a NEW
  // object with a spread, so the inputs are untouched today — and
  // tests/workOwnership.test.js now snapshots the list with a deep clone
  // BEFORE this call and asserts the inputs are unchanged afterwards. Its
  // first draft took that snapshot AFTER the call, so it compared damaged
  // state against itself: an in-place `it.severity = 'critical'` on an overdue
  // item passed all 54 assertions, which is this file's own central property
  // defeated by the order of two lines.
  if (!(state instanceof Map)) {
    return list.map((it) => ({ ...it, ownership: null }));
  }
  return list.map((it) => {
    const row = state.get(it && it.key);
    if (!row) {
      return {
        ...it,
        ownership: {
          owner: null,
          due: { state: DUE_NONE, on: null },
          snooze: { state: SNOOZE_NONE, until: null, reason: null },
          assignedBy: null,
          updatedAt: null,
        },
      };
    }
    const owner = typeof row.owner === 'string' && row.owner.trim() ? row.owner.trim() : null;
    // ⛔ NOTHING HERE WRITES band/severity/evidence/urgency, AND A TEST PINS
    // THAT BY COMPARING EVERY OTHER FIELD BEFORE AND AFTER. The spread is
    // first so a future field added to the ownership object cannot shadow an
    // engine field by sharing its name.
    return {
      ...it,
      ownership: {
        owner,
        due: dueState(row, now),
        snooze: snoozeState(row, now),
        assignedBy: typeof row.assigned_by === 'string' && row.assigned_by.trim()
          ? row.assigned_by.trim()
          : null,
        updatedAt: row.updated_at || null,
      },
    };
  });
}

/**
 * Re-order within each band so parked work sinks and owned/overdue work rises,
 * WITHOUT changing which band anything is in.
 *
 * ⛔ IT SORTS, IT NEVER FILTERS. Same length in and out, asserted by a test.
 * ⛔ IT IS A STABLE RE-SORT INSIDE A BAND ONLY. `rankItems` has already
 * decided band, severity and magnitude; this adds one tier beneath that, so
 * an operator's snooze can never pull an item out of `act_now` and a due date
 * can never push one in.
 */
function sortByOwnership(items) {
  const list = (Array.isArray(items) ? items : []).map((it, i) => ({ it, i }));
  // ⛔ THE BAND IS THE PRIMARY KEY, AND LEAVING IT OUT WAS A REAL BUG THIS
  // FUNCTION SHIPPED WITH FOR ONE DRAFT. Without it the comparator sorted
  // GLOBALLY by ownership tier, so a PARKED `act_now` item sank below an
  // OVERDUE `verify` one — a person parking a task could push measured,
  // live exposure below work SecVault had explicitly said it could not
  // measure. `rankItems` having already ordered by band is not enough,
  // because this sort is free to reorder across that order.
  // tests/workOwnership.test.js names it.
  const bandRank = (it) => {
    const b = (it && it.band) || bandFor(it);
    const i = WORK_BANDS.indexOf(b);
    // An unrecognised band sorts LAST rather than first: a band this engine
    // does not know is not a reason to promote something above act_now.
    return i === -1 ? WORK_BANDS.length : i;
  };
  const rankOf = (it) => {
    const o = it && it.ownership;
    if (!o) return 1;
    // An ACTIVE snooze sinks. Elapsed and unreadable do not — an elapsed
    // snooze is work that has come back, which is the one thing the operator
    // asked to be reminded of.
    if (o.snooze && o.snooze.state === SNOOZE_ACTIVE) return 2;
    if (o.due && o.due.state === DUE_OVERDUE) return 0;
    return 1;
  };
  list.sort((a, b) => {
    const bd = bandRank(a.it) - bandRank(b.it);
    if (bd !== 0) return bd;
    const r = rankOf(a.it) - rankOf(b.it);
    if (r !== 0) return r;
    // ⛔ ORIGINAL INDEX AS THE TIE-BREAK, so everything `rankItems` decided
    // survives untouched and the queue does not reorder itself between
    // renders — the property rankItems' own comment calls "the one thing a
    // queue is for".
    return a.i - b.i;
  });
  return list.map((x) => x.it);
}

/**
 * Counts for the ownership strip. Computed over whatever list it is handed —
 * the page hands it the UNFILTERED queue, for the same reason `summarise()`
 * gets the unfiltered list.
 *
 * ⛔ `unavailable` IS A STATE, NOT A ZERO. When the state read failed every
 * item carries `ownership: null`, and reporting "0 owned" there would claim
 * nobody has assigned anything on the strength of a query that did not run.
 */
function ownershipSummary(items) {
  const list = Array.isArray(items) ? items : [];
  if (list.length && list.every((it) => it && it.ownership === null)) {
    // ⛔ EVERY COUNT IS null, NOT JUST THE TWO A TEST HAPPENED TO CHECK. An
    // audit of this file's own guard found that asserting only `owned` and
    // `unowned` left `overdue: 0, snoozed: 0, unreadable: 0` passing — a failed
    // read reporting "0 overdue, 0 parked", which is the exact claim this
    // branch exists to refuse. `unreadable` was also simply ABSENT here, so a
    // caller reading it got a confident `undefined`: the shape dbCheck's own
    // checkShape calls out as worse than a missing key, because `'k' in obj`
    // is true and every reader reads it as a value.
    return {
      unavailable: true,
      owned: null, unowned: null, overdue: null, snoozed: null, unreadable: null,
      owners: [],
    };
  }
  let owned = 0;
  let overdue = 0;
  let snoozed = 0;
  let unreadable = 0;
  const owners = new Set();
  for (const it of list) {
    const o = it && it.ownership;
    if (!o) continue;
    if (o.owner) { owned += 1; owners.add(o.owner); }
    if (o.due && o.due.state === DUE_OVERDUE) overdue += 1;
    if (o.snooze && o.snooze.state === SNOOZE_ACTIVE) snoozed += 1;
    if ((o.due && o.due.state === DUE_UNREADABLE)
      || (o.snooze && o.snooze.state === SNOOZE_UNREADABLE)) unreadable += 1;
  }
  return {
    unavailable: false,
    owned,
    unowned: list.length - owned,
    overdue,
    snoozed,
    // ⛔ Reported separately and never folded into any of the counts above: a
    // date SecVault cannot read is a fault in our own store, not a fact about
    // the work, and the two send a reader to different places.
    unreadable,
    owners: [...owners].sort(),
  };
}

module.exports = {
  // identity
  OWNERSHIP_CLAIM,
  ACK_REFUSAL,
  ACK_SUPPORTED_TYPES,
  MAX_SNOOZE_DAYS,
  // snooze states
  SNOOZE_NONE,
  SNOOZE_ACTIVE,
  SNOOZE_ELAPSED,
  SNOOZE_UNREADABLE,
  // due states
  DUE_NONE,
  DUE_UPCOMING,
  DUE_TODAY,
  DUE_OVERDUE,
  DUE_UNREADABLE,
  // judgement
  ackSupport,
  todayKey,
  snoozeState,
  dueState,
  applyOwnership,
  sortByOwnership,
  ownershipSummary,
};
