'use strict';

// THE WORK QUEUE — one ranked list of what to actually do, across every engine
// in the product (Phase 3).
//
// PURE. No pool, no queries. It takes items that workQueueData.js has already
// gathered and decides the order and the banding. The split is what makes the
// judgement testable, and the judgement is the entire value of the feature.
//
// ⛔ ═══ AN ITEM IS A DECISION, NOT A FACT ════════════════════════════════
// The fleet currently holds 1,132 rule-analysis findings, 345 of them
// unused/shadow/redundant across 14 firewalls. A queue that listed those as
// 345 rows would be a database dump wearing a to-do list's clothes — nobody
// works a 345-item list, and its length would grow with the size of the fleet
// rather than with the amount of work outstanding.
//
// So a source AGGREGATES to the grain at which a human makes one decision in
// one sitting: "clean up 31 never-used rules on TSR-EKM" is ONE item that links
// to the tab where that work is done. The count travels WITH the item so the
// aggregation is visible rather than hidden.
//
// ⛔ ═══ THREE BANDS, AND THE THIRD IS THE POINT ═════════════════════════
// CLAUDE.md already records what happens when everything is urgent — the
// rejected `log_hit` definition would have moved ~all 155 assessments to
// patch_now, and the file's own conclusion was that "a queue where everything
// is urgent has no prioritisation left, which is strictly worse than
// `log_hit` staying honestly false". The same trap is available here and is
// much easier to fall into, because every engine believes its own findings
// matter.
//
//   act_now   — MEASURED evidence that something is exposed or broken now.
//   scheduled — real, confirmed, not urgent.
//   verify    — SecVault CANNOT MEASURE THIS. A human has to look.
//
// ⛔ AN UNMEASURED ITEM MAY NEVER ENTER `act_now`. Not because it is unimportant
// — it may well be the most important thing on the list — but because
// `act_now` is a claim about evidence, and we do not have any. The 44 licences
// on this fleet whose expiry string could not be parsed are the live example:
// one of them may already have lapsed. Ranking them urgent would be a guess
// presented as a measurement; dropping them would be the failed-read-as-a-fact
// bug. They go to `verify`, which is a VISIBLE, COUNTED band — never a
// collapsed footer, never sorted to the bottom of `scheduled` where a long
// list buries it.
//
// ⛔ ═══ A SOURCE THAT FAILED IS NOT A SOURCE WITH NOTHING TO SAY ═════════
// This is the oldest bug in this codebase, applied to the queue itself. If the
// compliance query throws, the queue must NOT simply render 5 fewer items and
// look cleaner — it would look BEST exactly when it is least trustworthy.
// `summarise()` therefore reports failed sources, and the answer sentence is
// forbidden from claiming an empty queue while any source is down.

const WORK_BANDS = ['act_now', 'scheduled', 'verify'];

// ⛔ THE SENTINEL FOR "NOBODY OWNS THIS", shared by the filter and the control
// so the two cannot disagree. It is deliberately not the empty string: '' is
// how every other filter here spells "no filter applied", and reusing it would
// make "show me unassigned work" indistinguishable from "show me everything".
const UNASSIGNED = '__unassigned__';

// Severity ordering inside a band. Not a score — just a stable rank.
const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

// Evidence strength. ⛔ `unmeasured` is not the bottom of a scale that runs
// from good to bad; it is a different KIND of statement, which is why it
// changes the BAND rather than just the position.
const EVIDENCE = ['measured', 'reported', 'unmeasured'];

function severityRank(s) {
  const r = SEVERITY_RANK[String(s || '').toLowerCase()];
  return Number.isFinite(r) ? r : SEVERITY_RANK.medium;
}

/**
 * Which band an item belongs in.
 *
 * @param {{urgency:'now'|'soon', evidence:'measured'|'reported'|'unmeasured'}} item
 */
function bandFor(item) {
  const it = item || {};
  const evidence = EVIDENCE.includes(it.evidence) ? it.evidence : 'unmeasured';

  // ⛔ THE LOAD-BEARING LINE. Everything unmeasured goes to verify, whatever
  // the source thought its urgency was. A source cannot promote a guess into
  // `act_now` by declaring itself urgent.
  if (evidence === 'unmeasured') return 'verify';

  return it.urgency === 'now' ? 'act_now' : 'scheduled';
}

/**
 * How broad an item is, in the ONE unit every source can express: how many
 * firewalls it is about.
 *
 * ⛔ THIS IS NOT `count`, AND THE DIFFERENCE WAS A REAL MIS-RANKING. `count` is
 * a display figure whose unit is whatever the item is about — affected devices
 * for a CVE, entitlements for a licence, findings for a cleanup backlog,
 * permitting rules for a segmentation violation, and RAW DROPPED DATAGRAMS for
 * the syslog ingest item. Sorting on it compared those units to each other, so
 * the live incident that dropped 324,875 events sat permanently at the top of
 * its band above every genuine exposure, purely because syslog is counted in
 * bigger numbers than firewalls are.
 *
 * ⛔ THE FALLBACK IS 1, NEVER `count`. Falling back to the display count for an
 * item that did not supply a magnitude would reintroduce exactly the bug this
 * function exists to remove, and it would do it silently — the item would
 * simply start winning again.
 */
function magnitudeOf(item) {
  const it = item || {};
  const m = Number(it.magnitude);
  if (Number.isFinite(m) && m > 0) return m;
  const devices = Array.isArray(it.deviceIds)
    ? new Set(it.deviceIds.filter(Boolean)).size
    : 0;
  return devices > 0 ? devices : 1;
}

/**
 * Rank a gathered item list. Returns a NEW array; does not mutate.
 *
 * Order: band, then severity, then magnitude (an item spanning more firewalls
 * outranks one of the same kind on fewer), then title for stability across
 * renders — ⛔ an unstable sort makes a queue reorder itself between refreshes,
 * which destroys the one thing a queue is for.
 */
function rankItems(items) {
  const list = (Array.isArray(items) ? items : []).filter(Boolean).map((it) => ({
    ...it,
    band: bandFor(it),
  }));

  return list.sort((a, b) => {
    const ba = WORK_BANDS.indexOf(a.band) - WORK_BANDS.indexOf(b.band);
    if (ba !== 0) return ba;
    const sv = severityRank(a.severity) - severityRank(b.severity);
    if (sv !== 0) return sv;
    const mg = magnitudeOf(b) - magnitudeOf(a);
    if (mg !== 0) return mg;
    return String(a.title || '').localeCompare(String(b.title || ''));
  });
}

/**
 * Fleet-level counts, plus an honest account of which sources produced them.
 *
 * @param {Array} items    already ranked (or not — this re-bands defensively)
 * @param {Array<{key:string, ok:boolean, error?:string}>} sources
 */
function summarise(items, sources) {
  const list = Array.isArray(items) ? items : [];
  const counts = { act_now: 0, scheduled: 0, verify: 0 };
  const byType = {};
  let devices = new Set();

  for (const it of list) {
    const band = it.band || bandFor(it);
    if (counts[band] !== undefined) counts[band] += 1;
    byType[it.type] = (byType[it.type] || 0) + 1;
    for (const d of it.deviceIds || []) devices.add(d);
  }

  const src = Array.isArray(sources) ? sources : [];
  const failed = src.filter((s) => s && s.ok === false);
  // ⛔ A cap that bit is a second way the queue is shorter than the truth,
  // and it must travel with the summary for the same reason a failed source
  // does — the operator works the list to the bottom and believes they are
  // finished.
  const truncated = src.filter((s) => s && s.truncatedFrom);

  return {
    total: list.length,
    ...counts,
    byType,
    deviceCount: devices.size,
    sourcesTotal: src.length,
    // ⛔ Reported, never swallowed. An empty queue with a failed source is not
    // an empty queue — it is an unknown one.
    sourcesFailed: failed.length,
    failedSources: failed.map((s) => ({ key: s.key, error: s.error || 'unknown error' })),
    sourcesTruncated: truncated.length,
    truncatedSources: truncated.map((s) => ({ key: s.key, shown: s.count, of: s.truncatedFrom })),
  };
}


/**
 * Narrow the queue to what the operator asked for.
 *
 * ⛔ THIS FILTERS WHAT IS DRAWN. IT MUST NEVER FEED `summarise()`.
 * The summary carries the band counts, the failed-source list and the
 * truncation disclosure, and `buildWorkQueueAnswer` refuses to claim an empty
 * queue while any of those is non-zero. Summarising the FILTERED list would
 * make "Severity: critical" with no matches render the page's headline
 * sentence as "nothing outstanding" — a filter silently turning into an
 * all-clear, which is this codebase's signature bug pointed at its own triage
 * screen. `app/(dashboard)/work/page.js` summarises the full list and filters
 * only for display, and tests/workQueueFilter.test.js pins the separation.
 *
 * ⛔ AN UNRECOGNISED FILTER VALUE MATCHES NOTHING RATHER THAN EVERYTHING.
 * `?severity=criticl` returning the whole queue would look like the filter had
 * been applied and found everything — the operator would read a full list as
 * "all of these are critical". An empty result with the chip visible beside it
 * is the honest answer, and the chip is what explains it.
 *
 * ⛔ `owner` AND `snoozed` ARE BACKED BY A TABLE (roadmap 89e), WHICH IS THE
 * ONLY REASON THEY EXIST HERE. This file's own header used to record their
 * absence as a refusal, and the refusal was right: a control backed by
 * component state forgets what was typed on the screen used to decide what to
 * do next. `work_item_state` is what retired it. Do NOT add a `status` or
 * `comment` filter on the same reasoning — neither is persisted.
 *
 * @param {Array} items  ranked items, after applyOwnership()
 * @param {{band?,severity?,type?,evidence?,device?,owner?,snoozed?,q?}} filters
 */
function filterWorkItems(items, filters) {
  const list = Array.isArray(items) ? items : [];
  const f = filters || {};
  // ⛔ A REPEATED QUERY PARAMETER ARRIVES AS AN ARRAY, AND IGNORING IT MADE THE
  // FILTER VANISH WHILE THE CHIPS STILL CLAIMED IT. Next hands `?severity=a&
  // severity=b` back as `['a','b']`; the page's `searchParams?.severity || ''`
  // passes an array through (it is truthy), and a bare `typeof v === 'string'`
  // test then resolved it to null — so NO filter was applied, while
  // `activeFilterChips` built its chips from the raw query string and the count
  // line read "Showing 3 of 3". A `low` and a `medium` item rendered under two
  // chips asserting a critical/high filter: the operator reads a full list as
  // "all of these are critical", which is the exact failure the filter work
  // exists to prevent, reached by WIDENING rather than by a bogus value.
  //
  // ⛔ NARROW ON THE FIRST VALUE rather than matching everything. The repo
  // already made this call in `lib/pagination.js` ("the array Next.js produces
  // for a repeated param") and in `/logs` and `/vpn`, which route every read
  // through a `first()` helper. These filter paths were the two that did not.
  const want = (key) => {
    const raw = f[key];
    const v = Array.isArray(raw) ? raw[0] : raw;
    return typeof v === 'string' && v !== '' ? v : null;
  };
  const band = want('band');
  const severity = want('severity');
  const type = want('type');
  const evidence = want('evidence');
  const device = want('device');
  const owner = want('owner');
  const snoozed = want('snoozed');
  const q = want('q');
  const needle = q ? q.toLowerCase() : null;

  return list.filter((it) => {
    if (band && (it.band || bandFor(it)) !== band) return false;
    if (severity && it.severity !== severity) return false;
    if (type && it.type !== type) return false;
    if (evidence && it.evidence !== evidence) return false;
    // ⛔ MATCHED ON THE NAMES THE ITEM DISPLAYS, not on device ids. An item
    // spanning three firewalls deliberately names no `device_id` (the
    // one-device-or-none rule), so an id filter would drop exactly the broad
    // items an operator most wants to find when they filter by a firewall.
    if (device && !(Array.isArray(it.affects) && it.affects.some((a) => a === device))) return false;
    // ⛔ OWNERSHIP IS READ THROUGH `it.ownership`, WHICH IS NULL WHEN THE STATE
    // READ FAILED — a different answer from "nobody owns this". An item whose
    // ownership is unknown is NOT matched by `owner=<somebody>` and NOT
    // matched by `owner=unassigned` either: claiming either one would answer a
    // question from a query that did not run. It stays visible unfiltered,
    // which is the honest place for it.
    if (owner) {
      const o = it.ownership;
      if (!o) return false;
      if (owner === UNASSIGNED) {
        if (o.owner) return false;
      } else if (o.owner !== owner) return false;
    }
    // ⛔ `hide` AND `only`, NEVER A DEFAULT. With no parameter every item is
    // drawn, including parked ones — a snooze that hid work by default would
    // make this page's all-clear reachable over a queue somebody had merely
    // parked, and would make the default view disagree with the band counts
    // beside it.
    if (snoozed) {
      const active = !!(it.ownership && it.ownership.snooze
        && it.ownership.snooze.state === 'active');
      if (snoozed === 'only' && !active) return false;
      if (snoozed === 'hide' && active) return false;
    }
    if (needle) {
      const hay = [it.title, it.type, ...(Array.isArray(it.affects) ? it.affects : [])]
        .filter(Boolean).join(' ').toLowerCase();
      if (!hay.includes(needle)) return false;
    }
    return true;
  });
}

/**
 * The distinct values actually present, so a control never offers a filter
 * that can only return nothing.
 *
 * ⛔ DERIVED FROM THE ITEMS, never a hardcoded list. A static option list goes
 * stale the moment a source is added, and an option that matches nothing is
 * indistinguishable from a filter that is broken.
 */
function workFilterOptions(items) {
  const list = Array.isArray(items) ? items : [];
  const uniq = (xs) => [...new Set(xs.filter(Boolean))].sort();
  return {
    bands: WORK_BANDS.filter((b) => list.some((it) => (it.band || bandFor(it)) === b)),
    severities: uniq(list.map((it) => it.severity)),
    types: uniq(list.map((it) => it.type)),
    evidences: EVIDENCE.filter((e) => list.some((it) => it.evidence === e)),
    devices: uniq(list.flatMap((it) => (Array.isArray(it.affects) ? it.affects : []))),
    // ⛔ Only offered when at least one item is actually owned, so the control
    // never appears over a queue nobody has assigned anything on — an option
    // that can only return nothing is indistinguishable from a broken filter.
    // The PAGE unions this with every owner on record in `work_item_state`, so
    // an owner whose only item is currently filtered out stays offerable.
    owners: uniq(list.map((it) => (it.ownership ? it.ownership.owner : null))),
    // ⛔ Derived, like everything else here: no parked work, no parked control.
    snoozeStates: list.some((it) => it.ownership && it.ownership.snooze
      && it.ownership.snooze.state === 'active') ? ['hide', 'only'] : [],
  };
}

module.exports = {
  WORK_BANDS,
  EVIDENCE,
  UNASSIGNED,
  bandFor,
  rankItems,
  summarise,
  severityRank,
  magnitudeOf,
  filterWorkItems,
  workFilterOptions,
};
