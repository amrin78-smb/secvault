'use strict';

// ROOT-CAUSE GROUPING FOR THE WORK QUEUE (roadmap 89e, the half v2.244.15
// deliberately deferred).
//
// PURE. Takes already-built queue items and collapses the ones that are one
// job fragmented N ways into a single fleet item.
//
// ⛔ ═══ THE MEASUREMENT CAME FIRST, AND IT NARROWED THE CHANGE ═════════════
// The review's ask was "root-cause grouping", with ten licence rows as its
// example. Measured against production 2026-12-06, the live queue holds 72
// items and FIVE types look fragmented — but only TWO of them actually are:
//
//   rule_cleanup    16  one per firewall, 1 to 120 rules each
//   coverage_gap    16  one per firewall
//   compliance      13  "No unrestricted allow rules — 5 firewalls"
//   licence          9  "2 licences have expired on PAKFood"
//   licence_unknown  5  "10 licence expiry dates could not be read on OKF(F2)"
//
// ⛔ `rule_cleanup` MUST NOT GROUP. CLAUDE.md states the per-firewall grain as
// a decision: 1,132 findings "appear here as one item per firewall, linking to
// the tab where that work is done". Cleaning up a ruleset is done ON that
// firewall, one firewall at a time — the work does not merge, so neither may
// the item.
//
// ⛔ `compliance` IS ALREADY GROUPED, on the other axis. Its items are keyed by
// CHECK and already carry "— 5 firewalls" in the title. Grouping them again
// would collapse unrelated controls into one row.
//
// ⛔ `coverage_gap` MUST NOT GROUP, AND THIS IS THE INTERESTING REFUSAL. Its 16
// items carry DIFFERENT FIRST STEPS behind one type — "findings are 121 days
// old and shown as current" is a stale-analysis problem, "1 evidence source
// missing on a firewall SecVault can reach" is a collection problem. The
// gather already keys them apart (`coverage-stale:` / `coverage:` /
// `coverage-unchecked:`) precisely because they are different remedies.
// Merging them would produce one item whose action line could only be vague,
// which is how a queue stops being used.
//
// ⛔ SO WHAT GROUPS IS THE TWO LICENCE SOURCES, which is exactly the review's
// own example. Renewal is a PROCUREMENT task — one conversation with one
// vendor — and an unreadable expiry is a PARSER task, one change covering
// every device. Neither is done per firewall.

// ⛔ BELOW THIS MANY FIREWALLS, NAMING THEM IS CLEARER THAN COUNTING THEM.
// "1 licence has expired across 1 firewall" is worse than the row it replaced,
// and at two the names fit on the line. Three is where the count starts
// carrying more than the list.
const GROUP_MIN_DEVICES = 3;

// ⛔ THE REFUSALS AS DATA, NOT AS PROSE — and that distinction was forced by
// this module's own test. The three reasons below were originally only in the
// comment block above; `tests/workGrouping.test.js` reads source with comments
// STRIPPED (because this repo has repeatedly shipped guards satisfied by a
// file's own prose), so it could not see them and failed. It was right to: a
// comment cannot be checked, and "we decided not to group coverage_gap" is a
// product decision that should be visible to a reader and to a build.
//
// ⛔ A TYPE LISTED HERE MAY NOT BE GROUPED. Adding one to the grouping call
// sites while it is still listed here is a contradiction a test fails on.
const GROUPING_REFUSED = Object.freeze({
  rule_cleanup:
    // ⛔ NO INTERNAL DOC NAME IN THIS STRING. `GROUPING_REFUSED` is exported
    // data, so it can reach a surface; tests/noInternalRefs.test.js fails the
    // build on "CLAUDE.md" in any string literal under lib/, app/ or
    // components/ for exactly that reason, and it caught this one. The
    // substance is kept — only the pointer to an internal file is gone.
    'one item per firewall is a DECISION, not fragmentation: 1,132 findings '
    + 'appear as one item per firewall, linking to the tab where that work is done. '
    + 'A ruleset is cleaned up ON that firewall, one at a time — the work does not merge, '
    + 'so neither may the item. Measured 2026-12-06: 16 items, 1 to 120 rules each.',
  compliance:
    'already grouped, on the other axis. Its items are keyed by CHECK and already carry '
    + '"— 5 firewalls" in the title. Grouping again would collapse unrelated controls into '
    + 'one row. Measured 2026-12-06: 13 items, already fleet-wide.',
  coverage_gap:
    'different FIRST STEPS behind one type. "findings are 121 days old and shown as current" '
    + 'is a stale-analysis problem; "1 evidence source missing on a firewall SecVault can '
    + 'reach" is a collection problem. The gather already keys them apart '
    + '(coverage-stale/coverage/coverage-unchecked) precisely because the remedies differ, and '
    + 'a merged item could only carry a vague action line — which is how a queue stops being '
    + 'used. Measured 2026-12-06: 16 items, mixed reasons.',
});

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

function worstSeverity(items) {
  let best = null;
  for (const it of items) {
    const s = String((it && it.severity) || '').toLowerCase();
    const r = SEVERITY_RANK[s];
    if (r === undefined) continue;
    if (best === null || r < SEVERITY_RANK[best]) best = s;
  }
  // ⛔ An unrecognised severity contributes NOTHING rather than defaulting, and
  // a group of entirely unrecognised severities keeps the first item's value
  // rather than inventing one.
  return best || (items[0] && items[0].severity) || 'medium';
}

/**
 * Collapse per-device items into one fleet item, per (urgency, evidence)
 * partition.
 *
 * ⛔ ═══ THE PARTITION IS THE WHOLE SAFETY PROPERTY ════════════════════════
 * `urgency` and `evidence` are the two fields `bandFor()` reads, so items are
 * grouped ONLY with others that share both. That makes it impossible for
 * grouping to move anything between bands — the same property the ownership
 * half of 89e had to hold, arrived at from the other direction.
 *
 * The naive alternative is worse in a way that matters: taking the WEAKEST
 * evidence across a mixed set would demote eight measured, urgent items into
 * `verify` because a ninth was unmeasured — hiding real urgent work behind a
 * presentation change. Taking the STRONGEST would promote a guess into
 * `act_now`, which this codebase forbids outright. Partitioning refuses the
 * choice: "3 licences have expired across 3 firewalls" (act_now) and
 * "5 licences expiring across 5 firewalls" (scheduled) are two honest items.
 *
 * ⛔ SEVERITY MAY DIFFER AND IS TAKEN AT ITS WORST, because severity only ranks
 * WITHIN a band — it cannot move an item out of one.
 *
 * ⛔ THE KEY IS STABLE ACROSS MEMBERSHIP CHANGES, WHICH IS AN IMPROVEMENT AND
 * NOT A SIDE EFFECT. `licence:fleet-now` stays the same key as firewalls enter
 * and leave the group, so an ownership row (work_item_state) and an outbound
 * alert (notification_dispatch_log's `work:` + key) both survive a device
 * being renewed. The per-device keys they replace churned every time any one
 * firewall changed state.
 *
 * @param {Array} items    per-device items of ONE type
 * @param {{keyPrefix:string, title:function, why:function}} spec
 * @returns {Array} either the collapsed item(s), or `items` unchanged
 */
function groupByRootCause(items, spec) {
  const list = (Array.isArray(items) ? items : []).filter(Boolean);
  if (list.length === 0) return list;

  const partitions = new Map();
  for (const it of list) {
    const k = `${it.urgency || 'soon'}|${it.evidence || 'unmeasured'}`;
    if (!partitions.has(k)) partitions.set(k, []);
    partitions.get(k).push(it);
  }

  const out = [];
  for (const [, group] of partitions) {
    const deviceIds = [...new Set(group.flatMap(
      (i) => (Array.isArray(i.deviceIds) ? i.deviceIds.filter(Boolean) : []),
    ))];
    // ⛔ THE THRESHOLD DECIDES HOW THE TITLE READS, NOT WHETHER WE GROUP, AND
    // THAT CHANGED IN v2.244.20. It used to dissolve the group back into
    // per-device items below GROUP_MIN_DEVICES — which made the KEY a function
    // of the DATA, and the claim three paragraphs up ("stable across membership
    // changes") false at exactly the transition it names as its own example:
    //
    //   3 firewalls expired -> licence:fleet-now
    //   one renewed, 2 left -> licence:fwA, licence:fwB      <- re-keyed
    //   a third lapses      -> licence:fleet-now             <- re-keyed back
    //
    // notificationDispatch.js clears every natural_key ABSENT from the returned
    // list, so renewing ONE licence logged `work:licence:fleet-now` RESOLVED and
    // raised two fresh alerts for firewalls whose licences are still expired —
    // v2.244.15's invariant 3 ("somebody parking a task would silently resolve a
    // security alert") reached through grouping instead of ownership. An
    // ownership row on the fleet item vanished and reappeared the same way.
    //
    // ⛔ The readability reason for the threshold was RIGHT and is kept: "1
    // licence has expired across 1 firewall" is worse than the row it replaced.
    // So the group is ALWAYS formed — one key per (source, partition), never a
    // function of how many firewalls are currently in it — and `named` tells the
    // spec to NAME the firewalls rather than count them.
    const named = deviceIds.length < GROUP_MIN_DEVICES;

    const totalCount = group.reduce((n, i) => n + (Number(i.count) || 0), 0);
    const affects = [...new Set(group.flatMap(
      (i) => (Array.isArray(i.affects) ? i.affects.filter(Boolean) : []),
    ))].sort();
    const first = group[0];

    out.push({
      ...first,
      // ⛔ THE KEY CARRIES THE WHOLE PARTITION, AND UNTIL v2.244.20 IT DID NOT.
      // The partition is (urgency, evidence); the key was urgency alone, so the
      // exact case this comment claimed to prevent — two BANDS, one key — was
      // the case that collided: urgency 'now' + evidence 'measured' (act_now)
      // and 'now' + 'unmeasured' (verify) both produced `p:fleet-now`. One
      // work_item_state row would be shared by two items, one checkbox would
      // select both, and the dispatcher would find the first item's uncleared
      // row and never alert the second.
      key: `${spec.keyPrefix}:fleet-${first.urgency || 'soon'}-${first.evidence || 'unmeasured'}`,
      title: spec.title({ count: totalCount, devices: deviceIds.length, items: group, named }),
      why: spec.why({ count: totalCount, devices: deviceIds.length, items: group, named, affects }),
      severity: worstSeverity(group),
      // urgency and evidence are the partition key, so they are already uniform
      urgency: first.urgency,
      evidence: first.evidence,
      affects,
      deviceIds,
      count: totalCount,
      // ⛔ MAGNITUDE IS FIREWALLS, which is what `rankItems` compares across
      // types — so a group spanning nine firewalls correctly outranks a
      // single-device item of the same severity.
      magnitude: deviceIds.length,
      // ⛔ DISCLOSED, so a reader can tell a grouped row from a single one and
      // the board can say how many rows it stands for. A group that looked
      // like an ordinary item would hide its own aggregation, which is the
      // thing CLAUDE.md requires to travel WITH the item.
      groupedFrom: group.length,
    });
  }
  return out;
}

module.exports = { groupByRootCause, GROUP_MIN_DEVICES, GROUPING_REFUSED, worstSeverity };
