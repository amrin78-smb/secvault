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
    // ⛔ COUNTED IN FIREWALLS, NOT ITEMS. Two items could in principle name the
    // same firewall; the threshold is about how many firewalls a person has to
    // visit, which is the thing the grouping removes.
    if (deviceIds.length < GROUP_MIN_DEVICES) {
      out.push(...group);
      continue;
    }

    const totalCount = group.reduce((n, i) => n + (Number(i.count) || 0), 0);
    const affects = [...new Set(group.flatMap(
      (i) => (Array.isArray(i.affects) ? i.affects.filter(Boolean) : []),
    ))].sort();
    const first = group[0];

    out.push({
      ...first,
      // ⛔ The key carries the PARTITION, so the two bands' groups cannot
      // collide on one key and resolve each other in the dispatcher.
      key: `${spec.keyPrefix}:fleet-${first.urgency || 'soon'}`,
      title: spec.title({ count: totalCount, devices: deviceIds.length, items: group }),
      why: spec.why({ count: totalCount, devices: deviceIds.length, items: group, affects }),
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
