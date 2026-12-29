// lib/engines/evidenceAge.js
//
// How old is the EVIDENCE a verdict was computed from — as opposed to when the
// engine last ran.
//
// ⛔ THIS IS NOT A SECOND DEFINITION OF FRESHNESS. The state machine is
// `complianceFreshness.freshnessOf()`, imported and delegated to, unchanged.
// That function is already generic (it takes any timestamp), already
// cadence-relative to `CONFIG_PULL_INTERVAL_HOURS`, and already gets the three
// hard cases right: never, unparseable, and a future timestamp. What this
// module adds is the VOCABULARY for evidence that is not a compliance run —
// a collected version, a collected ruleset, a metric sample — and nothing else.
// `tests/evidenceAge.test.js` asserts the delegation so the two cannot drift.
//
// ── WHY IT EXISTS (measured on production, 2026-12-29) ───────────────────
// TSR_EKC's CVE assessment ran at 12:03:54 that day against a `device_versions`
// row collected 2026-08-07 — 144 days earlier — and produced two KEV-listed
// `patch_now` rows whose 7.4 branch ranges end at 7.4.9 and 7.4.11. The device
// had been upgraded to 7.4.12. Both were false positives, and every surface
// said "Assessed 3h ago".
//
// ⛔ `versionMatcher.js:562` stamps `last_cve_assessed_at = now()` under a
// comment reading "STAMP THE RUN, NOT ITS OUTPUT". That is correct for telling
// a clean device from a never-assessed one, and it is exactly the number that
// launders stale evidence when it travels alone. The fix is not to change that
// stamp — it is to put the EVIDENCE date beside it.
//
// ⛔ `device_versions.collected_at` was, before this, referenced in exactly one
// place in the whole application: an `ORDER BY`. No surface stated the age of
// the version a CVE verdict was computed against.
//
// ⛔ THE AGE NEVER ENTERS A SCORE. A stale verdict is real evidence about an
// old configuration, not garbage; folding age into the number would invent a
// measurement nobody took, and wording it as garbage pushes people to ignore
// the page instead of fixing the collection. It is reported BESIDE the value.
//
// Pure: no DB, no I/O. `now` and `env` are always arguments. Never throws.

'use strict';

const { freshnessOf, STATES } = require('./complianceFreshness');

// ⛔ The wording rule, exported as DATA so a test can pin it rather than
// trusting prose. A surface may not claim a verdict is current when its
// evidence is stale, and may not call stale evidence worthless.
const EVIDENCE_AS_OF_CLAIM =
  'A verdict is only as current as the evidence it was computed from. ' +
  'Where they differ, both dates are shown.';

/**
 * Grade one piece of collected evidence.
 *
 * @param {Date|string|null} collectedAt  when the evidence was COLLECTED from
 *   the device — never when an engine ran over it.
 * @returns {{state:string, hours:number|null, stale:boolean, measured:boolean, asOf:Date|null}}
 */
function evidenceAge(collectedAt, now = new Date(), env = process.env) {
  const f = freshnessOf(collectedAt, now, env);

  // ⛔ `measured` is NOT `state !== 'never'`. An UNKNOWN state means we hold a
  // timestamp we could not read (unparseable, or in the future — a clock
  // disagreement), which is a different fact from holding none, and neither is
  // a measurement. Both must block an "as of" date, because there is no date
  // to print.
  const measured = f.state !== STATES.NEVER && f.state !== STATES.UNKNOWN;

  let asOf = null;
  if (measured) {
    const d = collectedAt instanceof Date ? collectedAt : new Date(collectedAt);
    if (!Number.isNaN(d.getTime())) asOf = d;
  }

  return {
    state: f.state,
    hours: f.hours,
    // ⛔ Only a MEASURED stale reading is stale. An absent or unreadable
    // timestamp must never arm a staleness warning, or a device added five
    // minutes ago is reported as carrying months-old evidence.
    stale: f.state === STATES.STALE,
    measured,
    asOf,
  };
}

/**
 * The date to print beside a verdict, formatted from LOCAL parts.
 *
 * ⛔ NOT `toISOString().slice(0,10)`. On the reference deployment (Asia/Bangkok,
 * UTC+7) that renders a 2026-12-29 07:00 local timestamp as 2026-12-29 but a
 * 2026-12-29 02:00 one as 2026-12-28 — an evidence date a day early, which is
 * the whole answer on the day somebody checks. This is the same class of bug
 * CLAUDE.md records for `complianceTrend.isoDay`, reached from a different
 * column type.
 *
 * ⛔ It is deliberately NOT `complianceTrend.isoDay`, and that is not a second
 * reader of a `DATE` column. `isoDay` exists for pg `date` values, which
 * node-postgres parses to LOCAL MIDNIGHT; these are `timestamptz` values with a
 * real time of day. Applying the `DATE` helper here would be the wrong tool,
 * not a reuse. If a THIRD timestamptz formatter is ever wanted, reuse this one.
 */
function evidenceDay(asOf) {
  if (!(asOf instanceof Date) || Number.isNaN(asOf.getTime())) return null;
  const y = asOf.getFullYear();
  const m = String(asOf.getMonth() + 1).padStart(2, '0');
  const d = String(asOf.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

/**
 * The sentence printed beside a verdict computed from this evidence.
 *
 * @param {string} subject  what the evidence IS, e.g. "the running version".
 *   Used verbatim, so the caller owns the noun.
 */
function evidenceNote(subject, age) {
  const what = subject || 'this evidence';
  if (!age || age.state === STATES.NEVER) {
    return `No ${what} has been collected, so nothing here was computed from the device.`;
  }
  if (age.state === STATES.UNKNOWN) {
    return `The age of ${what} could not be read, so how current this is cannot be stated.`;
  }
  const on = evidenceDay(age.asOf);
  if (age.stale) {
    // ⛔ States what the verdict IS still worth. It describes the device as it
    // was on that date — which may no longer be how it is configured.
    return (
      `Computed from ${what} collected on ${on}. ` +
      'It describes the device as it was then, which may not be how it is now.'
    );
  }
  return `Computed from ${what} collected on ${on}.`;
}

/**
 * Does a verdict's own run time overstate how current it is?
 *
 * ⛔ THE POINT OF THE WHOLE MODULE. True when the engine ran recently over
 * evidence that is stale — the "Assessed 3h ago" over 144-day-old data case.
 * A surface that renders a run time MUST check this and show the evidence date
 * when it is true.
 */
function runOverstatesEvidence(runAge, evidence) {
  if (!runAge || !evidence) return false;
  if (!evidence.measured || !evidence.stale) return false;
  return runAge.state === STATES.FRESH || runAge.state === STATES.AGEING;
}

module.exports = {
  EVIDENCE_AS_OF_CLAIM,
  evidenceAge,
  evidenceDay,
  evidenceNote,
  runOverstatesEvidence,
  STATES,
};
