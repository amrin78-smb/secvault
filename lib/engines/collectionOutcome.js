// lib/engines/collectionOutcome.js
//
// ONE definition of "did this collection produce anything". Pure,
// dependency-free CommonJS — no pool, no React — so `services/engine-worker.js`
// can require it under plain node and a test can exercise it directly.
//
// ── WHY THIS FILE EXISTS ──────────────────────────────────────────────────
// `collectedSomething` decides three things that must never disagree:
//   * whether `devices.last_collected_at` is stamped (lib/adapters/index.js),
//   * whether a `device_connectivity_history` row is written `reachable: true`
//     or `reachable: false` (same file, since v2.244.26),
//   * whether the scheduled pull logs the device at INFO or at WARN
//     (services/engine-worker.js).
//
// ⛔ IT WAS WRITTEN OUT BY HAND IN BOTH FILES, AND THE COMMENT SAYING OTHERWISE
// WAS PART OF THE BUG. v2.244.26 unified the two predicates' *terms* — the
// worker's copy had omitted `version`, so a version-only success stamped
// `last_collected_at = now()` and `last_connectivity_ok = true` from the
// adapter while the worker logged COLLECTED NOTHING — and then wrote "There is
// now ONE" into the worker. There were still two, and they still differed:
//
//     lib/adapters/index.js      result.rulesCount !== null || ...
//     services/engine-worker.js  collectResult.rulesCount != null || ...
//
// `!==` and `!=` part company on `undefined`. For an absent key the adapter's
// copy answers COLLECTED SOMETHING and the worker's answers COLLECTED NOTHING.
// Unifying the terms and leaving two copies kept the failure mode and only
// narrowed the input that triggers it.
//
// ⛔ LATENT TODAY, FIXED ANYWAY. Both of `collectAndStore`'s return shapes spell
// every key with an explicit `null`, so `undefined` cannot arrive through
// either path right now. That is a property of two object literals that any
// future early return can break without touching this logic — the same call
// v2.228.12 made about a `fail` mapped to `{CUSTOM}`: structural in the shape,
// latent in today's data, closed rather than waited for.
//
// ── THE TRI-STATE ─────────────────────────────────────────────────────────
// ⛔ IT RETURNS `null` FOR A RESULT IT CANNOT READ, NEVER `false`. The caller
// turns `false` into `reachable: false` plus the sentence "nothing collected",
// which is a recorded OBSERVATION about a firewall. Producing that from a
// result nobody could parse is a fabricated failure — the same refusal as
// writing `reachable: true` for a connection nobody attempted, which v2.237.x
// had to undo. "We could not tell" is a third answer and the callers handle it
// as one.
//
// ⛔ `rulesCount: 0` IS A MEASUREMENT. The firewall genuinely has no rules;
// only `null` means the pull failed. `getRules()` is required to THROW rather
// than return `[]` for exactly this reason, so collapsing 0 into "nothing
// collected" here would reintroduce the distinction one layer up.

'use strict';

const STATES = {
  COLLECTED: 'collected',
  NOTHING: 'nothing',
  UNKNOWN: 'unknown',
};

// ⛔ Says what WAS collected, and claims nothing about the device. A pull that
// returned a version string and nothing else satisfies this predicate — that
// firewall is not "reachable", not "healthy" and not "up to date", and the
// sentence must not imply any of them. A test rejects those words.
const COLLECTION_OUTCOME_CLAIM =
  'At least one of the ruleset, the configuration or the version was retrieved from this firewall on this run.';

/**
 * Did this `collectAndStore` result produce anything at all?
 *
 * @param {object} result - a collectAndStore return value
 * @returns {boolean|null} true = something was collected, false = nothing was,
 *   **null = NOT MEASURED** (the result is absent, not an object, or does not
 *   carry the fields this decision is made from).
 */
function collectedSomething(result) {
  if (!result || typeof result !== 'object' || Array.isArray(result)) return null;

  const hasRules = Object.prototype.hasOwnProperty.call(result, 'rulesCount');
  const hasConfig = Object.prototype.hasOwnProperty.call(result, 'configCollected');
  const hasVersion = Object.prototype.hasOwnProperty.call(result, 'version');

  // ⛔ EVERY FIELD MUST BE PRESENT AND NOT `undefined`. A partial shape is the
  // ambiguity this module was written for: one missing key is precisely where
  // the two hand-written copies gave opposite answers, so neither answer is
  // offered. Note a key present and set to `undefined` is treated the same as
  // an absent one — the distinction is invisible to every caller and reads as
  // "nobody set this".
  if (!hasRules || !hasConfig || !hasVersion) return null;
  if (result.rulesCount === undefined) return null;
  if (result.configCollected === undefined) return null;
  if (result.version === undefined) return null;

  // ⛔ `!==` AND `!=` ARE NOW INTERCHANGEABLE HERE, AND THAT IS RECORDED RATHER
  // THAN PRESENTED AS A TESTED PROPERTY. The guards above already turn every
  // `undefined` into `null`, so nothing reaching these comparisons can tell the
  // two operators apart — swapping them is a MEASURED equivalent mutant, not a
  // guarded invariant. The original defect was the two call sites choosing
  // different operators with no guard in front of either; it is fixed by the
  // guard and by there being one copy, not by this line's punctuation.
  return (
    result.rulesCount !== null
    // ⛔ EXACTLY `true`, never truthy. A string or a 1 here is a caller bug,
    // and reading it as a successful config collection would stamp
    // last_collected_at off a value nobody meant as a boolean.
    || result.configCollected === true
    || result.version !== null
  );
}

/** The same verdict as one of STATES, for a caller that wants to switch on it. */
function collectionState(result) {
  const verdict = collectedSomething(result);
  if (verdict === null) return STATES.UNKNOWN;
  return verdict ? STATES.COLLECTED : STATES.NOTHING;
}

module.exports = {
  STATES,
  COLLECTION_OUTCOME_CLAIM,
  collectedSomething,
  collectionState,
};
