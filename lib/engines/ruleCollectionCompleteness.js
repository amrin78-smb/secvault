// lib/engines/ruleCollectionCompleteness.js
// CommonJS ONLY — required by lib/adapters/index.js, which services/engine-worker.js
// requires under plain node.
//
// PURE. One definition of "was this ruleset collected completely", shared by the
// write path and by every consumer that would otherwise conclude something from a
// short rulebase.
//
// ⛔ WHY THIS EXISTS. `collectAndStore()` DELETEs a device's `firewall_rules` and
// reinserts, and everything downstream reads the result as the complete, ordered
// rulebase. A FAILED pull was already safe — `getRules()` throws, the transaction
// never opens, and `last_rules_collected_at` is not stamped. A PARTIAL pull was
// not: it succeeds, overwrites the good set with a short one, stamps the
// timestamp, and every absence-based answer computed from it is then wrong in the
// dangerous direction — "no any-any rule on this firewall" may simply mean we
// never saw it.
//
// ⛔ THE SHARPEST CONSUMER IS RULE-CHANGE VERIFICATION, which decides a rule was
// REMOVED by its ABSENCE from the re-collected ruleset.
// `ruleChangeRequests.verifyRequestsForDevice`'s own comment says it exists so
// that "a device whose rule collection has been failing for a week would [not]
// report every requested rule as removed — turning a collection outage into a
// fabricated success". The guard it implements covers a FAILED pull. It does not
// cover a SHORT one, and a short one stamps the very timestamp that guard reads.

'use strict';

// ⛔ A BARE ARRAY MEANS COMPLETE, AND THAT IS A DECISION WITH A REASON RATHER THAN
// AN ASSUMPTION.
//
// Every adapter has returned `NormalizedRule[]` from `getRules()` for this
// product's whole life, and five of the seven still do. For those five the array
// genuinely IS the complete answer: each either collects the whole rulebase or
// THROWS (the "getRules() must throw on a retrieval failure, never return []"
// rule this codebase states for every vendor). So reading a bare array as
// `partial: null` — not measured — would be the strictly-safer-looking choice and
// would be wrong: it would make every Sangfor, Cisco ASA, Check Point and Palo
// Alto ruleset permanently unconcluded, and the consumers below would stop
// answering questions they can answer perfectly well.
//
// ⛔ THE COST IS NAMED: an adapter that CAN return a short ruleset and does not
// say so is indistinguishable from one that cannot. That is exactly the state
// Fortinet's REST transport was in, and why it now declares itself. A new adapter
// with a degrade path MUST return the object form; `tests/ruleCompleteness.test.js`
// pins which adapters declare and fails the build when the set changes silently.
const COMPLETENESS_CLAIM =
  'A ruleset is reported COMPLETE only when the adapter either collected every rule or ' +
  'declared what it could not collect. "Complete" is never inferred from the absence of an ' +
  'error.';

// The stored verdict is TRI-STATE, and `null` is reserved for its one honest
// meaning: no rules have been collected for this device at all, so completeness
// was never measured. It is NOT used for "the adapter did not tell us", because
// a bare array IS the adapter telling us (above).
const PARTIAL_STATE = Object.freeze({
  COMPLETE: false,
  PARTIAL: true,
  NOT_MEASURED: null,
});

/**
 * Normalises whatever `getRules()` returned into one shape.
 *
 * Accepts the legacy `NormalizedRule[]` and the declaring form
 * `{rules, partial, partialReasons, skipped}`. Additive on purpose: five adapters
 * are unchanged by this feature and must stay that way.
 *
 * ⛔ THROWS on anything else. A result shape this cannot read is a failed read,
 * and returning an empty ruleset for it would be the exact bug the whole module
 * exists to prevent — `collectAndStore()` would DELETE the stored rules and
 * insert nothing.
 */
function normaliseRulesResult(result) {
  if (Array.isArray(result)) {
    return {
      rules: result,
      partial: PARTIAL_STATE.COMPLETE,
      partialReasons: [],
      skipped: 0,
      declared: false,
    };
  }

  if (result && typeof result === 'object' && Array.isArray(result.rules)) {
    const reasons = Array.isArray(result.partialReasons)
      ? result.partialReasons.filter((r) => typeof r === 'string' && r.trim())
      : [];
    // ⛔ THE REASONS DECIDE, NOT THE BOOLEAN. An adapter that sets `partial: false`
    // while handing back reasons has contradicted itself, and the safe reading of
    // a contradiction is the one that withholds a conclusion. Equally, `partial:
    // true` with no reason is still partial — a caller must never be able to mark
    // a ruleset incomplete without saying why, but nor may a missing reason
    // quietly promote it back to complete.
    const partial = result.partial === true || reasons.length > 0;
    const skipped = Number.isFinite(result.skipped) && result.skipped >= 0 ? result.skipped : 0;
    return {
      rules: result.rules,
      partial,
      partialReasons: reasons,
      skipped,
      declared: true,
    };
  }

  throw new Error(
    'Rule collection returned a shape that could not be read (expected NormalizedRule[] or ' +
      `{rules, partial, partialReasons, skipped}, got ${
        result === null ? 'null' : Array.isArray(result) ? 'an array' : typeof result
      }). Refusing to treat an unreadable result as an empty ruleset — ` +
      "collectAndStore() would delete this device's stored rules and insert nothing."
  );
}

/**
 * The three values persisted on `devices`, derived from one normalised result.
 * Kept here so the write path and the tests agree on what gets stored.
 */
function storedCompleteness(normalised) {
  return {
    partial: normalised.partial,
    // ⛔ One string, not an array, because it is read back by surfaces that render
    // a sentence. Capped so a pathological adapter cannot write an unbounded
    // value into a column every device page reads.
    reason: normalised.partialReasons.length
      ? normalised.partialReasons.join('; ').slice(0, 500)
      : null,
    skipped: normalised.partial ? normalised.skipped : 0,
  };
}

/**
 * Whether a stored completeness verdict permits an ABSENCE-BASED conclusion —
 * "this rule is gone", "no rule matches X", "every rule carries Y".
 *
 * ⛔ `null` BLOCKS. Not-measured is not permission to conclude: a device whose
 * rules have never been collected has no rulebase to reason about, and the
 * callers below are precisely the ones that would otherwise answer from an empty
 * table.
 */
function allowsAbsenceClaim(partial) {
  return partial === PARTIAL_STATE.COMPLETE;
}

/**
 * One sentence for the operator, for the surfaces that have to explain why an
 * answer is being withheld. Never claims a count it does not have.
 */
function describeCompleteness({ partial, reason, skipped } = {}) {
  if (partial === PARTIAL_STATE.COMPLETE) return null;
  if (partial === PARTIAL_STATE.NOT_MEASURED) {
    return 'No ruleset has been collected from this firewall, so nothing can be concluded from its rules.';
  }
  const counted =
    Number.isFinite(skipped) && skipped > 0 ? ` ${skipped} element(s) were skipped.` : '';
  return (
    'The last ruleset collected from this firewall was INCOMPLETE, so SecVault will not conclude ' +
    'anything from the absence of a rule in it.' +
    counted +
    (reason ? ` Reported cause: ${reason}` : '')
  );
}

module.exports = {
  COMPLETENESS_CLAIM,
  PARTIAL_STATE,
  normaliseRulesResult,
  storedCompleteness,
  allowsAbsenceClaim,
  describeCompleteness,
};
