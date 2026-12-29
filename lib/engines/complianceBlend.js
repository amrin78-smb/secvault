'use strict';
// lib/engines/complianceBlend.js — PURE. No pool, no React, no clock.
//
// ⛔ TWO COMPLIANCE PERCENTAGES SIT ON ONE SCREEN AND THEY DISAGREE. THIS FILE
// LABELS THEM. IT DOES NOT UNIFY THEM, AND IT MUST NOT.
//
// A firewall's Overview tab shows both:
//
//   1. the DEVICE CONTEXT HEADER's figure (lib/deviceContext.js's
//      `compliance_pct`) — `ROUND(100.0 * pass / (pass+fail+warning))` over
//      every `audit_findings` row for the device, i.e. ONE INCREMENT PER
//      (device, check) PAIR, COUNTED ONCE. This is the unit v2.228.12 settled
//      on for the fleet `overall`, for the reasons recorded in CLAUDE.md under
//      "THE FLEET `overall` IS A COUNT OF (device, check) PAIRS".
//
//   2. the OVERVIEW COMPLIANCE CARD's figure — the unweighted MEAN of the five
//      per-standard `scorePct` values, each of which is itself computed over
//      STANDARD-EXPANDED counts (`audit_checks.standards` is an ARRAY, so a
//      check mapped to five frameworks lands in five buckets).
//
// ⛔ MEASURED ON secvault_mock (2026-12-29), AND THE GAP GOES BOTH WAYS, SO IT
// IS NOT A CONSTANT OFFSET THAT COULD BE EXPLAINED AWAY IN A FOOTNOTE:
//
//     MOCK-SANGFOR-Branch-06   header 78   card 87   +9
//     MOCK-CP-Perimeter-04     header 70   card 68   -2
//     MOCK-FP-DC-07            header 70   card 68   -2
//
// The 85-check library expands 2.729x and NOT UNIFORMLY (4 checks carry 1
// standard, 41 carry 2, 22 carry 3, 10 carry 4, 8 carry 5), so the skew is a
// function of how many frameworks CURATION maps a check to and moves when the
// library changes rather than when the fleet does — the same property
// v2.228.12 records for the fleet figure.
//
// ⛔ THE DECISION, MADE BY THE USER, IS TO LABEL BOTH AND CHANGE NEITHER. The
// blended average is a deliberate user-requested product change (2026-07-21;
// see the comment this file's `blendStandards` replaced). So:
//   - the arithmetic here is byte-identical to the inline `computeOverallScore`
//     it replaces, and a test compares the two implementations DIRECTLY rather
//     than against hand-written numbers — hand-written numbers agree with
//     whatever their author computed (the lesson `complianceScoreFormula.test.js`
//     was written to carry);
//   - neither figure is presented as the better one. A reader told one number
//     is "corrected" stops trusting the other, and both are correct answers to
//     different questions.
//
// ⛔ TWO UNITS, KEPT APART — the rule CLAUDE.md states for the fleet score and
// the per-device score, one grain down. The two CLAIM strings below are the
// whole point of this module: a percentage with no unit beside it is a figure
// a reader will reconcile against the nearest other percentage, and on this
// screen that reconciliation is wrong.

// ⛔ The five frameworks this product scores. Deliberately NOT imported from
// components/compliance/ComplianceMatrix.js: that is an ES module a client
// component imports, and this engine is CommonJS that `services/` can
// `require()`. The CALLER passes its own key list (see `blendStandards`), so
// there is no second copy of the list to drift — this constant is only the
// fallback for a caller that passes none, and a test pins it against the
// component's own STANDARDS.
const SCORED_STANDARD_KEYS = ['PCI_DSS', 'ISO_27001', 'CIS_V8', 'NIST', 'SANS'];

// ⛔ WHAT THE HEADER'S FIGURE MEASURES, AND ITS UNIT. Named here, beside the
// other one, so the two sentences cannot be written independently and drift
// into claiming the same thing.
const PAIR_CLAIM =
  'A share of every compliance check answered on this firewall, each check counted once ' +
  'however many frameworks it is mapped to.';

// ⛔ WHAT THE CARD'S FIGURE MEASURES, AND ITS UNIT. It names the other question
// in WORDS and carries no second percentage — CLAUDE.md forbids a rival
// percentage beside the headline donut, and that refusal still stands.
const BLEND_CLAIM =
  'Mean of the five framework scores below, not a share of this firewall\u2019s checks: a check ' +
  'mapped to several frameworks counts once in each, so the frameworks this library covers most ' +
  'weigh heaviest. The percentage beside this firewall\u2019s name counts every answered check once, ' +
  'and on some firewalls the two differ by several points.';

// The statuses that enter a score's denominator. `na` is excluded —
// CLAUDE.md's warning-vs-na rule: `na` is a fact about SECVAULT (the question
// cannot be asked of this device at all), `warning` is a fact about the
// DEVICE. Scoring a firewall down for a question nobody could pose is the
// failed-read-as-a-fact bug.
const GRADEABLE_STATUSES = ['pass', 'fail', 'warning'];

function keyOf(entry) {
  if (typeof entry === 'string') return entry;
  if (entry && typeof entry === 'object' && typeof entry.key === 'string') return entry.key;
  return null;
}

/**
 * How many GRADEABLE findings entered no scored-standard bucket at all.
 *
 * ⛔ LATENT TODAY AND STRUCTURAL IN THE SCHEMA, WHICH IS WHY IT IS COUNTED
 * RATHER THAN WAITED FOR. `audit_checks.standards` is `TEXT[] NOT NULL`, which
 * permits `'{}'`, and `lib/schema.sql` names `'CUSTOM'` as a legitimate value
 * outside the five scored frameworks. Either makes a finding contribute to ZERO
 * buckets and vanish from this average entirely — the worse half of the
 * v2.228.12 defect, because a real measurement is thrown away. Measured on
 * secvault_mock 2026-12-29: 0 of 85 checks today.
 *
 * ⛔ TRI-STATE. `null` means the basis could not be determined (no usable
 * finding list was supplied); 0 means MEASURED, AND NONE WERE EXCLUDED. Those
 * are different facts and a 0 standing in for the first is this codebase's
 * signature bug.
 */
function countExcludedGradeable(findings, standardKeys) {
  if (!Array.isArray(findings)) return null;
  const scored = new Set(standardKeys);
  let excluded = 0;
  for (const f of findings) {
    if (!f || typeof f !== 'object') return null;
    if (!GRADEABLE_STATUSES.includes(f.status)) continue;
    const mapped = Array.isArray(f.standards) ? f.standards : [];
    if (!mapped.some((s) => scored.has(s))) excluded += 1;
  }
  return excluded;
}

/**
 * The blended figure the Overview card shows.
 *
 * @param {object} standardsMap keyed on standard, each `{ scorePct, ... }`
 * @param {Array<string|{key:string}>} standardKeys which standards to blend
 * @param {object} [opts] `{ findings }` — the device's finding rows, used ONLY
 *        to count what this average leaves out. Omitted => `excludedGradeable`
 *        is `null`, never 0.
 * @returns {{scorePct:number|null, auditedCount:number,
 *            excludedGradeable:number|null, skipped:string[]}}
 *
 * ⛔ THE ARITHMETIC IS THE INLINE `computeOverallScore` IT REPLACES, UNCHANGED:
 * the mean of whichever standards have a real (non-null) `scorePct`, rounded,
 * with a null standard EXCLUDED from the average entirely rather than treated
 * as 0 and rather than blocking the average for the others.
 *
 * ⛔ A NON-NUMERIC `scorePct` IS NOT A SCORE OF ZERO. The predicate it
 * replaced was `pct !== null && pct !== undefined`, which lets `NaN` through —
 * and one `NaN` makes the whole mean `NaN`, printed as a blank where a reader
 * expects a percentage. `Number.isFinite` on a `number` is the test, so a
 * string `'87'` is excluded too: `Number('87')` is 87, and a figure arriving as
 * a string means an upstream read did something nobody intended.
 *
 * ⛔ NOTHING MEASURABLE RETURNS `scorePct: null`, NEVER 0. 0% says every
 * gradeable check failed; null says none was gradeable. On a compliance score
 * those are opposite findings.
 */
function blendStandards(standardsMap, standardKeys, opts) {
  const keys = (Array.isArray(standardKeys) && standardKeys.length > 0
    ? standardKeys
    : SCORED_STANDARD_KEYS
  )
    .map(keyOf)
    .filter((k) => k !== null);

  const map = standardsMap && typeof standardsMap === 'object' ? standardsMap : {};
  const scores = [];
  const skipped = [];
  for (const key of keys) {
    const entry = map[key];
    const pct = entry && typeof entry === 'object' ? entry.scorePct : undefined;
    if (typeof pct === 'number' && Number.isFinite(pct)) scores.push(pct);
    else skipped.push(key);
  }

  const options = opts && typeof opts === 'object' ? opts : {};
  const excludedGradeable = countExcludedGradeable(options.findings, keys);

  if (scores.length === 0) {
    return { scorePct: null, auditedCount: 0, excludedGradeable, skipped };
  }
  return {
    // Byte-identical to the inline form. `(sum / n)` then `Math.round`, in that
    // order and with those operands — CLAUDE.md records that
    // `Math.round((100 * pass) / n)` and `Math.round((pass / n) * 100)` are
    // different functions at a .5 boundary, and nothing here may re-open that.
    scorePct: Math.round(scores.reduce((sum, pct) => sum + pct, 0) / scores.length),
    auditedCount: scores.length,
    excludedGradeable,
    skipped,
  };
}

/**
 * By how much the two figures disagree.
 *
 * ⛔ NOTHING IN THE PRODUCT CALLS THIS, AND THAT IS A DECISION RATHER THAN AN
 * OVERSIGHT — BUT IT IS ALSO NOT FINISHED. Its only consumers are the tests,
 * where it is what pins the MEASURED divergence (production −18 to +8 across 16
 * firewalls; `secvault_mock` 78/87 and 70/68). It was written for a surface
 * holding both figures, and `components/devices/OverviewComplianceCard.js` is
 * deliberately NOT that surface: rendering the header's pair-unit percentage
 * beside the blended donut is the rival-percentage CLAUDE.md forbids, and a
 * test asserts the header figure does not appear there.
 *
 * ⛔ IT WAS CONSIDERED FOR REMOVAL AND KEPT, because deleting it would delete
 * the sixteen assertions that express how large the defect is — the figures are
 * the argument for labelling the card at all. The honest home for it on screen
 * is the EVIDENCE DRAWER (`lib/evidence.js`), which exists precisely to carry
 * "the formula, the inputs, and what could not be measured" behind a mark
 * rather than as a second number on the card. That is real work, not a
 * cleanup, and it is recorded in `.ai-codex/roadmap.md` row 92 rather than
 * implied by an exported function nobody reaches.
 *
 * ⛔ `points` IS `null`, NEVER 0, WHEN EITHER SIDE IS UNREADABLE. 0 means
 * MEASURED AND IDENTICAL, which is a real and reassuring answer; null means
 * nobody could compare them. `differs` is tri-state for the same reason —
 * `false` there would assert agreement from a read that never happened.
 *
 * ⛔ The sign is `blend - pair`, so a positive figure means the card reads
 * HIGHER than the header. Stated because a bare magnitude cannot say which way.
 */
function blendDisagreement(pairPct, blendPct) {
  const pair = typeof pairPct === 'number' && Number.isFinite(pairPct) ? pairPct : null;
  const blend = typeof blendPct === 'number' && Number.isFinite(blendPct) ? blendPct : null;
  if (pair === null || blend === null) return { differs: null, points: null };
  const points = blend - pair;
  return { differs: points !== 0, points };
}

module.exports = {
  PAIR_CLAIM,
  BLEND_CLAIM,
  SCORED_STANDARD_KEYS,
  GRADEABLE_STATUSES,
  blendStandards,
  blendDisagreement,
  countExcludedGradeable,
};
