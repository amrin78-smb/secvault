'use strict';

// tests/scanFloor.js — ONE floor mechanism for every CONSERVATIVE source scan.
//
// ⛔ NOT a `*.test.js` file, so `scripts/runTests.js` does not execute it; it is
// required by the guards that need it. `tests/stripOrder.test.js` holds its
// self-test, for the reason given at the bottom of this comment.
//
// ── ⛔ WHY THIS EXISTS: A CONSERVATIVE SCANNER WITH NO FLOOR CAN SKIP 100% OF
//    ITS SUBJECT AND STILL PASS ────────────────────────────────────────────
//
// Several guards in this repo scan source text and SKIP what they cannot
// understand, which is the right call on its own terms: a false failure trains
// the next person to delete the guard, which costs more than the coverage it
// gives up. `tests/sqlColumns.test.js` says so in its own header — "a query
// this cannot understand is SKIPPED, never guessed at".
//
// ⛔ THE CONSERVATISM IS DOCUMENTED AND THE CONSEQUENCE IS NOT, and that gap is
// what turns a stated limitation into a guard that cannot fire. Measured
// 2026-11-30, both instances found the same week:
//
//   tests/sqlColumns.test.js  — `ON CONFLICT ... DO UPDATE SET` yielded a table
//     named `SET`, which is not in the schema, so ONE unresolvable reference
//     skipped the WHOLE statement. ALL 27 upsert statements in the repo, across
//     23 files — `advisories`, `device_cve_assessments`, `audit_findings`,
//     `device_credentials` — had never once been checked. Proved by injecting
//     `zzz_column_that_never_existed = 1` into the CVE assessment upsert and
//     watching the suite stay GREEN.
//
//   tests/stripOrder.test.js  — its two signatures match one SPELLING of a
//     hand-rolled comment stripper. Measured: it examined 12 of the 46 test
//     files that roll their own, and 19 of the 34 it skipped carry the exact
//     block-before-line order it exists to forbid.
//
// Neither was a wrong verdict. Both were a verdict nobody asked for, on a
// subject that had silently shrunk — and in both cases a passing test point
// read as "nothing found" when the truth was "nothing looked at".
//
// ⛔ A SKIP THAT IS NEVER COUNTED IS INDISTINGUISHABLE FROM A PASS. So a
// conservative scan here states, in the TAP output, how much of its subject it
// actually judged; NAMES what it did not; and carries two floors that fail the
// build when either falls. The naming is not decoration: a count alone cannot
// say WHICH statements or WHICH files stopped being covered, which is the
// lesson `tests/deviceScopeCoverage.test.js` records of its own `AWARE_FLOOR`
// sitting two below the real figure for three releases.
//
// ⛔ THREE BOUNDS, BECAUSE THE TWO GUARDS' HAZARDS POINT OPPOSITE WAYS.
//   `minCovered`      — an absolute count that may never FALL. This is the
//                       AWARE_FLOOR shape, and it is what catches a new parse
//                       quirk that silently un-covers a class of subjects.
//   `minCoveredShare` — the covered fraction. This is what catches the same
//                       quirk arriving in the same commit as enough new
//                       subjects to keep the absolute count up.
//   `maxSkipped`      — a ceiling on the skip count, for the guard whose hazard
//                       is a NEW subject the scan cannot judge rather than an old
//                       one it stopped judging.
// Neither share nor count alone is enough; a scan that added fifty statements and
// stopped understanding forty would pass the first, and a scan that lost a third
// of a small subject would pass a generous second. And the share alone can be held
// up by a covered subject arriving in the same commit as an uncovered one, which is
// why `maxSkipped` exists for the caller whose subject grows one file at a time.
//
// ⛔ `maxSkipped` IS REQUIRED TO BE PRESENT AND MAY BE `null`. A ceiling is right
// for `stripOrder` — a new hand-rolled stripper it cannot judge must fail the
// build, because that is the push toward the shared helper the guard exists to
// create — and WRONG for `sqlColumns`, where a new CTE query is unverifiable by
// construction and failing on it would be the cry-wolf that gets a guard waived.
// So the choice is stated rather than defaulted: an omitted key throws, and `null`
// prints as a deliberate absence. A silently-optional ceiling is one somebody
// forgets, and a bound nobody set reads exactly like a bound nobody needed.
//
// ⛔ BOTH FLOORS ARE MEASURED, NEVER AIMED AT. The caller sets them from a run
// it actually took, records the date, and moves them in the SAME commit as the
// change that moves the real figure. A floor below the real figure is a guard
// that fires late.
//
// ⛔ THE REPORT IS UNCONDITIONAL AND THE FLOORS COME AFTER IT. A failed floor
// must still print the numbers and the names, or the one run that fails is the
// one run with no evidence in it.
//
// ⛔ IT RETURNS ITS OWN REPORT LINES SO THAT "IT PRINTED THEM" IS TESTABLE.
// Asserting that a test file calls `t.diagnostic` would be a source scan, which
// is the shape of guard this repo has repeatedly watched pass over an inverted
// one. `tests/stripOrder.test.js` drives this function with a stub `t`, reads
// the lines back, and goes RED when the print is removed.

const assert = require('node:assert/strict');

/**
 * Report and floor one conservative scan's coverage.
 *
 * @param {{diagnostic?: (s: string) => void}|null} t  the node:test context, or
 *   null/a stub. Without a `diagnostic` the lines go to stdout prefixed `#`, so
 *   they still land in TAP output — never nowhere.
 * @param {object} o
 * @param {string}   o.label            which guard is speaking
 * @param {string}   o.unit             what is being counted ('SQL statement')
 * @param {number}   o.covered          subjects the scan actually judged
 * @param {number}   o.skipped          subjects it declined to judge
 * @param {string[]} [o.skippedNames]   named, because a count cannot say which
 * @param {number}   o.minCovered       measured floor on the absolute count
 * @param {number}   o.minCoveredShare  measured floor on covered/(total)
 * @param {number|null} o.maxSkipped     measured ceiling on the skip count, or an
 *   explicit `null` to state that this scan's subject grows with skips it cannot
 *   help. The KEY must be present either way.
 * @param {string}   [o.measuredOn]     the date the two floors were taken
 * @returns {{covered:number, skipped:number, total:number, share:number, lines:string[]}}
 */
function assertScanFloor(t, o) {
  const {
    label, unit, covered, skipped, skippedNames = [],
    minCovered, minCoveredShare, maxSkipped, measuredOn,
  } = o;

  assert.ok(Object.prototype.hasOwnProperty.call(o, 'maxSkipped'),
    `${label}: maxSkipped must be stated — a number, or null to say this scan's `
    + 'skips grow with its subject. See the note in tests/scanFloor.js.');
  assert.ok(maxSkipped === null || Number.isFinite(maxSkipped),
    `${label}: maxSkipped must be a finite number or null, got ${maxSkipped}`);

  for (const [k, v] of Object.entries({ covered, skipped, minCovered, minCoveredShare })) {
    assert.ok(Number.isFinite(v), `${label}: ${k} must be a finite number, got ${v}`);
  }

  const total = covered + skipped;
  // ⛔ A share of 0/0 is not 100%. An empty subject means the scan found nothing
  // to look at, which is the vacuous-pass case the floors exist to refuse, so it
  // reports 0 and fails on `minCovered` rather than dividing by zero and passing.
  const share = total === 0 ? 0 : covered / total;

  const lines = [
    `${label}: ${covered} of ${total} ${unit}(s) CHECKED, ${skipped} SKIPPED `
      + `(${(share * 100).toFixed(1)}% covered; floors ${minCovered} and `
      + `${(minCoveredShare * 100).toFixed(1)}%, skip ceiling `
      + `${maxSkipped === null ? 'none (stated)' : maxSkipped}`
      + `${measuredOn ? ', measured ' + measuredOn : ''})`,
  ];
  for (const n of skippedNames) lines.push(`${label} SKIPPED: ${n}`);

  const say = t && typeof t.diagnostic === 'function'
    ? (s) => t.diagnostic(s)
    : (s) => console.log(`# ${s}`);
  for (const l of lines) say(l);

  assert.ok(covered >= minCovered,
    `${label} judged ${covered} ${unit}(s), down from a measured floor of ${minCovered}. `
    + 'A conservative scanner that stops understanding its subject does not fail — it '
    + 'goes quiet, and a quiet guard reads as a clean one. Find what stopped being '
    + 'parsed; if the drop is deliberate, move the floor in the SAME commit and say why.');

  assert.ok(share >= minCoveredShare,
    `${label} covered ${(share * 100).toFixed(1)}% of ${total} ${unit}(s), below the `
    + `measured floor of ${(minCoveredShare * 100).toFixed(1)}%. The absolute count can be `
    + 'held up by new subjects while a whole class quietly stops being judged; this is the '
    + 'half of the floor that notices.');

  if (maxSkipped !== null) {
    assert.ok(skipped <= maxSkipped,
      `${label} skipped ${skipped} ${unit}(s), above the measured ceiling of ${maxSkipped}. `
      + 'Something new arrived that this scan cannot judge, so it is being tolerated by '
      + 'accident rather than by design — the state the guard was written to end. Bring it '
      + 'inside the scan, or raise the ceiling in the SAME commit with the reason.');
  }

  return { covered, skipped, total, share, lines };
}

module.exports = { assertScanFloor };
