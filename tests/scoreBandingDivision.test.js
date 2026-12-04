// tests/scoreBandingDivision.test.js
//
// ⛔ WHY THIS EXISTS — TWO SHARED higher-is-better BANDINGS WITH DIFFERENT CUT
// POINTS. `securityScore.js`'s `securityScoreBand()` breaks at 90/75/50;
// `ComplianceMatrix.js`'s `scoreColor()` breaks at >80/>=60. A 78 is `good` by
// the first and `warning` by the second, both are imported in several places,
// and until 2026-12-04 nothing said which applied where. Found while fixing
// roadmap 89a, which needed a band for the /devices figure and could have taken
// either.
//
// ⛔ THE DIVERGENCE IS DELIBERATE. A compliance score is a PASS RATE over
// answerable checks; the security score is a WEIGHTED COMPOSITE of three
// subscores, one of them an inverted risk score. Different measures, read in
// different places, with no reason to break at the same numbers. The decision
// (CLAUDE.md, "TWO higher-is-better BANDINGS, AND WHICH GOVERNS WHAT") is that
// each governs its own measure and neither is to be harmonised into the other.
//
// ⛔ SO THIS FILE GUARDS AGAINST THE "FIX" RATHER THAN THE BUG. The hazard is a
// future session meeting the disagreement, reading it as the v2.228.12 defect
// (a LOCAL COPY of scoreColor drawing 55% red in one widget and yellow in its
// neighbour) and silently re-converging the two — which would move compliance
// colours on the matrix, the donuts, the per-device page and the audit PDF, or
// move the security score's four-word vocabulary that the executive summary and
// the custom report both print as words. Either is a real change to published
// documents and must be a deliberate, documented one.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { securityScoreBand } = require('../lib/engines/securityScore');

describe('securityScoreBand governs the composite security score', () => {
  it('⛔ breaks at 90 / 75 / 50, inclusive on each boundary', () => {
    assert.equal(securityScoreBand(100), 'excellent');
    assert.equal(securityScoreBand(90), 'excellent');
    assert.equal(securityScoreBand(89), 'good');
    assert.equal(securityScoreBand(75), 'good');
    assert.equal(securityScoreBand(74), 'fair');
    assert.equal(securityScoreBand(50), 'fair');
    assert.equal(securityScoreBand(49), 'poor');
    assert.equal(securityScoreBand(0), 'poor');
  });

  it('⛔ a data gap is null, never the worst band', () => {
    assert.equal(securityScoreBand(null), null);
    assert.equal(securityScoreBand(undefined), null);
  });
});

describe('scoreColor governs compliance percentages', () => {
  // ⛔ READ FROM SOURCE, NOT IMPORTED. `ComplianceMatrix.js` is an ESM client
  // component whose module graph reaches React; requiring it here would need
  // the JSX harness for no gain, because what is being pinned is four numbers.
  // The cut points are extracted from the function body, so a changed
  // THRESHOLD goes red while a reformat does not.
  const SRC = fs.readFileSync(
    path.join(__dirname, '..', 'components', 'compliance', 'ComplianceMatrix.js'),
    'utf8'
  );
  const body = SRC.slice(SRC.indexOf('export function scoreColor'), SRC.indexOf('export const SCORE_COLOR_VAR'));

  it('⛔ breaks at >80 and >=60, and still has exactly those two thresholds', () => {
    assert.ok(body.length > 50, 'could not isolate scoreColor — the harness stopped measuring');
    assert.match(body, /pct\s*>\s*80/, 'the success threshold moved');
    assert.match(body, /pct\s*>=\s*60/, 'the warning threshold moved');
    const numbers = [...body.matchAll(/\b(\d{2,3})\b/g)].map((m) => m[1]);
    assert.deepEqual(numbers, ['80', '60'], `scoreColor now compares against ${numbers.join(', ')}`);
  });

  it('⛔ a null percentage is muted, never danger', () => {
    assert.match(body, /pct == null\) return 'muted'/, 'an unmeasured score must not read as a failure');
  });
});

describe('the two are DIFFERENT, and that is the recorded decision', () => {
  it('⛔ they disagree about 78, and the disagreement is documented rather than fixed', () => {
    // If someone harmonises them, this goes red and they have to read the note.
    assert.equal(securityScoreBand(78), 'good');
    const CLAUDE = fs.readFileSync(path.join(__dirname, '..', 'CLAUDE.md'), 'utf8');
    assert.match(
      CLAUDE,
      /TWO higher-is-better BANDINGS, AND WHICH GOVERNS WHAT/,
      'the decision must stay written down — with two shared functions, "use the shared one" is not an instruction'
    );
    assert.match(CLAUDE, /securityScoreBand\(\)/, 'the table must still name the security-score function');
    assert.match(CLAUDE, /scoreColor\(\)/, 'the table must still name the compliance function');
  });
});
