// tests/complianceCoverageClaims.test.js
//
// ⛔ WHY THIS EXISTS — HONESTY AND LEGIBILITY ARE NOT THE SAME PROPERTY, and
// /compliance had the v2.244.0 failure one page over. Each of the five
// framework cards carried its grade, its mapping headline, its full derivation
// AND the per-standard refusal: ~300 words on one page, of which the only thing
// that varied between the five was four numbers. Every sentence was true. An
// external review of the live console on 2026-12-04 still read it as the thing
// v2.244.0 was fixed for — "a page nobody reads to the bottom carries no
// caveats at all", so stacking qualifications is the same failure as omitting
// them, reached from the other side. Roadmap row 89b.
//
// ⛔ THE DANGER IN FIXING IT IS HIDING THE WRONG HALF. `detail` is ONE string
// that mixes the arithmetic path with ABSENCE CLAIMS ("N could not be assessed
// at all", "how many of them ran here is not known"). Moving `detail` wholesale
// behind a click would have put those behind the click too — and v2.244.0's own
// test asserts every failure, gap and absence claim renders OUTSIDE the
// disclosure. Stacking a caveat is a legibility problem; hiding one is the
// omission itself.
//
// ⛔ SO THE CENTRAL ASSERTION IS THAT NOTHING WAS LOST: the three new fields
// partition `detailParts` exactly, with no clause in two of them and — the
// failure that would actually happen — no clause in NONE of them. A clause
// added to the engine later that matches neither `denominator` nor `gaps` lands
// in `derivation` by construction, and if that ever stops being true this goes
// red rather than the clause silently ceasing to render anywhere at all.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const { buildStandardCoverage, COVERAGE_CLAIM } = require('../lib/engines/complianceCoverage');

// Compile JSX on require so the extracted strip can be MOUNTED. Same harness as
// tests/devicePostureScoreCell.test.js — no devDependency, `next` is already a
// runtime dependency.
function installCompileHook() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: {
        parser: { syntax: 'ecmascript', jsx: true },
        target: 'es2020',
        transform: { react: { runtime: 'automatic' } },
      },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}
installCompileHook();

const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const CoverageStrip = require('../components/compliance/CoverageStrip').default;

// ⛔ The real contract: `standard` is the KEY, `label` is separate, `findings`
// is a {pass,fail,warning,na} object, and `unanswerable` / `notApplicable` are
// DERIVED (evaluated − answered, and mapped − applicable) rather than passed.
// The first draft of this file invented all four and got `[object Object]` in
// the sentence plus an always-empty `gaps`, which is its own small lesson: a
// fixture built from a guessed signature tests nothing and looks like it does.
function coverage(over = {}) {
  return buildStandardCoverage({
    standard: 'PCI_DSS',
    label: 'PCI DSS',
    libraryTotal: 85,
    mapped: 37,
    applicable: 11,
    evaluatedChecks: 11,
    answeredChecks: 11,
    scorePct: 27,
    findings: { pass: 3, fail: 8, warning: 0, na: 0 },
    scope: 'device',
    ...over,
  });
}

describe('the coverage clause partition — nothing is lost, and the gaps never move', () => {
  it('⛔ denominator + gaps + derivation PARTITION the detail string', () => {
    for (const over of [
      {},
      { evaluatedChecks: 15 },            // unanswerable = 4
      { evaluatedChecks: null },          // "how many ran is not known"
      { answeredChecks: null, scorePct: null },
      { applicable: 20, evaluatedChecks: 15 },
      { mapped: 37, applicable: null },
    ]) {
      const c = coverage(over);
      const all = [...c.derivation, ...c.gaps, ...(c.denominator ? [c.denominator] : [])];
      // Every clause in `detail` must appear in exactly one bucket.
      for (const clause of all) {
        const inDerivation = c.derivation.includes(clause) ? 1 : 0;
        const inGaps = c.gaps.includes(clause) ? 1 : 0;
        const inDenominator = c.denominator === clause ? 1 : 0;
        assert.equal(
          inDerivation + inGaps + inDenominator,
          1,
          `"${clause}" is in ${inDerivation + inGaps + inDenominator} buckets, not exactly 1`
        );
      }
      // And the union must account for the whole of `detail` — this is the
      // assertion that catches a clause landing in no bucket at all.
      if (c.detail) {
        for (const clause of all) {
          assert.ok(c.detail.includes(clause), `"${clause}" is not in detail at all`);
        }
        const accounted = all.reduce((n, clause) => n + clause.length, 0);
        // '; ' between parts plus a trailing '.'
        const separators = all.length > 0 ? (all.length - 1) * 2 + 1 : 0;
        assert.equal(
          c.detail.length,
          accounted + separators,
          `detail carries text no bucket claims: ${JSON.stringify(c.detail)} vs ${JSON.stringify(all)}`
        );
      }
    }
  });

  it('⛔ an absence claim lands in `gaps`, which is the half that may not be hidden', () => {
    assert.deepEqual(coverage({ evaluatedChecks: 15 }).gaps, [
      '4 could not be assessed at all and are excluded from the score',
    ]);
    assert.deepEqual(coverage({ evaluatedChecks: null }).gaps, [
      'how many of them ran here is not known',
    ]);
    assert.equal(coverage({ evaluatedChecks: 15 }).gaps.length, 1);
    // No gap to report is an EMPTY list, never a sentence saying there are none.
    assert.deepEqual(coverage().gaps, []);
  });

  it('the denominator is null rather than a sentence when there is nothing to rest on', () => {
    assert.equal(coverage({ answeredChecks: null, scorePct: null }).denominator, null);
    assert.equal(coverage().denominator, 'the 27% rests on 11 checks');
    // A null score still names the thing resting on the checks.
    assert.match(coverage({ scorePct: null }).denominator, /the score rests on 11 checks/);
  });

  it('⛔ an unavailable coverage read yields NO clauses of any kind, never a confident zero', () => {
    const c = coverage({ mapped: null, libraryTotal: null });
    assert.equal(c.denominator, null);
    assert.deepEqual(c.gaps, []);
    assert.deepEqual(c.derivation, []);
    assert.match(c.headline, /could not be read/);
  });

  it('⛔ `detail`, `basis` and `statement` are UNCHANGED — every other consumer reads them', () => {
    const c = coverage();
    // The audit PDF, the per-device page and the custom report all take these.
    assert.equal(c.detail, '11 apply to this firewall’s vendor; 11 ran; the 27% rests on 11 checks.');
    assert.ok(c.basis.startsWith('PCI DSS:'), `basis began "${c.basis.slice(0, 40)}"`);
    assert.ok(c.statement.includes(c.caveat), 'statement must still carry the per-standard refusal');
    assert.ok(!c.basis.includes(c.caveat), 'basis must still NOT carry it — that is the distinction');
  });
});

describe('the per-card coverage strip renders the right three kinds of claim', () => {
  // ⛔ RENDERED, NOT SCANNED, AND THAT CHANGE WAS FORCED BY A SURVIVING
  // MUTATION. While this lived in the page it could only be asserted as source
  // text, and neutralising the gap line with `{false && (…)}` left the suite
  // GREEN: the identifier `coverage.gaps` was still present, so the scan passed
  // while an absence claim had silently stopped appearing on screen. The wrong
  // answer for a conditional render is an EMPTY OUTPUT — invisible in source,
  // obvious in markup.
  const render = (coverage) =>
    renderToStaticMarkup(React.createElement(CoverageStrip, { coverage }));

  it('⛔ the DENOMINATOR is on screen — the figure may never stand alone', () => {
    const html = render(coverage());
    assert.match(html, /the 27% rests on 11 checks/);
    assert.match(html, /evidence/i, 'the grade label must render too');
  });

  it('⛔ an ABSENCE CLAIM is on screen, and not behind a disclosure or a hover', () => {
    const c = coverage({ evaluatedChecks: 15 });
    assert.equal(c.gaps.length, 1, 'fixture did not produce a gap — the test would be vacuous');
    const html = render(c);
    assert.match(
      html,
      /4 could not be assessed at all and are excluded from the score/,
      'the gap clause is not rendered at all'
    );
    assert.ok(!/<details/i.test(html), 'an absence claim may not sit inside a disclosure');
    // It must be body text, not an attribute: touch never reaches a hover.
    const withoutAttrs = html.replace(/\s(?:title|aria-label)="[^"]*"/g, '');
    assert.match(
      withoutAttrs,
      /4 could not be assessed at all/,
      'the gap renders only inside an attribute, which is unreachable by touch'
    );
  });

  it('⛔ the per-standard REFUSAL is NOT repeated here — it is one page-level note', () => {
    const c = coverage();
    const html = render(c);
    assert.ok(c.caveat.length > 40, 'the engine stopped producing a caveat');
    assert.ok(
      !html.includes('holds no count of the requirements'),
      'the strip prints the refusal again; it renders five times, with only the standard name changing'
    );
  });

  it('the arithmetic derivation is NOT in the strip, but the drawer mark is', () => {
    const html = render(coverage());
    assert.ok(
      !html.includes('11 apply to this firewall'),
      'the derivation is back in the strip; the evidence drawer already carries every one of those numbers'
    );
    assert.match(html, /ev-mark|evidence/i, 'the derivation must stay reachable in one click');
  });

  it('no gaps renders NO gap line at all, never a sentence saying there are none', () => {
    const c = coverage();
    assert.deepEqual(c.gaps, []);
    const html = render(c);
    // ⛔ NAMED SENTENCES, NOT A BROAD WORD MATCH. The first draft asserted
    // `!/none/i`, which matches CSS like `border: none` in an inline style and
    // failed on correct code — a guard that cries wolf gets waived, and then
    // the check stops happening. The property is that neither GAP SENTENCE
    // appears, and that nothing reassuring is printed in their place.
    assert.ok(!/could not be assessed/.test(html), 'a gap sentence rendered with no gap to report');
    assert.ok(!/is not known/.test(html), 'the other gap sentence rendered with no gap to report');
    assert.ok(
      !/all (?:checks|of them) (?:ran|were)/i.test(html),
      'an empty gap list must be SILENT, never an affirmative "everything ran" claim'
    );
  });

  it('an absent coverage object renders nothing rather than throwing', () => {
    assert.equal(render(null), '');
    assert.equal(render(undefined), '');
  });
});

describe('the Scores page renders the refusal once, at page level', () => {
  // ⛔ SOURCE-LEVEL, and a STATED limitation: the page is an async server
  // component that opens a pool, so it cannot be required here. What the render
  // tests above cannot see is the PLACEMENT of the shared note, so this is the
  // one assertion left reading text — narrowly, and only about a count.
  const PAGE = fs.readFileSync(
    path.join(__dirname, '..', 'app', '(dashboard)', 'compliance', 'page.js'),
    'utf8'
  );

  it('⛔ COVERAGE_CLAIM renders ONCE per view, never once per card', () => {
    assert.ok(COVERAGE_CLAIM.length > 40, 'the claim itself went missing from the engine');
    const occurrences = [...PAGE.matchAll(/\{COVERAGE_CLAIM\}/g)].length;
    assert.equal(occurrences, 2, 'expected exactly one per view (cards and table)');
  });
});
