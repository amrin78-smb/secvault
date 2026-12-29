'use strict';
// tests/complianceBlend.test.js
//
// ⛔ A FIREWALL'S OVERVIEW TAB SHOWS TWO COMPLIANCE PERCENTAGES THAT DISAGREE.
//
// Measured on secvault_mock, 2026-12-29:
//
//     MOCK-SANGFOR-Branch-06   header 78   card 87   +9
//     MOCK-CP-Perimeter-04     header 70   card 68   -2
//     MOCK-FP-DC-07            header 70   card 68   -2
//
// The header counts one increment per (device, check) PAIR, once (v2.228.12's
// unit). The card averages the five per-standard scores, each computed over
// STANDARD-EXPANDED counts — the 85-check library expands 2.729x and NOT
// uniformly (4 checks carry 1 standard, 41 carry 2, 22 carry 3, 10 carry 4,
// 8 carry 5), so the gap goes BOTH WAYS and is not a constant offset.
//
// ⛔ THE DECISION IS TO LABEL BOTH AND CHANGE NEITHER — the blended average is
// a deliberate user-requested product change (2026-07-21). So the first job of
// this file is to prove the arithmetic DID NOT MOVE, by comparing the new
// module against the inline function it replaced rather than against
// hand-written numbers. Hand-written numbers agree with whatever their author
// computed; they cannot catch a divergence between two implementations. That is
// the lesson tests/complianceScoreFormula.test.js was written to carry, applied
// one grain down.
//
// ⛔ THE RENDER ASSERTIONS RENDER THE REAL COMPONENT. They do not scan its
// source. CLAUDE.md records three features shipping broken in one day behind
// source scans and attribute checks, and this repo's rule is "verify the
// outcome, not the mechanism". The harness is tests/deviceHeaderEvidence.test.js's,
// reused.

const test = require('node:test');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const {
  PAIR_CLAIM,
  BLEND_CLAIM,
  SCORED_STANDARD_KEYS,
  blendStandards,
  blendDisagreement,
  countExcludedGradeable,
} = require('../lib/engines/complianceBlend');

const KEYS = SCORED_STANDARD_KEYS;

// ─────────────────────────────────────────────────────────────────────────────
// The function this module replaced, copied VERBATIM out of
// components/devices/OverviewComplianceCard.js as it stood before the change
// (v2.244.x, function `computeOverallScore`). Its job here is to be the
// reference implementation: if the new module and this disagree on any input
// the card can produce, the "presentation only" claim is false.
// ─────────────────────────────────────────────────────────────────────────────
function computeOverallScore_OLD(standards) {
  const scores = KEYS.map((key) => standards[key].scorePct).filter(
    (pct) => pct !== null && pct !== undefined
  );
  if (scores.length === 0) return null;
  return {
    scorePct: Math.round(scores.reduce((sum, pct) => sum + pct, 0) / scores.length),
    auditedCount: scores.length,
  };
}

function scorePctFromCounts(counts) {
  const measurable = counts.pass + counts.fail + counts.warning;
  return measurable > 0 ? Math.round((counts.pass / measurable) * 100) : null;
}

/** Build a standards map from per-standard {pass,fail,warning,na} counts. */
function mapFromCounts(byKey) {
  const out = {};
  for (const key of KEYS) {
    const c = byKey[key] || { pass: 0, fail: 0, warning: 0, na: 0 };
    const counts = { pass: c.pass || 0, fail: c.fail || 0, warning: c.warning || 0, na: c.na || 0 };
    out[key] = { ...counts, total: counts.pass + counts.fail + counts.warning + counts.na, scorePct: scorePctFromCounts(counts) };
  }
  return out;
}

/** Build a standards map straight from per-standard percentages (null allowed). */
function mapFromPcts(byKey) {
  const out = {};
  for (const key of KEYS) {
    const pct = Object.prototype.hasOwnProperty.call(byKey, key) ? byKey[key] : null;
    out[key] = { pass: 0, fail: 0, warning: 0, na: 0, total: pct === null ? 0 : 1, scorePct: pct };
  }
  return out;
}

// ── The three MEASURED firewalls, as per-standard gradeable splits ──────────
// Read read-only out of secvault_mock 2026-12-29 (`unnest(ac.standards)`
// grouped by status) so these are the real inputs, not numbers chosen to
// produce the expected answer.
const MOCK_SANGFOR_BRANCH_06 = {
  CIS_V8: { pass: 6, fail: 2, warning: 0, na: 10 },   // 75
  ISO_27001: { pass: 4, fail: 1, warning: 0, na: 9 }, // 80
  NIST: { pass: 3, fail: 0, warning: 0, na: 2 },      // 100
  PCI_DSS: { pass: 5, fail: 0, warning: 0, na: 4 },   // 100
  SANS: { pass: 4, fail: 1, warning: 0, na: 3 },      // 80
};
const MOCK_CP_PERIMETER_04 = {
  CIS_V8: { pass: 6, fail: 2, warning: 1, na: 10 },   // 67
  ISO_27001: { pass: 5, fail: 0, warning: 1, na: 9 }, // 83
  NIST: { pass: 3, fail: 0, warning: 1, na: 2 },      // 75
  PCI_DSS: { pass: 4, fail: 1, warning: 1, na: 2 },   // 67
  SANS: { pass: 3, fail: 2, warning: 1, na: 2 },      // 50
};
const MOCK_FP_DC_07 = {
  CIS_V8: { pass: 6, fail: 2, warning: 1, na: 10 },
  ISO_27001: { pass: 5, fail: 0, warning: 1, na: 9 },
  NIST: { pass: 3, fail: 0, warning: 1, na: 1 },
  PCI_DSS: { pass: 4, fail: 1, warning: 1, na: 2 },
  SANS: { pass: 3, fail: 2, warning: 1, na: 2 },
};

describe('⛔ the measured disagreement reproduces exactly', () => {
  it('MOCK-SANGFOR-Branch-06 blends to 87 against a 78 header figure (+9)', () => {
    const blend = blendStandards(mapFromCounts(MOCK_SANGFOR_BRANCH_06), KEYS);
    assert.equal(blend.scorePct, 87, 'the figure measured on the card');
    assert.equal(blend.auditedCount, 5);
    const gap = blendDisagreement(78, blend.scorePct);
    assert.deepEqual(gap, { differs: true, points: 9 });
  });

  it('MOCK-CP-Perimeter-04 blends to 68 against a 70 header figure (-2)', () => {
    const blend = blendStandards(mapFromCounts(MOCK_CP_PERIMETER_04), KEYS);
    assert.equal(blend.scorePct, 68);
    assert.deepEqual(blendDisagreement(70, blend.scorePct), { differs: true, points: -2 });
  });

  it('MOCK-FP-DC-07 blends to 68 against a 70 header figure (-2)', () => {
    const blend = blendStandards(mapFromCounts(MOCK_FP_DC_07), KEYS);
    assert.equal(blend.scorePct, 68);
    assert.deepEqual(blendDisagreement(70, blend.scorePct), { differs: true, points: -2 });
  });

  it('⛔ the gap goes BOTH WAYS, so it is not an offset that could be explained once', () => {
    const high = blendDisagreement(78, blendStandards(mapFromCounts(MOCK_SANGFOR_BRANCH_06), KEYS).scorePct);
    const low = blendDisagreement(70, blendStandards(mapFromCounts(MOCK_CP_PERIMETER_04), KEYS).scorePct);
    assert.ok(high.points > 0 && low.points < 0,
      `one firewall must read high and another low: ${high.points} / ${low.points}`);
  });
});

describe('⛔ the arithmetic did not move — presentation only', () => {
  it('agrees with the inline computeOverallScore on every 1-to-5 standard split', () => {
    // Exhaustive over the shape of the input rather than sampled: the
    // interesting cases are which standards are null, and there are only 32.
    const mismatches = [];
    const pctSets = [
      [75, 80, 100, 100, 80],
      [67, 83, 75, 67, 50],
      [0, 0, 0, 0, 0],
      [100, 0, 50, 49, 51],
      [1, 2, 3, 4, 5],
      [33, 33, 34, 0, 100],
    ];
    for (const pcts of pctSets) {
      for (let mask = 0; mask < 32; mask += 1) {
        const byKey = {};
        KEYS.forEach((k, i) => { byKey[k] = (mask >> i) & 1 ? pcts[i] : null; });
        const map = mapFromPcts(byKey);
        const want = computeOverallScore_OLD(map);
        const got = blendStandards(map, KEYS);
        const wantPct = want ? want.scorePct : null;
        const wantCount = want ? want.auditedCount : 0;
        if (got.scorePct !== wantPct || got.auditedCount !== wantCount) {
          mismatches.push(`${JSON.stringify(byKey)}: got ${got.scorePct}/${got.auditedCount}, old ${wantPct}/${wantCount}`);
        }
      }
    }
    assert.deepEqual(mismatches.slice(0, 5), [], `${mismatches.length} input(s) changed answer`);
  });

  it('agrees on every exhaustive small count split too', () => {
    const mismatches = [];
    for (let pass = 0; pass <= 12; pass += 1) {
      for (let fail = 0; fail <= 12 - pass; fail += 1) {
        const byKey = {};
        KEYS.forEach((k, i) => {
          byKey[k] = { pass: pass + i, fail: fail, warning: i % 2, na: i };
        });
        const map = mapFromCounts(byKey);
        const want = computeOverallScore_OLD(map);
        const got = blendStandards(map, KEYS);
        if (got.scorePct !== (want ? want.scorePct : null)) {
          mismatches.push(`${pass}/${fail}: ${got.scorePct} vs ${want && want.scorePct}`);
        }
      }
    }
    assert.deepEqual(mismatches.slice(0, 5), []);
  });

  it('⛔ rounds in the order the rest of the product rounds in', () => {
    // 87.5 must land where Math.round puts it, not where a reordered
    // expression would. CLAUDE.md records that `Math.round((100*p)/n)` and
    // `Math.round((p/n)*100)` are different functions at a .5 boundary; this
    // module does neither — it rounds a mean of already-rounded integers — and
    // that must stay the case.
    const map = mapFromPcts({ PCI_DSS: 87, ISO_27001: 88, CIS_V8: null, NIST: null, SANS: null });
    assert.equal(blendStandards(map, KEYS).scorePct, 88, '(87+88)/2 = 87.5 rounds to 88');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// The six states, named by the user.
// ─────────────────────────────────────────────────────────────────────────────
describe('⛔ the six states', () => {
  it('1. NEVER COLLECTED — no findings at all is null, never 0', () => {
    const map = mapFromCounts({});
    const blend = blendStandards(map, KEYS, { findings: [] });
    assert.equal(blend.scorePct, null, '0% would say every gradeable check failed');
    assert.equal(blend.auditedCount, 0);
    assert.deepEqual(blend.skipped, KEYS, 'every standard is named as unscored');
    assert.equal(blend.excludedGradeable, 0, 'measured: an empty finding list excludes nothing');
  });

  it('2. STALE — findings exist but every one is `na`, which is still null', () => {
    const byKey = {};
    for (const k of KEYS) byKey[k] = { pass: 0, fail: 0, warning: 0, na: 6 };
    const findings = KEYS.map((k) => ({ checkSlug: `c-${k}`, standards: [k], status: 'na' }));
    const blend = blendStandards(mapFromCounts(byKey), KEYS, { findings });
    assert.equal(blend.scorePct, null, 'na is excluded from the denominator');
    assert.equal(blend.auditedCount, 0);
    assert.equal(blend.excludedGradeable, 0,
      '`na` rows are not gradeable, so none of them is an EXCLUDED gradeable row');
  });

  it('3. PARTIAL COLLECTION — some standards score, others are null', () => {
    const blend = blendStandards(
      mapFromPcts({ PCI_DSS: 80, ISO_27001: 60, CIS_V8: null, NIST: null, SANS: null }),
      KEYS
    );
    assert.equal(blend.scorePct, 70, 'the null standards are excluded, not scored 0');
    assert.equal(blend.auditedCount, 2);
    assert.deepEqual(blend.skipped, ['CIS_V8', 'NIST', 'SANS']);
    // The whole hazard: scoring the three nulls as 0 would read 28%.
    assert.notEqual(blend.scorePct, 28);
  });

  it('4. CURRENTLY FAILING — an unreadable basis is null, never 0', () => {
    for (const findings of [undefined, null, 'nope', 42, [{ status: 'pass' }, null]]) {
      const blend = blendStandards(mapFromPcts({ PCI_DSS: 80 }), KEYS, { findings });
      assert.equal(blend.excludedGradeable, null,
        `${JSON.stringify(findings)} is not a readable basis, so the count is unknown`);
      assert.equal(blend.scorePct, 80, 'and the score it could compute is still reported');
    }
    // And with no opts at all.
    assert.equal(blendStandards(mapFromPcts({ PCI_DSS: 80 }), KEYS).excludedGradeable, null);
  });

  it('5. JUST RECOVERED — a standard that was null now has a score', () => {
    const before = blendStandards(
      mapFromPcts({ PCI_DSS: 80, ISO_27001: 60, CIS_V8: null, NIST: null, SANS: null }), KEYS);
    const after = blendStandards(
      mapFromPcts({ PCI_DSS: 80, ISO_27001: 60, CIS_V8: 40, NIST: null, SANS: null }), KEYS);
    assert.equal(before.auditedCount, 2);
    assert.equal(after.auditedCount, 3, 'the recovered standard now contributes');
    assert.equal(after.scorePct, 60, '(80+60+40)/3');
    assert.ok(!after.skipped.includes('CIS_V8'), 'and is no longer named as skipped');
    assert.ok(before.skipped.includes('CIS_V8'));
  });

  it('6. HEALTHY — all five gradeable', () => {
    const blend = blendStandards(mapFromCounts(MOCK_SANGFOR_BRANCH_06), KEYS, { findings: [] });
    assert.equal(blend.auditedCount, 5);
    assert.deepEqual(blend.skipped, []);
    assert.equal(blend.scorePct, 87);
  });
});

describe('⛔ Number(null) === 0 and friends never become a score', () => {
  it('a NaN scorePct is excluded, not averaged in', () => {
    // The predicate this replaced was `pct !== null && pct !== undefined`,
    // which lets NaN through — and ONE NaN makes the whole mean NaN, printed
    // as a blank where a reader expects a percentage.
    const map = mapFromPcts({ PCI_DSS: 80, ISO_27001: 60 });
    map.CIS_V8 = { ...map.CIS_V8, scorePct: NaN };
    const blend = blendStandards(map, KEYS);
    assert.equal(blend.scorePct, 70);
    assert.equal(blend.auditedCount, 2);
    assert.ok(blend.skipped.includes('CIS_V8'));
  });

  it('Infinity, a string and a boolean are all excluded', () => {
    for (const bad of [Infinity, -Infinity, '87', true, false, {}, []]) {
      const map = mapFromPcts({ PCI_DSS: 80 });
      map.ISO_27001 = { ...map.ISO_27001, scorePct: bad };
      const blend = blendStandards(map, KEYS);
      assert.equal(blend.scorePct, 80, `${JSON.stringify(bad)} must not reach the mean`);
      assert.equal(blend.auditedCount, 1);
    }
  });

  it('a missing standard entry is skipped rather than thrown on', () => {
    // The inline version read `standards[s.key].scorePct` and would THROW on a
    // map missing a key. Degrading to "not measurable" is the safe direction.
    const blend = blendStandards({ PCI_DSS: { scorePct: 90 } }, KEYS);
    assert.equal(blend.scorePct, 90);
    assert.equal(blend.auditedCount, 1);
    assert.deepEqual(blend.skipped, ['ISO_27001', 'CIS_V8', 'NIST', 'SANS']);
  });

  it('a non-object standardsMap yields null, never 0', () => {
    for (const bad of [null, undefined, 'x', 7]) {
      assert.equal(blendStandards(bad, KEYS).scorePct, null);
    }
  });

  it('a genuine 0% is still reported as 0, not confused with null', () => {
    const blend = blendStandards(mapFromPcts({ PCI_DSS: 0, ISO_27001: 0 }), KEYS);
    assert.equal(blend.scorePct, 0);
    assert.equal(blend.auditedCount, 2);
  });
});

describe('⛔ excludedGradeable is TRI-STATE', () => {
  const findingsWith = (standards, status) => ({ checkSlug: 's', standards, status });

  it('0 means measured, and none were excluded', () => {
    const findings = [findingsWith(['PCI_DSS'], 'pass'), findingsWith(['NIST', 'SANS'], 'fail')];
    assert.equal(countExcludedGradeable(findings, KEYS), 0);
    assert.equal(blendStandards(mapFromPcts({ PCI_DSS: 50 }), KEYS, { findings }).excludedGradeable, 0);
  });

  it('⛔ a check mapped to NO scored standard is counted, never silently dropped', () => {
    // Latent today (0 of 85 on secvault_mock) and STRUCTURAL in the schema:
    // `audit_checks.standards` is TEXT[] NOT NULL, which permits '{}', and
    // schema.sql names 'CUSTOM' as a legitimate value outside the five.
    const findings = [
      findingsWith(['PCI_DSS'], 'pass'),
      findingsWith([], 'fail'),          // empty array
      findingsWith(['CUSTOM'], 'fail'),  // outside the five scored frameworks
      findingsWith(['CUSTOM'], 'warning'),
    ];
    assert.equal(countExcludedGradeable(findings, KEYS), 3);
    const blend = blendStandards(mapFromPcts({ PCI_DSS: 100 }), KEYS, { findings });
    assert.equal(blend.excludedGradeable, 3);
    // ⛔ And the score is UNAFFECTED — the excluded rows are reported beside it,
    // not folded into it. Folding them in would change what the figure means.
    assert.equal(blend.scorePct, 100);
  });

  it('an `na` row outside the five is not an excluded GRADEABLE row', () => {
    const findings = [findingsWith(['CUSTOM'], 'na'), findingsWith([], 'na')];
    assert.equal(countExcludedGradeable(findings, KEYS), 0);
  });

  it('an unrecognised status is not gradeable and is not counted', () => {
    assert.equal(countExcludedGradeable([findingsWith([], 'weird'), findingsWith([], null)], KEYS), 0);
  });

  it('null when the basis could not be read — and that is NOT 0', () => {
    assert.equal(countExcludedGradeable(null, KEYS), null);
    assert.equal(countExcludedGradeable(undefined, KEYS), null);
    assert.equal(countExcludedGradeable('rows', KEYS), null);
    assert.notEqual(countExcludedGradeable(null, KEYS), 0);
  });

  it('a malformed row makes the whole count unknown rather than an undercount', () => {
    // An undercount here reads as "fewer checks are missing than really are",
    // which is the reassuring direction and therefore the wrong one.
    assert.equal(countExcludedGradeable([{ standards: [], status: 'fail' }, null], KEYS), null);
    assert.equal(countExcludedGradeable([{ standards: [], status: 'fail' }, 'x'], KEYS), null);
  });

  it('a non-array `standards` is treated as mapping to nothing, not as readable', () => {
    // NULL would violate the NOT NULL constraint, but a projection that forgot
    // the column yields undefined, and that row genuinely entered no bucket.
    assert.equal(countExcludedGradeable([{ standards: undefined, status: 'fail' }], KEYS), 1);
  });
});

describe('⛔ blendDisagreement never reports agreement it did not measure', () => {
  it('a measured identical pair is differs:false, points:0', () => {
    assert.deepEqual(blendDisagreement(70, 70), { differs: false, points: 0 });
  });

  it('⛔ points is null — NEVER 0 — when either side is null', () => {
    for (const pair of [null, undefined, NaN, 'x']) {
      assert.deepEqual(blendDisagreement(pair, 70), { differs: null, points: null },
        `pair=${String(pair)}`);
    }
    for (const blend of [null, undefined, NaN, 'x']) {
      assert.deepEqual(blendDisagreement(70, blend), { differs: null, points: null },
        `blend=${String(blend)}`);
    }
    assert.notEqual(blendDisagreement(null, null).points, 0);
    assert.notEqual(blendDisagreement(null, null).differs, false);
  });

  it('the sign says WHICH figure reads higher', () => {
    assert.equal(blendDisagreement(78, 87).points, 9, 'card above header is positive');
    assert.equal(blendDisagreement(70, 68).points, -2, 'card below header is negative');
  });

  it('a genuine 0 on both sides still compares', () => {
    assert.deepEqual(blendDisagreement(0, 0), { differs: false, points: 0 });
    assert.deepEqual(blendDisagreement(0, 5), { differs: true, points: 5 });
  });
});

describe('⛔ neither claim may imply the two figures measure the same thing', () => {
  // ⛔ A reader told one number is "corrected" or "more accurate" stops
  // trusting the other, and both are correct answers to different questions.
  const BANNED = [
    'overall compliance',
    'the compliance score',
    'true score',
    'more accurate',
    'corrected',
  ];

  for (const [name, claim] of [['PAIR_CLAIM', PAIR_CLAIM], ['BLEND_CLAIM', BLEND_CLAIM]]) {
    it(`${name} carries none of the banned wordings`, () => {
      const lower = String(claim).toLowerCase();
      for (const word of BANNED) {
        assert.ok(!lower.includes(word), `${name} contains "${word}": ${claim}`);
      }
    });

    it(`${name} states a unit`, () => {
      // Each claim has to say HOW things are counted, or it is a label that
      // does not label anything.
      assert.ok(/count|share|mean|average|once|each/i.test(String(claim)),
        `${name} does not state its unit: ${claim}`);
      assert.ok(String(claim).length > 60, `${name} is too short to name a unit`);
    });
  }

  it('the two claims are different sentences', () => {
    assert.notEqual(PAIR_CLAIM, BLEND_CLAIM);
  });

  it('PAIR_CLAIM names the per-check unit and BLEND_CLAIM the per-framework one', () => {
    assert.match(PAIR_CLAIM, /counted once/i);
    assert.match(BLEND_CLAIM, /framework/i);
    assert.match(BLEND_CLAIM, /mean|average/i);
  });

  it('⛔ neither claim prints a percent sign — a claim is not a second figure', () => {
    assert.ok(!PAIR_CLAIM.includes('%'));
    assert.ok(!BLEND_CLAIM.includes('%'));
  });
});

describe('the key list cannot drift from the component that owns it', () => {
  it('SCORED_STANDARD_KEYS matches ComplianceMatrix.STANDARDS, in order', () => {
    // The component is an ES module, so it is read rather than required here.
    // ⛔ This is the ONE source-text assertion in the file and it is a
    // CONSISTENCY check between two lists, not a check that a behaviour exists.
    const src = fs.readFileSync(
      path.join(__dirname, '..', 'components', 'compliance', 'ComplianceMatrix.js'), 'utf8');
    const block = src.match(/export const STANDARDS = \[([\s\S]*?)\];/);
    assert.ok(block, 'STANDARDS literal not found — the component moved');
    const keys = [...block[1].matchAll(/key:\s*'([^']+)'/g)].map((m) => m[1]);
    assert.ok(keys.length >= 5, `only found ${keys.length} keys`);
    assert.deepEqual(SCORED_STANDARD_KEYS, keys);
  });

  it('an empty or absent key list falls back to the five, rather than scoring nothing', () => {
    const map = mapFromCounts(MOCK_SANGFOR_BRANCH_06);
    assert.equal(blendStandards(map, []).scorePct, 87);
    assert.equal(blendStandards(map, null).scorePct, 87);
    assert.equal(blendStandards(map).scorePct, 87);
  });

  it('accepts the component\'s own {key,label} objects as well as bare strings', () => {
    const map = mapFromCounts(MOCK_SANGFOR_BRANCH_06);
    const objs = KEYS.map((k) => ({ key: k, label: k }));
    assert.equal(blendStandards(map, objs).scorePct, 87);
  });
});

// ═════════════════════════════════════════════════════════════════════════════
// RENDER — the real component, through react-dom/server. Not a source scan.
// ═════════════════════════════════════════════════════════════════════════════
const REPO = path.join(__dirname, '..');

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

// ⛔ The pool is stubbed by pre-seeding require.cache rather than by giving the
// component an injectable pool: every Overview card in this product reads the
// module-level singleton, and changing that signature to suit a test would make
// the thing under test different from the thing that ships.
let stubState = { findings: [], device: null, library: null, libraryThrows: false };

function seedPoolStub() {
  const dbPath = path.join(REPO, 'lib', 'db.js');
  const stub = new Module(dbPath, null);
  stub.filename = dbPath;
  stub.loaded = true;
  stub.exports = {
    pool: {
      query: async (sql) => {
        if (/FROM audit_findings af/.test(sql)) {
          return {
            rows: stubState.findings.map((f) => ({
              check_slug: f.checkSlug,
              standards: f.standards,
              status: f.status,
            })),
          };
        }
        if (/AS applicable/.test(sql)) {
          if (stubState.libraryThrows) throw new Error('applicable count read failed');
          return stubState.library
            ? { rows: [{ applicable: stubState.library.applicable, library_total: stubState.library.libraryTotal }] }
            : { rows: [] };
        }
        if (/FROM devices WHERE id/.test(sql)) {
          return { rows: stubState.device ? [stubState.device] : [] };
        }
        throw new Error(`unexpected query: ${sql.slice(0, 80)}`);
      },
    },
  };
  require.cache[dbPath] = stub;
}

let React = null;
let renderToStaticMarkup = null;
let OverviewComplianceCard = null;
let loadError = null;

try {
  installCompileHook();
  seedPoolStub();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  OverviewComplianceCard = require('../components/devices/OverviewComplianceCard');
  OverviewComplianceCard = OverviewComplianceCard.default || OverviewComplianceCard;
} catch (err) {
  // ⛔ CAPTURED AND FAILED, NEVER SKIPPED. A guard that skips when it cannot
  // load is the guard-that-cannot-fire pattern.
  loadError = err;
}

/** Strip tags; what is left is what a reader sees. A `title=` cannot satisfy it. */
function visibleText(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/&[a-z#0-9]+;/g, ' ').replace(/\s+/g, ' ').trim();
}

/** Strip every attribute too, so nothing can be satisfied by a hover. */
function textOutsideAttributes(html) {
  return visibleText(html.replace(/\s[\w-]+="[^"]*"/g, ''));
}

/** Findings that produce MOCK-SANGFOR-Branch-06's real per-standard splits. */
function findingsFrom(byKey) {
  const rows = [];
  let n = 0;
  for (const key of KEYS) {
    const c = byKey[key] || {};
    for (const [status, count] of [['pass', c.pass], ['fail', c.fail], ['warning', c.warning], ['na', c.na]]) {
      for (let i = 0; i < (count || 0); i += 1) {
        rows.push({ checkSlug: `chk-${n += 1}`, standards: [key], status });
      }
    }
  }
  return rows;
}

async function renderCard(state) {
  stubState = {
    findings: [],
    device: { name: 'MOCK-UNDER-TEST', vendor: 'sangfor' },
    library: { applicable: 19, libraryTotal: 85 },
    libraryThrows: false,
    ...state,
  };
  const el = await OverviewComplianceCard({ deviceId: '00000000-0000-0000-0000-000000000001' });
  return renderToStaticMarkup(el);
}

test('the render harness loaded — a load failure is a FAILURE, not a skip', () => {
  assert.equal(loadError, null, loadError ? `component failed to load: ${loadError.stack}` : '');
  assert.equal(typeof OverviewComplianceCard, 'function');
});

test('⛔ the blended figure still renders 87 for the measured firewall', async () => {
  const html = await renderCard({ findings: findingsFrom(MOCK_SANGFOR_BRANCH_06) });
  const text = visibleText(html);
  assert.match(text, /\b87%/, `the measured blend must be on screen — got: ${text.slice(0, 500)}`);
});

test('⛔ BLEND_CLAIM is VISIBLE TEXT — not a title, not inside a <details>', async () => {
  const html = await renderCard({ findings: findingsFrom(MOCK_SANGFOR_BRANCH_06) });

  // A distinctive fragment of the claim, so the assertion cannot be satisfied
  // by some other sentence that happens to share a word.
  const fragment = 'counts once in each';
  assert.ok(BLEND_CLAIM.includes(fragment), 'the fragment must come from the claim itself');

  assert.ok(visibleText(html).includes(fragment),
    `BLEND_CLAIM must render as text — got: ${visibleText(html).slice(0, 600)}`);
  assert.ok(textOutsideAttributes(html).includes(fragment),
    'and must survive attribute stripping — a hover is not a label');
  assert.ok(!/<details/i.test(html),
    'a caveat behind a disclosure is a caveat most readers never meet');
});

test('⛔ the blended figure is LABELLED as an average of frameworks, not as a single score', async () => {
  const html = await renderCard({ findings: findingsFrom(MOCK_SANGFOR_BRANCH_06) });
  const text = textOutsideAttributes(html);
  assert.match(text, /average of (the )?framework/i,
    `the label must say what it averages — got: ${text.slice(0, 500)}`);
  // The old label, which read as the one authoritative figure.
  assert.ok(!/\bCompliance Score\b/.test(text),
    'the bare "Compliance Score" label reads as THE compliance figure for this firewall');
});

test('⛔ this card still carries exactly ONE percentage per ring and no rival total', async () => {
  // CLAUDE.md forbids a second, differently-computed percentage beside the
  // headline donut. The header's pair-unit figure (78 here) must NOT appear.
  const html = await renderCard({ findings: findingsFrom(MOCK_SANGFOR_BRANCH_06) });
  const text = visibleText(html);
  assert.ok(!/\b78%/.test(text),
    'the header figure may not be reproduced here — that is the rival percentage');
});

test('⛔ a check mapped to NO scored framework is named and counted on screen', async () => {
  const findings = [
    ...findingsFrom(MOCK_SANGFOR_BRANCH_06),
    { checkSlug: 'custom-1', standards: ['CUSTOM'], status: 'fail' },
    { checkSlug: 'custom-2', standards: [], status: 'warning' },
  ];
  const text = textOutsideAttributes(await renderCard({ findings }));
  assert.match(text, /\b2\b[^.]*no scored framework/i,
    `the excluded count must be on screen — got: ${text.slice(0, 700)}`);
});

test('⛔ a zero exclusion count prints NO sentence — 0 is not news', async () => {
  const text = textOutsideAttributes(await renderCard({ findings: findingsFrom(MOCK_SANGFOR_BRANCH_06) }));
  assert.ok(!/no scored framework/i.test(text),
    `nothing was excluded, so no exclusion sentence may appear: ${text.slice(0, 400)}`);
});

test('⛔ never-collected renders the empty state and no fabricated percentage', async () => {
  const text = visibleText(await renderCard({ findings: [] }));
  assert.match(text, /No compliance audit has run/i);
  assert.ok(!/\b0%/.test(text), 'an unaudited firewall is unscored, not scored zero');
});

test('⛔ all-`na` findings score nothing and say so, rather than 0%', async () => {
  const findings = KEYS.map((k, i) => ({ checkSlug: `na-${i}`, standards: [k], status: 'na' }));
  const text = visibleText(await renderCard({ findings }));
  assert.match(text, /No framework currently has a measurable score|no measurable score/i,
    `got: ${text.slice(0, 500)}`);
  assert.ok(!/\b0%/.test(text));
});

test('⛔ partial collection still renders, and names how many frameworks it averaged', async () => {
  const findings = [
    { checkSlug: 'a', standards: ['PCI_DSS'], status: 'pass' },
    { checkSlug: 'b', standards: ['PCI_DSS'], status: 'fail' },
    { checkSlug: 'c', standards: ['NIST'], status: 'pass' },
  ];
  const text = textOutsideAttributes(await renderCard({ findings }));
  assert.match(text, /\b75%/, '(50 + 100) / 2');
  assert.match(text, /2 (of the five )?(audited )?framework/i,
    `the count of averaged frameworks must be visible — got: ${text.slice(0, 500)}`);
});

test('⛔ the BLEND_CLAIM renders even when the basis read failed', async () => {
  // A failed coverage read must not take the label down with it: the figure is
  // still on screen, so the sentence saying what the figure means has to be too.
  const html = await renderCard({
    findings: findingsFrom(MOCK_SANGFOR_BRANCH_06),
    libraryThrows: true,
  });
  assert.ok(textOutsideAttributes(html).includes('counts once in each'));
  assert.match(visibleText(html), /\b87%/);
});
