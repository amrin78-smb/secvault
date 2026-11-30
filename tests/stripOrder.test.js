'use strict';

// tests/stripOrder.test.js
//
// ⛔ THE GUARD ON THE GUARDS. 44 test files in this repo scan source text,
// because several of its rules can only be checked that way. Every one of them
// must strip comments first — and the ORDER of the two strippers decides whether
// the scan sees the file or a mutilated fraction of it.
//
// Measured 2026-09-27: eleven test files stripped BLOCK comments before LINE
// comments, which lets a `/*` living inside a `//` comment open a phantom block
// that runs to the next real `*/`. `lib/feeds/paloalto.js:407` contains the
// phrase `feeds/*.js` in a line comment, and the phantom block ate 216 lines.
// Across 17 source files the wrong order discards 52,339 characters of REAL CODE.
//
// No security verdict flipped at the time, which is exactly why this file
// exists: a guard that is inert today and silently wrong is the defect this
// codebase names more often than any other.
//
// ⛔ AND THEN THIS GUARD BECAME THE THING IT WAS WRITTEN TO CATCH (measured
// 2026-11-30). Its `LINE_SIG` is the literal `.*$`, while across this directory
// the line pass is spelled `\/\/[^\n]*` **26 times** against `\/\/.*$` **16
// times** — so it only ever saw the MINORITY spelling, judged **13 of the 48
// files that roll their own stripper**, and **NINETEEN of the ones it skipped
// carried the exact block-before-line order it forbids**. The guard written
// after fixing eleven offenders was skipping nineteen. Both halves were fixed
// together, because either alone is useless: the detection is widened (below),
// and the nineteen are frozen as a NAMED RATCHET that can only shrink while
// `.ai-codex/roadmap.md` row 78 pays them down. Coverage after: 34 of 48.
//
// ⛔ THE CONSEQUENCE IS NOT COSMETIC, WHICH IS WHY IT WAS CLOSED RATHER THAN
// ONLY REPORTED: those nineteen files SCAN MANGLED SOURCE, so their own
// assertions can be inert — a guard whose input is silently corrupted, one level
// up from the defect this file was built for.
//
// (The "44 test files" figure above is a 2026-09-27 measurement of
// source-scanning tests and is left as taken. The count relevant here is a
// different quantity — files that roll their OWN stripper — measured at 48 on
// 2026-11-30 and asserted as a floor below, not in prose.)

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { stripComments } = require('./stripComments');
// The shared floor mechanism — see the accounting section at the bottom of
// this file, and tests/scanFloor.js for why it is not written twice.
const { assertScanFloor } = require('./scanFloor');

const ROOT = path.join(__dirname, '..');

// ⛔ MODULE SCOPE, NOT DESCRIBE SCOPE: the skip accounting at the bottom of this
// file must classify files against the SAME two signatures the order assertion
// uses, or it would report coverage of something else.
//
// ⛔ THESE ARE THE LITERAL CHARACTERS AS THEY APPEAR IN SOURCE, and the first
// draft of the assertion below got them wrong — it searched for `/\*[\s\S]*?\*/`
// while the files contain `\/\*[\s\S]*?\*\/` (the slashes are escaped inside a
// regex literal). `indexOf` found neither, both indices were -1, every file was
// skipped by the `=== -1` guard, and the test PASSED over eleven known
// offenders. A guard that cannot fire, in the test written to catch guards that
// cannot fire. The fix was to match the distinctive INNER fragments, which are
// written the same way whatever the surrounding escaping.
//
// ⛔ AND THE RESIDUAL OF THAT FIX IS WHAT THE ACCOUNTING AT THE BOTTOM OF THIS
// FILE EXISTS FOR: `LINE_SIG` matches ONE spelling of a line strip, and most of
// this repo spells it `[^\n]*`.
const BLOCK_SIG = '[\\s\\S]*?';   // the lazy any-including-newline of a /* */ strip
const LINE_SIG = '.*$';           // the to-end-of-line of a // strip

// ⛔ NAMED EXEMPTIONS WITH A REASON EACH, never a silent skip — the convention
// `deviceScopeCoverage.js`'s TRANSITIVE_ALLOWED follows.
const EXEMPT = Object.freeze({
  'stripOrder.test.js':
    'this file deliberately reproduces the wrong order, to assert that it loses code',
  'objectUsage.test.js':
    'its only line-comment strip is SQL `--` inside a .map; there is no adjacent '
    + 'JS block/line pair to order, so the match is incidental',
});

// ⛔ MEASURED 2026-11-30: under the widened detection below, `objectUsage.test.js`
// carries NO block strip and NO JS line strip, so it could not offend even if it
// were not exempt — the exemption is now belt-and-braces rather than
// load-bearing. Kept rather than removed, because deleting it would move it into
// the accounting denominator and shift three measured figures for a cosmetic
// reason. `stripOrder.test.js`'s own exemption IS load-bearing: it reproduces the
// wrong order on purpose, and the detector confirms it (wrongOrder=true).


describe('⛔ the shared stripper survives the trigger that broke eleven tests', () => {
  // ⛔ A REAL FILE, NOT A FIXTURE. A synthetic string would pass forever while
  // the repo drifted; this asserts the property against the source that actually
  // demonstrated the bug.
  const PALOALTO = path.join(ROOT, 'lib', 'feeds', 'paloalto.js');

  it('the trigger still exists in the repo (or this test proves nothing)', () => {
    const raw = fs.readFileSync(PALOALTO, 'utf8');
    const triggerLine = raw.split('\n').find((l) => {
      const c = l.indexOf('//');
      return c > -1 && l.slice(c).includes('/*');
    });
    assert.ok(triggerLine, 'paloalto.js should still contain "/*" inside a line comment; '
      + 'if it no longer does, point this test at another file that does — do NOT delete it');
  });

  it('⛔ the shared stripper keeps the code the wrong order ate', () => {
    const raw = fs.readFileSync(PALOALTO, 'utf8');
    const good = stripComments(raw);
    // The wrong order, reproduced here so the difference is asserted, not asserted-about.
    const bad = raw
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|[^:])\/\/.*$/gm, '$1');
    assert.ok(good.length > bad.length + 2000,
      `the wrong order should lose thousands of characters; good=${good.length} bad=${bad.length}`);
    // And specifically: real code that only the correct order retains.
    assert.match(good, /hasUsableFixBoundarySql/,
      'the fix-boundary guard must survive stripping');
    assert.ok(!/hasUsableFixBoundarySql\(/.test(bad.slice(bad.indexOf('ON CONFLICT'))),
      'the wrong order loses it, which is the bug being pinned');
  });

  it('it still removes what a scan must not see', () => {
    const src = [
      '// this comment says misconfigured and =cmd|calc',
      'const a = 1;',
      '/* a block comment saying device_id */',
      'const b = 2;',
      'const url = "https://example.com/x"; // trailing',
    ].join('\n');
    const out = stripComments(src);
    assert.ok(!out.includes('misconfigured'), 'line comments go');
    assert.ok(!out.includes('a block comment'), 'block comments go');
    assert.match(out, /const a = 1;/);
    assert.match(out, /const b = 2;/);
    assert.match(out, /https:\/\/example\.com\/x/, 'a URL is not a comment');
  });

  it('the SQL option strips embedded -- comments only when asked', () => {
    const src = 'const q = `SELECT 1\n  -- a sql comment saying device_id\n  FROM t`;';
    assert.match(stripComments(src), /a sql comment/, 'not stripped by default');
    assert.ok(!stripComments(src, { sql: true }).includes('a sql comment'));
  });

  it('tolerates junk', () => {
    for (const bad of [null, undefined, '', 42]) {
      assert.equal(typeof stripComments(bad), 'string');
    }
  });
});

// ── ⛔ THE STRIPPER SHAPES THE VERDICT IS BUILT FROM ───────────────────────
//
// ⛔ WHY THESE EXIST ALONGSIDE BLOCK_SIG/LINE_SIG, WHICH ALREADY LOOK LIKE THEM.
// The two SIGNATURES above are deliberately loose fragments (`[\s\S]*?`, `.*$`)
// matched anywhere in a file, which is why the verdict they drive can only be an
// index comparison. That looseness is exactly what made the guard miss most of
// its subject: `LINE_SIG` is the literal `.*$`, and measured across this
// directory the line pass is spelled `\/\/[^\n]*` **26 times** against
// `\/\/.*$` **16 times** — so the signature only ever saw the MINORITY spelling.
// The patterns below carry the `\/\*` / `\/\/` prefix, so they match the source
// text of an actual comment stripper and nothing else, and a verdict can be
// built from WHERE they sit rather than from a global index.
//
// ⛔ WIDENING `LINE_SIG` ITSELF WAS THE WRONG SHAPE OF FIX AND WAS NOT DONE.
// `[^\n]*` appears in a large fraction of the regexes in this directory for
// reasons that have nothing to do with comments, so adding it as a SIGNATURE
// would have made almost every file "carry both" and then compared two unrelated
// indices — a guard that fires constantly, which is waived as fast as one that
// never fires.
//
// ⛔ SQL `--` COUNTS TOO, and it is the spelling the gap was first FOUND on:
// `tests/indicatorStore.test.js` strips SQL comments and no JS ones. Four SQL
// spellings exist in this directory (`--[^\n]*` ×7, `^\s*--.*$`,
// `^[^\S\n]*--.*$`, `--.*$`); the two fragments below cover all four. A SQL-only
// stripper has NO ordering to get wrong, so it is counted and named rather than
// judged — the original skip was right about that much.
//
// ⛔ DETECTED ON RAW SOURCE, AND THAT IS NOT LAZINESS. `stripComments` CANNOT BE
// USED TO FIND A COMMENT STRIPPER. The source text of one ends `\*\//g`, which
// CONTAINS `//`, so the shared stripper's own line pass deletes the rest of that
// line and the pattern disappears — measured, searching stripped source finds
// **ZERO strippers in a directory that has 48**. (The shared helper's own source
// has this shape, which is how it was noticed.) ⛔ DO NOT "FIX" THIS BACK by
// routing the reads below through `stripComments`: the detector would go blind
// and every count here would collapse to nothing while the suite stayed green.
// The cost of raw source is that a file whose only occurrence is inside a comment
// EXPLAINING the rule is counted too. That direction is survivable because a
// stripper-shaped pattern in prose is still adjacent-ordered the same way, and
// because the ratchet below names every file it acts on — nothing is waived in
// bulk on the strength of this heuristic.
const BLOCK_STRIP = '\\/\\*[\\s\\S]*?\\*\\/';
const JS_LINE_STRIPS = Object.freeze(['\\/\\/.*', '\\/\\/[^\\n]*']);
const SQL_LINE_STRIPS = Object.freeze(['--[^\\n]*', '--.*']);

// How close a line strip must follow a block strip to be read as ONE stripper
// rather than two unrelated regexes. 400 characters spans the chained
// `.replace(...).replace(...)` form and the multi-line indented form both.
const ADJACENT_CHARS = 400;

function allIndexes(hay, needle) {
  const out = [];
  for (let i = 0; ; ) {
    const j = hay.indexOf(needle, i);
    if (j < 0) return out;
    out.push(j);
    i = j + 1;
  }
}

/**
 * What kind of hand-rolled stripper a file carries, and whether its two halves
 * are in the order that eats code.
 *
 * ⛔ EVERY PAIR, NOT THE FIRST OF EACH. The first draft compared only the first
 * block index with the first line index, and found 17 offenders where 19 exist:
 * `designSystemRamp.test.js`'s FIRST block strip is a CSS-comment strip 380
 * lines above the JS pair that is actually in the wrong order. A heuristic that
 * stops at the first occurrence is a heuristic that reports whichever stripper
 * happens to be highest in the file.
 */
function stripperShape(src) {
  const blocks = allIndexes(src, BLOCK_STRIP);
  const jsLines = JS_LINE_STRIPS.flatMap((t) => allIndexes(src, t)).sort((a, b) => a - b);
  const sqlLine = SQL_LINE_STRIPS.some((t) => src.includes(t));
  return {
    rollsOwn: blocks.length > 0 || jsLines.length > 0 || sqlLine,
    // Both kinds present, so there IS an order to judge.
    orderable: blocks.length > 0 && jsLines.length > 0,
    blocks,
    jsLines,
    sqlLine,
    wrongOrder: blocks.some((b) => jsLines.some((l) => l > b && l - b < ADJACENT_CHARS)),
  };
}

/** The loose-signature verdict this file shipped with, kept rather than replaced. */
function signatureWrongOrder(src) {
  const bi = src.indexOf(BLOCK_SIG);
  const li = src.indexOf(LINE_SIG);
  return bi > -1 && li > -1 && bi < li;
}

function offends(src) {
  // ⛔ THE LOOSE SIGNATURE IS KEPT AS A SECOND OPINION, not superseded. It can
  // match a block-strip spelling the precise patterns do not know (anything
  // carrying `[\s\S]*?` without the `\/\*` prefix). Measured 2026-11-30 it adds
  // ZERO offenders today, and that is the argument for keeping it rather than
  // deleting it: it costs nothing and it is the only thing covering a spelling
  // nobody has written yet.
  return stripperShape(src).wrongOrder || signatureWrongOrder(src);
}

// ── ⛔ KNOWN DEBT: NINETEEN FILES, NAMED, AND THE LIST MAY ONLY SHRINK ─────
//
// ⛔ WHAT THESE ARE. Each strips BLOCK comments before LINE comments, so a `/*`
// appearing inside a `//` comment opens a phantom block that runs to the next
// real `*/` — and this repo writes regex fragments inside `⛔` comments
// constantly, so the trigger is not hypothetical. The consequence is worse than
// a style defect: **these nineteen files scan MANGLED source, which can make
// their own assertions inert.** A guard whose input is silently corrupted is
// this codebase's signature bug one level up.
//
// ⛔ WHY A LIST AND NOT NINETEEN FIXES. Widening the detection and fixing the
// files are different-sized jobs: the widening belongs here, the nineteen
// rewrites belong in their own commit with each file's assertions re-verified
// against the text its stripper now produces. `.ai-codex/roadmap.md` row 78
// holds that work, the measurement behind it and the executed demonstration
// that the order destroys code.
//
// ⛔ IT IS A RATCHET, NOT A WAIVER, AND THAT IS THE WHOLE DIFFERENCE. The
// assertions below refuse an offender that is NOT on this list, and refuse a
// LISTED file that no longer offends or no longer exists. So it can only shrink:
// fixing one file FAILS the build until its entry is removed in the same commit,
// and nobody can quietly add a twentieth. `tests/deviceScopeCoverage.test.js`
// records what a bare floor does instead — it sat two below the real figure for
// three releases while the file above it claimed the count could not fall.
//
// ⛔ EVERY ENTRY IS NAMED WITH WHAT IT IS, never a blanket "pre-existing".
const PAIR = 'block strip immediately followed by a line strip in the `[^\\n]*` spelling, '
  + 'which `LINE_SIG` cannot see';
const KNOWN_WRONG_ORDER = Object.freeze({
  'anomalyCoverageDenominator.test.js': `${PAIR}; also carries a SQL \`--\` strip`,
  'complianceControlDetail.test.js': PAIR,
  'complianceTrend.test.js': `${PAIR} — hand-verified at line 67-69, the pair this gap was measured on`,
  'cveCoverageCallSites.test.js': PAIR,
  'cvssScaleDisplay.test.js': `${PAIR} (anchored \`^[ \\t]*\` form)`,
  'designSystemRamp.test.js':
    `${PAIR} — and its FIRST block strip is an unrelated CSS-comment strip 380 lines above `
    + 'the offending pair, which is why the ordering check walks every pair rather than the first',
  'deviceSecurityScoreCoverage.test.js': `${PAIR} (anchored \`^\\s*\` form)`,
  'emptyState.test.js': PAIR,
  'entraSettingsRoute.test.js': `${PAIR}; two such pairs`,
  'fleetConformance.test.js': `${PAIR} (anchored \`^[ \\t]*\` form)`,
  'importIntegrity.test.js': PAIR,
  'noInternalRefs.test.js': PAIR,
  'pageHeading.test.js': PAIR,
  'rbac.test.js': `${PAIR} — hand-verified at line 371-372`,
  'ruleChangeApproval.test.js': `${PAIR} (anchored \`^\\s*\` form)`,
  'ruleCleanupSurface.test.js': `${PAIR} (anchored \`^\\s*\` form)`,
  'syslogOnlyAnyVendor.test.js': `${PAIR}; three such pairs, plus a SQL \`--\` strip`,
  'topFailingControls.test.js': PAIR,
  'upgradePlanView.test.js': PAIR,
});

function testFileNames() {
  return fs.readdirSync(__dirname).filter((n) => n.endsWith('.test.js')).sort();
}

function offendingFiles() {
  const out = [];
  for (const f of testFileNames()) {
    if (EXEMPT[f]) continue;
    if (offends(fs.readFileSync(path.join(__dirname, f), 'utf8'))) out.push(f);
  }
  return out;
}

describe('⛔ no test file may use the block-before-line order', () => {
  // ⛔ THE ASSERTION THAT FORCES MIGRATION. A test rolling its own stripper is
  // fine; rolling it in the order that silently eats code is not.

  it('finds the strippers at all, or every assertion here is vacuous', () => {
    const shapes = testFileNames()
      .filter((f) => !EXEMPT[f])
      .map((f) => stripperShape(fs.readFileSync(path.join(__dirname, f), 'utf8')));
    assert.ok(shapes.filter((s) => s.rollsOwn).length > 40,
      `expected the directory's hand-rolled strippers, found ${shapes.filter((s) => s.rollsOwn).length}`);
    assert.ok(shapes.filter((s) => s.orderable).length > 25,
      'expected most of them to carry both comment kinds and so be judgeable');
  });

  it('every source-scanning test orders it correctly, or is named known debt', () => {
    const unlisted = offendingFiles().filter((f) => !KNOWN_WRONG_ORDER[f]);
    assert.deepEqual(unlisted, [],
      'these strip BLOCK comments before LINE comments, so a "/*" inside a line '
      + 'comment eats everything to the next "*/" — and the scan in that file then reads '
      + 'MANGLED source, which can make its own assertions inert. Require '
      + '{ stripComments } from ./stripComments instead, or swap the two replaces:\n  '
      + unlisted.join('\n  '));
  });

  it('⛔ the known-debt list is a RATCHET: it can only shrink', () => {
    const offending = new Set(offendingFiles());
    const listed = Object.keys(KNOWN_WRONG_ORDER).sort();
    const present = new Set(testFileNames());

    const gone = listed.filter((f) => !present.has(f));
    assert.deepEqual(gone, [],
      `no longer exist — remove them from KNOWN_WRONG_ORDER:\n  ${gone.join('\n  ')}`);

    const fixed = listed.filter((f) => present.has(f) && !offending.has(f));
    assert.deepEqual(fixed, [],
      'these no longer strip blocks before lines — thank you. Remove them from '
      + 'KNOWN_WRONG_ORDER in the SAME commit: a list that tolerates an entry which has '
      + 'stopped offending is a list nobody trusts, and it hides the next real one:\n  '
      + fixed.join('\n  '));

    // ⛔ Implied by the two assertions above, and asserted anyway, because the
    // COUNT is what a reader checks and a drift between it and the list is the
    // exact shape `deviceScopeCoverage.test.js`'s stale floor took.
    assert.equal(offending.size, listed.length,
      `${offending.size} files offend but ${listed.length} are named. The list and the `
      + 'measurement must be the same set.');
    assert.equal(listed.length, 19,
      'nineteen is the figure measured 2026-11-30 and recorded in roadmap row 78. It may '
      + 'only go DOWN, and this number moves in the same commit as the file that fixes one.');
  });
});

// ── ⛔ WHAT THE ORDER ASSERTION STILL DOES NOT LOOK AT ─────────────────────
//
// ⛔ THE ORIGINAL SKIP WAS `if (bi === -1 || li === -1) continue`, AND IT WAS
// CORRECT FOR THE STATED PURPOSE AND WRONG FOR THE BELIEVED ONE. It is right
// about ordering: a stripper handling ONE comment kind has no order to get
// wrong. But this guard was cited in practice as "fails the build on any test
// file that rolls its own comment strip", and it did not.
//
// ⛔ ~~THE DIAGNOSIS WAS "A SINGLE-KIND STRIPPER EVADES IT", AND THAT WAS
// WRONG.~~ Superseded, and left visible rather than rewritten. The real cause is
// a SPELLING MISMATCH: measured across this directory the line pass is written
// `\/\/[^\n]*` 26 times against `\/\/.*$` 16 times, so `LINE_SIG` only ever
// matched the minority form. `tests/indicatorStore.test.js` was the file the gap
// was FOUND on and it genuinely is single-kind (SQL `--` only) — which is why
// the wrong diagnosis fitted the evidence in front of it. Nineteen files were
// skipped for the other reason entirely.
//
// ⛔ AND ONE MORE THING THAT WAS TRUE AND IS NO LONGER: UNDER THE OLD
// BOTH-SIGNATURES TEST, `indicatorStore.test.js` COUNTED AS *EXAMINED*, ON
// PROSE. It holds no JS block/line pair at all; it qualified because `BLOCK_SIG`
// appears in an unrelated `/function flattenHitRow[\s\S]*?\n}/` and `LINE_SIG`
// appears inside the COMMENT somebody added to that file explaining that the
// guard's `.*$` signature never matched it. The sentence describing the defect
// pulled the file into the guard's domain and the verdict came back vacuously
// clean — the prose-read-as-code trap, turned on the guard documenting it. The
// accounting below is keyed on stripper SHAPE rather than on those signatures,
// so that file is now correctly counted as unjudgeable and named.
//
// ⛔ WHAT REMAINS UNJUDGED IS NAMED AND CEILINGED. A file carrying a block strip
// and a line strip in a spelling none of the patterns above know is still
// invisible to the verdict, and that residual cannot be argued away — so it is
// counted, named in the TAP output, and refused the room to grow. Chasing every
// conceivable spelling is a losing game; refusing to let the unjudged set expand
// is not.
//
// ⛔ THE CEILING IS THE POINT HERE, not the floor, which is the opposite call
// from `tests/sqlColumns.test.js`: a new test rolling a stripper this guard
// cannot judge FAILS, because that is the push toward `{ stripComments }` the
// file was written to create, whereas there a new CTE query is unverifiable by
// construction and failing on it would get the guard waived.

// ⛔ MEASURED 2026-11-30 on a clean tree: 34 judged, 14 named, 48 total (70.8%).
// Up from 13 judged of 48 (27.1%) before the detection was widened.
const JUDGED_FLOOR = 34;
// Immediately below the measured 70.8% and above 34/49 = 69.4%, so ONE more
// unjudgeable stripper fails even if the ceiling were ever relaxed.
const JUDGED_SHARE_FLOOR = 0.70;
// ⛔ THE BOUND THAT DOES THE WORK. 14 is what exists; 15 is a new hand-rolled
// stripper this guard cannot judge, which is the state it was written to end.
const UNJUDGED_CEILING = 14;

function classifyStrippers() {
  const judged = [];
  const unjudged = [];
  for (const f of testFileNames()) {
    if (EXEMPT[f]) continue;
    const sh = stripperShape(fs.readFileSync(path.join(__dirname, f), 'utf8'));
    if (!sh.rollsOwn) continue;                    // nothing hand-rolled to judge
    if (sh.orderable) { judged.push(f); continue; }
    unjudged.push(`${f} (block=${sh.blocks.length > 0} js-line=${sh.jsLines.length > 0} `
      + `sql-line=${sh.sqlLine})`);
  }
  return { judged, unjudged };
}

describe('⛔ the order assertion reports how much of the directory it can judge', () => {
  it('⛔ names what it could not judge, and that set may not grow', (t) => {
    const { judged, unjudged } = classifyStrippers();
    assertScanFloor(t, {
      label: 'tests/stripOrder.test.js',
      unit: 'hand-rolled stripper',
      covered: judged.length,
      skipped: unjudged.length,
      skippedNames: unjudged,
      minCovered: JUDGED_FLOOR,
      minCoveredShare: JUDGED_SHARE_FLOOR,
      maxSkipped: UNJUDGED_CEILING,
      measuredOn: '2026-11-30',
    });
  });

  it('a SQL-only stripper is named rather than judged, and that is correct', () => {
    const { unjudged } = classifyStrippers();
    // `indicatorStore.test.js` strips SQL `--` and no JS comments, so there is
    // genuinely no JS ordering to get wrong — the original skip's own reasoning.
    // What was wrong was never counting it. If it ever gains a JS stripper it
    // moves to `judged` and this assertion must be pointed at another file.
    assert.ok(unjudged.some((n) => n.startsWith('indicatorStore.test.js')),
      `expected the SQL-only stripper to be named; got:\n  ${unjudged.join('\n  ')}`);
  });
});

describe('⛔ tests/scanFloor.js reports and floors what it is handed', () => {
  const base = {
    label: 'probe', unit: 'thing', covered: 10, skipped: 2,
    minCovered: 10, minCoveredShare: 0.8, maxSkipped: 2,
  };
  const stub = () => { const seen = []; return { seen, diagnostic: (s) => seen.push(s) }; };

  it('prints the checked and skipped counts, and the names', () => {
    const t = stub();
    const r = assertScanFloor(t, { ...base, skippedNames: ['alpha', 'beta'] });
    // ⛔ THE OUTCOME, NOT THE MECHANISM: that the numbers reached the output, not
    // that some print call exists in the source.
    assert.equal(t.seen.length, r.lines.length);
    assert.match(t.seen[0], /10 of 12 thing\(s\) CHECKED, 2 SKIPPED/);
    assert.match(t.seen[0], /83\.3% covered/);
    assert.ok(t.seen.some((l) => l.includes('alpha')), 'a skipped name must be printed');
    assert.ok(t.seen.some((l) => l.includes('beta')));
  });

  it('a failed floor still prints, or the one run that matters has no evidence', () => {
    const t = stub();
    assert.throws(() => assertScanFloor(t, { ...base, covered: 9, minCovered: 10 }));
    assert.ok(t.seen.length > 0, 'the report must come out before the assertion');
  });

  it('⛔ an empty subject is 0% covered, never 100%', () => {
    const t = stub();
    assert.throws(() => assertScanFloor(t, { ...base, covered: 0, skipped: 0 }),
      /down from a measured floor/);
    assert.match(t.seen[0], /0 of 0 thing\(s\)/);
    // ⛔ ANCHORED ON THE OPENING PAREN, AND THE 100% CASE REFUSED EXPLICITLY. The
    // first draft asserted /0\.0% covered/, which MATCHES INSIDE "100.0% covered"
    // — so the mutation `total === 0 ? 1 : ...` stayed GREEN. A substring
    // assertion that cannot distinguish the two values it exists to distinguish
    // is the guard-that-cannot-fire pattern, found inside the self-test of the
    // mechanism built to end it.
    assert.match(t.seen[0], /\(0\.0% covered/);
    assert.ok(!/100\.0% covered/.test(t.seen[0]),
      'an empty subject must never report full coverage');
  });

  it('each of the three bounds fails on its own', () => {
    // covered below the absolute floor
    assert.throws(() => assertScanFloor(stub(), { ...base, covered: 9, skipped: 2, maxSkipped: 2 }),
      /down from a measured floor of 10/);
    // share below the floor while the absolute count holds
    assert.throws(() => assertScanFloor(stub(), {
      ...base, covered: 10, skipped: 40, minCoveredShare: 0.8, maxSkipped: 40,
    }), /below the measured floor of 80\.0%/);
    // skip count above the ceiling while both other bounds hold
    assert.throws(() => assertScanFloor(stub(), {
      ...base, covered: 100, skipped: 3, minCovered: 10, minCoveredShare: 0.8, maxSkipped: 2,
    }), /above the measured ceiling of 2/);
    // and all three hold together
    assert.doesNotThrow(() => assertScanFloor(stub(), base));
  });

  it('⛔ an unstated skip ceiling is refused, and null is a stated one', () => {
    const { maxSkipped, ...noCeiling } = base;
    assert.throws(() => assertScanFloor(stub(), noCeiling), /maxSkipped must be stated/);
    const t = stub();
    // minCoveredShare 0 so the ONE bound under test is the ceiling's absence.
    assert.doesNotThrow(() => assertScanFloor(t,
      { ...base, maxSkipped: null, skipped: 999, minCoveredShare: 0 }));
    assert.match(t.seen[0], /skip ceiling none \(stated\)/);
  });
});
