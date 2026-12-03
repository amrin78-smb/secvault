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

  // ⛔ AND THE OTHER HALF OF THE OLD IMPLEMENTATION — ITS LINE PASS — DELETED
  // CODE IN BOTH ORDERS, so swapping the two regexes never fixed it and no test
  // in this repo ever looked. `(^|[^:])\/\/.*$` treats `//` as a comment opener
  // inside a STRING, and the three files below are guards whose body IS the
  // string `'//'`. Measured 2026-12-03 against a parser's own comment ranges:
  // **3,564 characters of real code across 63 of the 909 repo files.**
  //
  // ⛔ THE DEMONSTRATION LIVES HERE RATHER THAN IN `stripCommentsTruth.test.js`
  // for one mechanical reason: reproducing the old stripper requires writing its
  // regexes as source text, and this is the only test file EXEMPT from the order
  // assertion above — anywhere else the reproduction would itself be reported as
  // a wrong-order stripper. Correctness of the shared implementation is asserted
  // against two real parsers in that file; what is asserted here is the
  // DIFFERENCE, so the fix is pinned by what it changed and not only by what it
  // now agrees with.
  it('⛔ the shared stripper keeps the security checks the LINE pass ate', () => {
    const CONTROLS = [
      ['lib/returnPath.js', "//') || v.startsWith('/\\\\')) return '/';"],
      ['lib/savedViews.js', "//') || v.includes(':')) return null;"],
      ['lib/consoleUrl.js', '//.test(raw)) {'],
    ];
    for (const [file, deleted] of CONTROLS) {
      const raw = fs.readFileSync(path.join(ROOT, file), 'utf8');
      assert.ok(raw.includes(deleted),
        `${file} no longer contains the construct this control is about — re-point it at `
        + 'the new spelling rather than deleting it');
      // The OLD line pass, reproduced, in BOTH orders, to show the order was
      // never the variable here.
      const lineFirst = raw
        .replace(/(^|[^:])\/\/.*$/gm, '$1')
        .replace(/\/\*[\s\S]*?\*\//g, '');
      const blockFirst = raw
        .replace(/\/\*[\s\S]*?\*\//g, '')
        .replace(/(^|[^:])\/\/.*$/gm, '$1');
      assert.ok(!lineFirst.includes(deleted),
        `${file}: the old line-first stripper should have lost this — if it no longer `
        + 'does, this control has stopped demonstrating anything');
      assert.ok(!blockFirst.includes(deleted),
        `${file}: and the block-first order lost it too, which is why swapping the two `
        + 'regexes was never the fix');
      assert.ok(stripComments(raw).includes(deleted),
        `${file}: the shared stripper must keep it. A scan asserting this file does NOT `
        + 'contain something was reading a file with its security check cut out.');
    }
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

  it('⛔ `sqlInline` strips a TRAILING -- comment and `sql` does NOT', () => {
    // ⛔ THE TWO OPTIONS MUST STAY DISTINGUISHABLE, which is the whole of roadmap
    // row 79. `sql` is whole-line only, so a POSITIVE assertion on SQL stripped
    // with it can be satisfied by the prose in a trailing comment rather than by
    // the SQL -- five test files were pinned that way. `sqlInline` closes it.
    // Asserted from BOTH ends, because a one-ended test would pass if the two
    // options were collapsed into whichever half it checked.
    const trailing = 'SELECT d.id, -- d.mgmt_method is projected below\n  d.name FROM devices d';
    assert.match(stripComments(trailing, { sql: true }), /d\.mgmt_method/,
      '`sql` is WHOLE-LINE only: a trailing comment survives, which is exactly '
      + 'how a positive assertion becomes satisfiable by prose');
    assert.ok(!stripComments(trailing, { sqlInline: true }).includes('d.mgmt_method'),
      '`sqlInline` must remove a trailing comment');
    assert.match(stripComments(trailing, { sqlInline: true }), /SELECT d\.id,/,
      'and must not remove the real SQL around it');

    // ⛔ `sqlInline` SUBSUMES `sql`: a whole-line comment goes either way, so a
    // caller does not have to pass both and nothing is applied twice.
    const wholeLine = 'SELECT 1\n  -- a whole-line comment\n  FROM t';
    assert.ok(!stripComments(wholeLine, { sqlInline: true }).includes('whole-line comment'));

    // ⛔ AND NEITHER FIRES WITHOUT BEING ASKED. `--` is a JS decrement and a CSS
    // custom-property prefix, so a default-wide strip would delete real text from
    // every non-SQL caller -- which is why both options exist instead of one.
    const notSql = 'for (let i = n; i > 0; i--) { v = \'var(--sev-crit)\'; }';
    assert.equal(stripComments(notSql), notSql, 'untouched with no SQL option');
    assert.match(stripComments(notSql, { sql: true }), /i--/,
      'the narrow option is safe on mixed content');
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
// ⛔ EMPTY SINCE 2026-12-01 — ALL NINETEEN WERE CONVERTED (roadmap row 78).
// Kept rather than deleted, because the constant is what makes the two
// assertions below mean something: with it empty, "no UNLISTED file offends"
// is simply "no file offends", which is strictly stronger than the ratchet
// ever was.
//
// ⛔ ADDING A NAME HERE IS A REGRESSION, NOT A WORKFLOW. The list existed to
// let a nineteen-file debt be paid one commit at a time without the guard
// going quiet in the meantime. That debt is paid. A new offender should be
// fixed by requiring `{ stripComments }`, which is one line; re-opening this
// object would re-open the state the row closed.
const KNOWN_WRONG_ORDER = Object.freeze({});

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

  it('finds the comment-strippers at all, or every assertion here is vacuous', () => {
    // ⛔ THIS CHECK USED TO COUNT HAND-ROLLED STRIPPERS (`> 40` rolling their own,
    // `> 25` judgeable) AND THOSE BOUNDS WERE RIGHT UNTIL ROW 78 WAS PAID DOWN.
    // Converting a file REMOVES its hand-rolled stripper, so that population
    // shrinks every time this guard succeeds at its own purpose: measured
    // 2026-12-01, 48 -> 33 rolling their own and 34 -> 15 judgeable, which trips
    // both old bounds. A floor that has to be relaxed to accommodate progress is
    // not a floor, and relaxing it repeatedly is how a guard ends up at a number
    // nobody believes.
    //
    // ⛔ SO THE POPULATION IS NOW "TEST FILES THAT STRIP COMMENTS AT ALL", by
    // either route. That denominator is stable, it GROWS with the directory, and
    // a file moving to the shared helper moves from one covered bucket to the
    // other rather than leaving the count. The anti-vacuity question this is
    // really asking — "can this file still see the thing it judges?" — is
    // answered honestly by it in a way the old bound no longer could.
    const pop = population();
    assert.ok(pop.length > 60,
      `expected the directory's comment-stripping tests, found ${pop.length}`);
    // At least some must still carry a hand-rolled JS pair, or the ORDER
    // assertion itself is judging nothing. If this ever fails because every file
    // uses the shared helper, that is a GOOD outcome and the right response is to
    // retire the order assertion and keep the require-the-helper one, not to
    // lower this number.
    assert.ok(pop.filter((e) => e.judged).length > 10,
      'no hand-rolled JS block/line pair left anywhere: the order assertion now '
      + 'judges nothing, so retire it in favour of the shared-helper assertion');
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
    assert.equal(listed.length, 0,
      'ZERO since 2026-12-01: all nineteen named by roadmap row 78 were converted. This was '
      + '19 and could only go DOWN; it reached the floor. If this ever reads above zero again, '
      + 'the fix is the one-line require, not a new entry.');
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

// ⛔ RE-DERIVED 2026-12-01, AFTER ROADMAP ROW 78 WAS PAID DOWN. The previous
// figures (34 judged of 48 hand-rolled, 70.8%, ceiling 14) were measured in a
// directory where nineteen files rolled a block-first stripper. Converting all
// nineteen took the hand-rolled population 48 -> 33 and the judgeable subset
// 34 -> 15, which undershot BOTH old floors and overshot the ceiling at once —
// not a regression, the guard succeeding. See the anti-vacuity note above for
// why the denominator moved rather than the numbers being lowered.
//
// MEASURED on a clean tree, with the three buckets printed by the test itself.
const COVERED_FLOOR = 60;
// Immediately below the measured share and above the value one further
// unjudgeable file would produce, so the NEXT single regression fails rather
// than being absorbed — the same derivation `sqlColumns.test.js` uses, from
// both sides.
const COVERED_SHARE_FLOOR = 0.80;
// ⛔ STILL THE BOUND THAT DOES THE WORK, and it is the one figure here that
// should only ever fall. It counts files that roll their own single-kind strip
// and delegate nothing: this guard cannot judge them and nothing pushes them to
// migrate. A new one is a new blind spot.
const UNJUDGED_CEILING = 11;

// Does this file take its stripper from the one shared implementation?
// ⛔ REQUIRE AND CALL, never a mention. This repo has twice watched a guard pass
// on a file that imported a helper and never called it, and once on a file that
// merely named it in a comment.
const SHARED_REQUIRE = /require\(\s*['"]\.\/stripComments['"]\s*\)/;
function usesSharedStripper(src) {
  return SHARED_REQUIRE.test(src) && /\bstripComments\s*\(/.test(src);
}

// Every test file that strips comments AT ALL, by either route, in one of three
// buckets. See the anti-vacuity note above for why the denominator is this and
// not the hand-rolled count.
function population() {
  const out = [];
  for (const f of testFileNames()) {
    if (EXEMPT[f]) continue;
    const src = fs.readFileSync(path.join(__dirname, f), 'utf8');
    const sh = stripperShape(src);
    const shared = usesSharedStripper(src);
    if (!sh.rollsOwn && !shared) continue;         // strips nothing; not in scope
    if (sh.orderable) {
      // A hand-rolled JS block/line pair: there IS an order, and it is judged.
      out.push({ file: f, judged: true, byConstruction: false, shape: sh });
    } else if (shared) {
      // ⛔ COMPLIANT BY CONSTRUCTION, and that is a stronger statement than
      // "judged correct": the shared implementation strips LINE comments first,
      // so a file delegating to it cannot hold the defect at all. A file that
      // ALSO keeps a single-kind strip (several now compose an inline SQL `--`
      // pass over the shared one) still lands here, because a lone SQL strip has
      // no JS order to get wrong.
      out.push({ file: f, judged: false, byConstruction: true, shape: sh });
    } else {
      // Rolls its own, one kind only, and delegates nothing. This is the real
      // residual: nothing here can judge it and nothing forces it to migrate.
      out.push({ file: f, judged: false, byConstruction: false, shape: sh });
    }
  }
  return out;
}

function classifyStrippers() {
  const pop = population();
  return {
    judged: pop.filter((e) => e.judged).map((e) => e.file),
    byConstruction: pop.filter((e) => e.byConstruction).map((e) => e.file),
    unjudged: pop
      .filter((e) => !e.judged && !e.byConstruction)
      .map((e) => `${e.file} (block=${e.shape.blocks.length > 0} `
        + `js-line=${e.shape.jsLines.length > 0} sql-line=${e.shape.sqlLine})`),
  };
}

describe('⛔ the order assertion reports how much of the directory it can judge', () => {
  it('⛔ names what it could not judge, and that set may not grow', (t) => {
    const { judged, byConstruction, unjudged } = classifyStrippers();
    assertScanFloor(t, {
      label: 'tests/stripOrder.test.js',
      unit: 'comment-stripping test',
      // ⛔ BOTH COVERED BUCKETS COUNT, and they are not the same claim: `judged`
      // is "this hand-rolled pair was inspected and is in the right order",
      // `byConstruction` is "this file cannot hold the defect". The second is the
      // stronger one, which is why converting a file must not read as a coverage
      // LOSS — which is exactly what the previous accounting did.
      covered: judged.length + byConstruction.length,
      skipped: unjudged.length,
      skippedNames: unjudged,
      minCovered: COVERED_FLOOR,
      minCoveredShare: COVERED_SHARE_FLOOR,
      maxSkipped: UNJUDGED_CEILING,
      measuredOn: '2026-12-01',
    });
  });

  it('⛔ delegation means REQUIRE AND CALL — a mention is not delegation', () => {
    // ⛔ THIS IS A DIRECT TEST OF `usesSharedStripper`, NOT A SCAN, AND IT EXISTS
    // BECAUSE THE SCAN CANNOT REACH IT. Measured by mutation 2026-12-01: dropping
    // the call half of that predicate left every assertion in this file GREEN,
    // because no test file currently requires the shared stripper without calling
    // it. So the guard against that was inert — present, reasoned, and unable to
    // fire, which is the shape this repo names most often and has twice shipped
    // (a `useFocusTrap` check satisfied by an import, and a device-scope check
    // satisfied by a comment).
    //
    // Driving the predicate with synthetic source makes it live without waiting
    // for somebody to write the file that would have exposed it.
    const REQUIRED_AND_CALLED = "const { stripComments } = require('./stripComments');\n"
      + 'const code = stripComments(src);';
    const REQUIRED_ONLY = "const { stripComments } = require('./stripComments');\n"
      + 'const code = src; // imported and never used';
    const MENTIONED_ONLY = '// see ./stripComments for why the order matters\n'
      + 'const code = src;';

    assert.equal(usesSharedStripper(REQUIRED_AND_CALLED), true,
      'a file that requires AND calls the shared stripper delegates to it');
    assert.equal(usesSharedStripper(REQUIRED_ONLY), false,
      'an unused import is not delegation: that file still strips nothing, so '
      + 'counting it compliant-by-construction would overstate coverage');
    assert.equal(usesSharedStripper(MENTIONED_ONLY), false,
      'prose naming the helper is not delegation — the trap this directory '
      + 'already records against a comment being read as evidence');
  });

  it('a stripper this file cannot judge is NAMED, never silently counted clean', () => {
    // ⛔ THIS ASSERTION USED TO NAME ONE FILE — `indicatorStore.test.js`, the
    // SQL-only stripper the original skip was reasoned about — AND IT WENT STALE
    // THE MOMENT THAT FILE WAS CONVERTED (2026-12-01: it now requires the shared
    // helper, so it is compliant BY CONSTRUCTION and correctly left this bucket).
    // Its own comment predicted exactly that and asked for the assertion to be
    // re-pointed at another file. Re-pointing it would just queue up the same
    // failure, so what is asserted now is the PROPERTY, which cannot go stale on
    // one file's conversion.
    const { unjudged, byConstruction } = classifyStrippers();

    // 1. The bucket is real and non-empty. An empty one would mean this whole
    //    accounting has nothing to report, which is the state to notice rather
    //    than the state to celebrate — if it ever empties legitimately, the
    //    ceiling goes to 0 and this becomes a different assertion.
    assert.ok(unjudged.length > 0,
      'nothing is unjudgeable any more: set UNJUDGED_CEILING to 0 and say so');

    // 2. Every entry is named WITH ITS SHAPE, so a reader can see why it could
    //    not be judged rather than taking the classifier's word for it.
    for (const n of unjudged) {
      assert.match(n, /\(block=(true|false) js-line=(true|false) sql-line=(true|false)\)$/,
        `unjudged entries must carry their shape: ${n}`);
    }

    // 3. ⛔ THE BUCKET MEANS WHAT IT SAYS. A file delegating to the shared
    //    stripper may never appear here — it cannot hold the defect, so calling
    //    it unjudgeable would overstate the residual and, worse, make the
    //    ceiling absorb a conversion instead of a regression.
    const misfiled = unjudged.filter((n) => byConstruction.includes(n.split(' ')[0]));
    assert.deepEqual(misfiled, [],
      `these delegate to the shared stripper and must not be counted unjudgeable:\n  ${misfiled.join('\n  ')}`);
  });
});

describe('⛔ tests/scanFloor.js reports and floors what it is handed', () => {
  // ⛔ `skippedNames` IS PART OF THE BASE CASE SINCE 2026-12-03, and it had to
  // become so: `assertScanFloor` now refuses a non-zero skip count with nothing
  // named (roadmap row 86e, hole 1). Before that it was absent here, which is
  // how the self-test of the naming mechanism managed never to pass a name in
  // the shape every other assertion was built on.
  const base = {
    label: 'probe', unit: 'thing', covered: 10, skipped: 2,
    skippedNames: ['probe_reason_a', 'probe_reason_b'],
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

  // ── ⛔ THE THREE WAYS THIS MECHANISM DID NOT ENFORCE ITS OWN HEADER ──────
  //
  // Roadmap row 86e. Each of the three was measured GREEN before the fix, and
  // each is the shape `tests/scanFloor.js`'s own header spends paragraphs
  // condemning. They are asserted here rather than in a new file because this
  // is where the mechanism's self-test already lives, and splitting it would
  // give two places to look for "is this behaviour pinned".

  it('⛔ a non-zero skip count with NOTHING NAMED is refused', () => {
    // ⛔ THE HEADER SAID "a count alone cannot say WHICH statements or WHICH
    // files stopped being covered" AND NOTHING ENFORCED IT. Measured by
    // mutation: deleting `skippedNames` from this file's own coverage call left
    // the whole suite GREEN while the TAP output carried a bare skip count.
    const { skippedNames, ...unnamed } = base;
    assert.throws(() => assertScanFloor(stub(), unnamed), /named none of them/);
    assert.throws(() => assertScanFloor(stub(), { ...base, skippedNames: [] }),
      /named none of them/);

    // ⛔ ONE NAME PER SKIP IS NOT REQUIRED, and that is deliberate:
    // tests/sqlColumns.test.js aggregates 89 skips into 4 reason strings, and
    // demanding 89 would force it to print a page of duplicates or give up
    // naming anything. Two names for 999 skips is accepted.
    assert.doesNotThrow(() => assertScanFloor(stub(), {
      ...base, skipped: 999, maxSkipped: null, minCoveredShare: 0,
    }));

    // ⛔ AND ZERO SKIPS NEEDS NO NAMES. Requiring them there would be a guard
    // that fires on a scan with nothing to report, which is how a guard gets
    // waived.
    assert.doesNotThrow(() => assertScanFloor(stub(), {
      ...base, skipped: 0, skippedNames: [], maxSkipped: 0,
    }));

    // ⛔ THE BOUNDS STILL OWN THE MESSAGE when both are wrong — see the
    // ordering note in tests/scanFloor.js. A coverage regression is the fact to
    // report; unnamed skips are a standing contract gap in the caller.
    assert.throws(() => assertScanFloor(stub(), { ...unnamed, covered: 9 }),
      /down from a measured floor of 10/);
  });

  it('⛔ `minCovered: 0` is refused — a floor of zero is not a floor', () => {
    // ⛔ IT WAS ACCEPTED, which reinstates exactly the vacuous state the
    // mechanism's first section is named after: with minCovered 0 and a share
    // floor of 0, a scan judging NOTHING passes.
    assert.throws(() => assertScanFloor(stub(), { ...base, minCovered: 0 }),
      /minCovered must be at least 1/);
    assert.throws(() => assertScanFloor(stub(), { ...base, minCovered: -5 }),
      /minCovered must be at least 1/);
    // Proof that it was vacuous rather than merely untidy: under a zero floor
    // AND a zero share floor, a scan that judged nothing at all passed.
    assert.throws(() => assertScanFloor(stub(), {
      ...base, covered: 0, skipped: 0, skippedNames: [],
      minCovered: 0, minCoveredShare: 0, maxSkipped: null,
    }), /minCovered must be at least 1/);
    // ⛔ A SHARE FLOOR OF 0 IS STILL ALLOWED, because with minCovered >= 1 the
    // absolute count is doing real work and the tests above need to isolate one
    // bound at a time. An IMPOSSIBLE share floor is refused instead: above 1 it
    // fails every run, and a guard that cries wolf gets waived.
    assert.doesNotThrow(() => assertScanFloor(stub(), { ...base, minCoveredShare: 0 }));
    assert.throws(() => assertScanFloor(stub(), { ...base, minCoveredShare: 1.5 }),
      /fraction in \[0, 1\]/);
  });

  it('⛔ `skippedNames` as a STRING is refused, not iterated per character', () => {
    // ⛔ `for (const n of 'unknown_table')` YIELDS THIRTEEN NAMES. The report
    // then printed thirteen one-letter skip lines, which reads as a long list of
    // findings nobody can act on — and strings and arrays are both iterable, so
    // `for...of` cannot tell which the caller meant.
    assert.throws(() => assertScanFloor(stub(), { ...base, skippedNames: 'unknown_table' }),
      /skippedNames must be an ARRAY/);
    assert.throws(() => assertScanFloor(stub(), { ...base, skippedNames: [1, 2] }),
      /every skipped name must be a string/);

    // The outcome, not the mechanism: a correct array prints one line per name.
    const t = stub();
    assertScanFloor(t, { ...base, skippedNames: ['alpha', 'beta'] });
    const nameLines = t.seen.filter((l) => l.includes('SKIPPED:'));
    assert.equal(nameLines.length, 2, 'two names, two lines — not ten letters');
  });

  it('⛔ a count that is not a count is refused', () => {
    // ⛔ A NEGATIVE `skipped` MAKES `total` SMALLER THAN `covered`, so the
    // report claimed a share ABOVE 100% — measured: covered 10, skipped -5
    // printed "200.0% covered" and cleared every bound.
    assert.throws(() => assertScanFloor(stub(), { ...base, skipped: -5, maxSkipped: null }),
      /skipped must be a non-negative integer/);
    assert.throws(() => assertScanFloor(stub(), { ...base, covered: 10.5 }),
      /covered must be a non-negative integer/);
  });
});
