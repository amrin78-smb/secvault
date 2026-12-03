'use strict';

// tests/stripCommentsTruth.test.js
//
// ⛔ THE GUARD ON THE STRIPPER ITSELF. `tests/stripComments.js` is the one
// comment-stripper 64 tests in this directory depend on, and until
// 2026-12-03 NOTHING CHECKED THAT IT WAS RIGHT. `tests/stripOrder.test.js` is
// its guard for ORDER and ADOPTION — it asks whether a test file rolls its own
// stripper and in which order — and it has never once asked whether the shared
// one strips the right characters.
//
// ⛔ WHAT THAT COST. The old implementation was two regexes, and the first of
// them treated `//` as a comment opener ANYWHERE, including inside a string.
// Measured against a parser's own comment ranges, it deleted **3,564 characters
// of REAL CODE from 63 of the 909 files** under `lib/`, `app/`, `components/`,
// `services/`, `scripts/` and `tests/`. The worst three are the controls at the
// bottom of this file, and they are not arbitrary: each is a guard whose body
// IS the string `'//'`, so the guard's own source is indistinguishable from a
// comment to a regex that does not track strings.
//
// ⛔ AND THE DIRECTION OF THE ERROR WAS THE ONE THE OLD HEADER SAID WAS
// IMPOSSIBLE. It claimed over-scanning "produces a false FAILURE a developer
// investigates, never a false pass". Nearly every one of those 64 guards makes a
// NEGATIVE assertion — "this file does NOT contain X" — and for a negative
// assertion, DELETED CODE IS A FALSE PASS. The sentence is why nobody checked.
//
// ⛔ SO WHAT IS ASSERTED HERE IS PARITY WITH A REAL PARSER, not the stripper's
// own idea of a comment. `next/dist/compiled/babel/parser` is JSX-capable and
// parses all 909 files; `next/dist/compiled/acorn` is the second, independent
// opinion on the 658 it can manage (it has no JSX). Neither is a new
// dependency — `next` is a runtime dependency and `tests/jsxSyntax.test.js`
// already loads a parser out of it for the same reason, which matters because
// package.json deliberately has no devDependencies at all.
//
// ⛔ A LOUD FAILURE, NEVER A SKIP, IF A PARSER CANNOT LOAD. These modules ship
// inside a dependency this repo cannot build without, so "could not measure
// here" is not a state this check has; the PowerShell gate's skip branch exists
// because `powershell` genuinely is absent off Windows.
//
// ⛔ WHAT THIS DOES *NOT* DO: replace `tests/stripOrder.test.js`. That file
// stops the NEXT test file rolling its own pair of regexes; this one keeps the
// shared implementation honest. The two are about different failures and the
// demonstration that the old order ate `lib/feeds/paloalto.js` lives there,
// beside the demonstration of what the old LINE pass did to the three controls
// below — in that file rather than this one because it is the file already
// EXEMPT from its own order assertion, so it is the only one that can
// reproduce a wrong-order stripper without being reported as one.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { stripComments, jsCommentRanges, psCommentRanges } = require('./stripComments');
const { assertScanFloor } = require('./scanFloor');

const ROOT = path.join(__dirname, '..');
const SCANNED_DIRS = ['lib', 'app', 'components', 'services', 'scripts', 'tests'];

// ⛔ MEASURED FLOORS, 2026-12-03, on a clean tree: 909 files walked, 909 parsed
// by babel, 658 also parsed by acorn, 0 divergences of any kind. The floors sit
// below the measurement so ordinary churn does not trip them, and the CEILINGS
// are the bounds that do the work here — `maxSkipped: 0` says no file may become
// unparseable-and-therefore-unchecked, which is the only way this guard can go
// quiet without failing.
const PARSED_FLOOR = 860;
const ACORN_FLOOR = 600;

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.next' || e.name === '.git') continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.js')) out.push(p);
  }
  return out;
}

function repoJsFiles() {
  const out = [];
  for (const d of SCANNED_DIRS) walk(path.join(ROOT, d), out);
  return out.sort();
}

function loadBabel() {
  try {
    return require('next/dist/compiled/babel/parser');
  } catch (err) {
    assert.fail('Could not load next/dist/compiled/babel/parser, so the shared '
      + 'comment-stripper was NOT checked against a real parser: ' + err.message);
  }
  return null;
}

function loadAcorn() {
  try {
    return require('next/dist/compiled/acorn');
  } catch (err) {
    assert.fail('Could not load next/dist/compiled/acorn, so the second, '
      + 'independent opinion on the stripper was NOT taken: ' + err.message);
  }
  return null;
}

function babelComments(babel, src) {
  const ast = babel.parse(src, {
    sourceType: 'unambiguous',
    allowReturnOutsideFunction: true,
    allowAwaitOutsideFunction: true,
    allowSuperOutsideMethod: true,
    allowUndeclaredExports: true,
    plugins: ['jsx'],
    ranges: true,
  });
  return (ast.comments || []).map((c) => [c.start, c.end]);
}

function acornComments(acorn, src) {
  for (const sourceType of ['module', 'script']) {
    const out = [];
    try {
      acorn.parse(src, {
        ecmaVersion: 'latest',
        sourceType,
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowSuperOutsideMethod: true,
        allowHashBang: true,
        onComment: (block, text, start, end) => out.push([start, end]),
      });
      return out;
    } catch (err) { /* try the other sourceType */ }
  }
  return null;
}

const key = (ranges) => JSON.stringify(ranges);
const rel = (p) => p.slice(ROOT.length + 1);

describe('⛔ the shared stripper agrees with a real parser about what a comment is', () => {
  it('every .js file in the repo: our comment ranges are the parser\'s', (t) => {
    const babel = loadBabel();
    const files = repoJsFiles();
    const mismatched = [];
    const unparseable = [];

    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8');
      let truth;
      try { truth = babelComments(babel, src); } catch (err) {
        unparseable.push(`${rel(f)} (babel: ${err.message.split('\n')[0]})`);
        continue;
      }
      const mine = jsCommentRanges(src).ranges;
      if (key(mine) !== key(truth)) {
        const ts = new Set(truth.map((r) => r.join(':')));
        const ms = new Set(mine.map((r) => r.join(':')));
        const extra = mine.filter((r) => !ts.has(r.join(':')));
        const missed = truth.filter((r) => !ms.has(r.join(':')));
        // ⛔ EXTRA IS THE DANGEROUS HALF and is named as such: a range we call a
        // comment and the parser does not is REAL CODE we are about to delete,
        // which is a false pass for every negative assertion downstream.
        mismatched.push(`${rel(f)}: ${extra.length} range(s) WE CALL A COMMENT AND THE `
          + `PARSER DOES NOT (over-strip: real code deleted)`
          + `${extra.length ? ' e.g. ' + JSON.stringify(src.slice(extra[0][0], Math.min(extra[0][1], extra[0][0] + 60))) : ''}`
          + `; ${missed.length} real comment(s) we miss (under-strip)`
          + `${missed.length ? ' e.g. ' + JSON.stringify(src.slice(missed[0][0], Math.min(missed[0][1], missed[0][0] + 60))) : ''}`);
      }
    }

    assert.deepEqual(mismatched, [],
      'the shared comment-stripper disagrees with the parser on these files. An '
      + 'OVER-STRIP deletes real code, and since nearly every source scan in this '
      + 'directory asserts a file does NOT contain something, deleted code is a FALSE '
      + 'PASS. Fix tests/stripComments.js — never the file it mis-reads:\n  '
      + mismatched.join('\n  '));

    assertScanFloor(t, {
      label: 'tests/stripCommentsTruth.test.js (babel)',
      unit: 'repo .js file',
      covered: files.length - unparseable.length,
      skipped: unparseable.length,
      skippedNames: unparseable,
      minCovered: PARSED_FLOOR,
      minCoveredShare: 0.99,
      // ⛔ ZERO. A file the parser cannot read is a file this guard did not
      // check, and the stripper is still handed it by 63 other tests. That is
      // the one way this check can go quiet without failing, so it fails.
      maxSkipped: 0,
      measuredOn: '2026-12-03',
    });
  });

  it('a SECOND, independent parser agrees with the first and with us', (t) => {
    const babel = loadBabel();
    const acorn = loadAcorn();
    const files = repoJsFiles();
    const disagree = [];
    const noAcorn = [];
    let compared = 0;

    for (const f of files) {
      const src = fs.readFileSync(f, 'utf8');
      let truth;
      try { truth = babelComments(babel, src); } catch (err) { continue; }
      const second = acornComments(acorn, src);
      if (second === null) { noAcorn.push(rel(f) + ' (no JSX support)'); continue; }
      // ⛔ THE ONE KNOWN, MEASURED DIVERGENCE BETWEEN THE TWO PARSERS: acorn
      // reports a `#!` hashbang as a comment and babel does not. Neither
      // stripper has ever removed it (it does not begin with `//`), so the
      // normalisation is honest rather than convenient — and it is dropped from
      // acorn's side only, never from ours.
      const trimmed = second.filter(([s]) => !(s === 0 && src.startsWith('#!')));
      compared++;
      const mine = jsCommentRanges(src).ranges;
      if (key(trimmed) !== key(truth) || key(mine) !== key(trimmed)) {
        disagree.push(`${rel(f)} (babel ${truth.length}, acorn ${trimmed.length}, ours ${mine.length})`);
      }
    }

    assert.deepEqual(disagree, [],
      'two parsers that disagree with each other cannot both be ground truth, and a '
      + 'stripper that matches only one of them is matching a choice rather than the '
      + 'language. Resolve the disagreement before trusting either:\n  '
      + disagree.join('\n  '));

    assertScanFloor(t, {
      label: 'tests/stripCommentsTruth.test.js (acorn cross-check)',
      unit: 'repo .js file',
      covered: compared,
      skipped: noAcorn.length,
      skippedNames: noAcorn,
      minCovered: ACORN_FLOOR,
      // ⛔ A LOW SHARE FLOOR, AND IT IS NOT SLOPPINESS: ~28% of the repo is JSX,
      // which acorn cannot parse at all, and that fraction moves with how much
      // of the product is UI. What this bound protects is that the second
      // opinion is still being taken on hundreds of files, not that it covers
      // most of them — `maxSkipped` would be the wrong tool here for exactly
      // the reason tests/sqlColumns.test.js states: a new JSX page is
      // unverifiable by this oracle BY CONSTRUCTION, and failing on it would get
      // the whole guard waived.
      minCoveredShare: 0.6,
      maxSkipped: null,
      measuredOn: '2026-12-03',
    });
  });
});

describe('⛔ where the stripper still guesses, it guesses toward leaving text IN', () => {
  // ⛔ BOTH OF THESE ARE CEILINGED AT ZERO ON REPO SOURCE, which is the only
  // honest way to keep a deliberate divergence from the parser: it is allowed to
  // exist for the FRAGMENT callers (SQL, PowerShell, plain text, `42`) and it is
  // not allowed to silently start applying to real files. The day one does, this
  // fails and somebody decides rather than discovering it later.

  it('⛔ the `://` guard suppresses NOTHING in repo source, and that is measured', () => {
    const hits = [];
    for (const f of repoJsFiles()) {
      const src = fs.readFileSync(f, 'utf8');
      for (const at of jsCommentRanges(src).suppressedByColonGuard) {
        hits.push(`${rel(f)} @${at}: ${JSON.stringify(src.slice(Math.max(0, at - 30), at + 20))}`);
      }
    }
    assert.deepEqual(hits, [],
      'a `//` immediately after a `:` is not treated as a comment opener — the old '
      + '`[^:]` guard, kept because this helper is also handed non-JS text where `://` '
      + 'is a URL scheme. In valid JS it is WRONG (`{a:// x` is a real comment), and it '
      + 'has always suppressed zero comment starts in repo source. If a repo file now '
      + 'relies on it, the guard has stopped being free and the trade needs re-deciding '
      + 'rather than inheriting:\n  ' + hits.join('\n  '));
  });

  it('⛔ an unterminated block comment is NOT stripped, and there are none', () => {
    const hits = [];
    for (const f of repoJsFiles()) {
      const src = fs.readFileSync(f, 'utf8');
      for (const at of jsCommentRanges(src).unterminatedBlocks) hits.push(`${rel(f)} @${at}`);
    }
    assert.deepEqual(hits, [], 'unterminated block comments: ' + hits.join(', '));

    // ⛔ THE BEHAVIOUR, ASSERTED DIRECTLY, because repo source cannot produce it.
    // Stripping to EOF would be the parser's reading and the catastrophic one
    // here: a single mis-lex in a fragment would delete the rest of the input,
    // which is the exact defect class this whole file exists to close.
    const frag = 'const keep = 1;\n/* an unterminated comment mentioning device_id';
    assert.match(stripComments(frag), /const keep = 1;/);
    assert.match(stripComments(frag), /unterminated comment/,
      'an unterminated block comment must survive: under-stripping can only produce '
      + 'a false failure, while stripping to EOF deletes everything after a mis-lex');
  });
});

describe('⛔ the three constructs that are indistinguishable from a comment', () => {
  // ⛔ REAL FILES, NOT FIXTURES, and the same argument `stripOrder.test.js` makes
  // for pointing at `lib/feeds/paloalto.js`: a synthetic string would pass for
  // ever while the repo drifted. These three are the files the old stripper did
  // the most damage to per character, and in each the deleted text is the
  // security check itself.
  const CONTROLS = [
    ['lib/returnPath.js', "//') || v.startsWith('/\\\\')) return '/';",
      'the open-redirect guard'],
    ['lib/savedViews.js', "//') || v.includes(':')) return null;",
      'the same `//` rejection, one file over'],
    ['lib/consoleUrl.js', '//.test(raw)) {',
      'the scheme check on the most dangerous field in Settings'],
  ];

  for (const [file, deleted, what] of CONTROLS) {
    it(`${file} — ${what} — survives stripping`, () => {
      const src = fs.readFileSync(path.join(ROOT, file), 'utf8');
      assert.ok(src.includes(deleted),
        `${file} no longer contains the construct this control is about. If the code `
        + 'moved, re-point this control at the new spelling — do NOT delete it, because '
        + 'the construct is a string literal containing "//" and that is the trigger.');
      assert.ok(stripComments(src).includes(deleted),
        `${file}: the shared stripper deleted ${what}. Any scan asserting this file `
        + 'does NOT contain something was reading a file with its security check cut out '
        + 'of it, and passing.');
    });
  }

  it('a `/* */` inside a template literal is SQL, not a JS comment', () => {
    // ⛔ THE BLOCK PASS HAD ITS OWN SHAPE OF THE BUG, and it looks nothing like
    // the controls above. `lib/reports/vulnerabilityPosture.js` tags each query
    // with a marker inside a template literal; those are SQL comments, so they
    // are real code to every JS parser and to any scan that finds a query by its
    // marker. The old block regex deleted all four.
    const src = fs.readFileSync(path.join(ROOT, 'lib/reports/vulnerabilityPosture.js'), 'utf8');
    const stripped = stripComments(src);
    for (const marker of ['vp:devices', 'vp:assessments', 'vp:feeds', 'vp:advisorycoverage']) {
      assert.ok(src.includes(marker), `${marker} is no longer in the file — re-point this test`);
      assert.ok(stripped.includes(marker),
        `the SQL marker ${marker} was deleted: it lives inside a template literal, so it `
        + 'is real code, and a scan looking up a query by its marker would find nothing');
    }
  });
});

describe('⛔ every ambiguity the lexer resolves, pinned against the parser', () => {
  // ⛔ PARITY, NOT A PREDICTED SYMPTOM — AND THE FIRST DRAFT OF THIS BLOCK IS
  // WHY. It hand-asserted the consequence of each bug ("the comment after
  // `1<<g` must still be found") and TWO OF ITS ASSERTIONS WERE INERT: measured
  // by mutation, deleting the `<<` token rule and deleting the keyword-after-`.`
  // rule both left the block GREEN. Both fixtures happened to land in a state
  // where the wrong lexing produced the right comment list by accident — the
  // mis-entered JSX frame detects a `//` inside a tag, and the mis-started regex
  // hit a newline and backtracked. Predicting the downstream symptom of a lexer
  // error is exactly the kind of reasoning that fails quietly, so each fixture
  // is now compared RANGE BY RANGE with the parser and no symptom is guessed.
  //
  // ⛔ AND EVERY FIXTURE BELOW WAS CHOSEN BY MEASUREMENT: a candidate earned its
  // place only if the GOOD lexer matches the parser on it AND the mutation of
  // the rule it is about DIVERGES from the parser on it. Candidates that did not
  // discriminate were discarded rather than kept for looks.
  const FIXTURES = [
    // ── the two bugs differential fuzzing found, which no repo file triggers ──
    // ⛔ `<<` IS ONE TOKEN. Read as two, the second `<` sits after a punctuator,
    // so `<n` opens a "JSX element" and THE REST OF THE FILE is scanned as JSX,
    // where very little is ever a comment. This is the shape in
    // lib/engines/exposure.js, which escapes it only by writing a space.
    ['shift operator, tight', 'const m = (0xffffffff<<n)>>>0;\n// c device_id\n'],
    ['shift then a comparison', 'const h = 1<<g;\nif (a > b) { x(); }\n// c device_id\n'],
    // ⛔ A KEYWORD AFTER `.` IS A PROPERTY NAME. Read as the keyword, the lexer
    // is in expression position and the `/` after it starts a "regex" that runs
    // to the next `/` — swallowing the comment on that line.
    ['keyword property, else', 'const q = a.else/e; // c device_id\n'],
    ['keyword property, case', 'const q = o.case/2; // c device_id\n'],
    ['keyword property, default', 'const q = o.default/2; /* c device_id */\n'],
    // ── the regex-versus-division decisions ──
    ['object brace then division', 'const x = {a:1}/2; // c device_id\n'],
    ['call parens then division', 'const x = f(a)/2; // c device_id\n'],
    ['grouping parens then division', 'const x = (a+b)/2; // c device_id\n'],
    ['control parens then regex', 'if (x) /a\\/b/.test(y); // c device_id\n'],
    ['block brace then regex', 'if (a) { b(); }\n/x\\/y/.test(z); // c device_id\n'],
    ['postfix increment then division', 'let i=0; const x = i++/2; // c device_id\n'],
    ['postfix decrement then division', 'let i=0; const x = i--/2; // c device_id\n'],
    ['regex char class holding a slash', 'const r = /[^/]+\\//g; const x = 1; /* c device_id */\n'],
    ['regex after return', 'function f(){ return /\\/\\//.test(s); } // c device_id\n'],
    // ── strings and templates ──
    ['escaped quote in a string', 'const a = "he said \\" and then"; const b = 1; // c device_id\n'],
    ['url inside a string', 'const a = "http://x//y"; // c device_id\n'],
    ['comment markers inside a string', 'const a = "/* no */ and // no"; const b = 1; // c device_id\n'],
    ['template substitution holding a comment', 'const t = `a ${ x /* c device_id */ } b`;\n'],
    ['nested template', 'const t = `a ${ `b ${ c /* c device_id */ }` } // text`;\n'],
    ['comment markers inside a template', 'const t = `a // b /* c */ d`; // c device_id\n'],
    // ── JSX ──
    ['jsx text with a url', 'const el = <p>Visit http://example.com/a//b now</p>; // c device_id\n'],
    ['jsx text with comment markers', 'const el = <p>a // b /* c */ d</p>; // c device_id\n'],
    ['jsx text with an apostrophe', 'const el = <span>it\'s a/b</span>; // c device_id\n'],
    ['jsx expression container comment', 'const el = <div>{/* c device_id */}</div>;\n'],
    ['jsx attribute strings', 'const el = <img src="a//b" alt="/*x*/" title=\'c//d\' />; // c device_id\n'],
    // ⛔ A JSX ATTRIBUTE STRING HAS NO ESCAPES: in `alt="a\"` the value is `a\`
    // and the string ends at that quote. Processing escapes runs past the real
    // end of the attribute and everything after it shifts.
    ['jsx attribute with a trailing backslash', 'const el = <img alt="a\\" src="b" />; // c device_id\n'],
    ['jsx closing tag and self close', 'const el = <div><br />text/text</div>; // c device_id\n'],
    ['jsx fragment', 'const el = <><span>a/b</span></>; // c device_id\n'],
    ['less-than is not jsx', 'const b = a < c; const d = 2 < 3; // c device_id\n'],
  ];

  it('the lexer and the parser agree on every one of them', () => {
    const babel = loadBabel();
    const wrong = [];
    for (const [name, src] of FIXTURES) {
      let truth;
      try { truth = babelComments(babel, src); } catch (err) {
        wrong.push(`${name}: the FIXTURE no longer parses (${err.message.split('\n')[0]}) — `
          + 'fix the fixture, it is meant to be valid JS');
        continue;
      }
      const mine = jsCommentRanges(src).ranges;
      if (key(mine) !== key(truth)) {
        wrong.push(`${name}: parser says ${JSON.stringify(truth.map((r) => src.slice(r[0], r[1])))}, `
          + `we say ${JSON.stringify(mine.map((r) => src.slice(r[0], r[1])))} — in ${JSON.stringify(src)}`);
      }
    }
    assert.deepEqual(wrong, [],
      'the lexer resolves one of these ambiguities differently from the parser:\n  '
      + wrong.join('\n  '));
  });

  it('and the text that must survive stripping, does', () => {
    // ⛔ THE SECOND HALF OF THE SAME FIXTURES, because matching comment RANGES
    // and producing the right stripped TEXT are two claims and only one of them
    // is what 63 other guards consume. `device_id` is the marker: it appears ONLY
    // inside the comment of every fixture, so it must never survive, and the
    // code around it must.
    for (const [name, src] of FIXTURES) {
      const out = stripComments(src);
      assert.ok(!out.includes('device_id'), `${name}: the comment survived stripping`);
      for (const line of src.split('\n')) {
        const code = line.replace(/\s*(\/\/|\/\*).*$/, '').trim();
        if (code.length > 8 && !code.includes('device_id')) {
          assert.ok(out.includes(code),
            `${name}: real code was DELETED — ${JSON.stringify(code)} is gone, and for `
            + 'every negative assertion downstream that is a false pass');
        }
      }
    }
  });

  it('⛔ the real file that shifts most still strips correctly', () => {
    // A fixture can be made to pass for ever while the repo drifts, so the
    // construct is also asserted on the file that carries it. lib/totp.js is the
    // MFA code generator: a shift mis-lexed here scans the rest of the file as
    // JSX and finds almost no comments at all.
    const totp = fs.readFileSync(path.join(ROOT, 'lib/totp.js'), 'utf8');
    assert.match(stripComments(totp), /value = \(value << 8\) \| byte;/);
    assert.match(stripComments(totp), /\(\(digest\[offset\] & 0x7f\) << 24\)/);
  });
});

describe('⛔ PowerShell: `ps` is whole-line, `psInline` also takes a trailing one', () => {
  // ⛔ THIS IS THE `sql` / `sqlInline` SPLIT ONE LANGUAGE OVER (roadmap row 79),
  // and the reason is identical: a WHOLE-LINE-only strip leaves a trailing
  // comment's PROSE in, so a test asserting that a `.ps1` CONTAINS something can
  // be satisfied by the sentence explaining it rather than by the code.
  //
  // ⛔ MEASURED 2026-12-03 ACROSS ALL EIGHT installer scripts: 2,220 comment
  // ranges, of which exactly THREE are trailing — two in Backup-SecVault.ps1 and
  // one in Restore-SecVault.ps1. `tests/dataDirAcl.test.js` is the only `ps:
  // true` caller and it scans SecVault-Acl.ps1, Install-SecVault.ps1 and
  // Update-SecVault.ps1, none of which has a trailing comment, and none of its
  // asserted strings appears in those three. So the hole is LATENT here, not
  // live, and that caller is deliberately NOT re-pointed in this change: `ps`'s
  // output is the text its assertions were measured against, and that guard
  // protects the ACL on the directory holding CREDENTIAL_KEY. The option exists
  // and is tested; migrating a caller is its own commit with its own
  // re-verification.

  it('a trailing `#` comment survives `ps` and goes under `psInline`', () => {
    const src = "$args = @(\n  '-Fc',            # custom format, compressed\n  '--no-owner'\n)\n";
    assert.match(stripComments(src, { ps: true }), /custom format/,
      '`ps` is WHOLE-LINE only: a trailing comment survives, which is exactly how a '
      + 'positive assertion becomes satisfiable by prose');
    assert.ok(!stripComments(src, { psInline: true }).includes('custom format'));
    assert.match(stripComments(src, { psInline: true }), /'-Fc',/,
      'and the real argument must not go with it');
  });

  it('⛔ `psInline` tracks strings, so a `#` in an argument is not a comment', () => {
    // ⛔ THIS IS WHY THE WIDE OPTION IS A LEXER AND NOT A WIDER REGEX. Stripping
    // from any `#` to end of line would delete the real argument out of an
    // installer script. All three live occurrences are this exact shape:
    // `$hash = $v.IndexOf('#')` in Install-SecVault.ps1 and Update-SecVault.ps1.
    const src = "$hash = $v.IndexOf('#')   # find the fragment\n$c = \"#ff0000\"\n"
      + "$u = \"http://host/#frag\"\n";
    const out = stripComments(src, { psInline: true });
    assert.match(out, /\$v\.IndexOf\('#'\)/, "a '#' inside a single-quoted string is not a comment");
    assert.match(out, /"#ff0000"/, 'nor inside a double-quoted one');
    assert.match(out, /"http:\/\/host\/#frag"/);
    assert.ok(!out.includes('find the fragment'), 'but the trailing comment still goes');

    // ⛔ THE THREE ASSERTIONS ABOVE WERE INERT AND THE MUTATION SAID SO. In all
    // three the `#` is preceded by `'`, `"` or `/`, none of which is a token
    // boundary, so the BOUNDARY rule was saving them and disabling string
    // tracking entirely left the test GREEN. Two overlapping guards and a test
    // that cannot tell which one is doing the work. These three put a SPACE
    // before the `#` inside the string, so only string tracking can save them.
    const onlyStrings = [
      ['$msg = "use # for a comment"\n# real comment misconfigured\n', 'use # for a comment'],
      ["$msg = 'the # character'\n# real comment misconfigured\n", 'the # character'],
      ['$c = " #ff0000"\n# real comment misconfigured\n', ' #ff0000'],
    ];
    for (const [ps, keep] of onlyStrings) {
      const o = stripComments(ps, { psInline: true });
      assert.ok(o.includes(keep),
        `a space-preceded '#' inside a quoted string was deleted: ${JSON.stringify(ps)}`);
      assert.ok(!o.includes('misconfigured'), 'and the real comment must still go');
    }

    // And on the real files: the three live occurrences must survive.
    for (const f of ['Install-SecVault.ps1', 'Update-SecVault.ps1']) {
      const ps1 = fs.readFileSync(path.join(ROOT, 'installer', f), 'utf8');
      assert.match(stripComments(ps1, { psInline: true }), /IndexOf\('#'\)/,
        `${f}: the '#' argument was deleted`);
    }
  });

  it('⛔ a `#>` terminator is not eaten, in either PowerShell mode', () => {
    // ⛔ THE REASON `ps` STRIPS BLOCKS FIRST, reproduced as a property rather
    // than left in prose: PowerShell's block terminator `#>` ITSELF BEGINS WITH
    // `#`, so a line pass run first deletes the terminator and the block pass
    // then eats forward to the next `#>` anywhere in the file. `psInline` is a
    // lexer and has no two passes to order, so it must hold too.
    const src = [
      '<#',
      '  a block comment mentioning device_id',
      '#>',
      'Write-Host "keep me"',
      '# a line comment mentioning misconfigured',
      'Write-Host "keep me too"',
      '<#',
      '  a second block',
      '#>',
      'Write-Host "and me"',
    ].join('\n');
    for (const opts of [{ ps: true }, { psInline: true }]) {
      const out = stripComments(src, opts);
      assert.ok(!out.includes('device_id'), JSON.stringify(opts) + ': first block must go');
      assert.ok(!out.includes('misconfigured'), JSON.stringify(opts) + ': line comment must go');
      assert.ok(!out.includes('a second block'), JSON.stringify(opts) + ': second block must go');
      for (const keep of ['keep me', 'keep me too', 'and me']) {
        assert.ok(out.includes(keep),
          JSON.stringify(opts) + `: "${keep}" was eaten — the terminator was consumed as a `
          + 'line comment and the block pass ran forward to the next `#>`');
      }
    }
  });

  it('a here-string body is not scanned for comments', () => {
    // ⛔ THE OBVIOUS FIXTURE FOR THIS IS INERT, MEASURED. A here-string body with
    // balanced quotes is protected by the ORDINARY string rule whether or not
    // here-strings are understood at all — `@'`'s quote opens a normal string
    // that happens to close on the `'@` terminator. So the fixtures carry an
    // UNBALANCED quote in the body, which is legal inside a here-string and is
    // the only thing that separates the two rules.
    const CASES = [
      ['$t = @"\na " b # device_id\n"@\n# a real comment saying misconfigured\n', 'a " b # device_id'],
      ["$t = @'\nit's a # test device_id\n'@\n# a real comment saying misconfigured\n", "it's a # test device_id"],
    ];
    for (const [src, keep] of CASES) {
      const out = stripComments(src, { psInline: true });
      assert.ok(out.includes(keep),
        `the here-string body was scanned for comments: ${JSON.stringify(src)}`);
      assert.ok(!out.includes('misconfigured'),
        'and the real comment after the here-string must still go');
    }
  });

  it('⛔ `#` needs a token boundary: `C:\\path#name` is one argument', () => {
    // PowerShell starts a comment at `#` only at the start of a token, so a `#`
    // inside a bareword is part of it. Narrower than stripping every `#`, and
    // narrow is the direction that leaves text IN.
    const src = 'Copy-Item C:\\dir\\file#1.txt D:\\out  # the real comment\n';
    const out = stripComments(src, { psInline: true });
    assert.match(out, /file#1\.txt/, 'a `#` inside a bareword is not a comment opener');
    assert.ok(!out.includes('the real comment'));
  });

  it('psCommentRanges reports an unterminated block rather than guessing', () => {
    const r = psCommentRanges('Write-Host "a"\n<# never closed\n');
    assert.equal(r.ranges.length, 0);
    assert.equal(r.unterminatedBlocks.length, 1);
  });
});

describe('⛔ the stripper still tolerates what its fragment callers hand it', () => {
  it('junk in, string out', () => {
    for (const bad of [null, undefined, '', 42, {}, []]) {
      assert.equal(typeof stripComments(bad), 'string');
      assert.equal(typeof jsCommentRanges(bad).ranges.length, 'number');
    }
  });

  it('non-JS text is not mangled', () => {
    // ⛔ THESE ARE REAL CALLER SHAPES. `stripComments` is handed bare SQL and
    // CSS-ish fragments by several guards, and a lexer that assumed valid JS
    // would be free to do anything with them.
    const sql = 'SELECT d.id, -- d.mgmt_method is projected below\n  d.name FROM devices d';
    assert.match(stripComments(sql, { sql: true }), /d\.mgmt_method/);
    assert.ok(!stripComments(sql, { sqlInline: true }).includes('d.mgmt_method'));
    const css = "for (let i = n; i > 0; i--) { v = 'var(--sev-crit)'; }";
    assert.equal(stripComments(css), css, 'untouched with no SQL option');
    const urlText = 'see https://example.com/x for the details';
    assert.equal(stripComments(urlText), urlText,
      'a bare URL in plain text must survive — this is what the `://` guard is for');
  });

  it('⛔ a `/` at expression start before a newline is NOT a regex', () => {
    // ⛔ THIS BRANCH EXISTS ONLY FOR FRAGMENTS, AND IT IS THE ONE RULE WITH NO
    // PARITY ORACLE. A regex literal cannot contain a raw line terminator, so in
    // VALID JS a `/` in expression position is never followed by a newline —
    // measured, the mutation that removes this bail diverges on 0 of 10,154
    // node_modules files and 0 of 909 repo files. It earns its place on the
    // mangled input this helper is also handed, where without it a "regex" runs
    // across lines to the next `/` and takes a real comment with it. Babel
    // rejects the fixture, so this is asserted as BEHAVIOUR; the direction of
    // the mutation is under-stripping, which is the safe one, and that is why it
    // was never going to be found by the repo-wide check.
    const frag = 'return /\n// a comment mentioning device_id\n/;\n';
    assert.ok(!stripComments(frag).includes('device_id'),
      'without the newline bail the comment is swallowed by a cross-line "regex"');
  });

  it('an unterminated string makes the rest UNDER-stripped, never over-stripped', () => {
    // ⛔ THE FAILURE DIRECTION OF A MIS-LEX, PINNED. A stray quote puts the lexer
    // in a string state it never leaves, so comments after it are MISSED — which
    // produces a false failure a developer investigates. The opposite bias would
    // delete code.
    const src = "const a = 'unclosed;\nconst b = 2; // a comment\n";
    const out = stripComments(src);
    assert.match(out, /const b = 2;/, 'real code must survive a mis-lex');
  });
});
