'use strict';

// tests/stripComments.js — ONE comment-stripper for every source scan.
//
// ⛔ NOT a `*.test.js` file, so `scripts/runTests.js` does not execute it; it is
// required by 64 tests in this directory. `tests/stripOrder.test.js` is its guard
// for ORDER/adoption, and `tests/stripCommentsTruth.test.js` is its guard for
// CORRECTNESS — that second one did not exist for the whole life of the two
// regexes this file used to be, which is the subject of the next section.
//
// ── ⛔ WHY THIS EXISTS: 64 TEST FILES SCAN SOURCE TEXT ─────────────────────
//
// Several of this repo's rules can only be checked by reading source — "no
// hardcoded hex", "no causal vocabulary", "this surface is classified", "the
// analysis runs after NAT is stored". Every one of those scans must strip
// comments first, because the prose EXPLAINING a rule almost always contains the
// very pattern the rule forbids.
//
// ── ⛔ WHAT THIS FILE USED TO BE, AND THE FALSE CLAIM THAT KEPT IT ─────────
//
// Until 2026-12-03 the JS path was two regexes applied in a deliberate order:
//
//     .replace(/(^|[^:])\/\/.*$/gm, '$1')        // line comments FIRST
//     .replace(/\/\*[\s\S]*?\*\//g, '')          // then block comments
//
// The ORDER was right and is preserved in spirit below (see the next section).
// The LEXING was not: that first regex treats `//` as a comment opener
// ANYWHERE — inside a string, inside a template literal, inside a regex
// literal — and the second does the same for `/*`.
//
// ⛔ AND THE HEADER CLAIMED THAT COULD NOT MATTER. It said the residual hazard
// "OVER-scans, and over-scanning produces a false FAILURE a developer
// investigates, never a false pass." **That sentence was false, and it is the
// reason nobody checked for three months.** Over-scanning is the hazard of
// leaving comment text IN. Deleting code is the opposite hazard, and almost
// every one of the 74 guards makes a NEGATIVE assertion — "this file does NOT
// contain X". **For a negative assertion, removed code is a FALSE PASS.**
//
// ⛔ MEASURED 2026-12-03 against the comment ranges of two vendored parsers, the
// old stripper deleted **3,564 characters of REAL CODE from 63 of the 909 files**
// under `lib/`, `app/`, `components/`, `services/`, `scripts/` and `tests/`. The
// three that matter most, because of what the deleted line does — the exact
// text, not a paraphrase:
//
//   lib/returnPath.js:51   40 chars   //') || v.startsWith('/\\')) return '/';
//   lib/savedViews.js:38   37 chars   //') || v.includes(':')) return null;
//   lib/consoleUrl.js:89   15 chars   //.test(raw)) {
//
// The first is the OPEN-REDIRECT guard, the second is the same `//` rejection
// one file over, and the third is the scheme check on the field CLAUDE.md calls
// "the most dangerous field in Settings". In all three the trigger is identical
// and unavoidable: **the code being guarded IS the two-character string `'//'`,
// so the guard's own source is indistinguishable from a comment to a regex that
// does not track strings.** A scan asserting "lib/returnPath.js does not contain
// <bad pattern>" was reading a file with its security check cut out of it.
//
// ⛔ AND THE BLOCK PASS HAD ITS OWN SHAPE OF THE SAME BUG, which is worth naming
// because it looks nothing like the first: `lib/reports/vulnerabilityPosture.js`
// tags each of its four queries with a SQL marker — `/* vp:devices */`,
// `/* vp:assessments */`, `/* vp:feeds */`, `/* vp:advisorycoverage */` — INSIDE
// a template literal. Those are SQL comments, not JS ones, so they are real code
// to every JS parser and to every scan that looks for a query by its marker, and
// the block regex deleted all four. `scripts/dbCheck.js` lost 186 characters of
// its OWN nested-block-comment parser the same way.
//
// ── ⛔ WHAT IT IS NOW: A STATE-TRACKING LEXER ──────────────────────────────
//
// `jsCommentRanges()` lexes JS and JSX properly — strings, template literals
// (including `${}` substitutions and nesting), regex literals with the
// regex-vs-division disambiguation, JSX tags, JSX attribute strings, and JSX
// TEXT (where `//`, `/*`, `'` and `"` are all ordinary characters). A comment is
// only a comment where a comment can start.
//
// ⛔ THE ORDER PROBLEM IS GONE RATHER THAN SOLVED AGAIN, and that is the point
// of a lexer. The old defect — a `/*` living inside a `//` comment opening a
// phantom block that ran to the next real `*/`, measured at 52,339 characters of
// real code across 17 files — cannot arise, because once the lexer is inside a
// line comment it is looking for a line terminator and nothing else. There is no
// first pass and no second pass to order. (`tests/stripOrder.test.js` still
// exists and still matters: it stops the next test file rolling its OWN pair of
// regexes in the order that ate the code.)
//
// ⛔ MEASURED, NOT ASSERTED. The lexer was validated against the comment ranges
// of `next/dist/compiled/babel/parser` (JSX-capable, parses 909 of 909 repo
// files) and `next/dist/compiled/acorn` (658 of 909 — it has no JSX), which
// agree with each other on every file except a `#!` hashbang line. Neither is a
// new dependency: `next` is a runtime dependency and `tests/jsxSyntax.test.js`
// already loads a parser out of it for the same reason.
//
//   repo source (lib/app/components/services/scripts/tests)   909 / 909 exact
//   node_modules corpus (minified bundles, ES5, ESM, JSX)  10,154 / 10,154 exact
//   mutation fuzz over repo source, variants still parseable 13,108 / 13,108
//   ambiguity fixtures in tests/stripCommentsTruth.test.js         29 / 29
//
// ⛔ EVERY ONE OF THOSE 29 FIXTURES WAS CHOSEN BY MUTATION, not by looking
// plausible: a candidate earned its place only if the lexer matches the parser
// on it AND breaking the specific rule it is about makes the lexer DISAGREE with
// the parser on it. Candidates that did not discriminate were thrown away — the
// first draft of that test hand-asserted the downstream SYMPTOM of each bug
// instead, and two of its assertions were then measured INERT.
//
// ⛔ IT COSTS ABOUT 5x THE TWO REGEXES AND THAT IS NOT WORTH A THOUGHT, recorded
// so nobody optimises it back. Measured over the whole 16.5 MiB repo, median of
// five passes: **30 ms for the regexes, 152 ms for the lexer**, against a full
// suite of 28.8 s.
//
// That fuzzing found two real lexer bugs that no repo file happens to trigger
// today, both fixed and both pinned by `tests/stripCommentsTruth.test.js`:
//   1. `1<<g` — `<<` must be ONE token. Lexed as two, the second `<` sits after
//      a punctuator, so `<g` was read as the start of a JSX element and the rest
//      of the file was scanned as JSX. The repo uses `<<` in `lib/totp.js`,
//      `lib/engines/exposure.js` and `lib/engines/cidrUtils.js` and escapes this
//      only because it always writes a space after it.
//   2. `a.else/e` — a keyword after `.` is a PROPERTY NAME, not a keyword, so it
//      must not put the lexer in expression position. Read as the keyword, the
//      `/` began a "regex" that swallowed the rest of the line.
//
// ⛔ THE BIAS WHERE IT STILL GUESSES IS TOWARD LEAVING TEXT IN, which is the
// direction the old header wrongly claimed for itself:
//   • An UNTERMINATED block comment is NOT stripped. Stripping to EOF on a
//     mis-lex would delete the rest of the file, and this helper is handed
//     fragments (SQL, PowerShell, plain text, `42`) as well as whole files.
//     Measured: 0 occurrences in repo source.
//   • A `//` IMMEDIATELY PRECEDED BY `:` is not a comment opener. This is the
//     old `[^:]` guard, kept verbatim. In valid JS it is wrong — `{a:// x` is a
//     real comment — but this helper is also handed non-JS text where `://` is a
//     URL scheme. Measured over all 909 repo files: **0 real comments start
//     immediately after a colon, and the guard suppresses 0 comment starts**, so
//     it costs nothing here and protects the fragment callers.
//     `tests/stripCommentsTruth.test.js` counts both and CEILINGS them at 0, so
//     the day a repo file does this the build fails and somebody decides.
//   • A line comment ends BEFORE a `\r`, matching both parsers. The old regex
//     consumed it. A stray `\r` left in stripped output can only break an
//     anchored match, i.e. produce a false failure.

const JS_EXPR_KEYWORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'case',
  'do', 'else', 'yield', 'await', 'throw', 'default', 'extends',
]);
// After `)` a `/` is a regex only when the parens belonged to one of these.
const JS_CONTROL_PAREN = new Set(['if', 'while', 'for', 'with', 'switch', 'catch']);
// After these words a `{` opens a BLOCK, so a `/` after its `}` is a regex.
const JS_BLOCK_WORDS = new Set(['else', 'do', 'try', 'finally', 'static', 'get', 'set']);
const JS_BLOCK_PUNCT = new Set(['{', '}', ';', ')', '=>']);

function isIdStart(c) {
  return c !== undefined
    && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_' || c === '$' || c > '\x7f');
}
function isIdPart(c) {
  return isIdStart(c) || (c >= '0' && c <= '9');
}
function isDigit(c) { return c >= '0' && c <= '9'; }
function isLineTerminator(c) {
  return c === '\n' || c === '\r' || c === '\u2028' || c === '\u2029';
}

/**
 * The comment ranges of a JS/JSX source, as `[start, end)` pairs in source
 * order — the same thing a real parser's `onComment` reports.
 *
 * @param {string} src
 * @param {{colonGuard?: boolean}} [opts] `colonGuard: false` disables the
 *   `://` suppression described in the header. Only the guard test passes it.
 * @returns {{ranges: Array<[number, number]>, suppressedByColonGuard: number[],
 *            unterminatedBlocks: number[]}}
 */
function jsCommentRanges(src, opts = {}) {
  const text = String(src == null ? '' : src);
  const colonGuard = opts.colonGuard !== false;
  const n = text.length;
  const ranges = [];
  const suppressedByColonGuard = [];
  const unterminatedBlocks = [];

  // The lexical context stack. `code` is ordinary JS — also used for a `${}`
  // substitution and for a JSX `{...}` container, so that their closing `}`
  // pops back to whatever enclosed them.
  const stack = [{ k: 'code', braceKinds: [], parenKinds: [] }];
  let prev = null;   // the last SIGNIFICANT token; a comment is not one
  let i = 0;

  const top = () => stack[stack.length - 1];

  function wordOpensExpression(tok) {
    // ⛔ `a.else` is a property name. Treating it as the keyword puts the lexer
    // in expression position and the next `/` becomes a regex that eats the line.
    return !tok.member && JS_EXPR_KEYWORDS.has(tok.value);
  }

  function regexAllowed() {
    if (!prev) return true;
    switch (prev.type) {
      case 'num': case 'str': case 'template': case 'regex': case 'jsx': return false;
      case 'name': return wordOpensExpression(prev);
      default: {
        const v = prev.value;
        if (v === ')' || v === '}') return prev.regexAfter === true;
        if (v === ']' || v === '++' || v === '--') return false;
        return true;
      }
    }
  }

  // Is this `<` the start of a JSX element rather than a less-than? In valid JS
  // a comparison always follows something that ENDS an expression, which is
  // exactly the set that answers false here.
  function jsxAllowed() {
    if (!prev) return true;
    switch (prev.type) {
      case 'num': case 'str': case 'template': case 'regex': case 'jsx': return false;
      case 'name': return wordOpensExpression(prev);
      default: {
        const v = prev.value;
        return !(v === ')' || v === ']' || v === '}' || v === '++' || v === '--');
      }
    }
  }

  function braceIsBlock() {
    if (!prev) return true;
    if (prev.type === 'name') {
      if (prev.member) return false;
      return !JS_EXPR_KEYWORDS.has(prev.value) || JS_BLOCK_WORDS.has(prev.value);
    }
    if (prev.type === 'punct') return JS_BLOCK_PUNCT.has(prev.value);
    return false;
  }

  function readLineComment(start) {
    let j = start + 2;
    while (j < n && !isLineTerminator(text[j])) j++;
    ranges.push([start, j]);
    return j;
  }

  // Returns -1 when there is no terminator — see the bias note in the header.
  function readBlockComment(start) {
    const close = text.indexOf('*/', start + 2);
    if (close < 0) { unterminatedBlocks.push(start); return -1; }
    ranges.push([start, close + 2]);
    return close + 2;
  }

  function readString(start) {
    const q = text[start];
    let j = start + 1;
    while (j < n) {
      const c = text[j];
      if (c === '\\') { j += 2; continue; }
      if (c === q) return j + 1;
      if (c === '\n') return j;        // unterminated: stop at the line end
      j++;
    }
    return n;
  }

  // ⛔ A JSX ATTRIBUTE STRING HAS NO ESCAPES: in `alt="a\"b"` the backslash is
  // literal and the string ends at the second quote. Processing escapes here
  // would run past the real end of the attribute.
  function readJsxString(start) {
    const q = text[start];
    const j = text.indexOf(q, start + 1);
    return j < 0 ? n : j + 1;
  }

  // -1 when this `/` cannot be a regex after all (a regex cannot span a line),
  // in which case the caller falls back to division.
  function tryReadRegex(start) {
    let j = start + 1;
    let inClass = false;
    while (j < n) {
      const c = text[j];
      if (c === '\\') { j += 2; continue; }
      if (isLineTerminator(c)) return -1;
      if (inClass) { if (c === ']') inClass = false; j++; continue; }
      if (c === '[') { inClass = true; j++; continue; }
      if (c === '/') {
        j++;
        while (j < n && isIdPart(text[j])) j++;   // flags
        return j;
      }
      j++;
    }
    return -1;
  }

  while (i < n) {
    const frame = top();

    if (frame.k === 'template') {
      const c = text[i];
      if (c === '\\') { i += 2; continue; }
      if (c === '`') { stack.pop(); prev = { type: 'template' }; i++; continue; }
      if (c === '$' && text[i + 1] === '{') {
        stack.push({ k: 'code', braceKinds: [], parenKinds: [], closes: 'frame' });
        prev = null; i += 2; continue;
      }
      i++; continue;
    }

    if (frame.k === 'jsxChildren') {
      const c = text[i];
      if (c === '<') {
        if (text[i + 1] === '/') {                 // a closing tag ends this element
          const gt = text.indexOf('>', i);
          stack.pop();
          prev = { type: 'jsx' };
          i = gt < 0 ? n : gt + 1;
          continue;
        }
        stack.push({ k: 'jsxTag', selfClosing: false });
        i++; continue;
      }
      if (c === '{') {
        stack.push({ k: 'code', braceKinds: [], parenKinds: [], closes: 'frame' });
        prev = null; i++; continue;
      }
      // ⛔ TEXT. `//`, `/*`, `'` and `"` are all ordinary characters here, which
      // is why `<p>Visit http://example.com</p>` survives.
      i++; continue;
    }

    if (frame.k === 'jsxTag') {
      const c = text[i];
      if (c === '>') {
        stack.pop();
        if (frame.selfClosing) prev = { type: 'jsx' };
        else stack.push({ k: 'jsxChildren' });
        i++; continue;
      }
      if (c === '/') {
        if (text[i + 1] === '*') {
          const next = readBlockComment(i);
          if (next < 0) { i += 2; continue; }
          i = next; continue;
        }
        if (text[i + 1] === '/') {
          if (colonGuard && i > 0 && text[i - 1] === ':') {
            suppressedByColonGuard.push(i); i += 2; continue;
          }
          i = readLineComment(i); continue;
        }
        frame.selfClosing = true; i++; continue;
      }
      if (c === '"' || c === "'") { i = readJsxString(i); continue; }
      if (c === '{') {
        stack.push({ k: 'code', braceKinds: [], parenKinds: [], closes: 'frame' });
        prev = null; i++; continue;
      }
      i++; continue;
    }

    // ── code ──────────────────────────────────────────────────────────────
    const c = text[i];

    if (c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f' || c === '\v'
      || c === '\u00a0' || c === '\ufeff' || c === '\u2028' || c === '\u2029') { i++; continue; }

    if (c === '/') {
      const c2 = text[i + 1];
      if (c2 === '/') {
        if (colonGuard && i > 0 && text[i - 1] === ':') {
          suppressedByColonGuard.push(i);
          prev = { type: 'punct', value: '/' };
          i += 2; continue;
        }
        i = readLineComment(i); continue;
      }
      if (c2 === '*') {
        const next = readBlockComment(i);
        if (next < 0) { prev = { type: 'punct', value: '/' }; i += 2; continue; }
        i = next; continue;
      }
      if (regexAllowed()) {
        const end = tryReadRegex(i);
        if (end > 0) { prev = { type: 'regex' }; i = end; continue; }
      }
      prev = { type: 'punct', value: '/' };
      i += (c2 === '=' ? 2 : 1);
      continue;
    }

    if (c === '"' || c === "'") { i = readString(i); prev = { type: 'str' }; continue; }
    if (c === '`') { stack.push({ k: 'template' }); i++; continue; }

    if (c === '<') {
      const c2 = text[i + 1];
      // ⛔ ONE TOKEN EACH. See bug 1 in the header: `1<<g` read as two `<`
      // tokens turns the second into a JSX opener.
      if (c2 === '<') {
        prev = { type: 'punct', value: '<<' };
        i += (text[i + 2] === '=' ? 3 : 2);
        continue;
      }
      if (c2 === '=') { prev = { type: 'punct', value: '<=' }; i += 2; continue; }
      if (jsxAllowed() && (c2 === '>' || isIdStart(c2))) {
        stack.push({ k: 'jsxTag', selfClosing: false });
        i++; continue;
      }
      prev = { type: 'punct', value: '<' };
      i++; continue;
    }

    if (isIdStart(c)) {
      let j = i + 1;
      while (j < n && isIdPart(text[j])) j++;
      const member = prev != null && prev.type === 'punct' && prev.value === '.';
      prev = { type: 'name', value: text.slice(i, j), member };
      i = j; continue;
    }

    if (isDigit(c) || (c === '.' && isDigit(text[i + 1]))) {
      let j = i;
      while (j < n && (isIdPart(text[j]) || text[j] === '.'
        || ((text[j] === '+' || text[j] === '-')
            && (text[j - 1] === 'e' || text[j - 1] === 'E')))) j++;
      prev = { type: 'num' };
      i = j; continue;
    }

    if (c === '(') {
      frame.parenKinds.push(
        prev != null && prev.type === 'name' && !prev.member && JS_CONTROL_PAREN.has(prev.value));
      prev = { type: 'punct', value: '(' };
      i++; continue;
    }
    if (c === ')') {
      const control = frame.parenKinds.length ? frame.parenKinds.pop() : false;
      prev = { type: 'punct', value: ')', regexAfter: control === true };
      i++; continue;
    }
    if (c === '{') {
      frame.braceKinds.push(braceIsBlock());
      prev = { type: 'punct', value: '{' };
      i++; continue;
    }
    if (c === '}') {
      if (frame.braceKinds.length === 0 && frame.closes === 'frame') {
        stack.pop();
        // Back in a template literal nothing needs saying; back in JSX the
        // container is a completed value, so a following `/` is division.
        if (top().k !== 'template') prev = { type: 'jsx' };
        i++; continue;
      }
      const wasBlock = frame.braceKinds.length ? frame.braceKinds.pop() : true;
      prev = { type: 'punct', value: '}', regexAfter: wasBlock === true };
      i++; continue;
    }

    if ((c === '+' || c === '-') && text[i + 1] === c) {
      prev = { type: 'punct', value: c + c }; i += 2; continue;
    }
    if (c === '=' && text[i + 1] === '>') {
      prev = { type: 'punct', value: '=>' }; i += 2; continue;
    }

    prev = { type: 'punct', value: c };
    i++;
  }

  return { ranges, suppressedByColonGuard, unterminatedBlocks };
}

// ── ⛔ POWERSHELL ──────────────────────────────────────────────────────────
//
// `ps` is UNCHANGED from the two-regex implementation, deliberately, and the
// note it shipped with is reproduced because it is still the reason not to
// "unify" this with the JS path by swapping its two halves:
//
//   ⛔ BLOCK FIRST, THEN LINE — the OPPOSITE order from the JS regexes this
//   file used to carry, for a reason specific to the language. PowerShell's
//   block terminator is `#>`, which ITSELF BEGINS WITH `#`. A line-comment pass
//   run first matches `^\s*#` against a line holding only `#>` and deletes the
//   terminator; the block pass then finds an opener with no closer and eats
//   forward to the next `#>` anywhere in the file.
//
// ⛔ AND IT IS WHOLE-LINE ONLY, WHICH IS THE `sql` NARROWNESS ONE LANGUAGE OVER.
// A TRAILING `#` comment survives, so a test asserting that a `.ps1` CONTAINS
// something can be satisfied by the PROSE of a trailing comment rather than by
// the code — exactly the trap roadmap row 79 closed for SQL by adding
// `sqlInline`. `psInline` is that option here, and like `sqlInline` it is opt-in
// rather than a widening of the default: `ps`'s output is what three unmigrated
// PowerShell guards and `tests/dataDirAcl.test.js` were measured against.
//
// ⛔ `psInline` TRACKS STRINGS, because a `#` is not always a comment. `"#ff0000"`,
// `"http://host/#frag"` and a here-string body all contain one, and a regex that
// strips from any `#` to end of line would delete the real argument out of an
// installer script — the same class of defect as the JS path above, which is why
// the wide option is a lexer and not a wider regex.
//
// ⛔ AND IT REQUIRES A TOKEN BOUNDARY. PowerShell starts a comment at `#` only
// at the start of a token: `C:\path#name` is ONE bareword argument, not a path
// followed by a comment. So a `#` is only a comment opener at the start of a
// line or after whitespace or one of `;{}()|,=`. Narrower than the language in
// a couple of exotic spots, and narrow is the direction that leaves text IN.

const PS_BOUNDARY = new Set([' ', '\t', '\n', '\r', ';', '{', '}', '(', ')', '|', ',', '=']);

/**
 * PowerShell comment ranges, string- and here-string-aware.
 * @param {string} src
 * @returns {{ranges: Array<[number, number]>, unterminatedBlocks: number[]}}
 */
function psCommentRanges(src) {
  const text = String(src == null ? '' : src);
  const n = text.length;
  const ranges = [];
  const unterminatedBlocks = [];
  let i = 0;
  while (i < n) {
    const c = text[i];
    if (c === '<' && text[i + 1] === '#') {
      const close = text.indexOf('#>', i + 2);
      if (close < 0) { unterminatedBlocks.push(i); i += 2; continue; }
      ranges.push([i, close + 2]);
      i = close + 2; continue;
    }
    if (c === '@' && (text[i + 1] === '"' || text[i + 1] === "'")) {
      const term = '\n' + text[i + 1] + '@';
      const close = text.indexOf(term, i + 2);
      i = close < 0 ? n : close + term.length;
      continue;
    }
    if (c === "'") {                     // single-quoted: '' is the only escape
      let j = i + 1;
      while (j < n) {
        if (text[j] === "'" && text[j + 1] === "'") { j += 2; continue; }
        if (text[j] === "'") { j++; break; }
        j++;
      }
      i = j; continue;
    }
    if (c === '"') {                     // double-quoted: ` is the escape
      let j = i + 1;
      while (j < n) {
        if (text[j] === '`') { j += 2; continue; }
        if (text[j] === '"' && text[j + 1] === '"') { j += 2; continue; }
        if (text[j] === '"') { j++; break; }
        j++;
      }
      i = j; continue;
    }
    if (c === '#') {
      const atBoundary = i === 0 || PS_BOUNDARY.has(text[i - 1]);
      if (atBoundary) {
        let j = i + 1;
        while (j < n && text[j] !== '\n' && text[j] !== '\r') j++;
        ranges.push([i, j]);
        i = j; continue;
      }
    }
    i++;
  }
  return { ranges, unterminatedBlocks };
}

function applyRanges(text, ranges, keepLines) {
  if (!ranges.length) return text;
  let out = '';
  let at = 0;
  for (const [s, e] of ranges) {
    out += text.slice(at, s);
    if (keepLines) out += text.slice(s, e).replace(/[^\n]/g, '');
    at = e;
  }
  return out + text.slice(at);
}

/**
 * Strip comments for a source scan.
 *
 * @param {string} src
 * @param {{sql?: boolean, sqlInline?: boolean, keepLines?: boolean,
 *          ps?: boolean, psInline?: boolean}} [opts]
 *
 *   `keepLines` replaces a comment with its own newlines instead of removing
 *   them, so line numbers in the result still match the original file.
 *   ⛔ Without it a scan that REPORTS a line number reports the wrong one.
 *   Measured on app/(dashboard)/devices/[id]/page.js — a real offender on line
 *   1227 was reported as 1149, i.e. 78 lines adrift, which sends a reader to
 *   unrelated code. An OPTION here rather than a second stripper in the caller,
 *   because a caller rolling its own is what tests/stripOrder.test.js exists to
 *   prevent.
 *
 *   ⛔ TWO SQL OPTIONS, AND THE NARROW ONE IS THE DEFAULT FOR A REASON.
 *   `sql` strips a WHOLE-LINE `--` comment only. `sqlInline` also strips a
 *   TRAILING one, which is strictly more and is what the hand-rolled strips
 *   this file replaced all did.
 *
 *   ⛔ WHY BOTH EXIST RATHER THAN JUST THE WIDER ONE: `--` is not only a SQL
 *   comment. It is a JS decrement (`i--`), it appears in CSS custom properties
 *   (`var(--sev-crit)`) and in prose (`a -- b`), so widening `sql` for every
 *   caller would silently delete real text from anything that is not pure SQL.
 *   The narrow default is safe on mixed content; the wide one is correct only on
 *   text the caller knows is SQL.
 *
 *   ⛔ AND THE NARROW ONE MAKES A POSITIVE ASSERTION SATISFIABLE BY PROSE,
 *   which is the whole reason `sqlInline` was added (roadmap row 79). Measured:
 *   over `SELECT d.id, -- d.mgmt_method is projected below\n d.name FROM devices d`
 *   the narrow option leaves the comment's text in, so
 *   `assert.match(q, /\bd\.mgmt_method\b/)` passes on the SENTENCE EXPLAINING
 *   the projection rather than the projection -- the trap those tests exist to
 *   prevent, in SQL. **A test asserting that SQL CONTAINS something wants
 *   `sqlInline`.** One asserting SQL does NOT contain something is safe either
 *   way, and over-stripping there is the direction that cannot produce a false
 *   pass.
 *
 *   `sqlInline` subsumes `sql`, and `psInline` subsumes `ps`, so a caller
 *   passing both gets the wider one and nothing is applied twice.
 */
function stripComments(src, opts = {}) {
  const text = String(src == null ? '' : src);
  const blank = (m) => m.replace(/[^\n]/g, '');

  if (opts.psInline) {
    return applyRanges(text.replace(/\r\n/g, '\n'),
      psCommentRanges(text.replace(/\r\n/g, '\n')).ranges, opts.keepLines === true);
  }
  if (opts.ps) {
    // See the PowerShell note above: BLOCK first here, and that is load-bearing.
    const noBlocks = text
      .replace(/\r\n/g, '\n')
      .replace(/<#[\s\S]*?#>/g, opts.keepLines ? blank : '');
    return noBlocks
      .split('\n')
      .map((line) => line.replace(/^\s*#.*$/, ''))
      .join('\n');
  }

  let out = applyRanges(text, jsCommentRanges(text).ranges, opts.keepLines === true);
  if (opts.sqlInline) out = out.replace(/--[^\n]*/g, ' ');
  else if (opts.sql) out = out.replace(/^\s*--.*$/gm, '');
  return out;
}

module.exports = { stripComments, jsCommentRanges, psCommentRanges };
