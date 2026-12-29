// tests/importIntegrity.test.js
//
// ⛔ WHY THIS EXISTS. Twice now a page has referenced a helper it never
// imported, and BOTH times `npm run build` passed:
//
//   Sidebar.js       used IconAlertTriangle with no import — the nav entry
//                    landed but the import edit silently missed.
//   [cveId]/page.js  used parseCvssVector with no import — my own guard
//                    (`if (!s.includes('cvssVector'))`) matched the local
//                    function name cvssVectorChips and skipped.
//
// Next.js compiles server components without resolving every identifier, so an
// undefined reference is a RUNTIME crash on that one page — invisible until
// someone opens it. There is no linter in this repo by design (package.json has
// no devDependencies, deliberately), so this is the cheap substitute.
//
// It is a NARROW check, on purpose: for every name a lib/ module exports, if a
// page or component MENTIONS that name, it must also import it or define it
// locally. That catches the exact failure above without pretending to be a
// general "no-undef".

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');

function walk(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walk(full, out);
    else if (e.name.endsWith('.js')) out.push(full);
  }
  return out;
}

// Exported names worth policing: helpers a page would call by bare name.
// Deliberately excludes single-letter and very common words, which would make
// the mention-test noisy rather than useful.
/**
 * Comments and string/template literals removed.
 *
 * ⛔ USED BY BOTH SIDES NOW. The consumer scan below always did this; the EXPORT
 * scan did not, so prose inside a `module.exports = { … }` block was harvested
 * as export names — the non-greedy match runs to the first `}` and the name
 * pattern is a word followed by `,` `:` or `}`, so a comment reading
 * "…appear in the source, which kept passing…" registered `source` as an export.
 *
 * ⛔ AND THE FAILURE LANDS IN A DIFFERENT FILE FROM THE CAUSE, which is what
 * made it expensive: `app/(dashboard)/exposure/page.js` has carried the JSX
 * prose "{p.evidence.sources} source(s)" since v2.81.0, and the consumer scan
 * reads that as a call to `source`. The moment `source` entered the exported
 * set, a two-year-old line in an untouched file started failing. Two scanners
 * with different ideas of what counts as code is how that happens; there is now
 * one.
 */
// ⛔ THIS STRIPPED BLOCK COMMENTS BEFORE LINE COMMENTS UNTIL 2026-12-01, AND
// THAT IS WHAT THE "known limit" NOTE FURTHER DOWN WAS ACTUALLY DESCRIBING.
// A `/*` written inside a `//` comment is not a block opener, but a block-first
// pass cannot tell, so it swallows real code up to the next block terminator.
// Measured over this scan's own 553 files: block-first discarded 43,658
// characters of real code from 17 of them — 31% of
// components/devices/vendorMeta.js, 31% of lib/engines/notificationDispatch.js,
// 38% of components/ui/DownloadButton.js. It now calls the shared
// tests/stripComments.js, whose header carries the full measurement and whose
// ORDER is the load-bearing part.
//
// ⛔ AND THIS NOTE IS DELIBERATELY A RUN OF LINE COMMENTS, NOT A BLOCK ONE: a
// block comment describing this defect has to quote the block terminator, which
// closes it early. The first draft of this note did exactly that and took the
// file down to one failing test.
function stripCommentsAndLiterals(raw) {
  return stripComments(raw)
    .replace(/`(?:\\.|[^`\\])*`/g, '``')
    .replace(/'(?:\\.|[^'\\])*'/g, "''")
    .replace(/"(?:\\.|[^"\\])*"/g, '""');
}

function exportedNames(file) {
  const src = stripCommentsAndLiterals(fs.readFileSync(file, 'utf8'));
  const names = new Set();
  for (const m of src.matchAll(/^export\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/gm)) {
    names.add(m[1]);
  }
  for (const m of src.matchAll(/^export\s+const\s+([A-Za-z_$][\w$]*)/gm)) names.add(m[1]);
  // CommonJS modules (lib/ is mostly CJS so the engine worker can require it)
  const me = src.match(/module\.exports\s*=\s*\{([\s\S]*?)\}/);
  if (me) {
    for (const m of me[1].matchAll(/([A-Za-z_$][\w$]*)\s*[,:}]/g)) names.add(m[1]);
  }
  return [...names].filter((n) => n.length >= 6);
}

describe('pages and components import what they use', () => {
  // ⛔ components/ IS A SOURCE OF EXPORTS TOO, not just a consumer. This walked
  // only lib/, so a name exported by a COMPONENT was never in the set to check
  // against — and that is exactly how TYPE_LABELS (exported by
  // components/analysis/FindingTypeBadge.js, used by the device analysis page)
  // shipped without its import and threw ReferenceError on every visit to the
  // findings tab. The guard existed and its scope was too narrow.
  const libFiles = [
    ...walk(path.join(REPO, 'lib')),
    ...walk(path.join(REPO, 'components')),
  ].filter((f) => !f.includes(`${path.sep}adapters${path.sep}`));

  const exported = new Map(); // name -> defining file (first wins)
  for (const f of libFiles) {
    for (const n of exportedNames(f)) if (!exported.has(n)) exported.set(n, f);
  }

  const uiFiles = [
    ...walk(path.join(REPO, 'app')),
    ...walk(path.join(REPO, 'components')),
  ];

  it('found lib exports and UI files to check', () => {
    // Guards against the walk silently finding nothing and the suite passing
    // vacuously — the same self-check tests/moduleLoad.test.js makes.
    assert.ok(exported.size > 20, `expected >20 lib exports, found ${exported.size}`);
    assert.ok(uiFiles.length > 50, `expected >50 UI files, found ${uiFiles.length}`);
  });

  for (const file of uiFiles) {
    const rel = path.relative(REPO, file).split(path.sep).join('/');
    it(`${rel}`, () => {
      const raw = fs.readFileSync(file, 'utf8');
      // ⛔ Strip comments and string/template literals FIRST. This codebase
      // comments heavily and names other modules' functions in prose
      // constantly ("see runAnalysisForDevice", "same shape as classifyDiff"),
      // so scanning raw text produced 26 false positives on the first run. A
      // guard that cries wolf gets deleted, which is worse than no guard.
      const src = stripCommentsAndLiterals(raw);
      const missing = [];
      for (const [name, definedIn] of exported) {
        // ⛔ A file is never checked against a name IT ITSELF exports. Once
        // components/ became an export SOURCE as well as a consumer, every
        // module that uses its own constant (vendorMeta.js reading
        // VENDOR_META) looked like a missing import. This is an exact test
        // against the defining file, not another heuristic.
        //
        // It also sidesteps a real weakness: the comment/string stripper above
        // mangles some files badly enough that a genuine `export const NAME`
        // disappears from `src`, so the "declared locally" regex below cannot
        // see it. That weakness can still cause a FALSE NEGATIVE elsewhere —
        // it is a known limit of this guard, not a solved problem.
        //
        // ⛔ MOST OF IT WAS THE BLOCK-FIRST STRIP ORDER, AND THAT HALF IS NOW
        // FIXED (2026-12-01) — see the note on stripCommentsAndLiterals above.
        // Measured either side of the swap: the phantom block opened by a `/*`
        // inside a `//` comment hid FOUR REAL EXPORTS of
        // components/devices/vendorMeta.js — VENDOR_META, VENDOR_SLUGS,
        // MANAGED_VENDOR_SLUGS and VENDOR_SHORT_LABEL — from the policed set
        // entirely, so no consumer was ever checked for a missing import of the
        // vendor registry this product reads most. The set went 2,054 -> 2,058
        // names with zero artefacts dropped. The residual limit is the LITERAL
        // stripper alone, which is narrower than this note implied.
        if (definedIn === file) continue;
        // Mentioned as a bare identifier (call, JSX use, or reference)?
        //
        // ⛔ `[` IS IN THIS SET AND MUST STAY. It was omitted, and that is a
        // systematic blind spot rather than a typo: a lookup MAP — which is
        // most of what this codebase exports as a constant — is consumed as
        // TYPE_LABELS[key], not TYPE_LABELS( or TYPE_LABELS. . So every
        // *_LABELS / *_MAP / *_COLOR export was invisible to this guard.
        // Missing that let TYPE_LABELS ship without its import and throw
        // ReferenceError on every visit to the device findings tab.
        const used = new RegExp(`(^|[^\\w$.'"\`])${name}\\s*[({.[]`).test(src);
        if (!used) continue;
        // Imported, destructured, or defined locally in this same file?
        const declared = new RegExp(
          `(import[^;]*\\b${name}\\b[^;]*from|` +
            `\\b(?:const|let|var|function|class)\\s+${name}\\b|` +
            `\\{[^}]*\\b${name}\\b[^}]*\\}\\s*=\\s*require|` +
            // A DESTRUCTURED FUNCTION PARAMETER — e.g.
            //   function ChecksPager({ page, totalPages, total }) { ... }
            // is a local binding, not a missing import. Without this the guard
            // flagged two files that were entirely correct, and a guard with
            // false positives gets deleted.
            `function\\s+\\w*\\s*\\(\\s*\\{[^}]*\\b${name}\\b|` +
            `\\(\\s*\\{[^}]*\\b${name}\\b[^}]*\\}\\s*\\)\\s*=>)`
        ).test(src);
        if (!declared) missing.push(name);
      }
      assert.deepEqual(
        missing,
        [],
        `${rel} references ${missing.join(', ')} without importing or defining it — ` +
          'this builds clean and crashes when the page is opened'
      );
    });
  }
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ DEFAULT-EXPORTED COMPONENTS WERE INVISIBLE TO THE CHECK ABOVE (added
// 2026-12-29). The export set is built from NAMED exports, so a component
// exported as `export default function TimeAgo(...)` was never in it — and a
// page that renders `<TimeAgo …/>` without importing it passed cleanly.
//
// ⛔ MEASURED BY MAKING THE MISTAKE: while adding a sample-age caption to
// `app/(dashboard)/devices/[id]/page.js`, `<TimeAgo>` was used and not
// imported. `npm test` stayed green, `tests/jsxSyntax.test.js` stayed green
// (it parses, it does not resolve), and the omission was caught by READING,
// which is exactly the failure mode this file's own header calls "builds clean
// and crashes when the page is opened".
//
// ⛔ SAFE TO ADD, AND THAT WAS MEASURED FIRST: 157 default-exported components
// exist and the repo had ZERO violations, so this catches a real class without
// a backlog to pay down. Had it found dozens, it would have been reported
// rather than enforced.
//
// Narrow on purpose, like its neighbour: only `export default function <Name>`
// is recognised, because that is the convention every component in this repo
// follows and a looser match invites false positives — and a guard with false
// positives gets waived, which loses the check.
describe('⛔ a DEFAULT-exported component must be imported where it is rendered', () => {
  const defaults = new Map();
  for (const file of walk(path.join(REPO, 'components'))) {
    const m = stripComments(fs.readFileSync(file, 'utf8')).match(
      /export\s+default\s+function\s+(\w+)/
    );
    if (m) defaults.set(m[1], file);
  }

  it('finds the default-exported components, so this cannot go vacuous', () => {
    assert.ok(
      defaults.size >= 100,
      `expected >= 100 default-exported components, found ${defaults.size}`
    );
  });

  const consumers = [
    ...walk(path.join(REPO, 'app')),
    ...walk(path.join(REPO, 'components')),
  ];

  for (const file of consumers) {
    const rel = path.relative(REPO, file);
    it(`${rel} imports every default-exported component it renders`, () => {
      const code = stripComments(fs.readFileSync(file, 'utf8'));
      const missing = [];
      for (const [name] of defaults) {
        // Rendered as a JSX element in this file?
        if (!new RegExp(`<${name}[\\s/>]`).test(code)) continue;
        // Imported (default or named), or defined locally?
        const declared = new RegExp(
          `(import\\s+${name}\\b|` +
            `import\\s*\\{[^}]*\\b${name}\\b[^}]*\\}|` +
            `function\\s+${name}\\b|` +
            `const\\s+${name}\\s*=|` +
            `\\{[^}]*\\b${name}\\b[^}]*\\}\\s*=\\s*require)`
        ).test(code);
        if (!declared) missing.push(name);
      }
      assert.deepEqual(
        missing,
        [],
        `${rel} renders <${missing.join('>, <')}> without importing it — ` +
          'this builds clean and crashes when the page is opened'
      );
    });
  }
});
