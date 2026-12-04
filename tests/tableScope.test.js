'use strict';

// ⛔ A TABLE HEADER THAT IS NOT ASSOCIATED WITH ITS CELLS IS DECORATION.
//
// Measured 2026-12-04: of 453 `<th>` elements in this product, **430 carried no
// `scope`**. Without it a screen reader reading a cell in the middle of a wide
// table cannot say which column it belongs to — so on `/devices/[id]/rules`,
// where one firewall on the reference fleet has **706 rules** across ten
// columns, a user twenty rows down hears a bare IP address with nothing naming
// the column. `components/ui/Table.js`'s own header records that exact scenario
// as the reason the sticky header exists; the sighted fix shipped and the
// programmatic one did not.
//
// Reported by an outside review of the running console (roadmap 89i), which
// called the structural half of its accessibility findings the consequential
// one. It was right.
//
// ⛔ WHY A GUARD AND NOT JUST A SWEEP. This is 64 files of mechanical edit, and
// the next table somebody writes will not have it unless a build fails. The
// defect is also completely invisible: the rendered pixels are identical with
// and without `scope`, which is the same property that let `PageHeader` render
// thirty pages of heading-shaped `<div>` and the MFA field ship `hidden=""`
// while fully visible.
//
// ⛔ ZERO, NOT A CEILING. The sweep that landed with this file took the count to
// 0, so there is no debt to ratchet down and anything above zero is a
// regression. If a future `<th>` genuinely cannot be classified, add it to
// UNCLASSIFIABLE with a reason rather than raising a number — a named exemption
// can be argued with, a ceiling cannot.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');

// ⛔ NAMED EXEMPTIONS WITH A REASON EACH, never a silent skip — the convention
// lib/deviceScopeCoverage.js's TRANSITIVE_ALLOWED follows. Empty today.
//
// ⛔ KEYED ON `file + the exact tag text`, NOT ON THE FILE. The first draft was
// per-file (`if (UNCLASSIFIABLE[rel(f)]) continue`), which would have exempted
// EVERY `<th>` in a file in order to excuse one — so adding
// `app/(dashboard)/devices/page.js` to excuse a comment would have silently
// stopped checking its five real headers, while the last subtest in this file
// went on claiming the list "has not become a way of avoiding the check". A
// hatch wide enough to hide the thing it is next to is the
// guard-that-cannot-fire pattern built into the escape route.
const UNCLASSIFIABLE = Object.freeze({});

const VALID_SCOPE = new Set(['col', 'row', 'colgroup', 'rowgroup']);

function walkJs(dir) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walkJs(p));
    else if (e.name.endsWith('.js')) out.push(p);
  }
  return out;
}

const SOURCES = [...walkJs(path.join(ROOT, 'components')), ...walkJs(path.join(ROOT, 'app'))];
const rel = (p) => path.relative(ROOT, p).replace(/\\/g, '/');

// ⛔ COMMENTS ARE STRIPPED, AND THE FIRST DRAFT OF THIS FILE ARGUED THE
// OPPOSITE — IN WRITING — AND WAS WRONG. It reasoned that a JSX opening tag
// "cannot appear in prose by accident the way an identifier can", so a `<th>`
// inside a comment would be a false POSITIVE that someone has to look at, "the
// safe direction for a guard". It is not: two comments in this repo describe a
// `<th>` while explaining something else, and one of them is
// `components/settings/UsersPanel.js` explaining `scope` semantics — so the
// guard would have reported two permanent failures nobody could fix, and a
// guard that cries wolf gets waived, which is how the check stops happening.
// ⛔ The prose trap this file's own history records cuts BOTH ways: a scan that
// reads an explanation as the defect is the same error as one satisfied by a
// mention. The shared stripper is the answer to both, and its line-before-block
// ORDER is itself guarded by tests/stripOrder.test.js.
function thTags(src) {
  // ⛔ `m[1]`, not `m.group(1)`. The first draft wrote `m.group ? m.group(1) :
  // m[1]`, and a String.matchAll result is a match ARRAY with no `.group`
  // member at all — so the first branch could never be taken. Harmless, and it
  // read as though two input shapes were supported when there is one.
  return [...stripComments(src).matchAll(/<th(\s[^>]*?)?>/gs)].map((m) => ({
    attrs: m[1],
    raw: m[0],
    index: m.index,
  }));
}

describe('every table header is associated with its column', () => {
  const missing = [];
  const badValue = [];
  let total = 0;

  for (const f of SOURCES) {
    const src = fs.readFileSync(f, 'utf8');
    if (!src.includes('<th')) continue;
    for (const t of thTags(src)) {
      total += 1;
      const attrs = t.attrs || '';
      const m = attrs.match(/scope=["']([^"']+)["']/);
      if (!m) {
        if (UNCLASSIFIABLE[`${rel(f)} ${t.raw}`]) continue;
        missing.push(`${rel(f)} — ${t.raw.slice(0, 70)}`);
      } else if (!VALID_SCOPE.has(m[1])) {
        badValue.push(`${rel(f)} — scope="${m[1]}"`);
      }
    }
  }

  it('⛔ the scan still finds the tables (it cannot go vacuous)', () => {
    // A regex that silently stopped matching would make every assertion below
    // pass over nothing — the shape this repo has watched go green twice.
    assert.ok(total >= 400, `only ${total} <th> found; the scan has stopped seeing them`);
  });

  it('⛔ no <th> is missing scope', () => {
    assert.deepEqual(
      missing,
      [],
      `${missing.length} <th> carry no scope:\n  ${missing.slice(0, 40).join('\n  ')}`
    );
  });

  it('⛔ no <th> carries a scope value the spec does not define', () => {
    // `scope="column"` and `scope="COL"` are both ignored by assistive tech,
    // which is worse than omitting it: the markup looks handled.
    assert.deepEqual(badValue, [], badValue.join('\n'));
  });

  it('⛔ the exemption list has not become a way of avoiding the check', () => {
    assert.ok(
      Object.keys(UNCLASSIFIABLE).length <= 2,
      'each exemption is a table whose headers are not associated with its cells'
    );
    for (const key of Object.keys(UNCLASSIFIABLE)) {
      const file = key.split(' ')[0];
      assert.ok(
        fs.existsSync(path.join(ROOT, file)),
        `exemption for ${file} no longer names a real file`
      );
    }
  });
});
