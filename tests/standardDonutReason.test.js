'use strict';

// ⛔ A HUELESS RING THAT DOES NOT SAY WHY IS ONLY MARGINALLY BETTER THAN A
// FABRICATED ZERO — `components/ui/NotMeasured.js`'s own words.
//
// `StandardDonut` renders an em-dash and an `--unmeasured` ring when its `pct`
// is null, and its header has always said `reason` is "REQUIRED in spirit
// whenever `pct` can be null (the caller knows WHY — never audited vs. every
// check unanswerable; this component cannot tell)". "In spirit" is not a guard:
// measured 2026-12-05, **three of the four call sites passed no reason at all**,
// so "this standard has never been audited" and "every check resolved N/A"
// landed on the same em-dash with the same generic tooltip.
//
// ⛔ THE WORST OF THE THREE WAS THE SIX SMALL PER-STANDARD DONUTS on a
// firewall's Overview tab, which carry only a label beneath them — so a null
// ring there was a bare dash with nothing to explain it, on the first tab an
// operator opens for a firewall.
//
// ⛔ IT WAS FOUND BY CHECKING A REVIEW CLAIM THAT TURNED OUT TO BE FALSE.
// Roadmap 89f said this donut duplicated the stacked bar beside it; measuring
// that showed it does not (the donut is the only printed instance of the score,
// carries the band hue, and is the ENTIRE null rendering — the bar draws
// nothing at all when nothing is gradeable). The real defect was one level
// down, in what the null said.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');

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

// The whole opening tag, however many lines it spans.
function donutTags(src) {
  const out = [];
  const code = stripComments(src);
  const re = /<StandardDonut\b/g;
  let m;
  while ((m = re.exec(code)) !== null) {
    // Walk to the tag's own '>' without being fooled by a '>' inside braces.
    let depth = 0;
    let i = m.index;
    for (; i < code.length; i += 1) {
      const ch = code[i];
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
      else if (ch === '>' && depth === 0) break;
    }
    out.push(code.slice(m.index, i + 1));
  }
  return out;
}

describe('every StandardDonut explains its own null', () => {
  const sites = [];
  for (const f of SOURCES) {
    const src = fs.readFileSync(f, 'utf8');
    if (!src.includes('<StandardDonut')) continue;
    for (const tag of donutTags(src)) sites.push({ file: rel(f), tag });
  }

  it('⛔ the scan still finds the call sites (it cannot go vacuous)', () => {
    // A brace-aware walk that silently stopped matching would make the
    // assertion below pass over nothing.
    assert.ok(sites.length >= 4, `only ${sites.length} StandardDonut call sites found`);
  });

  it('⛔ no call site falls back to the generic reason', () => {
    const missing = sites
      .filter((s) => !/\breason=/.test(s.tag))
      .map((s) => `${s.file} — ${s.tag.replace(/\s+/g, ' ').slice(0, 90)}`);
    assert.deepEqual(
      missing,
      [],
      'these render a hueless ring with no cause:\n  ' + missing.join('\n  ')
    );
  });

  it('⛔ the per-standard reason is ONE definition, not a copy per card', () => {
    // It was a local literal in StandardCard while three siblings had none.
    const shared = stripComments(
      fs.readFileSync(path.join(ROOT, 'lib', 'complianceDonutReason.js'), 'utf8')
    );
    assert.match(shared, /function standardNullReason/);
    assert.match(shared, /module\.exports\s*=\s*\{[^}]*standardNullReason/);

    const card = stripComments(
      fs.readFileSync(path.join(ROOT, 'components', 'compliance', 'StandardCard.js'), 'utf8')
    );
    assert.match(card, /standardNullReason\s*\(/, 'StandardCard must use the shared builder');
    assert.doesNotMatch(
      card,
      /never been audited on this device/,
      'the local copy is back — two cards would drift apart on the same em-dash'
    );
  });

  it('⛔ it distinguishes the two causes, and degrades to neither when it cannot', () => {
    const { standardNullReason } = require('../lib/complianceDonutReason');
    const never = standardNullReason({ total: 0 });
    const allNa = standardNullReason({ total: 12 });
    assert.match(never, /never been audited/);
    assert.match(allNa, /all 12 checks/);
    assert.notEqual(never, allNa);
    // ⛔ An unreadable total must not pick one of the two. `undefined` lets the
    // component's own generic fallback stand, which claims neither cause.
    assert.equal(standardNullReason({ total: null }), undefined);
    assert.equal(standardNullReason(null), undefined);
    assert.equal(standardNullReason({}), undefined);
  });
});
