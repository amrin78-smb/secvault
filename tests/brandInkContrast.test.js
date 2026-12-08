'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

// ⛔ WHITE INK ON THE BRAND FILL IS A DARK-THEME CONTRAST FAILURE, AND THE
// SWEEP THAT FIXED IT CONVERTED TWO OF FOUR SITES.
//
// `--primary` is #098294 in light and #22C1D6 in dark. Plain white on the dark
// value measures 2.17:1 against WCAG 1.4.3's 4.5:1. `--btn-primary-fg` exists
// for this: #FFFFFF in light, #06222B in dark, measured 7.60:1 (app/globals.css
// records the figure). v2.244.14 converted UserMenu and ComplianceViewToggle --
// writing a comment naming 2.17:1 as it went -- and left AppearancePanel and
// StandardTabs on '#fff'. One of those IS the Theme switcher, so the word
// "Dark" was near-illegible in the control used to turn dark mode on.
//
// ⛔ NOTHING COULD SEE IT. tests/buttonContrast.test.js measures the `.btn-*`
// CSS CLASSES; these are inline styles in component source, which no test
// scanned. A guard that measures one of two expression forms is why a
// half-finished sweep reads as a finished one.

const repoRoot = path.join(__dirname, '..');
const WHITE = /^\s*(['"])(#fff|#ffffff|white|rgba?\(\s*255\s*,\s*255\s*,\s*255\s*(,\s*1(\.0+)?\s*)?\))\1\s*$/i;

// ⛔ LINE COMMENTS FIRST, THEN BLOCK COMMENTS. The reverse order lets a `/*`
// living inside a `//` comment open a phantom block that runs to the next real
// `*/` — measured across this repo at 52,339 characters of real code discarded.
// tests/stripOrder.test.js is the guard on that, and the first draft of THIS
// file had the wrong order AND was invisible to it, so it raised the skip count
// instead of failing. Both halves are fixed here rather than the ceiling raised.
//
// ⛔ It BLANKS rather than deletes, so a reported line number still points at
// the real file. A guard that names the wrong line sends the next reader to a
// header comment and gets waived.
function stripComments(src) {
  return src
    .split('\n').map((l) => l.replace(/\/\/[^\n]*/, '')).join('\n')
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ''));
}

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.next' || e.name.startsWith('.')) continue;
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walk(full, out);
    else if (/\.jsx?$/.test(e.name)) out.push(full);
  }
  return out;
}

// Every inline style object that paints itself with the brand fill, paired with
// whatever that same object uses for ink.
function brandFillSites() {
  const sites = [];
  for (const file of walk(path.join(repoRoot, 'components')).concat(walk(path.join(repoRoot, 'app')))) {
    const src = stripComments(fs.readFileSync(file, 'utf8'));
    const lines = src.split('\n');
    lines.forEach((line, i) => {
      if (!/\bbackground(Color)?\s*:/.test(line)) return;
      if (!/var\(--primary(-dark)?\)/.test(line)) return;
      // Same object literal, in practice the adjacent declarations. Bounded so
      // a neighbouring object cannot be read as this one's ink.
      const window = lines.slice(Math.max(0, i - 4), i + 5);
      const inkLine = window.find((l) => /(^|[^-\w])color\s*:/.test(l));
      sites.push({
        file: path.relative(repoRoot, file),
        line: i + 1,
        ink: inkLine ? inkLine.replace(/.*?(^|[^-\w])color\s*:/, '').replace(/,\s*$/, '').trim() : null,
      });
    });
  }
  return sites;
}

describe('⛔ ink on the brand fill must flip with the theme', () => {
  const sites = brandFillSites();

  it('the scan is not vacuous', () => {
    // If this ever drops to zero the assertion below passes over nothing. Four
    // sites are known to exist; the two converted ones alone keep it honest.
    assert.ok(sites.length >= 4, `expected >= 4 brand-fill sites, found ${sites.length}`);
  });

  it('no inline brand fill carries a raw white ink', () => {
    const bad = sites.filter((s) => {
      if (!s.ink) return false;
      // A ternary: check BOTH arms, which is the form the radius guard missed.
      const arms = s.ink.split('?').pop().split(':').map((a) => a.trim()).filter(Boolean);
      return arms.some((a) => WHITE.test(a));
    });
    assert.deepEqual(
      bad.map((b) => `${b.file}:${b.line} -> ${b.ink}`), [],
      'use var(--btn-primary-fg): plain white on the dark theme\'s --primary is 2.17:1',
    );
  });

  it('the two sites v2.244.14 did convert still use the token', () => {
    // Named, so a future edit cannot silently revert them while the scan above
    // stays green by finding no sites at all.
    for (const f of ['components/layout/UserMenu.js', 'components/compliance/ComplianceViewToggle.js',
                     'components/settings/AppearancePanel.js', 'components/compliance/StandardTabs.js']) {
      assert.match(fs.readFileSync(path.join(repoRoot, f), 'utf8'), /var\(--btn-primary-fg\)/,
        `${f} must use --btn-primary-fg on its brand fill`);
    }
  });
});
