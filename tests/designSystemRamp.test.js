// tests/designSystemRamp.test.js
//
// The severity/risk-band ramp, pinned. Two questions, both of which have
// already been answered wrongly in production:
//
//   1. Does every surface agree on what "High" looks like?
//   2. Is the colour it agrees on actually READABLE where it is used?
//
// ⛔ WHY THIS EXISTS. v2.87.0 rewrote the palette and pulled BLUE off the
// severity ramp entirely, because --blue sits one step from --primary teal and
// a severity drawn in the brand hue destroys the one separation the palette is
// built on (CLAUDE.md, "Colour means RISK"). SeverityBadge.js and
// FindingsBarChart.js moved. SIX other places did not, and nothing caught it:
// two fleet pages, a printed compliance report, the risky-rules tab, the risk
// tab and the dashboard widget all kept rendering `medium` BLUE. On
// /devices/[id]/analysis the stale tiles sat DIRECTLY ABOVE the corrected
// chart, colouring the same numbers differently on one screen.
//
// A ramp drifting is invisible to every other check in this repo: it builds,
// it typechecks, it renders, and the wrong colour is a plausible colour.
//
// ⛔ SOURCE-TEXT AND ARITHMETIC ONLY. Nothing here renders a component. The
// maps are read out of the module source (the app is ESM, this runner is
// CommonJS) and the contrast ratios are computed from app/globals.css's own
// token values by the WCAG 2.x formula. That makes the numbers in the comments
// checkable rather than asserted.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const REPO = path.join(__dirname, '..');
const { stripComments } = require('./stripComments');

// ⛔ CSS COMMENTS ARE STRIPPED BEFORE ANY TOKEN IS EXTRACTED, AND THIS GUARD
// HAD TO LEARN THAT THE HARD WAY. The token readers below find a value with
// patterns like /--text-muted:\s*([^;]+)/, which matched the first occurrence
// of the NAME anywhere in the file — including inside a ⛔ comment explaining
// why some element must NOT use that token. v2.217.0 added exactly such a
// comment above `.page-eyebrow` and this suite reported
// `--text-muted should be a hex in dark, got "in light theme --text-muted
// measures 4.27:1 ..."` — i.e. it read a sentence about the token as the
// token's value.
//
// Prose read as code, which is the same defect that made the device-scope
// check believe lib/notificationChannels.js held device data because a comment
// said it did not, and that made the Intent tab test fail on its own comment.
// CSS has one comment form, so one regex covers it. Whitespace is left in
// place so nothing two declarations apart becomes adjacent.
const stripCssComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, ' ');
const read = (rel) => {
  const src = fs.readFileSync(path.join(REPO, rel), 'utf8');
  return rel.endsWith('.css') ? stripCssComments(src) : src;
};

// ── Loading the maps out of ESM source ───────────────────────────────────
// `npm test` is `node --test tests/` with no "type":"module", so these files
// cannot be require()d. They are plain const declarations, so stripping the
// `export` keyword and evaluating is exact, not an approximation.
function loadRamp() {
  const src = read('components/analysis/severityRamp.js').replace(/\bexport\s+const\b/g, 'const');
  const names = [
    'SEVERITY_LABEL',
    'SEVERITY_BADGE_COLOR',
    'SEVERITY_FILL',
    'SEVERITY_TEXT_COLOR',
    'BAND_LABEL',
    'BAND_BADGE_COLOR',
    'BAND_FILL',
  ];
  // eslint-disable-next-line no-new-func
  return new Function(`${src}\nreturn { ${names.join(', ')} };`)();
}

// Pulls a single object literal out of a source file by its const name.
function objectLiteral(src, name) {
  const start = src.indexOf(`const ${name} = {`);
  assert.notEqual(start, -1, `expected a "const ${name} = {" declaration`);
  const open = src.indexOf('{', start);
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) {
        // eslint-disable-next-line no-new-func
        return new Function(`return ${src.slice(open, i + 1)};`)();
      }
    }
  }
  assert.fail(`unbalanced braces reading ${name}`);
}

// ── WCAG 2.x relative luminance / contrast ratio ─────────────────────────
function channel(v) {
  const c = v / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}
function rgb(hex) {
  const h = hex.replace('#', '');
  const full = h.length === 3 ? h.split('').map((c) => c + c).join('') : h;
  return [0, 2, 4].map((i) => parseInt(full.substr(i, 2), 16));
}
function luminance(hex) {
  const [r, g, b] = rgb(hex).map(channel);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const l1 = luminance(a);
  const l2 = luminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
// A --tint-* token is an rgba() over the surface behind it, so the effective
// background has to be composited before it can be measured. Measuring the fg
// against the CARD colour instead would flatter the result.
function composite(rgbaHex, alpha, bgHex) {
  const f = rgb(rgbaHex);
  const b = rgb(bgHex);
  const out = f.map((v, i) => Math.round(v * alpha + b[i] * (1 - alpha)));
  return '#' + out.map((v) => v.toString(16).padStart(2, '0')).join('');
}

// ── globals.css token extraction ─────────────────────────────────────────
// The light values live on bare `:root`, the dark overrides in the
// [data-theme="dark"] block; a token absent from the dark block keeps its
// light value, which is exactly how the cascade resolves it.
function tokens() {
  const css = read('app/globals.css');
  const darkAt = css.indexOf('[data-theme="dark"]');
  assert.notEqual(darkAt, -1, 'expected a [data-theme="dark"] block in globals.css');
  const grab = (text) => {
    const out = {};
    const re = /(--[a-z0-9-]+):\s*([^;]+);/gi;
    let m;
    while ((m = re.exec(text))) out[m[1]] = m[2].trim();
    return out;
  };
  const light = grab(css.slice(0, darkAt));
  const dark = { ...light, ...grab(css.slice(darkAt)) };
  return { light, dark };
}

const HEX = /^#[0-9a-f]{3,8}$/i;
const RGBA = /^rgba\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([\d.]+)\s*\)$/i;

function rgbaToHexAlpha(value) {
  const m = RGBA.exec(value);
  assert.ok(m, `expected an rgba() token, got "${value}"`);
  const hex =
    '#' + [m[1], m[2], m[3]].map((v) => Number(v).toString(16).padStart(2, '0')).join('');
  return { hex, alpha: Number(m[4]) };
}

// ─────────────────────────────────────────────────────────────────────────
// 1. One ramp. Every surface agrees.
// ─────────────────────────────────────────────────────────────────────────

test('the ramp module, SeverityBadge and FindingsBarChart agree on every severity', () => {
  const ramp = loadRamp();
  const badgeMap = objectLiteral(read('components/analysis/SeverityBadge.js'), 'SEVERITY_MAP');
  const chartMap = objectLiteral(read('components/analysis/FindingsBarChart.js'), 'SEVERITY_COLOR');

  for (const sev of ['critical', 'high', 'medium', 'info']) {
    assert.equal(
      ramp.SEVERITY_BADGE_COLOR[sev],
      badgeMap[sev].color,
      `severityRamp.js and SeverityBadge.js disagree on "${sev}" — a badge and a ` +
        'stat tile for the same finding would be different colours'
    );
    assert.equal(
      ramp.SEVERITY_FILL[sev],
      chartMap[sev],
      `severityRamp.js and FindingsBarChart.js disagree on "${sev}" — this is the ` +
        'exact defect the ramp module exists to end: on /devices/[id]/analysis the ' +
        'tiles sit directly above that chart'
    );
    assert.equal(
      ramp.SEVERITY_LABEL[sev],
      badgeMap[sev].label,
      `severityRamp.js and SeverityBadge.js disagree on the LABEL for "${sev}"`
    );
  }
});

test('risk bands reuse the severity ramp for the three shared steps', () => {
  const ramp = loadRamp();
  // A band is a severity seen from the other end. If critical/high/medium ever
  // diverge between the two, a "High" device and a "High" finding stop looking
  // alike and the reader has to learn two colour languages.
  for (const key of ['critical', 'high', 'medium']) {
    assert.equal(ramp.BAND_BADGE_COLOR[key], ramp.SEVERITY_BADGE_COLOR[key], `band "${key}"`);
    assert.equal(ramp.BAND_FILL[key], ramp.SEVERITY_FILL[key], `band fill "${key}"`);
  }
});

// ─────────────────────────────────────────────────────────────────────────
// 2. Blue is off the ramp, and the top two bands are distinguishable.
// ─────────────────────────────────────────────────────────────────────────

test('no severity or band is blue, in any of its three representations', () => {
  const ramp = loadRamp();
  const maps = {
    SEVERITY_BADGE_COLOR: ramp.SEVERITY_BADGE_COLOR,
    SEVERITY_FILL: ramp.SEVERITY_FILL,
    SEVERITY_TEXT_COLOR: ramp.SEVERITY_TEXT_COLOR,
    BAND_BADGE_COLOR: ramp.BAND_BADGE_COLOR,
    BAND_FILL: ramp.BAND_FILL,
  };
  for (const [name, map] of Object.entries(maps)) {
    for (const [key, value] of Object.entries(map)) {
      // 'info' is Badge's blue variant; --blue and --tint-info-* are the raw
      // and text-safe blues. All three are forbidden on a severity.
      assert.notEqual(value, 'info', `${name}.${key} is Badge's BLUE variant`);
      assert.ok(
        !/--blue|tint-info/.test(value),
        `${name}.${key} = "${value}" puts blue back on the ramp; --blue is one step ` +
          'from --primary teal and the palette rewrite pulled it off severity for that reason'
      );
    }
  }
});

test('--sev-low is slate, not blue — the token that keeps the brand hue unambiguous', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    const value = t['--sev-low'];
    assert.ok(HEX.test(value), `--sev-low should be a literal slate hex in ${theme}, got "${value}"`);
    const [r, g, b] = rgb(value);
    // Slate is very slightly blue-leaning by design; a real blue is not.
    // --blue in either theme has b - r > 100, slate has b - r ~= 30.
    assert.ok(
      b - r < 60,
      `--sev-low (${value}) has drifted toward blue in ${theme} theme. Dropping blue ` +
        'out of the severity ramp is what keeps --primary teal from reading as a severity.'
    );
  }
});

test('critical and high are visually distinct in every representation', () => {
  const ramp = loadRamp();
  // On /exposure both returned Badge `danger`, so the most exposed path on the
  // fleet was indistinguishable from the one below it and only the sort order
  // carried the difference.
  assert.notEqual(ramp.SEVERITY_BADGE_COLOR.critical, ramp.SEVERITY_BADGE_COLOR.high);
  assert.notEqual(ramp.SEVERITY_FILL.critical, ramp.SEVERITY_FILL.high);
  assert.notEqual(ramp.SEVERITY_TEXT_COLOR.critical, ramp.SEVERITY_TEXT_COLOR.high);
  assert.notEqual(ramp.BAND_BADGE_COLOR.critical, ramp.BAND_BADGE_COLOR.high);
  // ...and high must not borrow medium's hue either, which is what --yellow on
  // `high` used to do.
  assert.notEqual(ramp.SEVERITY_FILL.high, ramp.SEVERITY_FILL.medium);
  assert.notEqual(ramp.SEVERITY_TEXT_COLOR.high, ramp.SEVERITY_TEXT_COLOR.medium);
});

// ─────────────────────────────────────────────────────────────────────────
// 3. ⛔ THE NOT-MEASURED CASE. The one that regresses silently.
// ─────────────────────────────────────────────────────────────────────────

test('the unmeasured band has NO hue and is never a point on the ramp', () => {
  const ramp = loadRamp();
  // computeRuleRiskBand()'s 'attention': an enabled rule with no finding of its
  // own — "nothing wrong found, but nothing confirming this one is fine". That
  // is not a low severity and not a clean result. Colouring it anywhere on the
  // ramp, in EITHER direction, is a claim SecVault has not earned — the same
  // error as hit_count's old NOT NULL DEFAULT 0, in pixels.
  assert.equal(ramp.BAND_FILL.attention, 'var(--unmeasured)');
  assert.equal(ramp.BAND_BADGE_COLOR.attention, 'muted');
  const rampHues = new Set(Object.values(ramp.SEVERITY_FILL));
  assert.ok(
    !rampHues.has(ramp.BAND_FILL.attention),
    'the unmeasured band has been given a severity hue, which asserts a measurement'
  );
});

// ⛔ Resolves a surface token to a measurable hex. --surface-subtle is an
// opaque hex in light theme and an rgba() white wash in dark, so the dark value
// has to be composited over the card it actually sits on before it can be
// measured. Treating the dark wash as opaque white would flatter every result
// here by several points.
function surfaceHex(t, name) {
  const value = t[name];
  if (HEX.test(value)) return value;
  const { hex, alpha } = rgbaToHexAlpha(value);
  const card = t['--bg-card'];
  assert.ok(HEX.test(card), 'expected --bg-card to be a hex wherever a wash surface is used');
  return composite(hex, alpha, card);
}

// ⛔ THE PAIRING NOBODY WAS CHECKING, and the reason this case exists.
// Every --tint-*/-fg pair is pinned at 4.5:1 below, and --unmeasured was checked
// only for NEUTRALITY (no hue) above — so nothing measured whether the hueless
// state could actually be READ. It could not: #6D7784 on the light
// --surface-subtle was 4.12:1 and #7A8BA1 on the dark one was 4.48:1. Both under
// WCAG 1.4.3's 4.5:1, in opposite themes, for the same reason — the token had
// been eyeballed against --bg-card (4.54:1, a pass) while the chips that use it
// sit on the SUBTLE surface.
//
// That is the worst thing in this product to render unreadable. A number that is
// hard to read is still obviously a number; a faded "Not measured" chip or
// em-dash is indistinguishable from an EMPTY CELL, and an empty cell reads as
// "nothing to report". The whole point of the unmeasured vocabulary is that a
// gap announces itself, so this state needs MORE legibility than a measured one,
// not less.
//
// Both surfaces are checked because both are live call sites: --surface-subtle
// (the .ev-unmeasured strip, the no-status chips, NotMeasuredBar's swatch) and
// --bg-card (a bare NotMeasured em-dash in a table cell).
test('--unmeasured is READABLE on every surface it is used on, in BOTH themes', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    const fg = t['--unmeasured'];
    for (const surface of ['--surface-subtle', '--bg-card']) {
      const bg = surfaceHex(t, surface);
      const ratio = contrast(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `--unmeasured (${fg}) on ${surface} is ${ratio.toFixed(2)}:1 in ${theme} theme, below ` +
          'WCAG 1.4.3’s 4.5:1. An unreadable "not measured" chip is worse than an unreadable ' +
          'number: it reads as an empty cell, i.e. as nothing to report, which is exactly the ' +
          'failed-read-as-a-fact error this state exists to prevent.'
      );
    }
  }
});

test('--unmeasured is a neutral, and --hatch exists for unmeasured graphics', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    const value = t['--unmeasured'];
    assert.ok(HEX.test(value), `--unmeasured should be a hex in ${theme}, got "${value}"`);
    const [r, g, b] = rgb(value);
    // A neutral: no channel may run away from the others. A hue here would let
    // "we could not measure this" read as good news or bad news.
    assert.ok(
      Math.max(r, g, b) - Math.min(r, g, b) < 40,
      `--unmeasured (${value}) has picked up a hue in ${theme} theme`
    );
  }
  assert.ok(light['--hatch'], '--hatch must exist: an unmeasured bar segment or swatch uses it');
});

// ─────────────────────────────────────────────────────────────────────────
// 4. Readable, not just consistent.
// ─────────────────────────────────────────────────────────────────────────

test('SEVERITY_TEXT_COLOR never uses a raw ramp hue', () => {
  const ramp = loadRamp();
  for (const [key, value] of Object.entries(ramp.SEVERITY_TEXT_COLOR)) {
    assert.ok(
      !/--red|--orange|--yellow|--green|--blue|--sev-/.test(value),
      `SEVERITY_TEXT_COLOR.${key} = "${value}" is a raw graphics hue. globals.css ` +
        'measures --yellow at 3.64:1 on white: it clears 1.4.11’s 3:1 for a ' +
        'graphical object and FAILS 1.4.3’s 4.5:1 for text.'
    );
    assert.ok(
      /--tint-[a-z]+-fg|--text-muted|--text-secondary|--text-primary/.test(value),
      `SEVERITY_TEXT_COLOR.${key} = "${value}" is not one of the text-safe tokens`
    );
  }
});

test('every --tint-* / --tint-*-fg pair clears 4.5:1 in BOTH themes', () => {
  const { light, dark } = tokens();
  const surfaces = { light: '#FFFFFF', dark: null }; // dark card resolved below
  surfaces.dark = dark['--bg-card'];
  assert.ok(HEX.test(surfaces.dark), 'expected --bg-card to be a hex in the dark block');

  const names = ['info', 'success', 'warn', 'danger', 'purple', 'teal', 'orange'];
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    for (const name of names) {
      const { hex, alpha } = rgbaToHexAlpha(t[`--tint-${name}`]);
      const fg = t[`--tint-${name}-fg`];
      assert.ok(HEX.test(fg), `--tint-${name}-fg should be a hex in ${theme}`);
      const bg = composite(hex, alpha, surfaces[theme]);
      const ratio = contrast(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `--tint-${name}-fg on --tint-${name} is ${ratio.toFixed(2)}:1 in ${theme} theme, ` +
          'below WCAG 1.4.3’s 4.5:1. These pairs are what the rest of the app relies on ' +
          'for coloured TEXT; if one stops clearing the bar, every caller silently does too.'
      );
    }
  }
});

test('white on a raw --blue fails in dark theme — the reason UpdateNotifier moved off it', () => {
  const { light, dark } = tokens();
  // Not a regression guard on the token (it is a legitimate graphics hue in
  // both themes) but a guard on the REASONING: if --blue ever became dark
  // enough to carry white text, the comment in UpdateNotifier.js would be
  // wrong and someone would rightly revert the fix. It is not close today.
  const onLight = contrast('#FFFFFF', light['--blue']);
  const onDark = contrast('#FFFFFF', dark['--blue']);
  assert.ok(onLight >= 4.5, `white on light --blue is ${onLight.toFixed(2)}:1`);
  assert.ok(
    onDark < 4.5,
    `white on dark --blue is now ${onDark.toFixed(2)}:1. If this ever passes, revisit ` +
      'components/layout/UpdateNotifier.js — it was moved onto --tint-info for this reason.'
  );
});

// ─────────────────────────────────────────────────────────────────────────
// 5. No seventh local map.
// ─────────────────────────────────────────────────────────────────────────

// Every .js source file under the app. Shared by the two scans below so they
// cannot drift apart on which directories they look at.
function sourceFiles() {
  const SKIP = new Set(['node_modules', '.next', '.git', 'tests', 'installer', 'public', 'docs']);
  const files = [];
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (SKIP.has(e.name)) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.js')) files.push(p);
    }
  })(REPO);
  return files;
}

test('no page or component redeclares the ramp with blue on a severity', () => {
  const files = sourceFiles();

  // The exact shapes the six stale copies had. Comments are stripped first so
  // a file DOCUMENTING the old mapping (several deliberately do, to explain
  // what was wrong) is not mistaken for one still rendering it.
  const forbidden = [
    /\bmedium:\s*'info'/,
    /\bmedium:\s*(?:\{[^}]*)?'?var\(--blue\)'?/,
    /\bhigh:\s*'?var\(--yellow\)'?/,
  ];
  const offenders = [];
  for (const file of files) {
    // ⛔ Hand-rolled and BLOCK-FIRST until 2026-12-01 (roadmap row 78). This
    // scan walks 595 source files and 18 of them were genuinely mangled by that
    // order — +57,835 characters of real code now reach these assertions
    // (scripts/dbCheck.js +15,071, lib/feeds/paloalto.js +9,052). Measurement
    // and mechanism: `tests/stripComments.js`'s header.
    const code = stripComments(fs.readFileSync(file, 'utf8'));
    for (const re of forbidden) {
      if (re.test(code)) offenders.push(`${path.relative(REPO, file)} matches ${re}`);
    }
  }
  assert.deepEqual(
    offenders,
    [],
    'a local severity/band map has reintroduced the pre-v2.87.0 ramp. Import from ' +
      'components/analysis/severityRamp.js instead of declaring a new one:\n' +
      offenders.join('\n')
  );
});

// ─────────────────────────────────────────────────────────────────────────
// 6. ⛔ THE SAME RAMP, WEARING A PROP INSTEAD OF A MAP.
// ─────────────────────────────────────────────────────────────────────────
//
// The scan above only ever matched the SHAPES the six stale copies had —
// `medium: 'info'`, `medium: var(--blue)`, `high: var(--yellow)`. A severity
// expressed as a JSX attribute instead of a map entry walked straight past it,
// which is exactly how components/analysis/ObjectsTab.js kept rendering its two
// findings tiles as `color="var(--yellow)"` and `color="var(--blue)"` for a full
// palette rewrite: amber beside blue, side by side, reading as a two-step ramp
// on findings that lib/engines/objectUsage.js assigns NO SEVERITY to at all.
//
// ⛔ SCOPED TO FINDING LABELS ON PURPOSE, and the scope is the whole design of
// this case. --blue and --yellow are legitimate accents for a NEUTRAL COUNT —
// "NAT Enabled", "Memory", "Total Rules", "Sessions" are all raw-hue tiles today
// and all of them are fine, because none of them is a risk level. What is
// forbidden is a raw ramp hue on a tile that counts a NAMED FINDING TYPE, where
// the colour is read as a severity whether or not one was measured. A blanket
// ban on the tokens would flag every metric tile in the app, everyone would
// learn to ignore the failure, and the one real offender would go back to being
// invisible.
//
// Two hues, two different reasons:
//   --blue    v2.87.0 pulled it off findings entirely: it sits one step from
//             --primary teal, and a finding drawn in the brand hue destroys the
//             separation the whole palette is built on.
//   --yellow  the raw graphics form. As the value TEXT of a tile it measures
//             3.64:1 on a card in light theme (StatCard maps the known raw hues
//             to their --tint-*-fg counterparts, but the semantic alias
//             --sev-med is what says what the colour MEANS).
//
// The fix for a hit is never to pick a different raw hue. It is either the
// semantic alias (--sev-med / --sev-high / ...) or, if the engine behind the
// tile does not produce a severity, one accent shared by every tile of that
// kind so no ranking is implied.

// A tile label naming a FINDING TYPE this product's engines actually emit,
// rather than a population or a metric.
const FINDING_TILE_LABEL =
  /^(unused|duplicate|shadow(ed)?|redundant|overly[\s-]?permissive|any[\s-]?any|reorder|risky|violations?|findings?)\b/i;

const RAW_RAMP_PROP = /\bcolor=(?:"(var\(--(?:blue|yellow)\))"|\{\s*'(var\(--(?:blue|yellow)\))'\s*\})/;

// ⛔ AND THE SAME TILE WRITTEN AS A DATA ROW INSTEAD OF AN ELEMENT, which is
// how this case went blind to the one file it was written for.
//
// components/dashboard/RulesetOverview.js builds its tiles as an ARRAY of
// { label, value, color } objects rendered through .map(), so there is no
// `<StatCard label="Unused" color="var(--blue)" />` anywhere in it to match --
// the element scan above found NOTHING in that file, ever. It therefore never
// saw the --blue on "Unused" it exists to catch (hand-fixed in v2.202.0, not
// by this guard), and could not see that the SAME release left `Shadow` and
// `Redundant` on the raw var(--yellow) one line below. A guard that cannot see
// the shape the offender is written in is a guard that cannot fire.
//
// ⛔ SCOPED BY `value:`, NOT BY `label:` ALONE, and the scope is the design.
// A StatCard tile descriptor carries the NUMBER; a chart legend entry does not.
// components/devices/OverviewRuleHygieneCard.js's CATEGORY_DEFS
// ({ key, label, color } -- six deliberately distinct categorical fills,
// including --red on `unused` which the engine files as medium) and
// components/analysis/RuleStatsBarChart.js's bar definitions are legends for a
// CHART, where distinguishable hues are the job and no ranking is read off a
// single swatch. Requiring `value:` separates the two mechanically instead of
// by a filename list. Measured when this was written: 163 object literals in
// the repo carry label+value, and ZERO of them pair a finding label with a raw
// ramp hue -- so this starts green and fails only on a new offender.
const TILE_OBJECT = /\{(?:[^{}]|\{[^{}]*\})*\}/g;
const OBJ_LABEL = /\blabel:\s*'([^']*)'/;
const OBJ_COLOR = /\bcolor:\s*([^,}]*)/;
const RAW_RAMP_VALUE = /var\(--(?:blue|yellow)\)/;

// Every tile DECLARATION in a file, in both syntaxes, as { label, hue, shape }.
// One extractor for both so the two forms cannot drift apart on which labels or
// which hues they consider -- the same reason sourceFiles() is shared.
function tileDeclarations(code) {
  const out = [];
  for (const el of code.match(/<StatCard\b[\s\S]{0,900}?\/>/g) || []) {
    const label = /\blabel="([^"]*)"/.exec(el);
    const hue = RAW_RAMP_PROP.exec(el);
    if (label && hue) out.push({ label: label[1], hue: hue[1] || hue[2], shape: '<StatCard>' });
  }
  for (const obj of code.match(TILE_OBJECT) || []) {
    if (!/\bvalue:/.test(obj)) continue;
    const label = OBJ_LABEL.exec(obj);
    const color = OBJ_COLOR.exec(obj);
    if (!label || !color) continue;
    const hue = RAW_RAMP_VALUE.exec(color[1]);
    if (hue) out.push({ label: label[1], hue: hue[0], shape: '{ label, value, color }' });
  }
  return out;
}

test('no tile counting a named FINDING TYPE wears a raw --blue or --yellow', () => {
  const offenders = [];
  for (const file of sourceFiles()) {
    // ⛔ Hand-rolled and BLOCK-FIRST until 2026-12-01 (roadmap row 78). This
    // scan walks 595 source files and 18 of them were genuinely mangled by that
    // order — +57,835 characters of real code now reach these assertions
    // (scripts/dbCheck.js +15,071, lib/feeds/paloalto.js +9,052). Measurement
    // and mechanism: `tests/stripComments.js`'s header.
    const code = stripComments(fs.readFileSync(file, 'utf8'));

    for (const t of tileDeclarations(code)) {
      if (!FINDING_TILE_LABEL.test(t.label.trim())) continue;
      offenders.push(
        `${path.relative(REPO, file)}: ${t.shape} label="${t.label}" color="${t.hue}"`
      );
    }
  }
  assert.deepEqual(
    offenders,
    [],
    'a findings tile is painted with a raw ramp hue. Blue is off the findings ' +
      'vocabulary entirely (it sits one step from --primary teal); --yellow as a ' +
      'value colour measures 3.64:1 on a card. Use the semantic alias (--sev-med), ' +
      'or one shared accent for every tile of a kind whose engine produces no ' +
      'severity at all:\n' +
      offenders.join('\n')
  );
});

// ⛔ BOTH SYNTAXES ARE ACTUALLY REACHED. Without this the extractor could lose
// one branch (a changed JSX bound, a regex typo) and the suite would stay green
// over a scan that had quietly stopped looking -- which is precisely the way
// the element-only version failed. It asserts the EXTRACTOR sees a tile written
// each way, not that any particular file is clean, so it does not go stale when
// a real call site is fixed.
test('the tile scan sees BOTH an element tile and an array-built tile', () => {
  const asElement = '<StatCard label="Unused" value={3} color="var(--yellow)" />';
  const asObject = "const t = [{ label: 'Unused', value: findings.unused, color: 'var(--yellow)' }];";

  for (const [shape, src] of [['element', asElement], ['object literal', asObject]]) {
    const found = tileDeclarations(src);
    assert.equal(found.length, 1, `the tile scan missed a tile written as an ${shape}`);
    assert.equal(found[0].label, 'Unused');
    assert.ok(/--yellow/.test(found[0].hue), `hue not extracted from the ${shape} form`);
  }

  // And a chart legend entry -- no `value:` -- is deliberately NOT a tile.
  assert.deepEqual(
    tileDeclarations("const d = [{ key: 'redundant', label: 'Redundant Rules', color: 'var(--yellow)' }];"),
    [],
    'a chart legend entry was read as a stat tile; categorical chart fills are ' +
      'not a severity claim and flagging them would train everyone to ignore ' +
      'this failure'
  );
});

// ─────────────────────────────────────────────────────────────────────────
// 7. ⛔ --text-muted IS A CAPTION COLOUR AND NOTHING MEASURED IT.
// ─────────────────────────────────────────────────────────────────────────
//
// Every --tint-*/-fg pair is pinned at 4.5:1 above and --unmeasured is pinned on
// two surfaces, and --text-muted -- the token under every stat caption, table
// heading and hint in the product -- had no guard at all. v2.203.0 then moved
// .stat-label onto it, which took the label from 9.00:1 to 4.506:1 on a white
// card: a PASS, by 0.006, with nothing in the repo measuring the margin. (The
// label has since been moved back to --text-secondary; .stat-sub, .rpt-tile-label
// and .ev-note still sit on --text-muted on --bg-card.)
//
// ⛔ TWO OF ITS SURFACES ARE BELOW 4.5 TODAY AND THIS IS A RATCHET, NOT A PASS.
// Measured, light theme: --text-muted is 4.270:1 on --bg-primary -- which is the
// `th` rule's own background, so every table column heading in light theme is
// under WCAG 1.4.3 -- and 4.085:1 on --surface-subtle. Fixing that means moving
// the token, and --unmeasured already sits at #666F7B for the same reason, so
// the two would collide and that is a palette decision rather than a bug sweep.
// Reported, not fixed. What is pinned here is that it may not get WORSE: the
// floors below are the measured values, so lightening --text-muted fails the
// build and the message says what the target is.
test('--text-muted is legible where captions actually sit, and never gets worse', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    const fg = t['--text-muted'];
    assert.ok(HEX.test(fg), `--text-muted should be a hex in ${theme}, got "${fg}"`);

    // The surface .stat-sub / .rpt-tile-label / .ev-note are drawn on. A hard
    // 4.5:1 floor: this one is a real pass in both themes.
    const card = contrast(fg, t['--bg-card']);
    assert.ok(
      card >= 4.5,
      `--text-muted (${fg}) on --bg-card is ${card.toFixed(3)}:1 in ${theme} theme, below ` +
        "WCAG 1.4.3's 4.5:1. Every stat caption and report-tile label in the product is " +
        'drawn in this token on a card; it is the one surface where it has margin, and ' +
        'the margin is 0.006 in light theme — do not spend it.'
    );

    // RATCHET floors: measured 2026-10-28, and in LIGHT theme both are BELOW
    // 4.5 and reported rather than fixed. They must not regress while the
    // palette decision is outstanding. Each is the measured ratio less 0.01, so
    // the floor cannot be tripped by float noise in the last printed digit --
    // measured light 4.270 / 4.085, dark 6.199 / 5.029.
    const floors = theme === 'light'
      ? { '--bg-primary': 4.26, '--surface-subtle': 4.07 }
      : { '--bg-primary': 6.18, '--surface-subtle': 5.01 };
    for (const [surface, floor] of Object.entries(floors)) {
      const ratio = contrast(fg, surfaceHex(t, surface));
      assert.ok(
        ratio >= floor,
        `--text-muted (${fg}) on ${surface} is ${ratio.toFixed(3)}:1 in ${theme} theme, worse ` +
          `than the ${floor}:1 measured when this guard was written. In light theme this token ` +
          'is ALREADY under 4.5:1 on both of these surfaces — `th` sets ' +
          '`color: var(--text-muted); background: var(--bg-primary)`, so table headings are the ' +
          'live case — and the fix is to darken the token, which collides with --unmeasured ' +
          '(#666F7B) and needs a palette decision. Until then it may not get worse.'
      );
    }
  }
});

// ── 7. ⛔ THE RAMP ON `color:` IS ALWAYS TEXT, AND 1.4.3 WANTS 4.5:1 ──────
//
// Case 6 above asks what a hue MEANS on a metric tile. This asks something
// narrower and purely mechanical: `color` is the one CSS property that paints
// text and nothing else, so a raw ramp token on `color:` is small body text in
// a hue measured at 3.29-3.64:1 in the DEFAULT light theme. `fill`, `stroke`
// and `background` are graphical objects, where 1.4.11's 3:1 applies and the
// same tokens pass — which is why the donut's segments, the trend chart's
// strokes and the hygiene legend's swatches are all correctly out of scope.
//
// ⛔ MEASURED 2026-11-14 ON 22 SITES ACROSS 11 FILES, and the enumeration is
// the interesting part. The row that raised this (roadmap 44) quoted
// "--orange 3.63:1 and --yellow 3.64:1" on WHITE. Those are the BEST cases:
// the same tokens measure 3.45/3.44 on --bg-primary and 3.30/3.29 on
// --surface-subtle, and most of these sites sit inside a card on one of those.
//
// ⛔ AND THE FIRST ENUMERATION MISSED TWO, BECAUSE IT GREPPED FOR A LITERAL.
// `color: 'var(--yellow)'` finds the unconditional form and not
// `color: h.ingest.backlog > 0 ? 'var(--yellow)' : undefined`, which is the
// same failure behind a ternary — ServerHealthWidgets.js:240 and :266. This
// guard reads the whole value expression, so a hue reached by any branch
// counts. That is also why it is a guard and not a one-off sweep.
//
// ⛔ A CSS-SHAPED OBJECT, NOT A `style={{...}}` ATTRIBUTE, and the scope had to
// be this to see the worst offenders. The four `cvssStyle()` helpers RETURN
// `{ color: 'var(--yellow)', fontWeight: 600 }` and are applied as
// `style={cvssStyle(x)}`, so an attribute-scoped scan finds none of them —
// and they paint the CVSS score for the whole 7.0-8.9 HIGH band, where the
// band boundary IS a contrast boundary because >= 9 gets the passing --red.
// A config row like `{ key: 'shadow', label: 'Shadow Rules', color: ... }`
// carries no CSS property and is skipped; requiring a CSS sibling separates
// the two mechanically rather than by a filename list.
const RAMP_ON_TEXT = /var\(--(?:yellow|orange|sev-med|sev-high|teal)\)/;

// Any CSS property that would only ever appear in a style object. `color` is
// deliberately NOT in this list — an object whose ONLY key is `color` still
// counts, and including it would make every config row match.
const CSS_SIBLING =
  /\b(?:fontSize|fontWeight|fontFamily|lineHeight|letterSpacing|textAlign|textDecoration|textTransform|margin|marginTop|marginBottom|marginLeft|marginRight|padding|paddingTop|paddingBottom|paddingLeft|paddingRight|display|flex|gap|whiteSpace|fontVariantNumeric|opacity|border|borderRadius|width|height)\s*:/;

// WCAG 1.4.3 exempts large text at 3:1 — 24px, or 18.66px bold. A style object
// declaring one of those is allowed the raw hue: components/settings/
// UpdatePanel.js paints a 40px ⚠ glyph, which is large text by any reading.
const LARGE_PX = /\bfontSize:\s*(\d+)/;
const LARGE_TOKEN = /\bfontSize:\s*'var\(--text-(?:2xl|3xl)\)'/;

// ⛔ NAMED EXEMPTIONS WITH A REASON EACH, never a silent skip — the convention
// deviceScopeCoverage.js's TRANSITIVE_ALLOWED follows. Empty today: every site
// the first run found was fixed rather than exempted.
const RAMP_TEXT_ALLOWED = Object.freeze({});

// Every `color:` property in a file, with the value expression and the object
// it sits in. Brace-depth aware so a nested object does not leak siblings.
function colorDeclarations(code) {
  const out = [];
  const re = /\bcolor:\s*/g;
  let m;
  while ((m = re.exec(code)) !== null) {
    // The value runs to the next comma or closing brace at depth 0.
    let i = m.index + m[0].length;
    let depth = 0;
    let quote = null;
    const start = i;
    for (; i < code.length; i += 1) {
      const c = code[i];
      if (quote) { if (c === quote && code[i - 1] !== '\\') quote = null; continue; }
      if (c === "'" || c === '"' || c === '`') { quote = c; continue; }
      if (c === '(' || c === '{' || c === '[') { depth += 1; continue; }
      if (c === ')' || c === ']') { depth -= 1; continue; }
      if (c === '}') { if (depth === 0) break; depth -= 1; continue; }
      if (c === ',' && depth === 0) break;
    }
    const value = code.slice(start, i);
    // The enclosing object: back out to the nearest unmatched '{'.
    let j = m.index;
    let up = 0;
    for (; j >= 0; j -= 1) {
      if (code[j] === '}') up += 1;
      else if (code[j] === '{') { if (up === 0) break; up -= 1; }
    }
    const objEnd = code.indexOf('}', i) === -1 ? code.length : i;
    const object = code.slice(Math.max(0, j), Math.max(objEnd, i) + 1);
    out.push({ value, object, line: code.slice(0, m.index).split('\n').length });
  }
  return out;
}

test('a severity-ramp hue is never the `color` of small body text', () => {
  const { stripComments } = require('./stripComments');
  const offenders = [];

  for (const file of sourceFiles()) {
    const rel = path.relative(REPO, file);
    if (RAMP_TEXT_ALLOWED[rel]) continue;
    // keepLines so the reported line number matches the real file — see the
    // note on stripComments itself for the 78-line drift that prompted it.
    const code = stripComments(fs.readFileSync(file, 'utf8'), { keepLines: true });
    for (const d of colorDeclarations(code)) {
      if (!RAMP_ON_TEXT.test(d.value)) continue;
      // A config row (no CSS sibling and more than just `color`) is not a style.
      const onlyColor = !/\b(?:key|label|value|id|name|slug)\s*:/.test(d.object);
      if (!CSS_SIBLING.test(d.object) && !onlyColor) continue;
      // Large text is allowed the raw hue at 3:1.
      const px = LARGE_PX.exec(d.object);
      if ((px && Number(px[1]) >= 24) || LARGE_TOKEN.test(d.object)) continue;
      offenders.push(`${rel}:${d.line}  ${RAMP_ON_TEXT.exec(d.value)[0]}`);
    }
  }

  assert.deepEqual(
    offenders, [],
    'these paint small body text in the raw severity ramp, which measures '
    + '3.29-3.64:1 in the DEFAULT light theme and fails WCAG 1.4.3 (4.5:1). Use the '
    + 'contrast-safe counterpart StatCard already maps to — var(--yellow)/var(--sev-med) '
    + '-> var(--tint-warn-fg), var(--orange)/var(--sev-high) -> var(--tint-orange-fg) — or, '
    + 'if the sentence says SecVault COULD NOT MEASURE something, var(--unmeasured), which '
    + 'is hueless by construction and is what components/ui/NotMeasured.js requires:\n  '
    + offenders.join('\n  ')
  );
});

// ⛔ AND THE REPLACEMENT TOKENS ARE PINNED ON A PLAIN SURFACE, WHICH IS NOT
// WHAT THE PAIR TEST ABOVE MEASURES. That one puts each --tint-*-fg on its own
// --tint-* WASH — the tinted chip. The 24 sites fixed in v2.228.7 put these
// tokens on an ordinary card or page ground with no wash behind them, so the
// property the fix actually depends on was unguarded: if --tint-warn-fg were
// ever lightened to suit its wash, every one of those sentences would quietly
// drop back under 4.5:1 while the pair test stayed green.
test('the contrast-safe ramp counterparts are readable as plain text, BOTH themes', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    for (const name of ['warn', 'orange', 'danger']) {
      const fg = t[`--tint-${name}-fg`];
      for (const surface of ['--bg-card', '--bg-primary', '--surface-subtle']) {
        const ratio = contrast(fg, surfaceHex(t, surface));
        assert.ok(
          ratio >= 4.5,
          `--tint-${name}-fg (${fg}) on ${surface} is ${ratio.toFixed(2)}:1 in ${theme} theme, `
          + 'below WCAG 1.4.3’s 4.5:1. This is the token the severity ramp is remapped to for '
          + 'TEXT — by StatCard’s TEXT_SAFE_VALUE and by 13 pages and components directly — so '
          + 'if it stops clearing the bar on a plain surface, every one of those silently does.'
        );
      }
    }
  }
});

// ─────────────────────────────────────────────────────────────────────────
// ⛔ THE RETIRED BRAND HEX, REPO-WIDE (v2.228.12)
// ─────────────────────────────────────────────────────────────────────────
//
// tests/loginPage.test.js has asserted `doesNotMatch(src, /#C8102E|200,16,46/)`
// since v2.87.0 — but its scope is THE LOGIN PAGE, so the literal survived
// everywhere else with the rule written down AND a test for it in the repo.
//
// Found 2026-11-14: components/layout/UserMenu.js:76 drew the account avatar
// with `background: 'var(--primary)'` (teal) and
// `boxShadow: '0 2px 6px rgba(200,16,46,0.4)'` — #C8102E, the shared-suite red
// --primary USED to be. The fill was migrated and the shadow tuned to the old
// hue was not, so a teal circle sat in a red halo on every authenticated page.
// A narrow guard is what let a half-done migration through: the one file it
// watched was clean.
const RETIRED_BRAND = /#C8102E|\b200\s*,\s*16\s*,\s*46\b/i;

test('⛔ the RETIRED suite red #C8102E appears nowhere in live source, repo-wide', () => {
  const { stripComments } = require('./stripComments');
  const offenders = [];

  for (const file of sourceFiles()) {
    const code = stripComments(fs.readFileSync(file, 'utf8'), { keepLines: true });
    const m = RETIRED_BRAND.exec(code);
    if (m) {
      offenders.push(`${path.relative(REPO, file)}:${code.slice(0, m.index).split('\n').length}  ${m[0]}`);
    }
  }

  // ⛔ THE STYLESHEET TOO, with CSS comments stripped. globals.css names the
  // hex TWICE in prose — "Before this rewrite --primary was #C8102E" and "AND
  // THE OLD BRAND PANEL GLOWED SUITE RED (rgba(200,16,46,.14))" — which is the
  // prose-read-as-code trap this file's own stripCssComments note records. The
  // history must stay readable; only live declarations are forbidden.
  const css = read('app/globals.css');
  const cm = RETIRED_BRAND.exec(css);
  if (cm) offenders.push(`app/globals.css  ${cm[0]}`);

  assert.deepEqual(
    offenders, [],
    'v2.87.0 moved --primary off the shared suite red precisely so red could mean '
    + 'DANGER and nothing else. A surviving #C8102E / rgba(200,16,46,…) spends the '
    + "product's one risk hue on decoration, and is usually half a migration: the "
    + 'element was moved to var(--primary) and a shadow, glow or wash tuned to the old '
    + 'value was left behind:\n  ' + offenders.join('\n  ')
  );
});

// ⛔ MEASURING SOMETHING. The scan above is worth nothing if the pattern cannot
// match or the file list is empty, and both have happened to guards in this
// suite. It is proved against a synthetic string and a real file count.
test('the retired-hex scan can actually fire', () => {
  assert.ok(sourceFiles().length > 100, 'the repo-wide file list came back short');
  assert.match("boxShadow: '0 2px 6px rgba(200,16,46,0.4)'", RETIRED_BRAND);
  assert.match('color: #c8102e;', RETIRED_BRAND);
  // ⛔ AND IT MUST NOT FIRE ON A LOOK-ALIKE. `rgba(200,160,46)` and a
  // 200px/16px/46px geometry triple are not the brand hex; a guard that cries
  // wolf gets waived and the check stops happening.
  assert.doesNotMatch('rgba(200,160,46,0.4)', RETIRED_BRAND);
  assert.doesNotMatch('padding: 200px 16px 46px', RETIRED_BRAND);
  assert.doesNotMatch('rgba(1200,16,460,0.4)', RETIRED_BRAND);
});

// ─────────────────────────────────────────────────────────────────────────
// ⛔ THE BRAND HUE IS NOT A POINT ON ANY SCORE RAMP (v2.228.12)
// ─────────────────────────────────────────────────────────────────────────
//
// `--accent-teal: var(--primary)` in globals.css — measured byte-identical in
// both themes (#098294 light, #22C1D6 dark). --primary is the token reserved
// for "this is interactive", so a score drawn in it reads as a link.
//
// components/dashboard/ComplianceStandardsBreakdown.js declared its own
// four-band ramp returning `var(--accent-teal)` for 75-89, i.e. a standard
// scoring 82% was drawn in exactly the colour of the "Compare devices" link at
// the bottom of the same card. It also disagreed with the CANONICAL banding
// beside it: app/(dashboard)/page.js renders ComplianceScoreWidget and that
// component as SIBLINGS in one `dashboard-widget-grid`, both listing the same
// five STANDARDS with a per-standard percentage, so 55% was a RED badge in one
// and a YELLOW bar in the other on one screen.
test('--accent-teal really is --primary, in both themes', () => {
  const { light, dark } = tokens();
  for (const [theme, t] of [['light', light], ['dark', dark]]) {
    assert.equal(
      t['--accent-teal'], 'var(--primary)',
      `--accent-teal no longer aliases --primary in ${theme}; if it has become its own `
      + 'hue, the tests below reason about the wrong thing'
    );
  }
});

test('⛔ no score-band helper returns the brand hue, and none redeclares the bands', () => {
  const { stripComments } = require('./stripComments');
  const BRAND = /var\(--(?:primary|primary-dark|primary-light|accent-teal)\)/;
  const offenders = [];
  const localBands = [];

  for (const file of sourceFiles()) {
    const rel = path.relative(REPO, file);
    // The canonical definition itself, and the login page's own brand styling.
    if (rel === 'components/compliance/ComplianceMatrix.js') continue;
    const code = stripComments(fs.readFileSync(file, 'utf8'), { keepLines: true });
    // A score-band helper is a function whose body is a ladder of percentage
    // comparisons returning colours. Match the ladder, not a function name.
    const re = /if\s*\(\s*(?:pct|score|scorePct|percent)\b[^)]*[<>]=?\s*\d+\s*\)\s*return\s*([^;]+);/g;
    let m;
    while ((m = re.exec(code)) !== null) {
      const line = code.slice(0, m.index).split('\n').length;
      localBands.push(`${rel}:${line}`);
      if (BRAND.test(m[1])) offenders.push(`${rel}:${line}  ${BRAND.exec(m[1])[0]}`);
    }
  }

  assert.deepEqual(
    offenders, [],
    'a score band resolves to the BRAND hue. --accent-teal IS var(--primary), the token '
    + 'reserved for "this is interactive" — CLAUDE.md\'s "Colour means RISK" exists so red '
    + 'is danger and teal is affordance. A percentage is neither:\n  ' + offenders.join('\n  ')
  );

  // ⛔ AND THE "WE COULD NOT MEASURE THIS" CASE. If the ladder pattern matches
  // nothing at all, the assertion above passed over an empty set — a guard that
  // cannot fire, which is exactly how the teal survived. There must still be at
  // least one real percentage ladder in the repo for this scan to be reading
  // anything; if every one is gone, re-derive the pattern rather than enjoying
  // the green tick.
  assert.ok(
    localBands.length > 0,
    'the percentage-ladder pattern matched NOTHING repo-wide, so this scan measured '
    + 'nothing. Either every score-band helper has been removed or they are now spelled '
    + 'in a way this pattern cannot see — re-derive it before trusting the result above'
  );
});

test('⛔ ComplianceStandardsBreakdown uses ComplianceMatrix\'s bands, not its own', () => {
  const { stripComments } = require('./stripComments');
  const rel = 'components/dashboard/ComplianceStandardsBreakdown.js';
  const src = stripComments(fs.readFileSync(path.join(REPO, rel), 'utf8'), { keepLines: true });

  assert.match(
    src, /import \{[^}]*\bscoreColor\b[^}]*\bSCORE_COLOR_VAR\b[^}]*\} from '\.\.\/compliance\/ComplianceMatrix'/,
    `${rel} no longer imports the canonical banding. ComplianceMatrix exports scoreColor `
    + '"so the per-device page can reuse the same bands instead of re-deriving the cut '
    + 'points a second time" — and that file\'s header already records what a local copy '
    + 'of its OTHER export (STANDARDS) cost'
  );
  assert.equal(
    /if\s*\(\s*pct\s*>=?\s*\d+\s*\)\s*return/.test(src), false,
    `${rel} has reintroduced a local percentage ladder. It sits in the same `
    + 'dashboard-widget-grid as ComplianceScoreWidget, listing the same five standards, '
    + 'so two ladders put two colours on one number side by side'
  );

  // ⛔ A FILL AND A LABEL HAVE DIFFERENT CONTRAST FLOORS, and `toneFor` was
  // used for both: the 16px/700 percentage AND the bar fill. 16px bold is NOT
  // large text (the 1.4.3 exemption starts at 18.66px bold), and --yellow
  // measures 3.64:1 on --bg-card in the DEFAULT light theme.
  assert.match(src, /function barFillFor\(/, `${rel}: the bar fill no longer has its own helper`);
  assert.match(src, /function textToneFor\(/, `${rel}: the label no longer has its own helper`);
  const textMap = objectLiteral(src, 'SCORE_TEXT_COLOR');
  const { light, dark } = tokens();
  for (const [band, value] of Object.entries(textMap)) {
    assert.ok(
      !/var\(--(?:green|yellow|red|orange|sev-)/.test(value),
      `SCORE_TEXT_COLOR.${band} = "${value}" is a RAW ramp hue on 16px bold text`
    );
    for (const [theme, t] of [['light', light], ['dark', dark]]) {
      const hex = surfaceHex(t, value.replace(/^var\(|\)$/g, '')) || t[value.replace(/^var\(|\)$/g, '')];
      const ratio = contrast(hex, surfaceHex(t, '--bg-card'));
      assert.ok(
        ratio >= 4.5,
        `SCORE_TEXT_COLOR.${band} (${value} = ${hex}) is ${ratio.toFixed(2)}:1 on --bg-card `
        + `in ${theme} theme, below WCAG 1.4.3's 4.5:1`
      );
    }
  }
});

// ─────────────────────────────────────────────────────────────────────────
// ⛔ THE EVIDENCE AXIS BORROWS NO SEVERITY HUE (v2.228.12)
// ─────────────────────────────────────────────────────────────────────────
//
// CLAUDE.md: "Severity answers 'how bad is this'; evidence answers 'how well do
// we know it' … the proof affordance may not borrow from the severity ramp at
// all." VpnDetections' STATUS_BADGE.measured was `color: 'success'` — badge
// green, the ramp's own good end — on a chip that says only that SecVault had
// enough baseline to LOOK. detectionCard() renders it immediately LEFT of
// `<Badge color="danger">N findings</Badge>`, so a credential-spray panel
// opened with a green chip the eye reads first.
//
// ⛔ VIOLET WAS REFUSED. --evidence/.ev-* belong to the evidence axis and
// CLAUDE.md then says "Nothing else in the app is violet"; a `purple` Badge
// here would be that second violet thing, and this chip opens no drawer.
test('⛔ no detection STATUS badge wears a severity hue — measured included', () => {
  const src = read('components/vpn/VpnDetections.js');
  const map = objectLiteral(src, 'STATUS_BADGE');
  const SEVERITY_VARIANTS = new Set(['success', 'danger', 'warning', 'info', 'orange']);
  for (const [status, entry] of Object.entries(map)) {
    assert.equal(
      SEVERITY_VARIANTS.has(entry.color), false,
      `STATUS_BADGE.${status} = "${entry.color}" paints the EVIDENCE axis with the `
      + 'severity ramp. Being able to measure something is neither good news nor bad '
      + 'news; it is a statement about our reach, and a green chip beside a red findings '
      + 'count is read as an all-clear'
    );
    // Violet is reserved for .ev-*/EvidenceMark and nothing else may claim it.
    assert.notEqual(
      entry.color, 'purple',
      `STATUS_BADGE.${status} took violet, which CLAUDE.md reserves for the .ev-* `
      + 'evidence mark alone — a second violet thing stops the mark being learnable'
    );
  }
  // ⛔ THE "WE COULD NOT MEASURE THIS" STATES ARE STILL PRESENT AND STILL
  // DISTINGUISHABLE BY WORDS. Hueless is correct; indistinguishable is not, and
  // with every chip now muted the LABEL is the only thing separating them.
  const labels = Object.values(map).map((e) => e.label);
  assert.equal(new Set(labels).size, labels.length,
    'two detection statuses now share a label AND a hue, so they are indistinguishable');
  assert.ok(map.insufficient_baseline && map.no_data,
    'the two gap states are gone; "we have never seen this" and "this user has never '
    + 'done this" are separate code paths and must stay separately labelled');
});
