// tests/designTokenScale.test.js
//
// The four token SCALES — radius, type, series colour and the on-dark shell
// text family — asserted as scales rather than as individual values.
//
// ⛔ WHY THIS EXISTS (v2.244.14, roadmap 89j). tests/designSystemRamp.test.js
// has pinned the severity ramp's arithmetic for a long time and there was no
// equivalent for anything else, so three scales drifted at once and nothing in
// the repository could see it:
//
//   • ~45 small graphics hardcoded border-radius 1/2/3/4px, which silently
//     opted every one of them out of Settings → Appearance → square corners;
//   • --radius-lg was MISSING from the square-corners block for its whole
//     life, so one more token was defeated even where the literal was not;
//   • 10px text existed at 23 call sites with no name, 11/22/24/26/40px were
//     scattered beside it, and 22 and 40 were exact duplicates of tokens;
//   • FOURTEEN distinct white alphas served as a secondary text scale on the
//     non-flipping shell grounds, EIGHT of the nineteen sites below WCAG
//     1.4.3's 4.5:1 and one below 1.4.11's 3:1;
//   • CPU was drawn in --red as a "series" colour, with a source comment
//     saying so, on the palette whose first rule is that red means danger.
//
// ⛔ COMMENTS ARE STRIPPED BEFORE EVERY SCAN AND THAT IS LOAD-BEARING, NOT
// HYGIENE. The comments written for this very change quote the defects they
// describe — components/topology/PathQueryTab.js's header contains the literal
// text `padding: '6px 10px'` and `borderRadius: 'var(--radius)'` while
// explaining why those are gone, and globals.css's --radius-bar block contains
// "border-radius 1/2/3/4px". A raw scan reads the explanation as the offence,
// which is the trap this repo has now walked into four separate times.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');
const CSS_PATH = path.join(REPO, 'app/globals.css');
const RAW_CSS = fs.readFileSync(CSS_PATH, 'utf8');
const CSS = RAW_CSS.replace(/\/\*[\s\S]*?\*\//g, '');

// ── WCAG 2.x, the same eight lines of published spec the sibling design tests
//    carry. Deliberately not shared: a helper module two test files import is a
//    thing one edit can quietly break for both at once.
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
function compositeWhite(alpha, groundHex) {
  const b = rgb(groundHex);
  return '#' + b.map((c) => Math.round(255 * alpha + c * (1 - alpha)))
    .map((v) => v.toString(16).padStart(2, '0')).join('').toUpperCase();
}

const AA_TEXT = 4.5;      // WCAG 1.4.3, normal-size text
const AA_GRAPHIC = 3.0;   // WCAG 1.4.11, a UI component's visual boundary

function block(selector) {
  const i = CSS.indexOf(selector + ' {');
  assert.notEqual(i, -1, `expected a "${selector} {" block in globals.css`);
  const end = CSS.indexOf('\n}', i);
  assert.notEqual(end, -1, `expected "${selector}" to be closed`);
  return CSS.slice(i, end);
}
function declsIn(text, prefix) {
  const out = {};
  const re = new RegExp(`(${prefix}[a-z0-9-]*):\\s*([^;]+);`, 'gi');
  let m;
  while ((m = re.exec(text))) out[m[1]] = m[2].trim();
  return out;
}

// Every live JS source file, comment-stripped.
function sources() {
  const out = [];
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.js')) out.push([path.relative(REPO, p), stripComments(fs.readFileSync(p, 'utf8'))]);
    }
  };
  walk(path.join(REPO, 'app'));
  walk(path.join(REPO, 'components'));
  assert.ok(out.length > 200, `expected to scan the app; found only ${out.length} files`);
  return out;
}
const SOURCES = sources();

// ════════════════════════════════════════════════════════════════════════════
// 1. THE RADIUS SCALE AND THE CORNERS SWITCH
// ════════════════════════════════════════════════════════════════════════════

test('⛔ EVERY radius token is flattened by the square-corners switch', () => {
  const root = declsIn(block(':root'), '--radius');
  const square = declsIn(block(':root[data-corners="square"]'), '--radius');
  const names = Object.keys(root);
  assert.ok(names.length >= 5, `expected the radius scale in :root, found ${names.join(', ')}`);

  for (const name of names) {
    assert.ok(
      Object.prototype.hasOwnProperty.call(square, name),
      `${name} is defined in :root and NOT flattened by [data-corners="square"]. That is ` +
        'the defect v2.244.14 found in --radius-lg, which sat outside the switch for its ' +
        'whole life: the one surface using it (the idle-timeout modal, which appears ' +
        'unbidden over whatever you were reading) stayed rounded on a page the operator ' +
        'had asked to square. Add it to the switch, or state here why it is exempt.'
    );
    assert.equal(
      square[name], '0',
      `${name} is in the square-corners block but is not 0 — it is "${square[name]}"`
    );
  }
  // From the other end: the switch may not name a token :root never defined.
  for (const name of Object.keys(square)) {
    assert.ok(names.includes(name), `[data-corners="square"] flattens ${name}, which :root does not define`);
  }
});

test('⛔ no stylesheet rule hardcodes a radius, so the switch cannot be bypassed', () => {
  const offenders = [];
  for (const m of CSS.matchAll(/border-radius:\s*([^;]+);/g)) {
    for (const part of m[1].trim().split(/\s+/)) {
      if (part === '0' || part === '50%' || /^var\(--radius[a-z-]*\)$/.test(part)) continue;
      offenders.push(m[1].trim());
      break;
    }
  }
  // The documented exemptions are TRUE CIRCLES ONLY (status dots, avatars):
  // squaring a circle reads as a rendering bug rather than a style.
  assert.deepEqual(
    offenders, [],
    `app/globals.css hardcodes a radius: ${offenders.join(' | ')}. --radius, --radius-sm, ` +
      '--radius-pill, --radius-lg and --radius-bar all flatten under the corners switch ' +
      'and a literal does not. 50% (a true circle) and 0 are the only allowed literals.'
  );
});

test('⛔ no component hardcodes a radius either — the 45-site drift this closed', () => {
  const tokens = Object.keys(declsIn(block(':root'), '--radius'));
  const offenders = [];
  for (const [file, code] of SOURCES) {
    // ⛔ READ EVERY LITERAL IN THE VALUE EXPRESSION, AND NOTHING ELSE.
    // This used to be /borderRadius:\s*('([^']*)'|`([^`]*)`|(\d+))/, which
    // cannot match a TERNARY — and exactly one literal survived the v2.244.14
    // sweep because of it: `borderRadius: h >= 6 ? '4px 4px 0 0' : 0` in
    // IndicatorMatchTrend.js, a file that same commit edited, defeating the
    // corners switch on the match-trend bar caps.
    //
    // ⛔ AND THE OBVIOUS WIDENING — grab everything up to the next comma — IS
    // WRONG IN THE OTHER DIRECTION. It swallows trailing JSX (`' }}>`) and the
    // ternary's CONDITION (`h >= 6`), reporting five offenders that are all
    // correct code. A guard that cries wolf gets waived and then the check
    // stops happening. So: walk the expression to its real end, then test only
    // its STRING and NUMBER literals; identifiers and operators are not values.
    for (const at of [...code.matchAll(/borderRadius:/g)].map((m) => m.index)) {
      let i = at + 'borderRadius:'.length;
      let depth = 0;
      let quote = null;
      let expr = '';
      for (; i < code.length; i += 1) {
        const c = code[i];
        if (quote) {
          expr += c;
          if (c === quote && code[i - 1] !== '\\') quote = null;
          continue;
        }
        if (c === "'" || c === '"' || c === '`') { quote = c; expr += c; continue; }
        if ('([{'.includes(c)) depth += 1;
        if (')]}'.includes(c)) { if (depth === 0) break; depth -= 1; }
        if ((c === ',' || c === '\n') && depth === 0) break;
        expr += c;
      }
      if (expr.includes('${')) continue;            // interpolated, not a literal
      // ⛔ IN A TERNARY ONLY THE ARMS ARE VALUES. `h >= 6 ? '...' : 0` carries a
      // bare 6 in its CONDITION, and counting that reported correct code as a
      // hardcoded radius — the cry-wolf half of this guard's own history.
      // `?.` and `??` are not ternaries.
      const q = expr.search(/\?(?![.?])/);
      if (q !== -1) expr = expr.slice(q + 1);
      const literals = [...expr.matchAll(/'([^']*)'|"([^"]*)"|`([^`]*)`/g)]
        .map((m) => m[1] ?? m[2] ?? m[3]);
      // A bare number is a literal too, but only outside any quoted run.
      const bare = expr.replace(/'[^']*'|"[^"]*"|`[^`]*`/g, ' ')
        .match(/(?<![\w.])\d+(?:px|%)?(?![\w.])/g) || [];
      for (const raw of literals.concat(bare)) {
        let bad = false;
        for (const part of String(raw).trim().split(/\s+/).filter(Boolean)) {
          if (part === '0' || part === '50%') continue;
          const tok = /^var\(\s*(--[a-z0-9-]+)\s*\)$/.exec(part);
          if (tok && tokens.includes(tok[1])) continue;
          bad = true;
          break;
        }
        if (bad) { offenders.push(`${file}: ${raw}`); break; }
      }
    }
  }
  assert.deepEqual(
    offenders, [],
    'these hardcode a radius and so ignore Settings → Appearance → square corners:\n  ' +
      offenders.join('\n  ') +
      '\n--radius-bar (3px) exists for 4-10px tall graphics — progress tracks, legend ' +
      'swatches, heatmap cells — which is what --radius-sm (6px) is wrong for.'
  );
});

// ════════════════════════════════════════════════════════════════════════════
// 2. THE TYPE SCALE AND ITS FLOOR
// ════════════════════════════════════════════════════════════════════════════

test('⛔ --text-2xs is the FLOOR of the type scale and nothing is smaller', () => {
  const scale = declsIn(block(':root'), '--text-');
  const px = Object.entries(scale)
    .filter(([, v]) => /^[\d.]+px$/.test(v))
    .map(([k, v]) => [k, parseFloat(v)]);
  assert.ok(px.length >= 8, `expected the type ramp, found ${px.map(([k]) => k).join(', ')}`);
  const smallest = px.reduce((a, b) => (b[1] < a[1] ? b : a));
  assert.equal(
    smallest[0], '--text-2xs',
    `the smallest step in the ramp is ${smallest[0]} (${smallest[1]}px), not --text-2xs. ` +
      '--text-2xs is documented as the floor; a smaller step needs that sentence changed first.'
  );
  assert.equal(smallest[1], 10, `--text-2xs is ${smallest[1]}px; the floor is 10px`);
});

test('⛔ the only literal font-size in the stylesheet is the PRINT base', () => {
  const literals = [...CSS.matchAll(/font-size:\s*([\d.]+)px/g)].map((m) => m[0]);
  assert.equal(
    literals.length, 1,
    `expected exactly one literal font-size (the @media print base); found ${literals.length}: ` +
      literals.join(' | ')
  );
  // It is inside @media print, and the ramp is a SCREEN ramp — see its own ⛔.
  const printAt = CSS.indexOf('@media print');
  assert.notEqual(printAt, -1, 'expected an @media print block');
  assert.ok(
    CSS.indexOf(literals[0], printAt) !== -1,
    `the one literal font-size "${literals[0]}" is NOT inside @media print. The screen ramp ` +
      'has no off-scale step; a new one needs a name in :root, not a literal.'
  );
});

test('⛔ no component hardcodes a font size — including one that equals a token', () => {
  const scale = declsIn(block(':root'), '--text-');
  const byPx = new Map(Object.entries(scale)
    .filter(([, v]) => /^[\d.]+px$/.test(v))
    .map(([k, v]) => [parseFloat(v), k]));
  const offenders = [];
  for (const [file, code] of SOURCES) {
    for (const m of code.matchAll(/fontSize:\s*('(\d+)px'|"(\d+)px"|(\d+))(?=\s*[,}])/g)) {
      const n = parseFloat(m[2] ?? m[3] ?? m[4]);
      const named = byPx.get(n);
      offenders.push(
        `${file}: fontSize ${n}` + (named ? ` — this IS ${named}, spelled as a literal` : ' — off the ramp')
      );
    }
  }
  assert.deepEqual(
    offenders, [], 'these hardcode a font size:\n  ' + offenders.join('\n  ')
  );
});

// ════════════════════════════════════════════════════════════════════════════
// 3. SERIES COLOUR IS NOT SEVERITY COLOUR
// ════════════════════════════════════════════════════════════════════════════

test('⛔ no --series-* token aliases a hue that carries a --sev-* alias', () => {
  const root = block(':root');
  const series = declsIn(root, '--series-');
  assert.ok(Object.keys(series).length >= 3, 'expected the --series-* family in :root');

  const sev = declsIn(root, '--sev-');
  // The hues the ramp claims, as token names, following one level of var().
  const claimed = new Set();
  for (const v of Object.values(sev)) {
    const m = /^var\(\s*(--[a-z0-9-]+)\s*\)$/.exec(v);
    if (m) claimed.add(m[1]);
  }
  assert.ok(claimed.size >= 4, `expected the ramp to alias real hues, got ${[...claimed].join(', ')}`);

  for (const [name, value] of Object.entries(series)) {
    const m = /^var\(\s*(--[a-z0-9-]+)\s*\)$/.exec(value);
    assert.ok(m, `${name} is "${value}" — a series token must alias a named hue, not a literal`);
    assert.equal(
      claimed.has(m[1]), false,
      `${name} aliases ${m[1]}, which the severity ramp also claims. A chart of CPU against ` +
        'Memory has no severity in it, and a reader meeting the danger hue reads danger ' +
        'whatever the series meant — which is exactly what v2.244.14 found on the device ' +
        'page, under a source comment saying "these are SERIES colours, not severity".'
    );
  }
});

test('⛔ StatCard maps every series hue to a text-safe counterpart', () => {
  const series = Object.keys(declsIn(block(':root'), '--series-'));
  const card = stripComments(fs.readFileSync(path.join(REPO, 'components/ui/StatCard.js'), 'utf8'));
  const map = card.slice(card.indexOf('TEXT_SAFE_VALUE'));
  for (const name of series) {
    assert.ok(
      map.includes(`'var(${name})'`),
      `${name} has no entry in StatCard's TEXT_SAFE_VALUE, so a tile passed it prints its ` +
        'NUMBER in the raw hue — which clears 1.4.11\'s 3:1 for a graphic and fails ' +
        '1.4.3\'s 4.5:1 for text. That is the hole --sev-low fell through in v2.200.0, and ' +
        'the device SNMP page passes these on four tiles.'
    );
  }
});

// ════════════════════════════════════════════════════════════════════════════
// 4. THE ON-DARK SHELL TEXT FAMILY, AND ITS MEASURED FLOOR
// ════════════════════════════════════════════════════════════════════════════

// The three real grounds: --navy in each theme, and the login card's own
// rendered pixel (sampled in Chromium — see --shell-focus-ring's ⛔).
function shellGrounds() {
  const lightNavy = /^\s*--navy:\s*(#[0-9A-Fa-f]{6});/m.exec(block(':root'));
  const darkNavy = /^\s*--navy:\s*(#[0-9A-Fa-f]{6});/m.exec(block('[data-theme="dark"]'));
  assert.ok(lightNavy && darkNavy, 'expected --navy in both themes');
  return [['--navy light', lightNavy[1]], ['--navy dark', darkNavy[1]], ['login card', '#17313D']];
}

test('⛔ every shell TEXT token clears 4.5:1 on all three non-flipping grounds', () => {
  const fam = declsIn(block(':root'), '--shell-fg');
  const grounds = shellGrounds();
  let checked = 0;
  for (const [name, value] of Object.entries(fam)) {
    // --shell-fg-ok / --shell-fg-bad are solid hues with their own pair test.
    const m = /^rgba\(\s*255,\s*255,\s*255,\s*([\d.]+)\s*\)$/.exec(value);
    if (!m && value.toUpperCase() !== '#FFFFFF') continue;
    const alpha = m ? parseFloat(m[1]) : 1;
    assert.ok(
      alpha >= 0.5,
      `${name} is white at ${alpha}, below the MEASURED floor of 0.5. Every alpha under 0.5 ` +
        'fails 4.5:1 on every one of these grounds — 0.45 is 4.02:1 on the login card and ' +
        '0.3 is 2.60:1, under even the 3:1 graphic floor. There is deliberately no fainter ' +
        'step: a token that cannot be used for text is a trap.'
    );
    for (const [label, ground] of grounds) {
      const ratio = contrast(compositeWhite(alpha, ground), ground);
      assert.ok(
        ratio >= AA_TEXT,
        `${name} (white @ ${alpha}) is ${ratio.toFixed(2)}:1 on ${label} — needs ${AA_TEXT}`
      );
      checked += 1;
    }
  }
  assert.ok(checked >= 9, `expected to measure the family on three grounds; made ${checked} checks`);
});

test('⛔ no rule INHERITING the shell ground sets text to a raw white', () => {
  // ⛔ THE EXEMPTION IS STRUCTURAL, NOT A FILENAME LIST. A rule that declares
  // its OWN opaque fill is measured against that fill, so it may pin its own
  // ink — .login-submit is white on a hardcoded #0A7C8D and
  // tests/buttonContrast.test.js measures that exact pair. A rule with no fill
  // of its own inherits --navy or the login card, which is where the fourteen
  // unnamed alphas accumulated, and must take a token from the family.
  const offenders = [];
  let exempt = 0;
  for (const m of CSS.matchAll(/([^{}]*)\{([^}]*)\}/g)) {
    const [selector, body] = [m[1].trim(), m[2]];
    const ink = /(?:^|[;\s])color:\s*(rgba\(\s*255,\s*255,\s*255[^)]*\)|#fff\b|#ffffff\b|white)\s*;/i.exec(body);
    if (!ink) continue;
    const bg = /(?:^|[;\s])background(?:-color)?:\s*([^;]+);/i.exec(body);
    const opaque = bg && !/rgba\(/i.test(bg[1]) && !/^(transparent|none|inherit)$/i.test(bg[1].trim());
    if (opaque) { exempt += 1; continue; }
    offenders.push(`${selector.split('\n').pop().trim()} { color: ${ink[1]} }`);
  }
  assert.deepEqual(
    offenders, [],
    `these set text to a raw white while inheriting the shell ground:\n  ${offenders.join('\n  ')}\n` +
      'The on-dark family (--shell-fg / --shell-fg-dim / --shell-fg-muted) exists because ' +
      'FOURTEEN distinct alphas had accumulated as an unnamed secondary scale, eight of them ' +
      'under WCAG 1.4.3.'
  );
  // ⛔ The exemption must stay REACHABLE, or the branch above is a guard that
  // cannot fire and the next pinned-fill button gets reported as an offence.
  assert.ok(exempt > 0, 'no rule exercised the own-opaque-fill exemption — it has gone dead');
});

test('⛔ --shell-edge clears 3:1 as a control boundary, which 0.14 did not', () => {
  const root = block(':root');
  const m = /^\s*--shell-edge:\s*rgba\(\s*255,\s*255,\s*255,\s*([\d.]+)\s*\)/m.exec(root);
  assert.ok(m, 'expected --shell-edge in :root');
  const alpha = parseFloat(m[1]);
  const card = '#17313D';
  // The control's own fill is a 0.06 white wash over the card — the ground the
  // boundary is actually seen against.
  const fill = compositeWhite(0.06, card);
  const vsFill = contrast(compositeWhite(alpha, card), fill);
  const vsCard = contrast(compositeWhite(alpha, card), card);
  assert.ok(
    vsFill >= AA_GRAPHIC,
    `--shell-edge (white @ ${alpha}) is ${vsFill.toFixed(2)}:1 against the control's own fill ` +
      `— WCAG 1.4.11 needs ${AA_GRAPHIC}. The login input shipped at 0.14, i.e. 1.30:1.`
  );
  assert.ok(vsCard >= AA_GRAPHIC, `--shell-edge is ${vsCard.toFixed(2)}:1 against the card ground`);
  // Focus must still outrank a resting edge, or the focus ring is not a signal.
  const fr = /^\s*--shell-focus-ring:\s*rgba\([^,]+,[^,]+,[^,]+,\s*([\d.]+)\s*\)/m.exec(root);
  assert.ok(fr, 'expected --shell-focus-ring in :root');
  assert.ok(
    parseFloat(fr[1]) > alpha,
    `--shell-focus-ring (${fr[1]}) must be stronger than the resting --shell-edge (${alpha})`
  );
});

test('⛔ the login form\'s controls use --shell-edge, not a literal', () => {
  for (const sel of ['.login-input', '.login-sso']) {
    const rule = new RegExp(`\\${sel}\\s*\\{([^}]*)\\}`).exec(CSS);
    assert.ok(rule, `expected a "${sel}" rule`);
    const border = /border:\s*1px solid ([^;]+);/.exec(rule[1]);
    assert.ok(border, `${sel} has no 1px border declaration`);
    assert.equal(
      border[1].trim(), 'var(--shell-edge)',
      `${sel}'s boundary is "${border[1].trim()}". This card is dark in BOTH themes, and a ` +
        'literal alpha here is how the one form every user of this product meets ended up ' +
        'with no perceivable field edge in either direction.'
    );
  }
});
