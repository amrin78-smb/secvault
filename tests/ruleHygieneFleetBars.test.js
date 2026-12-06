// tests/ruleHygieneFleetBars.test.js
//
// THE FLEET RULE-HYGIENE STACKED BARS (roadmap 89g), PINNED AS EMITTED MARKUP
// RATHER THAN AS SOURCE TEXT.
//
// ⛔ WHY THE ASSERTIONS READ A RECTANGLE. This repo has twice watched a
// source-text guard pass over an inverted guard, and once watched a test assert
// an ATTRIBUTE was present while the box it described was fully visible
// (v2.193.2's `hidden=""` login field). The honesty properties here are all of
// the same shape — "an unmeasured firewall must not render a coloured bar", "a
// row whose counts do not add up must not render a bar at all" — and each is a
// fact about what is DRAWN. Only a test that renders can see them, and
// rendering is only possible because the chart is CSS and not recharts, which
// emits a 127-byte empty wrapper under renderToStaticMarkup.
//
// ⛔ WHAT THIS FILE CANNOT DO is lay out a flex line: renderToStaticMarkup
// produces no layout. What IS readable is the DECLARED geometry — which
// percentage, which flex-grow, which minimum width, which token — and that is
// what every geometry assertion below reads.
//
// ⛔ THE PARTITION IS THE SUBJECT. A stacked bar asserts its segments are the
// whole; 89g's other composition bar was REFUSED on a production measurement
// for exactly that reason (1,158 finding rows over 1,022 distinct rules, a 13%
// over-statement). Measured on production 2026-12-06, the four severities DO
// partition the per-device finding count on all 17 active firewalls — but
// `rule_analysis_results.severity` carries no CHECK constraint, so the component
// re-checks each row and refuses to draw one that does not add up. Section 1 is
// that refusal.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');
const { stripComments } = require('./stripComments');

const REPO = path.join(__dirname, '..');
const PAGE = path.join(REPO, 'app/(dashboard)/analysis/page.js');
const COMPONENT = path.join(REPO, 'components/analysis/RuleHygieneFleetBars.js');

// ── Harness: the same swc-on-require hook tests/indicatorChartGeometry.js uses ──
function installCompileHook() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: {
        parser: { syntax: 'ecmascript', jsx: true },
        target: 'es2020',
        transform: { react: { runtime: 'automatic' } },
      },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}

let React = null;
let renderToStaticMarkup = null;
let Mod = null;
let Bars = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  Mod = require('../components/analysis/RuleHygieneFleetBars');
  Bars = Mod.default;
} catch (err) {
  // ⛔ A FAILURE, NEVER A SKIP. A suite that quietly stops checking is the same
  // shape of problem as the bugs it covers.
  loadError = err;
}

function loaded() {
  assert.ok(
    Bars && React && renderToStaticMarkup,
    'could not load the rule-hygiene bars: '
      + (loadError ? `${loadError.message}\n${loadError.stack}` : 'unknown')
  );
}

const render = (props) => renderToStaticMarkup(React.createElement(Bars, props));

const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;|&#8212;/g, '—')
  .replace(/&#9888;/g, '⚠')
  .replace(/\s+/g, ' ')
  .trim();

/* ── Readers of the emitted geometry ──────────────────────────────────────
   ⛔ EACH IS ASSERTED NON-EMPTY BY ITS CALLERS. A regex that silently matches
   nothing turns every assertion built on it into a vacuous pass, which is the
   guard-that-cannot-fire pattern aimed at the file written to catch it. */

// One entry per chart row, in document order.
function chartRows(markup) {
  const parts = String(markup).split('data-hygiene-row');
  return parts.slice(1).map((chunk, i) => {
    const state = /^="" data-state="([a-z]+)"/.exec(chunk);
    // The row ends where the next one begins, so the chunk is already bounded.
    const name = /min-width:0">([^<]*)</.exec(chunk);
    return {
      index: i,
      state: state ? state[1] : null,
      name: name ? name[1] : null,
      chunk,
    };
  });
}

// The drawn bar inside a row: the wrapper's declared width and minimum, and one
// entry per severity segment. null when no bar is drawn at all, which is what
// an unmeasured row and a non-partitioning row must BOTH do.
function barOf(rowChunk) {
  const m = /<span role="img" aria-label="([^"]*)"[^>]*style="([^"]*)">([\s\S]*?)<\/span><\/span>/
    .exec(rowChunk);
  if (!m) return null;
  const [, label, style, inner] = m;
  const segments = [...inner.matchAll(/<span aria-hidden="true" style="([^"]*)">/g)].map((s) => {
    const st = s[1];
    return {
      style: st,
      grow: (/flex:(\d+) 0 0/.exec(st) || [])[1],
      minWidth: (/min-width:(\d+)px/.exec(st) || [])[1],
      background: (/background:(var\(--[a-z0-9-]+\))/.exec(st) || [])[1],
    };
  });
  return {
    label,
    style,
    width: (/(?:^|;)width:([\d.]+)%/.exec(style) || [])[1],
    minWidth: (/min-width:(\d+)(?:px)?/.exec(style) || [])[1],
    track: /background:var\(--surface-subtle\)/.test(rowChunk),
    hatched: /background:var\(--hatch\)/.test(rowChunk),
    segments,
  };
}

// Any severity-ramp hue painted anywhere in this row.
function rampHuesIn(rowChunk) {
  return [...String(rowChunk).matchAll(/var\(--sev-[a-z]+\)/g)].map((m) => m[0]);
}

const now = new Date('2026-12-06T00:00:00Z');

const dev = (over) => ({
  id: over.name,
  vendor: 'fortinet',
  site: null,
  critical: 0,
  high: 0,
  medium: 0,
  info: 0,
  total: 0,
  last_analyzed_at: now,
  ...over,
});

// The production shape, measured 2026-12-06 over all 17 active firewalls.
const PRODUCTION = [
  dev({ name: 'TSR-TL', critical: 5, high: 5, medium: 12, info: 0, total: 22 }),
  dev({ name: 'TSR_EKM', critical: 3, high: 5, medium: 62, info: 2, total: 72 }),
  dev({ name: 'OKF(F2)', critical: 3, high: 5, medium: 34, info: 0, total: 42 }),
  dev({ name: 'HRIS', critical: 1, high: 22, medium: 74, info: 0, total: 97 }),
  dev({ name: 'Vietnam-YCC', critical: 1, high: 1, medium: 2, info: 0, total: 4 }),
  dev({ name: 'IDC FW', critical: 0, high: 172, medium: 613, info: 0, total: 785 }),
  dev({ name: 'SMT', critical: 0, high: 22, medium: 232, info: 0, total: 254 }),
  // ⛔ LIVE ON PRODUCTION TODAY, not a hypothetical: StarUnion holds no
  // rule_analysis_results row at all, so this is the unmeasured path.
  dev({ name: 'StarUnion', last_analyzed_at: null }),
];

/* ═══════════════════════════════════════════════════════════════════════════
   1. THE PARTITION — verified per row, and refused when it does not hold
   ═══════════════════════════════════════════════════════════════════════════ */

describe('a stacked bar is only drawn where the severities partition the total', () => {
  it('the four severities account for every finding on the production fleet', () => {
    loaded();
    for (const row of PRODUCTION) {
      const p = Mod.rowPartition(row);
      const sum = row.critical + row.high + row.medium + row.info;
      assert.equal(p.counted, sum, `${row.name}: counted`);
      assert.equal(p.total, row.total, `${row.name}: total`);
      assert.equal(
        p.unaccounted, 0,
        `${row.name}: ${sum} severity findings against a total of ${row.total} — the stacked bar `
        + 'would draw less than the whole'
      );
      assert.equal(p.partitions, true, `${row.name} must partition`);
    }
  });

  it('⛔ counts that do NOT add up render NO bar, and say so in words', () => {
    loaded();
    const rows = [
      dev({ name: 'Sound', critical: 1, high: 1, medium: 1, info: 1, total: 4 }),
      // 4 of 9: five findings carry a severity the four segments have no place
      // for, which is storable because `severity` has no CHECK constraint.
      dev({ name: 'Short', critical: 1, high: 1, medium: 1, info: 1, total: 9 }),
    ];
    const markup = render({ rows });
    const [sound, short] = chartRows(markup);
    assert.equal(sound.state, 'drawn');
    assert.equal(short.state, 'unpartitioned');
    assert.equal(barOf(short.chunk), null, 'a non-partitioning row must draw no stacked bar');
    assert.deepEqual(
      rampHuesIn(short.chunk), [],
      'a row that cannot be partitioned must carry no severity hue at all'
    );
    assert.match(textOf(short.chunk), /Not drawn/);
    // ⛔ THE FIGURES MUST BE IN THE VISIBLE CAPTION, NOT ONLY IN A `title`.
    // The per-row sentence lives in a title/aria-label, and a title is
    // hover-only -- unreachable by keyboard, invisible on touch. This assertion
    // reads the rendered TEXT with every attribute stripped, which is how the
    // first draft of this component was caught stating "4 of 9" nowhere a
    // reader could reach it.
    const t = textOf(markup);
    assert.match(t, /⚠ 1 firewall is not drawn/);
    assert.match(t, /Short \(4 of 9 findings\)/);
    assert.match(t, /understate the problem/);
  });

  it('⛔ an UNREADABLE count is its own sentence, not the disagreement one', () => {
    loaded();
    // Number(null), Number('') and Number([]) are all a finite 0 — the trap
    // CLAUDE.md records — so each must come back as "not read", never as a
    // confident zero segment.
    for (const bad of [null, undefined, '', [], {}, true, -1, 1.5]) {
      const p = Mod.rowPartition(dev({ name: 'x', critical: bad, high: 1, medium: 1, info: 1, total: 3 }));
      assert.equal(p.counted, null, `critical=${JSON.stringify(bad)} must not read as a number`);
      assert.equal(p.unreadable, true);
      assert.equal(p.partitions, false);
    }
    const rows = [dev({ name: 'Unreadable', critical: null, high: 1, medium: 1, info: 1, total: 3 })];
    const t = textOf(render({ rows }));
    assert.match(t, /Unreadable/);
    assert.match(t, /could not be read/);
    // ⛔ THE THREE GAPS ARE NEVER SUMMED INTO ONE SENTENCE. A failed READ and
    // counts that genuinely DISAGREE have different first steps, and the first
    // draft of this caption described the failed read as a disagreement.
    assert.doesNotMatch(t, /do not add up/, 'an unread count is not a disagreement');
    assert.match(t, /not zero/);
    assert.match(t, /fault to investigate/);
    const sum = Mod.summariseFleetBars(rows);
    assert.equal(sum.unread.length, 1);
    assert.equal(sum.disagreed.length, 0);
  });

  it('⛔ readCount accepts only a non-negative integer, string or number', () => {
    loaded();
    assert.equal(Mod.readCount(0), 0);
    assert.equal(Mod.readCount(613), 613);
    assert.equal(Mod.readCount('785'), 785);
    assert.equal(Mod.readCount(' 12 '), 12);
    for (const bad of [null, undefined, '', ' ', [], {}, true, false, -1, 1.5, NaN, Infinity, 'abc', '1e3']) {
      assert.equal(Mod.readCount(bad), null, `readCount(${JSON.stringify(bad)})`);
    }
  });

  it('⛔ barGeometry refuses a row it may not draw', () => {
    loaded();
    assert.equal(Mod.barGeometry(dev({ name: 'a', critical: 1, total: 9 }), 100), null);
    assert.equal(Mod.barGeometry(dev({ name: 'a', total: 0, last_analyzed_at: null }), 100), null);
    assert.ok(Mod.barGeometry(dev({ name: 'a', critical: 1, total: 1 }), 100));
  });
});

/* ═══════════════════════════════════════════════════════════════════════════
   2. AN UNMEASURED FIREWALL IS NOT A CLEAN ONE
   ═══════════════════════════════════════════════════════════════════════════ */

describe('a firewall with no analysis is hueless, hatched, and never an empty bar', () => {
  it('⛔ it renders hatched with no severity hue anywhere in the row', () => {
    loaded();
    const rows = PRODUCTION;
    const star = chartRows(render({ rows })).find((r) => r.name === 'StarUnion');
    assert.ok(star, 'the unmeasured firewall must still appear — never omitted');
    assert.equal(star.state, 'unmeasured');
    assert.equal(barOf(star.chunk), null, 'no stacked bar for an unmeasured firewall');
    assert.match(star.chunk, /background:var\(--hatch\)/, 'the mark is the hatch texture');
    assert.deepEqual(
      rampHuesIn(star.chunk), [],
      'an unmeasured firewall drawn in a severity hue is the bug this whole file exists for'
    );
    assert.match(textOf(star.chunk), /Not measured/);
  });

  it('⛔ `measured` comes from last_analyzed_at and NEVER from total > 0', () => {
    loaded();
    // The dangerous direction: real counts, no analysis timestamp. Deriving
    // `measured` from the counts would draw this as a confident coloured bar.
    const rows = [dev({ name: 'NoRun', critical: 9, high: 9, medium: 9, info: 9, total: 36, last_analyzed_at: null })];
    const [row] = chartRows(render({ rows }));
    assert.equal(row.state, 'unmeasured');
    assert.equal(barOf(row.chunk), null);
    assert.deepEqual(rampHuesIn(row.chunk), []);
    assert.equal(Mod.rowPartition(rows[0]).measured, false);

    // And the other direction: an analysed firewall with a genuine zero.
    const zero = [dev({ name: 'Clean', total: 0, last_analyzed_at: now })];
    const [z] = chartRows(render({ rows: zero }));
    assert.equal(z.state, 'drawn', 'a measured zero is MEASURED, not a gap');
    const bar = barOf(z.chunk);
    assert.ok(bar, 'a measured zero still draws its track');
    assert.equal(bar.width, '0', 'nothing to fill');
    assert.deepEqual(bar.segments, [], 'and no segments');
    assert.equal(bar.hatched, false, 'a measured zero must NOT be hatched');
    assert.match(textOf(z.chunk), /\b0\b/);
  });

  it('⛔ the gap is NAMED in a fleet caption and never summed with the other gap', () => {
    loaded();
    const t = textOf(render({ rows: PRODUCTION }));
    assert.match(t, /⚠ 1 firewall has no rule finding recorded/);
    assert.doesNotMatch(t, /2 firewalls (?:are not|have no)/, 'the two gaps must not be summed');
    const sum = Mod.summariseFleetBars(PRODUCTION);
    assert.equal(sum.devices, 8);
    assert.equal(sum.drawn, 7);
    assert.deepEqual(sum.unmeasured.map((u) => u.name), ['StarUnion']);
    assert.deepEqual(sum.disagreed, []);
    assert.deepEqual(sum.unread, []);
  });

  it('⛔ all three gaps at once stay three sentences and three counts', () => {
    loaded();
    const rows = [
      dev({ name: 'Fine', critical: 1, high: 0, medium: 0, info: 0, total: 1 }),
      dev({ name: 'Ghost', last_analyzed_at: null }),
      dev({ name: 'Short', critical: 1, high: 1, medium: 1, info: 1, total: 9 }),
      dev({ name: 'Unread', critical: null, high: 1, medium: 1, info: 1, total: 3 }),
    ];
    const t = textOf(render({ rows }));
    assert.match(t, /1 firewall has no rule finding recorded/);
    assert.match(t, /1 firewall is not drawn because its four severity counts do not add up/);
    assert.match(t, /1 firewall is not drawn because at least one of its finding counts could not be read/);
    // ⛔ NO COMBINED FIGURE ANYWHERE. Three gaps, three first steps.
    assert.doesNotMatch(t, /3 firewalls (?:are|have)/);
    assert.doesNotMatch(t, /2 firewalls are not drawn/);
    const sum = Mod.summariseFleetBars(rows);
    assert.deepEqual(
      [sum.drawn, sum.unmeasured.length, sum.disagreed.length, sum.unread.length],
      [1, 1, 1, 1]
    );
  });

  it('⛔ the unmeasured sentence may not read as an all-clear', () => {
    loaded();
    const t = textOf(render({ rows: PRODUCTION })).toLowerCase();
    for (const banned of ['all clear', 'no threats', 'nothing wrong', 'is clean', 'healthy']) {
      assert.ok(!t.includes(banned), `the chart must never say "${banned}"`);
    }
    // The reason the operator reads on hover has to send them somewhere.
    assert.match(render({ rows: PRODUCTION }), /run a rule\s+analysis/);
    assert.match(render({ rows: PRODUCTION }), /not a measured zero/);
  });

  it('⛔ an unmeasured firewall does not set the scale every other bar is read against', () => {
    loaded();
    const rows = [
      dev({ name: 'Ghost', critical: 0, high: 0, medium: 0, info: 0, total: 99999, last_analyzed_at: null }),
      dev({ name: 'Real', critical: 1, high: 1, medium: 8, info: 0, total: 10 }),
    ];
    assert.equal(Mod.fleetMax(rows), 10, 'a row that cannot be drawn must not define the top');
    const real = chartRows(render({ rows })).find((r) => r.name === 'Real');
    assert.equal(barOf(real.chunk).width, '100', 'otherwise every real bar collapses to nothing');
  });
});

/* ═══════════════════════════════════════════════════════════════════════════
   3. DOES THE MARK REFLECT THE DATUM?
   ═══════════════════════════════════════════════════════════════════════════ */

describe('the rectangle is the number', () => {
  it('⛔ bar WIDTH tracks the finding count on one shared scale', () => {
    loaded();
    const rows = [
      dev({ name: 'Max', critical: 0, high: 0, medium: 100, info: 0, total: 100 }),
      dev({ name: 'Half', critical: 0, high: 0, medium: 50, info: 0, total: 50 }),
      dev({ name: 'Tenth', critical: 0, high: 0, medium: 10, info: 0, total: 10 }),
    ];
    const got = chartRows(render({ rows })).map((r) => [r.name, barOf(r.chunk).width]);
    assert.deepEqual(got, [['Max', '100'], ['Half', '50'], ['Tenth', '10']]);
    // ⛔ A CONSTANT WIDTH IS THE MUTATION THIS CATCHES: three identical bars
    // over three different numbers is a chart disagreeing with its own labels.
    assert.notEqual(got[0][1], got[1][1]);
    assert.notEqual(got[1][1], got[2][1]);
  });

  it('⛔ segment proportions are the severity counts, worst first', () => {
    loaded();
    const rows = [dev({ name: 'Mix', critical: 5, high: 5, medium: 12, info: 3, total: 25 })];
    const bar = barOf(chartRows(render({ rows }))[0].chunk);
    assert.equal(bar.segments.length, 4);
    assert.deepEqual(bar.segments.map((s) => s.grow), ['5', '5', '12', '3']);
    assert.deepEqual(
      bar.segments.map((s) => s.background),
      ['var(--sev-crit)', 'var(--sev-high)', 'var(--sev-med)', 'var(--sev-low)'],
      'the ramp mapping is severityRamp.js’s SEVERITY_FILL and nothing local'
    );
  });

  it('⛔ a ZERO severity gets no segment, so a bar never shows a category it has none of', () => {
    loaded();
    const rows = [dev({ name: 'NoCrit', critical: 0, high: 2, medium: 8, info: 0, total: 10 })];
    const bar = barOf(chartRows(render({ rows }))[0].chunk);
    assert.deepEqual(bar.segments.map((s) => s.background), ['var(--sev-high)', 'var(--sev-med)']);
    assert.ok(!bar.style.includes('--sev-crit'));
    // ...and the zero is still STATED, in the accessible label.
    assert.match(bar.label, /0 critical/);
  });

  it('⛔ a non-zero severity is never invisible: the floor, on segment AND wrapper', () => {
    loaded();
    // 4 findings against a 785 maximum is 0.5% of the track; three segments at
    // 2px each cannot fit inside 0.5% of anything, so the wrapper carries the
    // floor too or the segments overflow their own bar.
    const rows = [
      dev({ name: 'Huge', critical: 0, high: 0, medium: 785, info: 0, total: 785 }),
      dev({ name: 'Tiny', critical: 1, high: 1, medium: 2, info: 0, total: 4 }),
    ];
    const tiny = barOf(chartRows(render({ rows })).find((r) => r.name === 'Tiny').chunk);
    assert.equal(tiny.width, '0.5');
    assert.equal(tiny.segments.length, 3);
    for (const s of tiny.segments) {
      assert.equal(s.minWidth, '2', 'every drawn segment carries the visibility floor');
    }
    assert.equal(tiny.minWidth, '6', 'the wrapper must be able to hold its own segments');
  });

  it('⛔ the composition is in the accessibility tree, not only in the colour', () => {
    loaded();
    const rows = [dev({ name: 'TSR-TL', critical: 5, high: 5, medium: 12, info: 0, total: 22 })];
    const markup = render({ rows });
    const bar = barOf(chartRows(markup)[0].chunk);
    assert.match(bar.label, /TSR-TL: 5 critical, 5 high, 12 medium, 0 info/);
    assert.match(bar.label, /22 findings/);
    assert.match(markup, /role="img"/, 'aria-hidden here would make colour the only carrier');
    // The legend names every severity in WORDS (WCAG 1.4.1).
    const t = textOf(markup);
    for (const word of ['Critical', 'High', 'Medium', 'Info']) {
      assert.ok(t.includes(word), `the legend must name ${word}`);
    }
  });

  it('⛔ the caption names the top of the scale and points at the exact counts', () => {
    loaded();
    const t = textOf(render({ rows: PRODUCTION }));
    assert.match(t, /shared scale/, 'a length with no stated maximum is a ratio to nothing');
    assert.match(t, /the longest is 785 findings on IDC FW/);
    assert.match(t, /ranked by critical findings/);
    assert.match(t, /Exact counts per severity are in the table below/);
  });
});

/* ═══════════════════════════════════════════════════════════════════════════
   4. ORDER, VOCABULARY AND THE PAGE IT SITS ON
   ═══════════════════════════════════════════════════════════════════════════ */

describe('the chart and the table cannot disagree', () => {
  it('⛔ rows render in the order GIVEN; the component never re-sorts', () => {
    loaded();
    const rows = [
      dev({ name: 'Second', critical: 0, high: 9, medium: 0, info: 0, total: 9 }),
      dev({ name: 'First', critical: 7, high: 0, medium: 0, info: 0, total: 7 }),
      dev({ name: 'Third', critical: 0, high: 0, medium: 1, info: 0, total: 1 }),
    ];
    // Deliberately NOT in critical order: the caller owns the ordering, the
    // table beneath walks the same array, and a component that sorted here
    // would put one firewall in two places on one page.
    assert.deepEqual(
      chartRows(render({ rows })).map((r) => r.name),
      ['Second', 'First', 'Third']
    );
  });

  it('⛔ the page ranks by critical count, in the SQL, and hands that array to both', () => {
    const src = stripComments(fs.readFileSync(PAGE, 'utf8'));
    assert.match(
      src, /ORDER BY critical DESC, high DESC, total DESC, d\.name ASC/,
      'the roadmap’s "sorted by critical count" is this ORDER BY'
    );
    assert.match(src, /<RuleHygieneFleetBars rows=\{rows\}/, 'the chart takes the page’s rows');
    assert.match(src, /rows\.map\(\(r\) =>/, 'and so does the table');
    assert.ok(
      src.indexOf('<RuleHygieneFleetBars') < src.indexOf('<Table>'),
      'the picture goes above the numbers'
    );
  });

  it('⛔ the table beneath is KEPT, with all four severities and the total', () => {
    const src = stripComments(fs.readFileSync(PAGE, 'utf8'));
    for (const col of ['Device', 'Vendor', 'Risk', 'Critical', 'High', 'Medium', 'Info', 'Total']) {
      assert.match(
        src, new RegExp(`<th scope="col">${col}</th>`),
        `${col} must still be a scoped header in the table beneath the chart`
      );
    }
    // The chart says the exact counts are below it; if the table lost a column
    // that sentence would be false.
    for (const key of ['critical', 'high', 'medium', 'info']) {
      assert.match(src, new RegExp(`\\{r\\.${key}\\}`), `the ${key} cell must still render`);
    }
    assert.match(src, /\{r\.total\}/);
  });

  it('⛔ SEVERITY_ORDER is exactly the set of severities the page COUNTS', () => {
    loaded();
    const src = stripComments(fs.readFileSync(PAGE, 'utf8'));
    const counted = [...src.matchAll(/rar\.severity = '([a-z]+)'/g)].map((m) => m[1]);
    assert.ok(counted.length >= 4, `found only ${counted.length} severity filters; re-derive this`);
    assert.deepEqual(
      [...new Set(counted)].sort(),
      [...Mod.SEVERITY_ORDER].sort(),
      'a segment vocabulary that drifts from the query’s is a bar that draws less than '
      + 'the total it is a picture of'
    );
  });

  it('⛔ every severity in the order has a hue and a label in the ONE ramp', () => {
    loaded();
    const ramp = require('../components/analysis/severityRamp');
    for (const key of Mod.SEVERITY_ORDER) {
      assert.ok(ramp.SEVERITY_FILL[key], `${key} has no fill in severityRamp.js`);
      assert.ok(ramp.SEVERITY_LABEL[key], `${key} has no label in severityRamp.js`);
      assert.doesNotMatch(
        ramp.SEVERITY_FILL[key], /--(?:blue|primary|teal)\b/,
        'blue on a severity is the collapse the palette rewrite forbade'
      );
    }
  });

  it('⛔ no raw ramp hue is ever the `color` of text in this component', () => {
    // The repo-wide guard is tests/designSystemRamp.test.js; this is the local
    // one, because the whole component is severity-coloured graphics and the
    // next numeric label added here is the easy mistake. --sev-* measures
    // ~3.3-3.6:1 and fails WCAG 1.4.3's 4.5:1 on text.
    const code = stripComments(fs.readFileSync(COMPONENT, 'utf8'));
    assert.doesNotMatch(code, /\bcolor:\s*[^,}\n]*var\(--sev-/);
    assert.doesNotMatch(code, /\bcolor:\s*SEVERITY_FILL/);
    assert.match(code, /background: SEVERITY_FILL\[/, 'the ramp belongs on a FILL');
  });

  it('⛔ no hardcoded radius or font size: both switches stay reachable', () => {
    const code = stripComments(fs.readFileSync(COMPONENT, 'utf8'));
    for (const m of code.matchAll(/borderRadius:\s*'([^']*)'/g)) {
      assert.match(m[1], /^var\(--radius-[a-z]+\)$/, `hardcoded radius ${m[1]}`);
    }
    for (const m of code.matchAll(/fontSize:\s*('([^']*)'|(\d+))/g)) {
      assert.ok(m[2] && /^var\(--text-[a-z0-9]+\)$/.test(m[2]), `off-scale font size ${m[1]}`);
    }
  });

  it('⛔ the grammar comes from the CANONICAL chart grammar', () => {
    const code = stripComments(fs.readFileSync(COMPONENT, 'utf8'));
    assert.match(code, /from '\.\.\/ui\/chartGrammar'/);
    assert.match(code, /CHART_TITLE_STYLE/);
    // components/analysis/chartGrammar.js is 'use client' and only re-exports
    // this under its old name; importing it would drag a client boundary into a
    // server page for a plain style object.
    assert.doesNotMatch(code, /from '\.\/chartGrammar'/);
  });

  it('⛔ the card title is a real heading at the page’s own depth', () => {
    loaded();
    const markup = render({ rows: PRODUCTION });
    assert.match(markup, /<h2 class="card-title[^"]*">Findings by firewall<\/h2>/,
      '/analysis has no DeviceContextHeader, so its PageHeader is the h1 and a card here is h2');
    assert.doesNotMatch(markup, /<h1/, 'the page owns the only h1');
  });
});

/* ═══════════════════════════════════════════════════════════════════════════
   5. FAULTS ARE NAMED
   ═══════════════════════════════════════════════════════════════════════════ */

describe('an absent read is not an empty fleet', () => {
  it('⛔ a non-array names the fault instead of rendering nothing', () => {
    loaded();
    for (const bad of [null, undefined, {}, 'rows']) {
      const t = textOf(render({ rows: bad }));
      assert.match(t, /did not reach this chart/, `rows=${JSON.stringify(bad)}`);
      assert.match(t, /fault to investigate/);
    }
  });

  it('an empty fleet defers to the page’s own EmptyState', () => {
    loaded();
    assert.equal(render({ rows: [] }), '');
    const src = stripComments(fs.readFileSync(PAGE, 'utf8'));
    assert.match(src, /No active devices/, 'the page still says so');
  });
});
