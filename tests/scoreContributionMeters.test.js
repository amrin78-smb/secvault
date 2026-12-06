// tests/scoreContributionMeters.test.js
//
// Roadmap 89g's "security score as a three-segment contribution bar", and the
// form that was shipped instead: THREE METERS ON A SHARED 0-100 BASELINE.
//
// ⛔ THE FIRST GROUP IS A PREMISE CHECK AGAINST THE REAL ENGINE, NOT A GUARD ON
// THE VIEW. The decision to refuse a segmented bar rests on two facts about
// lib/engines/securityScore.js: that it composes a WEIGHTED AVERAGE (so the
// three subscores do not sum to the score — 49+47+48 is 144 on a 0-100 axis),
// and that weighted CONTRIBUTIONS, which do sum to it, land within ~1
// percentage point of the weight table itself. If the engine's composition or
// its weights ever change, those facts change with them and the form has to be
// re-argued — so they are asserted here against the real engine rather than
// written down in a comment that cannot fail a build.
//
// ⛔ EVERYTHING ELSE IS RENDERED, NOT SOURCE-SCANNED. Project memory
// (feedback_verify_outcome_not_mechanism) records a source scan and an
// attribute check shipping three broken features in one day, and CLAUDE.md
// records two occasions where an assertion about a guard's SOURCE TEXT stayed
// green over an inverted guard. Every claim this component makes — that an
// unmeasurable component is hatched and not a zero-width fill, that a MEASURED
// zero is an empty track and not hatching, that the three tracks are on one
// scale, that nothing carries a severity hue — is a claim about what a person
// SEES, and the wrong answer for each of them is a PLAUSIBLE render: invisible
// in source, obvious in markup.
//
// ⛔ AND THE WIRING IS RENDERED TOO. The last group mounts the real
// HeadlineStats with a stubbed data layer, because "the bars exist" and "the
// bars are on the Security Score tile, under the text, with that text intact"
// are different claims and only the second one is the feature.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const REPO = path.join(__dirname, '..');

// ─────────────────────────────────────────────────────────────────────────────
// Harness — the compile hook and module-cache stubs from
// tests/indicatorCharts.test.js, which documents why stubs may not live in a
// tmpdir (node resolves `require('react')` from the REQUIRING file's directory).
// ─────────────────────────────────────────────────────────────────────────────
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

// The headline the stubbed data layer hands back. Mutated per test.
let HEADLINE_FIXTURE = null;

function installStubs() {
  const fake = (id, exports) => {
    const m = new Module(id, null);
    m.filename = id;
    m.loaded = true;
    m.exports = exports;
    Module._cache[id] = m;
    return m;
  };
  // ⛔ STUBBED BY ABSOLUTE PATH IN THE MODULE CACHE, so the component's own
  // relative `require` resolves straight to these and no query is ever issued.
  fake(path.join(REPO, 'lib', 'db.js'), { pool: { query: async () => ({ rows: [] }) } });
  const stub = {
    getFleetHeadline: async () => HEADLINE_FIXTURE,
    // No prior row — so no DeltaBadge reads a fabricated "unchanged".
    getPreviousHeadline: async () => null,
    // ⛔ ADDED WITH THE 30-DAY SPARKLINES (roadmap 89g). An EMPTY history is
    // the deliberate choice here: `buildSparkline([])` refuses with
    // `no_snapshots` and `Sparkline` renders null, so this suite keeps
    // measuring the meters alone and no sparkline markup can confuse its
    // assertions. The sparklines have their own suite.
    getHeadlineHistory: async () => [],
  };
  fake(path.join(REPO, 'lib', 'engines', 'fleetHeadline.js'), stub);

  // ⛔ AND THE STUB IS CHECKED FOR COMPLETENESS, LOUDLY, because the entry
  // above was added only after its absence broke all seven wiring tests at once
  // with `getHeadlineHistory is not a function` — a suite about the Security
  // Score tile felled by a change to a DIFFERENT tile, which is how a test file
  // earns a reputation for crying wolf and then gets waived.
  //
  // ⛔ SCOPED TO WHAT HeadlineStats ACTUALLY IMPORTS, NOT TO EVERY EXPORT, and
  // the first draft of this check got that wrong and FAILED THE WHOLE SUITE ON
  // CORRECT CODE. fleetHeadline also exports `isAssessed`, `getDeviceCounts`,
  // `getDeviceRiskScores` and `getCveExposure` for its own tests; demanding a
  // stub for those is exactly the crying-wolf this check exists to prevent,
  // committed by the check itself. The property is narrower: every name the
  // component under test destructures off that module must have a stand-in here.
  //
  // ⛔ It reads SOURCE because the real module is no longer in the cache — the
  // fake above replaced it — and requiring the genuine one first would leave the
  // real implementation available to anything else in this process. A source
  // scan is the wrong tool for a product rule and the right one for this:
  // the property is about this HARNESS keeping up with a file it does not own.
  const headlineSrc = fs.readFileSync(
    path.join(REPO, 'components', 'dashboard', 'HeadlineStats.js'), 'utf8');
  const imported = /import\s*\{([^}]*)\}\s*from\s*'[^']*engines\/fleetHeadline'/
    .exec(headlineSrc);
  if (imported) {
    const names = imported[1].split(',').map((n) => n.trim().split(/\s+as\s+/)[0]).filter(Boolean);
    const missing = names.filter((k) => !(k in stub));
    if (missing.length) {
      throw new Error(
        `HeadlineStats imports ${missing.join(', ')} from lib/engines/fleetHeadline and this `
        + 'harness does not stub it, so every wiring test below would fail with an "is not a '
        + 'function" that says nothing about the meters. Add an entry with a REASON for the '
        + 'value you choose, as getHeadlineHistory has.'
      );
    }
    assert.ok(names.length >= 2,
      'the fleetHeadline import list was not parsed, so this check is measuring nothing');
  }
}

let React = null;
let renderToStaticMarkup = null;
let Meters = null;
let meterWidth = null;
let ENGINE = null;
let HeadlineStats = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  installStubs();
  ENGINE = require('../lib/engines/securityScore');
  const mod = require('../components/dashboard/ScoreComponentMeters');
  Meters = mod.default;
  ({ meterWidth } = mod);
  HeadlineStats = require('../components/dashboard/HeadlineStats').default;
} catch (err) {
  // ⛔ A FAILURE, NEVER A SKIP. A suite that quietly stops checking is the same
  // shape of problem as the bugs it covers.
  loadError = err;
}

function ok(what) {
  assert.ok(what, 'could not load the score-meter surface: '
    + (loadError ? `${loadError.message}\n${loadError.stack}` : 'unknown'));
}

const render = (el) => renderToStaticMarkup(el);

const textOf = (markup) => String(markup)
  .replace(/<[^>]*$/, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
  .replace(/&mdash;/g, '—').replace(/&#8212;/g, '—')
  .replace(/&middot;/g, '·').replace(/&#183;/g, '·')
  .replace(/&#x2014;/g, '—').replace(/&#x2019;/g, '’')
  .replace(/\s+/g, ' ')
  .trim();

const titlesOf = (markup) => {
  const out = [];
  const re = /(?:title|aria-label)="([^"]*)"/g;
  let m;
  while ((m = re.exec(String(markup))) !== null) {
    out.push(m[1]
      .replace(/&quot;/g, '"').replace(/&#x27;/g, "'").replace(/&amp;/g, '&')
      .replace(/&#x2019;/g, '’').replace(/&#x2014;/g, '—'));
  }
  return out;
};

// A HATCHED stand-in, i.e. NotMeasuredBar: --hatch is the product's
// not-measured texture and appears nowhere else.
const hatchCount = (markup) => (String(markup).match(/var\(--hatch\)/g) || []).length;

// ⛔ THE TRACK AND THE FILL ARE TOLD APART BY A PROPERTY NEITHER SHARES WITH
// THE OTHER, not by their width. NotMeasuredBar is ALSO `width: 100%`, and so
// is a measured track — and a subscore of exactly 100 would make a FILL 100%
// too, so a helper keyed on the width would have read all three as one thing
// at the one value where the distinction matters most. The measured track is
// the only element that sets `background` to --surface-subtle (the hatched one
// sets `background-color`), and the fill is the only element with
// `height: 100%` (a track's height is a pixel count).
const measuredTracks = (markup) =>
  (String(markup).match(/background:\s*var\(--surface-subtle\)/g) || []).length;

const fillStyles = (markup) =>
  (String(markup).match(/style="[^"]*"/g) || []).filter((s) => /height:\s*100%/.test(s));

const fillWidths = (markup) => fillStyles(markup)
  .map((s) => Number(/width:\s*([\d.]+)%/.exec(s)[1]));

// ⛔ AND THE TRACK'S OWN WIDTH IS READ FROM THE TRACK'S OWN STYLE, NEVER
// COUNTED ACROSS THE MARKUP. A whole-markup count of `width: 100%` is satisfied
// by three FILLS at a subscore of 100 — so the assertion that proves the three
// meters share one scale would have gone green over tracks narrowed to 90%, at
// exactly the value where the distinction matters, and would then have cried
// wolf the first time a fixture carried a real 100. The helper comment above
// warned about that hazard and the test below keyed on the width anyway.
const trackStyles = (markup) =>
  (String(markup).match(/style="[^"]*"/g) || [])
    .filter((s) => /background:\s*var\(--surface-subtle\)/.test(s));

const trackWidths = (markup) => trackStyles(markup)
  .map((s) => Number(/width:\s*([\d.]+)%/.exec(s)[1]));

// The meter ROW's own opening tag — the flex container. Needed because an
// attribute asserted as a substring of the whole markup says nothing about
// WHICH element carries it.
const rowTag = (markup) => {
  const m = /<span style="[^"]*display:\s*flex[^"]*"[^>]*>/.exec(String(markup));
  return m ? m[0] : null;
};

const COMPONENTS = (over = {}) => [
  { key: 'vulnerability', label: 'Vulnerability posture', score: 49, weight: 40 },
  { key: 'hygiene', label: 'Rule hygiene', score: 47, weight: 30 },
  { key: 'compliance', label: 'Compliance', score: 48, weight: 30 },
].map((c) => (over[c.key] === undefined ? c : { ...c, score: over[c.key] }));

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 1. WHY NOT A THREE-SEGMENT BAR — asserted against the real engine', () => {
  it('the three subscores do NOT sum to the score, so segments would assert 144', () => {
    ok(ENGINE);
    // The production figures roadmap 89g quotes.
    const out = ENGINE.computeSecurityScore({
      activeDevices: 100,
      devicesWithPatchNow: 51,
      devicesWithScheduled: 0,
      deviceRiskScores: [53],
      fleetCompliancePct: 48,
    });
    const subs = out.components.map((c) => c.score);
    assert.deepEqual(subs, [49, 47, 48], 'the engine no longer produces these subscores');

    // ⛔ THE CLAIM IS ABOUT THE COMPOSITION, NOT ABOUT 144. A first draft
    // asserted `naiveSum === 144` and `naiveSum !== out.score` one line below
    // the deepEqual above — both of which are then arithmetically FORCED
    // (clampScore bounds the score to 0-100, so it can never equal 144), so the
    // two assertions carrying the explanation could not fire. What CAN fire, and
    // what the form actually rests on, is that the engine divides by the measured
    // weight: its own answer is re-derived from its own components and weights and
    // required to be the weighted MEAN rather than the SUM.
    const weighted = out.components.reduce((a, c) => a + c.score * c.weight, 0);
    assert.equal(
      out.score, Math.round(weighted / out.measuredWeight),
      'computeSecurityScore no longer composes a weighted MEAN of its components, so the '
      + 'arithmetic the meter form was chosen against has changed'
    );
    const naiveSum = subs.reduce((a, b) => a + b, 0);
    assert.ok(
      naiveSum > 100,
      `the three subscores total ${naiveSum}, which FITS on a 0-100 axis. A segmented bar `
      + 'would then no longer overflow the axis and the first of the three arguments against '
      + 'the form weakens — re-read ScoreComponentMeters’ header before changing the '
      + 'form on the strength of it.'
    );
    assert.equal(out.score, 48, 'the weighted average moved');
  });

  it('⛔ weighted CONTRIBUTIONS land within one point of the WEIGHT TABLE itself', () => {
    ok(ENGINE);
    // Contributions DO sum to the score, so this bar would be arithmetically
    // sound. It is refused because its segment lengths are dominated by a
    // constant in our own source rather than by anything about the fleet.
    // ⛔ THE SUBSCORES AND THE WEIGHTS BOTH COME FROM THE ENGINE, never from a
    // literal here. With `subs` written out locally this measured the spread of a
    // test fixture and nothing about the product, so a re-weighting could not
    // move it and `measuredWeight` was re-summed by hand — correct only while
    // all three components happen to be measured.
    const out = ENGINE.computeSecurityScore({
      activeDevices: 100,
      devicesWithPatchNow: 51,
      devicesWithScheduled: 0,
      deviceRiskScores: [53],
      fleetCompliancePct: 48,
    });
    const measuredWeight = out.measuredWeight;
    const contrib = out.components.map((c) => (c.score * c.weight) / measuredWeight);
    const total = contrib.reduce((a, b) => a + b, 0);
    const shares = contrib.map((c) => (100 * c) / total);
    const weightShares = out.components.map((c) => (100 * c.weight) / measuredWeight);
    const drift = Math.max(...shares.map((s, i) => Math.abs(s - weightShares[i])));
    assert.ok(
      drift < 1,
      `the contribution shares deviate from the weight shares by ${drift.toFixed(2)}pp. `
      + 'Under ~1pp a contribution bar is within about one pixel of the picture the weight '
      + 'table alone would draw, which is why it was refused; above it, the form is worth '
      + 're-examining.'
    );
  });

  it('⛔ and EQUAL subscores would render visibly UNEQUAL — the finding, hidden', () => {
    ok(ENGINE);
    const W = ENGINE.WEIGHTS;
    const total = W.vulnerability + W.hygiene + W.compliance;
    for (const common of [10, 48, 97]) {
      const contrib = [W.vulnerability, W.hygiene, W.compliance].map((w) => (common * w) / total);
      const sum = contrib.reduce((a, b) => a + b, 0);
      const shares = contrib.map((c) => Math.round((100 * c) / sum));
      // ⛔ THE IDENTITY IS NOT THE ASSERTION. A first draft also required
      // `shares` to EQUAL the weight ratio, which holds for every weight table
      // and every common value by cancellation — WEIGHTS drops out of both
      // sides, so no change to any file could have turned it red. What can fire
      // is that the shares are not equal to ONE ANOTHER: that is the whole
      // claim, and it depends on the engine's weights being non-uniform.
      assert.notEqual(
        shares[0], shares[1],
        `at a common subscore of ${common} a contribution bar draws EQUAL segments, so the `
        + 'engine\'s weights have become uniform. One of the three arguments against the form '
        + 'then dissolves — RE-ARGUE the form in ScoreComponentMeters’ header rather '
        + 'than reading this as a bug.'
      );
    }
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 2. meterWidth — a null is never a zero', () => {
  it('nothing unreadable becomes a width', () => {
    ok(meterWidth);
    for (const bad of [null, undefined, '', false, true, {}, [], 'abc', NaN, Infinity, -1, -0.5]) {
      assert.equal(
        meterWidth(bad), null,
        `meterWidth(${JSON.stringify(bad)}) is not null — 0 renders as an empty track, which `
        + 'means a MEASURED zero'
      );
    }
  });

  it('a MEASURED zero stays a zero', () => {
    ok(meterWidth);
    assert.equal(meterWidth(0), 0);
    assert.equal(meterWidth('0'), 0);
  });

  it('a real but tiny posture always shows a sliver', () => {
    ok(meterWidth);
    assert.equal(meterWidth(0.4), 1, 'a 0.4 posture drew the empty track that means zero');
  });

  it("⛔ its strictness AGREES WITH THE ENGINE'S OWN, which is the claim it makes", () => {
    ok(meterWidth);
    // meterWidth's docblock says it is "deliberately as strict as the engine's
    // own finiteOrNull()". Nothing asserted that, so the two were free to
    // diverge — and a divergence is silent in exactly one direction: the engine
    // yields a null the view then renders as a 0, or the engine yields a 0 the
    // view renders as hatching. finiteOrNull is not exported, so it is reached
    // through complianceSubscore, which is finiteOrNull + clampScore and nothing
    // else.
    ok(ENGINE);
    for (const v of [null, undefined, '', false, true, {}, [], 'abc', NaN, Infinity,
      0, '0', 49, '49', ' ', '  ']) {
      const engineNull = ENGINE.complianceSubscore(v) === null;
      const viewNull = meterWidth(v) === null;
      assert.equal(viewNull, engineNull,
        `the engine and the view disagree about ${JSON.stringify(v)}: the engine says `
        + `${engineNull ? 'NOT MEASURED' : 'measured'} and meterWidth says `
        + `${viewNull ? 'NOT MEASURED' : 'measured'}. One of them is about to draw a gap as `
        + 'a zero, or a zero as a gap.');
    }
  });

  it('a numeric string is a measurement, and 100 is the ceiling', () => {
    ok(meterWidth);
    assert.equal(meterWidth(49), 49);
    assert.equal(meterWidth('49'), 49);
    assert.equal(meterWidth(140), 100);
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 3. THREE APPEARANCES FOR THREE FACTS', () => {
  it('an unmeasurable component is HATCHED, with no zero-width fill anywhere', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS({ compliance: null }) }));
    assert.equal(hatchCount(m), 1, 'the unmeasurable component is not hatched');
    assert.ok(
      !/width:\s*0%/.test(m),
      'a 0% fill was rendered — a not-measured component drawn as a zero is this '
      + 'codebase’s signature bug'
    );
    // ⛔ THE HATCHED TAG'S HUE IS NOT ASSERTED HERE, AND THAT IS DELIBERATE.
    // The element is components/ui/NotMeasured.js's NotMeasuredBar and this
    // component passes it only `reason` and `height`, so no edit to
    // ScoreComponentMeters.js can put a hue in that tag — an assertion about it
    // could not fire. The hue rule is pinned in group 5 instead, over the WHOLE
    // markup and with a null component present, where a mutation can reach it.
    assert.match(m, /<span[^>]*var\(--hatch\)[^>]*>/, 'no hatched element found');
  });

  it('a MEASURED ZERO is an EMPTY TRACK, never hatching', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS({ compliance: 0 }) }));
    assert.equal(hatchCount(m), 0,
      'a measured zero was hatched, which claims SecVault could not read a number it did read');
    // Three measured tracks, and only the two non-zero components have a fill.
    assert.equal(measuredTracks(m), 3, 'expected three measured tracks');
    assert.deepEqual(fillWidths(m).sort((a, b) => a - b), [47, 49],
      'the measured zero drew a fill, or a fill went missing');
  });

  it('a measured value fills its own track to its own score', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS() }));
    assert.equal(measuredTracks(m), 3, 'the three measured tracks are gone');
    assert.deepEqual(fillWidths(m).sort((a, b) => a - b), [47, 48, 49]);
    assert.equal(hatchCount(m), 0);
  });

  it('all three states are distinguishable in ONE render', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, {
      components: COMPONENTS({ hygiene: 0, compliance: null }),
    }));
    assert.equal(hatchCount(m), 1, 'exactly one component is unmeasurable');
    // Two measured tracks (the hatched stand-in is not one) and ONE fill: the
    // measured zero leaves its track empty, the unmeasurable one is hatched.
    assert.equal(measuredTracks(m), 2);
    assert.deepEqual(fillWidths(m), [49],
      'the measured zero and the unmeasurable component are not being told apart');
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 4. IT IS NOT A PARTITION', () => {
  it('every component owns its own bordered track, on ONE shared scale', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS() }));
    assert.equal(measuredTracks(m), 3,
      'the three meters do not each own a track — this is one bar again');
    assert.equal((m.match(/border:\s*1px solid var\(--border\)/g) || []).length, 3,
      'a meter has no visible boundary, so three abutting fills read as one partitioned bar');
    // Each track spans its whole cell, and the cells are equal flex thirds, so
    // the three 0-100 scales are identical and the lengths are comparable.
    // ⛔ READ OFF THE TRACKS THEMSELVES — see trackWidths. A whole-markup count
    // of `width: 100%` is met by three FILLS at a subscore of 100.
    assert.deepEqual(trackWidths(m), [100, 100, 100], 'a track is not full width');
    assert.equal((m.match(/flex:\s*1 1 0/g) || []).length, 3, 'the cells are not equal thirds');
    // `minWidth: 0` is what stops a cell being pushed wider than its share. It
    // carries nothing today (a track holds no text) and is asserted anyway,
    // because the shared-scale claim above rests on it.
    assert.equal((m.match(/min-width:\s*0/g) || []).length, 3,
      'a cell can be pushed past its share, so the three scales can diverge');
  });

  it('⛔ there is REAL SPACE between the meters — a closed gap is a stacked bar', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS() }));
    const row = /<span style="[^"]*display:\s*flex[^"]*"/.exec(m);
    assert.ok(row, 'the meter row is gone');
    const gap = /gap:\s*var\(--s(\d)\)/.exec(row[0]);
    assert.ok(gap, `the row declares no token gap: ${row[0]}`);
    assert.ok(Number(gap[1]) >= 2,
      `the gap is --s${gap[1]}, which is too tight to stop three abutting fills reading as `
      + 'one partitioned bar');
  });

  it('⛔ THE METERS ARE IN THE ENGINE\'S OWN ORDER, which is the caption\'s order', () => {
    ok(Meters);
    // ⛔ POSITION IS THE ONLY THING LINKING A BAR TO ITS PRINTED NUMBER, because
    // the row is aria-hidden and carries no visible label of its own. A
    // `[...components].reverse()` renders fills [48, 47, 49] under a caption
    // reading "Vuln 49 · Rule 47 · Compliance 48" and every other assertion in
    // this file stays green: the comparisons sort first, and the title test
    // passes because a title and its width come off the SAME object, so the
    // mis-pairing travels with it. Hence: unsorted, and against the order the
    // components were handed over in.
    const components = COMPONENTS();
    const m = render(React.createElement(Meters, { components }));
    assert.deepEqual(fillWidths(m), components.map((c) => c.score),
      'the meters are not in the order they were given, so each bar sits under the wrong '
      + 'name in the caption above it');
    // And the hover agrees with the position, so the two cannot drift apart.
    const titles = titlesOf(m);
    components.forEach((c, i) => {
      assert.ok(titles[i].startsWith(c.label),
        `meter ${i} is titled "${titles[i]}" but should belong to ${c.label}`);
    });
  });

  it('⛔ the fills never sum to the composite, and nothing in the markup claims they do', () => {
    ok(Meters);
    const components = COMPONENTS();
    const m = render(React.createElement(Meters, { components }));
    const fills = fillWidths(m);
    assert.equal(fills.reduce((a, b) => a + b, 0), 144,
      'the fills are no longer the raw subscores');
    // ⛔ NO TOTAL OF THE THREE IS OFFERED AS A FIGURE, and the guard is not
    // keyed on the literal 144: that is one number on one fixture, so a
    // differently-shaped fabricated total would have walked past it. Any sum or
    // mean of the three subscores, on any fixture, is rejected.
    // ⛔ AN ALLOW-LIST, NOT A BLOCKLIST OF DERIVED VALUES. A first draft
    // forbade the raw sum AND the unweighted mean — and the mean of three
    // NEAR-EQUAL subscores necessarily collides with the subscores themselves
    // (the mean of 49/47/48 is 48), so it failed on correct code immediately.
    // Allow-listing instead rejects ANY figure the surface has no business
    // showing, including a composite nobody asked for, without assuming which
    // shape a fabricated total would take.
    const said = `${textOf(m)} ${titlesOf(m).join(' ')}`;
    const allowed = new Set([
      ...components.map((c) => c.score),   // each component's own subscore
      ...components.map((c) => c.weight),  // and its own weight
      100,                                 // the axis the subscore is "of"
    ]);
    const shown = [...said.matchAll(/\b(\d+)\b/g)].map((x) => Number(x[1]));
    const stray = [...new Set(shown.filter((n) => !allowed.has(n)))];
    assert.deepEqual(stray, [],
      `the surface shows ${stray.join(', ')}, which is neither a subscore, a weight nor the `
      + '0-100 axis. A total of the three is the 144 on a 0-100 axis this form exists to '
      + `refuse, and a composite is the tile's own headline number, not the bars'. Read: ${said}`);
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 5. POLARITY, HUE AND THE ABSENCE OF A CLAIM', () => {
  it('longer is better — the fill is the subscore, never inverted', () => {
    ok(Meters);
    const high = render(React.createElement(Meters, {
      components: [{ key: 'hygiene', label: 'Rule hygiene', score: 90, weight: 30 }],
    }));
    const low = render(React.createElement(Meters, {
      components: [{ key: 'hygiene', label: 'Rule hygiene', score: 10, weight: 30 }],
    }));
    const fill = (m) => fillWidths(m)[0];
    // ⛔ THESE TWO ARE THE WHOLE GUARD. A third assertion
    // (`fill(high) > fill(low)`) carried the hazard message and was tautological
    // once these had passed, which is the shape this file keeps finding: the
    // assertion that EXPLAINS a risk cannot be the one that cannot fire.
    //
    // A `100 - width` fill, or any other re-inversion of the riskScore polarity
    // the engine already inverts exactly once, renders a fleet healthiest
    // precisely when it is worst — and it throws nothing and fails no build.
    assert.equal(fill(high), 90,
      'a 90 subscore did not draw a 90% fill, so the fill is not the subscore');
    assert.equal(fill(low), 10,
      'a 10 subscore did not draw a 10% fill, so the fill is not the subscore');
  });

  it('⛔ no severity-ramp hue anywhere — the band stays on the composite', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, {
      components: COMPONENTS({ hygiene: 2, compliance: null }),
    }));
    // ⛔ THE CONTRAST-SAFE FAMILY IS IN THIS LIST, AND IT IS THE HALF A
    // REGRESSION WOULD ACTUALLY REACH FOR. StatCard's own TEXT_SAFE_VALUE maps
    // the raw ramp onto exactly these tokens and HeadlineStats' BAND_COLOR sits
    // in the same file, so the plausible way to band these meters is
    // `--tint-danger-fg`, not `--red`. With only the raw ramp listed, a fully
    // banded fill passed this test.
    for (const hue of ['--sev-crit', '--sev-high', '--sev-med', '--sev-low', '--sev-ok',
      '--red', '--orange', '--yellow', '--green',
      '--tint-danger', '--tint-danger-fg', '--tint-warn', '--tint-warn-fg',
      '--tint-success', '--tint-success-fg', '--tint-orange-fg']) {
      assert.ok(!m.includes(`var(${hue})`),
        `the meters paint with ${hue}. Banding a SUBSCORE applies securityScoreBand()'s cut `
        + 'points at a grain CLAUDE.md documents them for the COMPOSITE only, and puts a hue '
        + 'channel over a length channel that already carries the comparison.');
    }
  });

  it('⛔ one CONSTANT fill hue, so nothing can be read off the colour', () => {
    ok(Meters);
    // ⛔ THE FIXTURE SPANS THE BAND EDGES, and the first draft's did not.
    // securityScoreBand cuts at 90/75/50 and ComplianceMatrix.scoreColor at
    // 80/60; 49/47/48 and 49/2/48 are ALL `poor`, so a fully banded fill came
    // out constant and this test passed over it. 95/60/10 crosses four of those
    // five cut points.
    const m = render(React.createElement(Meters, {
      components: COMPONENTS({ vulnerability: 95, hygiene: 60, compliance: 10 }),
    }));
    const fillHues = fillStyles(m).map((s) => /background:\s*(var\([^)]*\))/.exec(s)[1]);
    assert.equal(fillHues.length, 3, 'expected three fills');
    assert.equal(new Set(fillHues).size, 1,
      `the fills use ${new Set(fillHues).size} hues, so the colour encodes something — a `
      + 'per-component hue is a palette the severity ramp is immediately mistaken for');
  });

  it('⛔ and the hue does not move with the SCORE — asserted ACROSS the band edges', () => {
    ok(Meters);
    // ⛔ ONE RENDER CANNOT SETTLE THIS. The constancy check above uses three
    // subscores that happen to sit in different bands, but a `score >= 75 ?
    // a : b` helper would still come out constant on any fixture whose three
    // values share a band — so the hue is sampled at values either side of
    // every cut point securityScoreBand() and ComplianceMatrix.scoreColor
    // declare (90 / 80 / 75 / 60 / 50) and required to be identical. That is
    // what makes "the colour encodes nothing" a measurement rather than a
    // description of one fixture.
    const hueAt = (score) => {
      const m = render(React.createElement(Meters, {
        components: [{ key: 'hygiene', label: 'Rule hygiene', score, weight: 30 }],
      }));
      return /background:\s*(var\([^)]*\))/.exec(fillStyles(m)[0])[1];
    };
    const samples = [1, 49, 51, 59, 61, 74, 76, 79, 81, 89, 91, 100];
    const hues = samples.map(hueAt);
    assert.equal(new Set(hues).size, 1,
      `the fill hue changes with the subscore: ${samples.map((s, i) => `${s}=>${hues[i]}`).join(' ')}`
      + '. A hue that moves with the value IS a band, applied at a grain CLAUDE.md documents '
      + 'securityScoreBand() for the COMPOSITE only — and it would double-encode what the bar '
      + 'length already says.');
  });

  it('⛔ no ranking or balance claim, on screen or on hover', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS({ hygiene: 4 }) }));
    const all = `${textOf(m)} ${titlesOf(m).join(' ')}`.toLowerCase();
    for (const word of ['balanced', 'weakest', 'strongest', 'worst', 'best', 'even split',
      'dominant', 'drags', 'biggest contributor']) {
      assert.ok(!all.includes(word),
        `the surface says "${word}". These subscores publish no error bar, so a two-point `
        + 'spread cannot support a ranking claim; the bars show the spread and the reader '
        + 'draws the conclusion.');
    }
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 6. THE HOVER LAYER, AND WHY THE ROW IS aria-hidden', () => {
  it('the row is aria-hidden — the bars restate numbers already in the text', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS() }));
    // ⛔ ON THE ROW ELEMENT, NOT ANYWHERE IN THE MARKUP. A substring match was
    // satisfied by moving the attribute onto the FILL span — which is exactly
    // where the house pattern this component copies puts it
    // (IndicatorMatchBreakdown's Bar). The row then announces itself, and so
    // does a NotMeasuredBar's own long aria-label: note 10's failure, reached by
    // a one-line edit that this test could not see.
    const row = rowTag(m);
    assert.ok(row, 'the meter row is gone');
    assert.match(row, /aria-hidden="true"/,
      'the meter ROW does not carry aria-hidden. It is a REDUNDANT encoding of three numbers '
      + 'printed verbatim beside it, so announcing it triples the caption to add nothing — '
      + 'the same call components/icons.js makes for every icon that sits next to its own '
      + `label. Row tag: ${row}`);
    // And nothing INSIDE it announces itself either: an aria-label on a
    // descendant of an aria-hidden container is suppressed today, but a future
    // move of the attribute would leave both reachable at once.
    assert.equal((m.match(/aria-hidden=/g) || []).length, 1,
      'more than one element claims aria-hidden, so the row is not the single boundary');
    assert.ok(!/aria-label=/.test(m),
      'a measured meter has an accessible NAME, which would be read out alongside the '
      + 'caption that already states the same number');
  });

  it('⛔ an unmeasurable meter says DENOMINATOR and disclaims the zero', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS({ compliance: null }) }));
    const said = titlesOf(m).join(' | ');
    assert.match(said, /denominator/i,
      'the not-measured bar does not say the component was dropped from the denominator');
    assert.match(said, /rather than scored 0/i,
      'the not-measured bar does not explicitly disclaim the zero it must not be read as');
    assert.match(said, /not measurable/i);
  });

  it('each unmeasurable component names ITS OWN cause, not one generic sentence', () => {
    ok(Meters);
    const reasons = ['vulnerability', 'hygiene', 'compliance'].map((key) => {
      const m = render(React.createElement(Meters, { components: COMPONENTS({ [key]: null }) }));
      return titlesOf(m).find((t) => /denominator/i.test(t));
    });
    assert.equal(new Set(reasons).size, 3,
      'two components share a not-measured sentence — the three gaps have three different '
      + 'first steps, so one sentence sends the operator to the wrong place');
    assert.match(reasons[1], /no analysis has run/i,
      'rule hygiene does not distinguish "no analysis has run" from "every ruleset is terrible"');
  });

  it('a measured meter states its value, its direction and its weight', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, { components: COMPONENTS() }));
    const t = titlesOf(m).find((s) => s.includes('Vulnerability posture'));
    assert.ok(t, `no title names the vulnerability component: ${titlesOf(m).join(' | ')}`);
    assert.match(t, /49 of 100/);
    assert.match(t, /higher is better/);
    assert.match(t, /weight 40/);
    // ⛔ NEVER a share of the denominator: that moves when a component is
    // dropped, and stating a stale one here would contradict the evidence
    // drawer two clicks away in the same tile.
    assert.ok(!/weight\s+\d+\s+of\s+\d+/.test(t),
      `the weight is given as a share of a denominator (${t}). The denominator RE-NORMALISES `
      + 'when a component is dropped, so any fixed share stated here is wrong exactly when a '
      + 'component is missing — which is when somebody is reading this. '
      + 'securityScoreEvidence() owns "measured weight 70 of 100", one click away.');
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 7. AN UNUSABLE INPUT DRAWS NOTHING, AND THE COUNT IS NOT THREE', () => {
  it('a missing or malformed components array renders nothing at all', () => {
    ok(Meters);
    for (const bad of [null, undefined, [], 'three', 42, {}]) {
      const m = render(React.createElement(Meters, { components: bad }));
      assert.equal(m, '',
        `components=${JSON.stringify(bad)} rendered ${m}. The tile's text already carries `
        + 'every subscore, so losing the bars costs a comparison and no fact — whereas a row '
        + 'of hatching would assert a measurement gap nobody observed.');
    }
  });

  it('a fourth component gets its own meter rather than being dropped from the picture', () => {
    ok(Meters);
    const four = [...COMPONENTS(), { key: 'future', label: 'Something new', score: 70, weight: 10 }];
    const m = render(React.createElement(Meters, { components: four }));
    assert.equal(measuredTracks(m), 4,
      'the meter row hardcodes three, so a component added to the engine would appear in the '
      + 'text and silently not in the bars');
    assert.ok(fillWidths(m).includes(70));
  });

  it('a component with no key still renders (the key falls back to its index)', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, {
      components: [{ label: 'Unnamed', score: 30, weight: 10 }, { score: null, weight: 10 }],
    }));
    assert.ok(fillWidths(m).includes(30));
    assert.equal(hatchCount(m), 1);
  });

  it('⛔ an unreadable WEIGHT is omitted from the hover, never printed as undefined', () => {
    ok(Meters);
    const m = render(React.createElement(Meters, {
      components: [{ key: 'hygiene', label: 'Rule hygiene', score: 47 }],
    }));
    const t = titlesOf(m).find((x) => x.includes('Rule hygiene'));
    assert.ok(t, `no title for the component: ${titlesOf(m).join(' | ')}`);
    assert.ok(!/undefined|NaN|null/i.test(t),
      `the hover prints a fabricated-looking weight: ${t}`);
    // The value it CAN read is still stated.
    assert.match(t, /47 of 100/);
    assert.ok(!/weight/.test(t), `a weight was invented where none arrived: ${t}`);
  });

  it('⛔ an UNKNOWN component key still gets a reason, and still says denominator', () => {
    ok(Meters);
    // The next component added to the engine arrives here before anyone writes
    // it a sentence. A bare hatched bar with no reason is what
    // components/ui/NotMeasured.js calls "only marginally better than a
    // fabricated zero" — the reader cannot tell a gap in the firewall from a
    // gap in SecVault — and the one thing it must still say is that the
    // component was dropped from the DENOMINATOR rather than scored 0.
    const m = render(React.createElement(Meters, {
      components: [{ key: 'something_new', label: 'Something new', score: null, weight: 10 }],
    }));
    const said = titlesOf(m).join(' | ');
    assert.match(said, /Something new was not measurable/,
      `the fallback reason does not name the component: ${said}`);
    assert.match(said, /denominator/i, `the fallback reason omits the denominator: ${said}`);
    assert.match(said, /cannot say why/i,
      'the fallback invents a cause for a component whose null condition SecVault does not know');
  });
});

// ═════════════════════════════════════════════════════════════════════════════
describe('⛔ 8. THE WIRING, RENDERED — on the Security Score tile, under intact text', () => {
  const FLEET = (over = {}) => ({
    deviceCount: 16,
    devicesOnline: 15,
    devicesCveAssessed: 16,
    devicesCollectedFresh: 16,
    devicesNeverCollected: 0,
    collectionStaleAfterDays: 7,
    rulesTotal: 1822,
    rulesEnabled: 1324,
    patchNowCount: 1,
    devicesWithPatchNow: 1,
    highRiskCount: 4,
    complianceScore: 48,
    complianceCounts: null,
    securityScore: 48,
    securityComponents: COMPONENTS(),
    ...over,
  });

  // The caption that belongs to the Security Score tile — sliced between that
  // label and the next one, so a bar on a different tile cannot satisfy this.
  function securityCaption(markup) {
    const from = markup.indexOf('Security Score');
    assert.ok(from > -1, 'the Security Score tile is gone');
    const to = markup.indexOf('Compliance Score', from);
    assert.ok(to > from, 'the Compliance Score tile is gone');
    return markup.slice(from, to);
  }

  it('⛔ the three meters render INSIDE the Security Score tile', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET();
    const m = render(await HeadlineStats());
    const cap = securityCaption(m);
    assert.equal(measuredTracks(cap), 3, 'the Security Score tile carries no meter row');
    assert.deepEqual(fillWidths(cap).sort((a, b) => a - b), [47, 48, 49],
      'the meters on the tile are not drawn from the three subscores');
  });

  it('⛔ AND THE TEXT IT WAS MEANT TO REPLACE IS STILL THERE, IN FULL', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET();
    const cap = textOf(securityCaption(render(await HeadlineStats())));
    // Nothing moved to a tooltip and nothing was traded for the picture: the
    // band word and all three named subscores are still printed.
    // ⛔ THE BAND WORD, WHICHEVER ONE APPLIES — asserted as "one of the four"
    // rather than as "Fair", because a 48 is `poor` and pinning the literal
    // would have made this test a statement about the fixture rather than about
    // the caption. StatCard tints the number by band too, and a hue may never
    // be the sole carrier of a state.
    assert.ok(
      ['Excellent', 'Good', 'Fair', 'Needs attention'].some((w) => cap.includes(w)),
      `no band word on the tile, so the band is carried by the number's tint alone: ${cap}`
    );
    for (const part of ['Vuln 49', 'Rule 47', 'Compliance 48']) {
      assert.ok(cap.includes(part),
        `"${part}" is gone from the Security Score caption. The bars are a redundant encoding `
        + 'of these numbers — drop the numbers and the aria-hidden row becomes the sole '
        + `carrier of a fact. Caption read: ${cap}`);
    }
  });

  it('⛔ the bars are UNDER the caption, not above it', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET();
    const cap = securityCaption(render(await HeadlineStats()));
    const textAt = cap.indexOf('Vuln 49');
    const rowAt = cap.indexOf(rowTag(cap));
    assert.ok(textAt > -1 && rowAt > -1, 'the caption or the meter row is missing');
    assert.ok(textAt < rowAt,
      'the meters render ABOVE the numbers they encode. Nothing else in this file pins the '
      + 'order, and position is the only thing tying an aria-hidden bar to a printed name.');
  });

  it("⛔ the hover adds exactly ONE fact to the caption, and it is in the drawer", async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET();
    const m = render(await HeadlineStats());
    const cap = securityCaption(m);
    const capText = textOf(cap);
    // Note 10 says the bars restate numbers already in the text, which is what
    // lets the row be aria-hidden. That is true of the LABEL and the SCORE and
    // NOT of the weight, which appears only in the hover — so the honest
    // statement is that the weight is the single exception and it is reachable
    // in the evidence drawer, which is a real button rather than a hover.
    for (const c of COMPONENTS()) {
      assert.ok(capText.includes(String(c.score)),
        `the caption does not print ${c.label}'s score, so the aria-hidden bar is the sole `
        + `carrier of it. Caption: ${capText}`);
    }
    const weightsInHover = titlesOf(cap).filter((t) => /weight \d+/.test(t)).length;
    assert.equal(weightsInHover, 3, 'the per-meter weights left the hover');
    assert.ok(!/weight/i.test(capText),
      `the weight has appeared in the visible caption: ${capText}. That is not a fault, but `
      + 'it spends a line of the Overview\'s vertical budget and note 11 says the evidence '
      + 'drawer owns it — update the note in the same change.');
    // The drawer is the visible, one-click home for it, and it is still wired.
    const EV = require('../lib/evidence');
    const drawer = EV.securityScoreEvidence(HEADLINE_FIXTURE);
    assert.ok(drawer, 'the Security Score evidence descriptor is gone');
    assert.ok(JSON.stringify(drawer).includes('weight 40'),
      'the evidence drawer no longer states the weights, so the only place a weight is '
      + 'reachable is a hover on an aria-hidden row');
  });

  it('⛔ a dropped component is an em-dash AND a hatched bar, together', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET({ securityComponents: COMPONENTS({ compliance: null }) });
    const cap = securityCaption(render(await HeadlineStats()));
    assert.ok(textOf(cap).includes('Compliance —'),
      `the dropped component is not an em-dash in the text: ${textOf(cap)}`);
    assert.equal(hatchCount(cap), 1, 'the dropped component has no hatched bar');
    assert.ok(!/width:\s*0%/.test(cap), 'a dropped component was drawn as a 0% fill');
  });

  it('a fleet with nothing measurable says so in words and draws no bars', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET({
      securityScore: null,
      securityComponents: COMPONENTS({ vulnerability: null, hygiene: null, compliance: null }),
    });
    const cap = securityCaption(render(await HeadlineStats()));
    assert.ok(textOf(cap).includes('Not enough data yet'),
      `the nothing-measurable sentence is gone: ${textOf(cap)}`);
    // That branch already omits the three subscores, so bars there would be
    // three hatched rows restating a sentence directly above them.
    assert.equal(hatchCount(cap), 0);
  });

  it('the coverage caveat still reaches the tile beside the bars', async () => {
    ok(HeadlineStats);
    HEADLINE_FIXTURE = FLEET({ devicesCveAssessed: 13 });
    const cap = textOf(securityCaption(render(await HeadlineStats())));
    assert.match(cap, /3 firewalls not yet assessed for vulnerabilities/,
      `the unassessed-firewall caveat was lost: ${cap}`);
  });
});
