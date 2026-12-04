// tests/devicePostureScoreCell.test.js
//
// ⛔ WHY THIS EXISTS — TWO OPPOSITE-POLARITY MEASURES SHARED ONE GLYPH, AND
// NOTHING IN THE SUITE COULD SEE IT. `/devices` printed the SECURITY score
// (`securityScore.js`, 0-100, higher is BETTER) and took its colour, its bar
// fill AND its label from the RISK band (`riskScore.js`, 0-100, higher is
// WORSE). An external review of the live console on 2026-12-04 read
// `37 /100 High risk` beside `47 /100 Critical risk` and concluded the BANDING
// WAS BROKEN — which it is not; the band is simply not derived from the number
// above it, by design. A label that disagrees with its own figure can only be
// read as one inconsistent scale. Roadmap row 89a.
//
// ⛔ THE CENTRAL ASSERTION IS A PROPERTY, NOT A COLOUR TABLE: the figure's tone
// must be a function OF THE FIGURE ALONE. A per-case table of expected hues
// would have passed on the broken code just as happily, because every
// individual cell was internally consistent — the defect only appears when two
// rows with the SAME security band and DIFFERENT risk bands are compared, which
// is exactly how a human meets it. `sameBandSameTone` is that comparison.
//
// ⛔ RENDERED, NEVER SOURCE-SCANNED. Project memory
// (feedback_verify_outcome_not_mechanism) records that a source scan and an
// attribute check shipped three broken features here in one day, and the hue in
// this cell arrives through a VARIABLE, which is precisely why the v2.228.7
// ramp-on-text sweep could not see it (roadmap row 63). Same swc-on-require
// harness as tests/discoveredDeviceNotes.test.js — no devDependency.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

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

installCompileHook();

const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');
const { SecurityScoreCell } = require('../components/devices/DevicePostureCells');
const { securityScoreBand } = require('../lib/engines/securityScore');

function render(props) {
  return renderToStaticMarkup(React.createElement(SecurityScoreCell, props));
}

// The figure is the only element carrying font-weight:700 at --text-lg.
function figureTone(html) {
  const m = html.match(/font-weight:\s*700[^"]*?color:\s*([^;"]+)/)
    || html.match(/color:\s*([^;"]+)[^"]*?font-weight:\s*700/);
  return m ? m[1].trim() : null;
}

// The inner (filled) bar: the only element with a percentage width.
function barFill(html) {
  const m = html.match(/width:\s*([\d.]+)%[^"]*?background:\s*([^;"]+)/)
    || html.match(/background:\s*([^;"]+)[^"]*?width:\s*([\d.]+)%/);
  if (!m) return null;
  return /^\d/.test(m[1]) ? { width: Number(m[1]), background: m[2].trim() } : { width: Number(m[2]), background: m[1].trim() };
}

const RAW_RAMP = ['--sev-crit', '--sev-high', '--sev-med', '--sev-low', '--sev-ok', '--red', '--orange', '--yellow', '--green'];

describe('SecurityScoreCell — the figure and the risk band are separate measures', () => {
  it('⛔ THE DEFECT: same security band, different risk bands, must give the SAME figure tone', () => {
    // The review's own two rows. Both score `poor`; their risk bands differ.
    const a = render({ score: 37, securityBand: securityScoreBand(37), riskBand: 'high' });
    const b = render({ score: 47, securityBand: securityScoreBand(47), riskBand: 'critical' });
    assert.equal(securityScoreBand(37), 'poor');
    assert.equal(securityScoreBand(47), 'poor');
    const toneA = figureTone(a);
    const toneB = figureTone(b);
    assert.ok(toneA, 'no figure tone found — the harness stopped measuring, not the component');
    assert.equal(
      toneA,
      toneB,
      'two firewalls in the same security band render the figure in different colours, so the '
        + 'colour is coming from the risk band again — this is the whole defect'
    );
  });

  it('the figure tone tracks the SECURITY band when the risk band is held constant', () => {
    const tone = (score) =>
      figureTone(render({ score, securityBand: securityScoreBand(score), riskBand: 'high' }));
    // ⛔ THREE TONES OVER FOUR BANDS, DELIBERATELY. `excellent` and `good` share
    // one, because both mean "this firewall is in good shape" and the ramp's OK
    // end is the honest colour for both — the distinction between them is
    // carried by the number itself. A fourth tone would have to come from
    // outside the ramp, and the only unused hue is the brand teal, which may
    // never encode a severity. So the property is that the three MEANINGFUL
    // steps are distinguishable, not that every band is.
    assert.equal(tone(95), tone(80), 'excellent and good are both the ramp\'s OK end');
    assert.notEqual(tone(80), tone(60), 'good and fair must be distinguishable');
    assert.notEqual(tone(60), tone(20), 'fair and poor must be distinguishable');
    assert.notEqual(tone(80), tone(20), 'good and poor must be distinguishable');
    assert.equal(new Set([tone(95), tone(80), tone(60), tone(20)]).size, 3);
  });

  it('the bar\'s width and its hue come from the same measure', () => {
    const bar = barFill(render({ score: 24, securityBand: securityScoreBand(24), riskBand: 'critical' }));
    assert.ok(bar, 'no proportional bar found');
    assert.equal(bar.width, 24, 'the bar width is the security score');
    // The old code paired this 24% width with the RISK band's critical red, so
    // length said "little" while hue said "bad". Width and hue must agree.
    const wide = barFill(render({ score: 95, securityBand: securityScoreBand(95), riskBand: 'critical' }));
    assert.equal(wide.width, 95);
    assert.notEqual(
      bar.background,
      wide.background,
      'a 24/100 bar and a 95/100 bar draw the same hue, so the hue is not the figure\'s'
    );
  });

  it('⛔ the figure is TEXT, so its colour may not come from the raw severity ramp', () => {
    // The raw ramp measures ~3.3-3.6:1 — fine for a graphic (1.4.11, 3:1),
    // a failure for text (1.4.3, 4.5:1) — and this figure is 700-weight at
    // --text-lg, which is not WCAG large text.
    for (const score of [95, 80, 60, 20]) {
      const tone = figureTone(render({ score, securityBand: securityScoreBand(score), riskBand: 'high' }));
      for (const raw of RAW_RAMP) {
        assert.ok(!tone.includes(raw), `figure tone uses the raw ramp token ${raw}: ${tone}`);
      }
      assert.ok(/--tint-[a-z]+-fg|--unmeasured/.test(tone), `figure tone is not a contrast-safe token: ${tone}`);
    }
  });

  it('the risk band NAMES its own measure, so it cannot be read as the figure\'s band', () => {
    const html = render({ score: 47, securityBand: 'poor', riskBand: 'critical' });
    assert.match(html, /Risk:/, 'the risk band must say which measure it is');
    assert.match(html, /class="badge/, 'the risk band is a badge, visibly a separate object');
  });

  it('a score with no security band is hueless, never a point on the ramp', () => {
    const tone = figureTone(render({ score: 50, securityBand: undefined, riskBand: 'high' }));
    assert.equal(tone, 'var(--unmeasured)');
  });

  it('a null score is NOT MEASURED, never a zero', () => {
    const html = render({ score: null, securityBand: null, riskBand: null });
    assert.ok(!/>0</.test(html), 'a null score rendered a 0, which claims "measured, and terrible"');
    assert.doesNotMatch(html, /Risk:/, 'no risk badge over an unmeasured score');
  });

  it('no risk band is a hueless sentence naming what is missing, and no badge', () => {
    const html = render({ score: 72, securityBand: 'fair', riskBand: null });
    assert.match(html, /Risk not analysed/);
    assert.doesNotMatch(html, /class="badge/, 'an absent band must not render a badge');
    // "Not analysed" alone used to sit under a figure that HAD been produced,
    // which read as though nothing had been measured at all.
    assert.match(html, />72</, 'the security score is still shown — only the risk band is missing');
  });
});
