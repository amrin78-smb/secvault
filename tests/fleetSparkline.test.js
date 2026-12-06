'use strict';

// tests/fleetSparkline.test.js — roadmap 89g's 30-day sparklines.
//
// ⛔ THE WHOLE RISK HERE IS A LINE THAT MISLEADS. A sparkline is the smallest
// chart in the product and the easiest to make lie: auto-fit its axis and a
// flat month becomes a dramatic climb; coerce a null and an unrecorded day
// becomes a reassuring dip to zero; join across a hole and nothing-was-recorded
// reads as nothing-changed. Each of those is a defect this repo has already
// paid for in a bigger chart, and each is asserted below.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');
const code = (p) => stripComments(fs.readFileSync(path.join(ROOT, p), 'utf8'));

const {
  buildSparkline, sparklinePath, readPoint, MIN_POINTS, BOUNDED_0_100,
} = require('../lib/engines/fleetSparkline');

const days = (n, fn) => Array.from({ length: n }, (_, i) => ({
  snapshot_date: new Date(2026, 10, 6 + i),
  ...fn(i),
})).reverse(); // newest first, as the query returns

describe('⛔ the axis may not amplify noise', () => {
  it('a 0-100 metric is PINNED to 0-100, never fitted to its own range', () => {
    // Live on production: compliance_overall_score ranges 47..48 across the
    // WHOLE 30 days. Auto-fitted, that flat month draws as a full-height
    // ascent — the exact defect complianceTrend.js records ("a 71→73 fortnight
    // as a dramatic climb").
    const s = buildSparkline(days(30, (i) => ({ compliance_overall_score: 47 + (i % 2) })),
      'compliance_overall_score');
    assert.equal(s.bounded, true);
    assert.equal(s.floor, 0);
    assert.equal(s.ceiling, 100);
  });

  it('both score metrics are in the bounded set', () => {
    assert.ok(BOUNDED_0_100.has('security_score'));
    assert.ok(BOUNDED_0_100.has('compliance_overall_score'));
  });

  it('⛔ a COUNT anchors at zero, not at its own minimum', () => {
    // 6..18 anchored at its minimum fills the entire height — the same
    // amplified-noise lie as an unpinned score, one metric type over.
    const s = buildSparkline(days(30, (i) => ({ patch_now_count: 6 + (i % 13) })), 'patch_now_count');
    assert.equal(s.bounded, false);
    assert.equal(s.floor, 0, 'a count must be drawn against zero');
    assert.equal(s.ceiling, 18);
  });

  it('a zero-everywhere count still gets a non-zero ceiling rather than dividing by zero', () => {
    const s = buildSparkline(days(30, () => ({ patch_now_count: 0 })), 'patch_now_count');
    assert.equal(s.ceiling, 1);
    assert.ok(sparklinePath(s, 60, 16).length >= 1);
  });
});

describe('⛔ an unrecorded day is a HOLE, never a zero and never joined across', () => {
  it('readPoint refuses a null rather than coercing it', () => {
    // Number(null) is 0 AND finite, so a bare coercion draws a reassuring dip
    // to the floor on a day nothing ran.
    assert.equal(readPoint(null), null);
    assert.equal(readPoint(undefined), null);
    assert.equal(readPoint(''), null);
    assert.equal(readPoint('nonsense'), null);
    assert.equal(readPoint(0), 0, 'a real zero is a real reading');
    assert.equal(readPoint('47'), 47);
  });

  it('a null day is counted as a gap, not plotted', () => {
    const rows = days(30, (i) => ({ security_score: i === 10 ? null : 33 + i }));
    const s = buildSparkline(rows, 'security_score');
    assert.equal(s.gaps, 1);
    assert.equal(s.measured, 29);
  });

  it('⛔ the line BREAKS over a hole — two segments, never one path', () => {
    const rows = days(30, (i) => ({ security_score: i === 10 ? null : 33 + i }));
    const segs = sparklinePath(buildSparkline(rows, 'security_score'), 60, 16);
    assert.equal(segs.length, 2,
      'a straight line across a hole reads as "no change" on exactly the days nothing was recorded');
  });

  it('a day stranded between two holes is drawable rather than lost', () => {
    const rows = days(30, (i) => ({ security_score: (i === 9 || i === 11) ? null : 40 }));
    const segs = sparklinePath(buildSparkline(rows, 'security_score'), 60, 16);
    const single = segs.filter((p) => p.trim().split(/\s+/).length === 1);
    assert.ok(single.length >= 1, 'a one-point segment must survive so it can be drawn as a dot');
    // And the component must draw it as a circle, because a 1-point polyline
    // renders nothing at all.
    assert.match(code('components/ui/Sparkline.js'), /<circle/);
  });
});

describe('⛔ it refuses to draw rather than drawing something meaningless', () => {
  it(`fewer than ${MIN_POINTS} points is refused by name`, () => {
    const s = buildSparkline(days(3, (i) => ({ security_score: 40 + i })), 'security_score');
    assert.equal(s.ok, false);
    assert.equal(s.reason, 'too_few_points');
    assert.equal(sparklinePath(s, 60, 16), null);
  });

  it('no snapshots at all is refused by name', () => {
    assert.equal(buildSparkline([], 'security_score').reason, 'no_snapshots');
    assert.equal(buildSparkline(null, 'security_score').reason, 'no_snapshots');
  });

  it('⛔ enough ROWS but too few MEASURED is still refused', () => {
    // A month of rows with two real readings is not a trend.
    const rows = days(30, (i) => ({ security_score: i < 2 ? 40 : null }));
    assert.equal(buildSparkline(rows, 'security_score').reason, 'too_few_measured');
  });

  it('a refusal draws NOTHING — not a placeholder', () => {
    const src = code('components/ui/Sparkline.js');
    assert.match(src, /if \(!series \|\| !series\.ok\) return null;/,
      'a greyed box where a trend would go implies a trend exists and failed to load');
  });

  it('⛔ a FLAT series is reported as flat', () => {
    // Live: devices_online is 14..14 for 30 days. Drawn without saying so, a
    // dead-level line reads as a trend.
    const s = buildSparkline(days(30, () => ({ devices_online: 14 })), 'devices_online');
    assert.equal(s.flat, true);
    assert.equal(s.min, s.max);
  });
});

describe('⛔ it carries no colour and no polarity', () => {
  const src = code('components/ui/Sparkline.js');

  it('hueless — direction is not polarity', () => {
    // A rising patch_now_count is bad; a rising security_score is good. This
    // component cannot know which, and DeltaBadge already owns that judgement.
    assert.doesNotMatch(src, /--sev-|--red\b|--orange\b|--yellow\b|--green\b|--tint-danger|--tint-success/);
    assert.match(src, /const stroke = 'var\(--text-muted\)'/);
  });

  it('it does not reimplement any scale decision', () => {
    assert.match(src, /from '\.\.\/\.\.\/lib\/engines\/fleetSparkline'/);
    assert.doesNotMatch(src, /Math\.min|Math\.max/,
      'every scale decision belongs in the pure engine where a test can call it');
  });

  it('⛔ it is not recharts — that renders a 127-byte empty wrapper server-side', () => {
    assert.doesNotMatch(src, /recharts/);
    assert.match(src, /<svg/);
  });

  it('the line carries its information in text for anyone who cannot see it', () => {
    assert.match(src, /role="img"/);
    assert.match(src, /aria-label=\{desc\}/);
    // The description must state the RANGE and the SCALE, or a 64x16 line is
    // unreadable rather than merely small.
    assert.match(src, /0-100 scale/);
    assert.match(src, /not recorded, drawn as a break in the line/);
  });
});

describe('⛔ it costs no height on the page whose height is a recorded problem', () => {
  const src = code('components/dashboard/HeadlineStats.js');

  it('the sparkline sits BESIDE the delta badge, in the existing slot', () => {
    assert.match(src, /function Trend\(\{ badge, series, label \}\)/);
    assert.match(src, /display: 'inline-flex'/,
      'stacked would add height; v2.224.0 cut this headline from 504px to ~137px');
  });

  it('⛔ the day-over-day badge is KEPT, not replaced', () => {
    // The two answer different questions and 89g's point is that the first
    // hides the second. Removing the badge trades one blind spot for another.
    assert.match(src, /badge=\{<DeltaBadge/);
    const n = (src.match(/<DeltaBadge/g) || []).length;
    assert.ok(n >= 4, `expected the delta badges to survive, found ${n}`);
  });

  it('⛔ ONE query feeds every tile', () => {
    assert.match(src, /getHeadlineHistory\(pool, 30\)/);
    const n = (src.match(/getHeadlineHistory\(/g) || []).length;
    assert.equal(n, 1, 'one read, not one per tile');
    // And it is awaited together with the two reads already there.
    assert.match(src, /Promise\.all\(\[\s*getFleetHeadline\(pool\), getPreviousHeadline\(pool\), getHeadlineHistory\(pool, 30\),/);
  });

  it('⛔ a failed history read costs the sparklines and nothing else', () => {
    const fh = code('lib/engines/fleetHeadline.js');
    const at = fh.indexOf('async function getHeadlineHistory');
    const fn = fh.slice(at, fh.indexOf('\n}', at));
    assert.match(fn, /catch \(err\)/, 'it must not throw — it is chrome on the Overview');
    assert.match(fn, /return \[\]/);
    // [] is only safe because buildSparkline refuses it by name.
    assert.equal(buildSparkline([], 'security_score').ok, false);
  });

  it('the window is clamped, so a caller cannot ask for the whole table', () => {
    const fh = code('lib/engines/fleetHeadline.js');
    assert.match(fh, /Math\.max\(7, Math\.min\(90, Number\(days\)\)\)/);
  });
});
