// A 30-day sparkline for one headline figure (roadmap 89g).
//
// ⛔ HAND-ROLLED INLINE SVG, NOT `recharts`. Measured against the vendored
// 3.9.2: a chart renders as a 127-byte empty wrapper under
// `renderToStaticMarkup` — no `<svg>`, not one datum — because it computes
// geometry in a layout effect from the measured container. The Overview is
// `force-dynamic` and server-rendered, so a recharts sparkline would be a blank
// box on first paint and its honesty properties would be assertable only as
// source text.
//
// ⛔ EVERY SCALE DECISION IS MADE IN `lib/engines/fleetSparkline.js`, which is
// pure and tested. This file draws what it is handed and decides nothing — so
// the question "would this line mislead" is answered somewhere a test can call.

import { sparklinePath } from '../../lib/engines/fleetSparkline';

const W = 64;
const H = 16;

/**
 * @param {object} series  from buildSparkline()
 * @param {string} label   what the figure is, for the accessible description
 */
export default function Sparkline({ series, label }) {
  // ⛔ NO SERIES, NO DRAWING, AND NO PLACEHOLDER EITHER. A greyed-out box where
  // a trend would go implies a trend exists and could not be loaded; what is
  // true is that there is not enough history to show one, and the tile's own
  // delta badge already carries the day-over-day fact.
  if (!series || !series.ok) return null;

  const segments = sparklinePath(series, W, H) || [];
  if (segments.length === 0) return null;

  const { first, last, flat, gaps, measured, bounded, min, max } = series;
  // ⛔ HUELESS. A trend's DIRECTION is not its POLARITY — a rising
  // `patch_now_count` is bad and a rising `security_score` is good, and this
  // component cannot know which. `DeltaBadge` already owns that judgement for
  // the day-over-day figure (its own header records that colouring every arrow
  // alike would show "more urgent CVEs than yesterday" as a reassuring green
  // tick). A coloured sparkline here would be a second, uninformed opinion
  // beside it.
  const stroke = 'var(--text-muted)';

  // The accessible description IS the information, because a 64×16 line is not
  // readable by anyone who cannot see it.
  const desc = [
    `${label}: ${measured} daily readings`,
    bounded ? `on a 0-100 scale, ranging ${min} to ${max}` : `ranging ${min} to ${max}`,
    flat ? 'unchanged across the window' : `${first} at the start, ${last} at the end`,
    gaps > 0 ? `${gaps} day${gaps === 1 ? '' : 's'} not recorded, drawn as a break in the line` : null,
  ].filter(Boolean).join('; ');

  return (
    <svg
      width={W}
      height={H}
      viewBox={`0 0 ${W} ${H}`}
      role="img"
      aria-label={desc}
      style={{ display: 'block', flex: 'none', overflow: 'visible' }}
    >
      {/* ⛔ A BASELINE ONLY WHEN THE SCALE IS PINNED, so a reader can see that
          the line sits at 47% of a 0-100 axis rather than filling a window
          fitted to its own two values. Without it a near-flat bounded series
          looks like it is hugging the top or the bottom of something. */}
      {bounded ? (
        <line
          x1="0" y1={H} x2={W} y2={H}
          stroke="var(--border)" strokeWidth="1" aria-hidden="true"
        />
      ) : null}
      {segments.map((pts, i) => {
        const n = pts.trim().split(/\s+/).length;
        // ⛔ A SINGLE SURVIVING POINT IS A DOT, NOT A LINE. A one-point
        // polyline renders nothing at all, so a day stranded between two holes
        // would silently disappear.
        if (n === 1) {
          const [x, y] = pts.trim().split(',');
          return <circle key={i} cx={x} cy={y} r="1.4" fill={stroke} />;
        }
        return (
          <polyline
            key={i}
            points={pts}
            fill="none"
            stroke={stroke}
            strokeWidth="1.25"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        );
      })}
    </svg>
  );
}
