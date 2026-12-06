// components/dashboard/ScoreComponentMeters.js
//
// The Security Score tile's three subscores, drawn rather than only listed.
//
// Roadmap 89g asked for: "The security score's 'Vuln 49, Rule 47, Compliance
// 48' → a three-segment contribution bar; all three being near-equal is itself
// a finding the text hides."
//
// ═════════════════════════════════════════════════════════════════════════════
// ⛔ THE FINDING IS REAL. THE FORM IS WRONG, AND A CONTRIBUTION BAR WOULD HIDE
//    THE VERY THING IT WAS ASKED TO SHOW. THIS IS THREE METERS ON A SHARED
//    BASELINE, NOT ONE SEGMENTED BAR.
// ═════════════════════════════════════════════════════════════════════════════
//
// ⛔ 1. THE NAIVE BAR ASSERTS A TOTAL OF 144. lib/engines/securityScore.js
// composes a WEIGHTED AVERAGE, not a sum:
//
//     score = Σ(subscoreᵢ × weightᵢ) ÷ Σ(weight of MEASURED components)
//
// The three subscores are each 0-100 in their own right. Laying 49, 47 and 48
// end to end as segments of one bar claims they partition something that adds
// up to 144, on a 0-100 axis. That is the mistake that got this very roadmap
// item's ruleset-composition half REFUSED on 2026-12-04: segments of one bar
// assert a partition, so the form must match the arithmetic or the picture
// states something the numbers do not.
//
// ⛔ 2. THE "FIXED" BAR — WEIGHTED CONTRIBUTIONS, WHICH DO SUM TO THE SCORE —
// IS ARITHMETICALLY SOUND AND DRAWS A CONSTANT FROM OUR OWN SOURCE. Each
// component's contribution is `subscore × weight ÷ measuredWeight`, and those
// genuinely do sum to the score, so the partition would be honest. It is still
// refused, because of what it would LOOK like. Worked on the production figures
// the roadmap quotes (49/47/48 at weights 40/30/30, measuredWeight 100):
//
//     vulnerability  49 × 0.40 = 19.6   →  40.75% of the 48.1 total
//     rule hygiene   47 × 0.30 = 14.1   →  29.31%
//     compliance     48 × 0.30 = 14.4   →  29.94%
//
// Those shares are 40.75 / 29.31 / 29.94 against WEIGHTS of 40 / 30 / 30 — a
// maximum deviation of 0.75 percentage points, which on a 150px bar is about
// ONE PIXEL. And the limit is exact rather than a coincidence of these numbers:
// if the three subscores were precisely EQUAL the shares would be precisely
// 40 / 30 / 30 for any common value. So a contribution bar's segment lengths
// are dominated by the weight table — a constant in this repository — and carry
// about a pixel of information about the fleet.
//
// ⛔ 3. WHICH INVERTS THE ROADMAP'S OWN MOTIVATION. "All three being near-equal
// is itself a finding" — and under a contribution bar near-equal subscores
// render as a 40/30/30 split, i.e. visibly UNEQUAL. A reader would conclude
// "vulnerability is my strongest area" from a number that is in our WEIGHTS,
// not in their fleet. The text it replaced was at least not wrong about that.
//
// ⛔ 4. SO: ONE METER PER COMPONENT, EACH ON ITS OWN 0-100 TRACK, ALL THREE ON A
// SHARED BASELINE AND THE SAME SCALE. Nothing is partitioned, nothing sums, and
// equal subscores draw equal bars — which is the finding, shown rather than
// claimed. Each track's unfilled tail is that component's own shortfall from
// 100. This is `IndicatorMatchBreakdown.js`'s form (ranked bars on one
// baseline, one hue) for the same reason it gives: values that must be compared
// compare more exactly on a shared baseline than laid end to end.
//
// ⛔ 5. SEPARATE, BORDERED TRACKS WITH A GAP BETWEEN THEM, AND THAT IS
// LOAD-BEARING RATHER THAN DECORATIVE. Three fills abutting in one container
// read as a stacked partition however they are computed — that is the grammar
// of the form, which is the whole point of 1 and 2 above. Each meter owning a
// visible track with its own 100% extent, separated by real space, is what says
// "three meters" instead of "one bar". Do not close the gap.
//
// ⛔ 6. POLARITY: LONGER IS BETTER, AS IT IS FOR THE COMPOSITE. This score is
// 0-100 higher-is-better; riskScore.js is higher-is-WORSE and is inverted in
// exactly one place inside the engine (hygieneSubscore). NOTHING IS INVERTED
// HERE — the subscore arrives already higher-is-better and the fill is drawn
// directly from it. A longer bar can only ever mean a better component.
//
// ⛔ 7. NO CLAIM IS ATTACHED. No "balanced", no "your weakest area", no ranking.
// On the production figures the spread is TWO POINTS across three subscores
// that publish no error bar of any kind; calling 47 the weakest of 47/48/49
// would be reading noise aloud. The bars show what the spread is and the reader
// draws their own conclusion — which they can only do because all three are on
// one scale.
//
// ⛔ 8. ONE HUE FOR EVERY MEASURED FILL, AND IT IS NOT FROM THE SEVERITY RAMP.
// Banding each meter would need `securityScoreBand()`'s cut points applied at a
// grain CLAUDE.md documents them for ("the composite SECURITY SCORE") and not
// at this one, which is a contract change, and it would put a hue channel on
// top of a length channel that already carries the comparison. The band stays
// where it is documented to live: on the composite number directly above these
// bars, in words and in StatCard's own text-safe tint. The constant fill hue
// here encodes NOTHING — it is identical for every component and every value,
// so nothing can be read off it — and it is a `background`, which is WCAG
// 1.4.11's 3:1 graphic floor rather than 1.4.3's 4.5:1 text floor. Its one job
// is to be unmistakably not-grey, so a measured fill can never be confused with
// the hueless hatching below.
//
// ⛔ 9. THREE APPEARANCES FOR THREE FACTS, AND THE FIRST TWO ARE THE ONES THAT
// GET CONFUSED (the rule `IndicatorMatchBreakdown.js`'s own `Bar` states):
//
//     NOT MEASURED   hatched track, hueless. The component was dropped from the
//                    score's DENOMINATOR, not scored 0.
//     MEASURED ZERO  an empty track. A real, earned zero.
//     MEASURED > 0   a filled track.
//
// A hatched bar for a measured zero would claim we could not read a number we
// did read; an empty track for an unmeasurable component would claim a zero
// nobody measured, which on this engine is the difference between "every
// ruleset is terrible" and "no analysis has run". `meterWidth()` is pure and
// exported so the one place a subscore becomes a WIDTH can be exercised: a null
// must never resolve to `width: 0%`.
//
// ⛔ 10. THE ROW IS `aria-hidden`, AND THAT IS THE SAME CALL components/icons.js
// MAKES. These bars are a REDUNDANT encoding of three numbers printed verbatim
// on the line immediately above them — including the em-dash for an
// unmeasurable component. A screen-reader user already has every fact the bars
// carry, so announcing them again would triple the length of the tile's caption
// to add nothing. Because the bars introduce no fact of their own, they cannot
// hide one.
//
// ⛔ THE `title` ADDS EXACTLY ONE FACT, AND AN EARLIER VERSION OF THIS NOTE
// DENIED IT. It said the title was "a sighted-hover restatement, never the sole
// carrier" — true of the LABEL and the SCORE, and NOT of `weight N`, which
// appears nowhere in the caption. So the honest statement is narrower: the
// weight is the single fact added here, and it is NOT reachable only on hover,
// because `securityScoreEvidence()` prints every component's weight and the
// measured denominator in the evidence drawer this same tile already carries —
// a real button, one click, which is where CLAUDE.md puts a longer
// justification rather than behind a pointer. Nothing is lost to the
// aria-hidden row. **If anything else is ever added to this title, either put
// it in the caption or check it is in the drawer, in the same change.**
//
// ⛔ 11. THE RE-NORMALISATION SENTENCE IS DELIBERATELY NOT HERE. When a
// component is dropped the other weights are re-normalised, and
// `securityScoreEvidence()` already prints `measured weight 70 of 100` plus a
// named reason per dropped component in the evidence drawer that this tile
// already carries. That is one CLICK away, not a hover, which is where
// CLAUDE.md puts a longer justification. Repeating it inline would spend a line
// of the Overview's recorded vertical budget on a sentence that already exists
// two surfaces deep in the same tile.

import { NotMeasuredBar } from '../ui/NotMeasured';

// ⛔ THE SAME 8px AS components/indicators/IndicatorMatchBreakdown.js, which is
// also NotMeasuredBar's own default — so the hatched variant and the measured
// one are the same size whichever way the height is supplied. It is passed
// explicitly anyway, so changing this constant moves both rather than only one.
//
// ⛔ AND IT IS THE OUTER BOX, NOT THE INK. app/globals.css sets
// `box-sizing: border-box` on `*`, so the 1px track border is drawn INSIDE this
// number and the fill is 6px, not 8. A first draft of this comment said
// "borders add 2px", which is the content-box arithmetic and would have made
// every height claim about this row 2px too large. The row therefore costs
// 8px + --s1 (4px) = 12px — the whole vertical bill for the feature.
const TRACK_HEIGHT = 8;

// ⛔ `--radius-pill` RATHER THAN `--radius-bar`, WHICH IS THE NOMINAL STEP FOR A
// 4-10px GRAPHIC. NotMeasuredBar is fixed at `--radius-pill` and lives in
// components/ui, so the hatched variant of this very meter cannot be changed to
// match; a 3px radius here would make the not-measured state a different SHAPE
// from the measured one, which is a difference carrying no meaning. Both tokens
// flatten to 0 under [data-corners="square"], so the switch is honoured either
// way — the thing a literal would have opted out of.
const RADIUS = 'var(--radius-pill)';

const ROW_STYLE = {
  display: 'flex',
  // The row is as tall as its tallest child and no taller: 8px of track plus
  // the 4px marginTop below, which is the entire height this feature adds to
  // the Overview.
  alignItems: 'center',
  // ⛔ A REAL GAP, AND SEE NOTE 5. This is what makes three meters read as three
  // meters. `--s2` at a quarter-band tile width is a gap wider than a tenth of
  // each track, so the row cannot be mistaken for a segmented bar.
  gap: 'var(--s2)',
  marginTop: 'var(--s1)',
};

const CELL_STYLE = {
  // Equal thirds whatever the component count, and `minWidth: 0` so a track can
  // never be pushed wider than its share — the three meters must stay on ONE
  // SCALE or the comparison the form exists for is void.
  flex: '1 1 0',
  minWidth: 0,
};

/**
 * A subscore as a whole-number percentage of its own 0-100 track, or null.
 *
 * ⛔ PURE AND EXPORTED so the one place a subscore becomes a WIDTH can be
 * exercised directly. A null, an empty string, a boolean or anything
 * unparseable returns NULL — never 0, which renders as an empty track and reads
 * as a measured zero. Deliberately as strict as the engine's own
 * `finiteOrNull()`, and for the same reason: `Number('')`, `Number(false)` and
 * `Number([])` are all 0, and 0 is the WORST measurable value on this axis, so a
 * loose coercion turns an unreadable input into a confident claim about the
 * fleet. A numeric STRING is accepted because node-postgres hands counts back as
 * text and these subscores are derived from them.
 *
 * @param {number|string|null|undefined} score 0-100, higher is better.
 * @returns {number|null} 0-100 width, or null meaning NOT MEASURED.
 */
export function meterWidth(score) {
  if (score === null || score === undefined || score === '') return null;
  if (typeof score === 'boolean') return null;
  if (typeof score !== 'number' && typeof score !== 'string') return null;
  const n = Number(score);
  if (!Number.isFinite(n) || n < 0) return null;
  // A non-zero score always shows at least a sliver, or a real 1-point posture
  // is drawn as the empty track that means a measured zero.
  if (n > 0 && n < 1) return 1;
  return Math.min(100, Math.round(n));
}

// ⛔ A REASON PER COMPONENT, DERIVED FROM THE ENGINE'S OWN NULL CONDITIONS, and
// each states the DISJUNCTION rather than picking a cause. securityScore.js
// returns one null for several situations and cannot tell them apart, so naming
// a single one would be a confident wrong mechanism — which CLAUDE.md records as
// worse than none, because it sends the next reader to fix the wrong thing.
// Every one of them also says the component was dropped from the DENOMINATOR, so
// the hatching can never be read as a zero.
const DROPPED =
  'Dropped from the score’s denominator rather than scored 0. Scoring an unmeasurable '
  + 'component as zero would report a data gap as a security problem.';

const NOT_MEASURED_REASON = {
  vulnerability:
    'Vulnerability posture was not measurable: either no active firewall was counted, or the '
    + `patch-now and scheduled exposure counts could not be read. ${DROPPED}`,
  hygiene:
    'Rule hygiene was not measurable: no firewall has a completed rule analysis with a readable '
    + `risk score. Zero here would read as “every ruleset is terrible” when the truth is `
    + `that no analysis has run. ${DROPPED}`,
  compliance:
    'Compliance was not measurable: nothing on this fleet was gradeable, or the fleet compliance '
    + `percentage could not be read. ${DROPPED}`,
};

function reasonFor(component) {
  const named = NOT_MEASURED_REASON[component && component.key];
  if (named) return named;
  const label = (component && component.label) || 'This component';
  return `${label} was not measurable, and SecVault cannot say why. ${DROPPED}`;
}

/* ── the marks ──────────────────────────────────────────────────────────── */

// ⛔ MODULE TOP LEVEL, NEVER NESTED INSIDE THE COMPONENT — CLAUDE.md's first
// React Critical Rule.

function Meter({ component }) {
  const width = meterWidth(component && component.score);
  if (width === null) {
    return <NotMeasuredBar reason={reasonFor(component)} height={TRACK_HEIGHT} />;
  }
  const label = (component && component.label) || 'Component';
  // ⛔ AN UNREADABLE WEIGHT IS OMITTED, NOT PRINTED. `weight undefined` is a
  // fabricated-looking value in a hover whose whole job is to be checkable, and
  // a weight is the one number here this component does not own — it comes from
  // the engine's WEIGHTS table. Saying nothing sends the reader to the evidence
  // drawer, which states the real weights and the measured denominator; saying
  // `undefined` sends them looking for a bug in the wrong file.
  const weight = Number(component && component.weight);
  const weightNote = Number.isFinite(weight) ? ` · weight ${weight}` : '';
  return (
    <span
      // The hover restatement only; note 10 is why this is not the accessible
      // name. `weight N` is the engine's own wording in the evidence drawer —
      // never a share of the denominator, which moves when a component is
      // dropped and is the drawer's to state.
      title={`${label} ${width} of 100 — higher is better${weightNote}`}
      style={{
        display: 'block',
        width: '100%',
        height: TRACK_HEIGHT,
        borderRadius: RADIUS,
        background: 'var(--surface-subtle)',
        border: '1px solid var(--border)',
        overflow: 'hidden',
      }}
    >
      {/* A MEASURED ZERO LEAVES THE TRACK EMPTY — see note 9. It is a real,
          earned zero, and it must not borrow the hatching that means we could
          not read it. */}
      {width === 0 ? null : (
        <span
          style={{
            display: 'block',
            width: `${width}%`,
            height: '100%',
            // One constant hue, never the severity ramp — note 8.
            background: 'var(--primary)',
            borderRadius: RADIUS,
          }}
        />
      )}
    </span>
  );
}

/**
 * One meter per security-score component, on a shared 0-100 baseline.
 *
 * ⛔ IT MAPS WHATEVER IT IS GIVEN AND HARDCODES NO COUNT OF THREE. A fourth
 * component added to the engine appears here with its own meter rather than
 * being silently dropped from the picture while the text beside it grows.
 *
 * ⛔ AN UNUSABLE `components` RENDERS NOTHING, which is the one safe failure on
 * this surface: the tile's text line already carries every subscore and every
 * em-dash, so losing the bars costs a comparison and no fact. Drawing a row of
 * hatching for a prop that never arrived would instead assert a measurement gap
 * nobody observed.
 *
 * @param {{key:string,label:string,score:number|null,weight:number}[]} components
 *   `lib/engines/securityScore.js`'s own `components` array, passed through
 *   untouched. Nothing here recomputes a score, a weight or a band.
 */
export default function ScoreComponentMeters({ components }) {
  if (!Array.isArray(components) || components.length === 0) return null;
  return (
    <span style={ROW_STYLE} aria-hidden="true">
      {components.map((c, i) => (
        <span key={(c && c.key) || i} style={CELL_STYLE}>
          <Meter component={c} />
        </span>
      ))}
    </span>
  );
}
