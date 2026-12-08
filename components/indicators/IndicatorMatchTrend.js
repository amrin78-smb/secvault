// components/indicators/IndicatorMatchTrend.js
//
// Matches per day, with the boundary visible and the coverage ramp stated
// beside it. The view for `buildMatchSeries()` in
// lib/engines/indicatorWatchlist.js.
//
// ⛔ ZERO IS NOT NOT-WATCHED, AND THAT IS THE WHOLE REASON THIS FILE IS NOT
// FOUR LINES OF recharts. `indicator_hits` carries a daily `hit_date`, so
// matches-per-day is free — and a naive series plots 0 for every day before an
// indicator existed. A zero there does not mean "nothing happened", it means
// SECVAULT WAS NOT LOOKING: this codebase's signature bug (a failed or absent
// read recorded as an affirmative value) rendered as a picture, on a security
// product, on the one surface whose entire job is evidence. Three day states,
// three appearances, three sentences, and the two kinds of quiet day are
// counted separately and never added together.
//
// ⛔ NO recharts HERE, AND THAT IS A MEASUREMENT RATHER THAN A PREFERENCE.
// recharts renders NOTHING on the server: measured on this repo's own copy with
// react-dom/server, a <ResponsiveContainer> of a two-point <BarChart> produces
// 139 bytes — `<div class="recharts-responsive-container"><div
// style="width:0"></div></div>` — and a FIXED width/height chart produces 127
// with no <rect> and no tick text at all, because it needs a layout effect
// before it draws anything. Two consequences, and the second is the one that
// decides it:
//
//   1. Nothing inside a recharts chart can be asserted by the only component
//      harness this repo has (renderToStaticMarkup). Every honesty property
//      above would have been testable only as source text, which is exactly
//      the shape of guard CLAUDE.md records passing over an inverted guard
//      twice and which project memory records shipping three broken UI
//      features in one day.
//   2. The first paint would be EMPTY. The user's words for the state this
//      wave exists to fix were "Now i cant really see anything", and a widget
//      that renders a blank box until hydration is that complaint with a
//      library behind it.
//
// So the marks are HTML and CSS: a column per day, a coverage ribbon under the
// axis, and a day-by-day table. The precedent is in the product already —
// FleetMap is hand-rolled inline SVG for the same reason a library would not
// have helped, and NotMeasuredBar is a CSS bar. ⛔ NO FOURTH CHART GRAMMAR IS
// ADDED: `components/ui/chartGrammar.js` is canonical and its recharts prop
// objects do not apply to marks drawn by hand, so what is reused is the TOKENS
// it names (--text-muted ticks at --text-xs, a --border hairline baseline) and
// its CHART_TITLE_STYLE, imported rather than respelt. Nothing here is
// exported as a constant another chart could import; if a second hand-drawn
// chart ever appears, that is the moment to promote these, not now.
//
// ⛔ COLUMNS, NOT A LINE, AND AT n=2 THAT IS THE DIFFERENCE BETWEEN A
// MEASUREMENT AND AN INVENTION. Production on 2026-12-02 holds TWO days of
// history and fifteen matches. A line between two points draws a slope through
// the days between them, and in a 30-day window with 28 pre-boundary days it
// would draw a slope across four weeks SecVault was not looking. Columns stand
// on their own day and claim nothing about the next one.
//
// ⛔ THE AXIS IS NOT CLAMPED TO THE BOUNDARY. Showing only the watched days
// would be honest and would also hide the thing worth seeing: that this
// history is two days old. The whole window is drawn, the pre-boundary run is
// HATCHED in the ribbon, and the caption counts it.
//
// ⛔ A MEASURED ZERO IS A VISIBLE MARK. A day the matcher ran and found nothing
// gets a 3px tick on the baseline, so it is distinguishable from a day with no
// mark at all. A zero-height bar would be indistinguishable from not-watched,
// which is the defect this file is about.

import Table from '../ui/Table';
import Disclosure from '../ui/Disclosure';
import EmptyState from '../ui/EmptyState';
import NotMeasured from '../ui/NotMeasured';
import { CHART_TITLE_STYLE } from '../ui/chartGrammar';

/* ── geometry ───────────────────────────────────────────────────────────── */

const TRACK_HEIGHT = 96;
// The measured-zero tick, and the floor every drawn column stands on, so a
// column's height is monotone in its value from 0 upward.
const ZERO_TICK = 3;
// ⛔ CAPPED AT 24px: a bar must never fill its slot, and at n=2 an uncapped
// flex cell is half the card wide — which reads as a broken render rather than
// as two measurements.
const BAR_MAX = 24;
const RIBBON_HEIGHT = 10;
// Below this many days the 2px surface gap separates the columns; above it the
// gap would be most of the chart, so the cells sit flush and the ribbon does
// the separating.
const GAP_THRESHOLD = 90;

/* ── the three day states ───────────────────────────────────────────────── */

// ⛔ HUELESS EXCEPT FOR THE MEASURED MARK, and the measured mark is the brand
// hue rather than anything from the severity ramp. A recorded match is not a
// severity: an indicator's own severity is a separate, frequently UNRATED
// field, so painting match counts in --sev-crit would assert a rating nobody
// published. Measured as a graphic object against all three surfaces in both
// themes: --primary is 4.11-4.53:1 light and 8.04-8.84:1 dark, well clear of
// WCAG 1.4.11's 3:1 for a mark; --unmeasured is 4.62-5.52:1, clear of 1.4.3's
// 4.5:1 for the text it also carries.
//
// ⛔ AND NO STATE IS CARRIED BY COLOUR ALONE. Each ribbon cell names its state
// in a title, the legend names all three in words beside their marks, and the
// caption prints the three counts — so the hatch, which is a low-contrast
// texture by construction (it is --border on --surface-subtle, 1.29:1
// measured), is never the only thing saying a day was not watched.
const DAY_STATE_META = Object.freeze({
  watched: Object.freeze({
    label: 'Measured',
    legend: 'Measured — an indicator existed and every event was matched against it',
    reason: 'An indicator existed on this day, so every event that reached SecVault was '
      + 'matched against the watchlist.',
  }),
  not_watched: Object.freeze({
    label: 'Not watched',
    legend: 'Not watched — nothing was on the watchlist yet, so nothing could be matched',
    reason: 'Nothing was on the watchlist on this day, so no match could be recorded however '
      + 'much traffic there was. This is not a quiet day: SecVault was not looking.',
  }),
  unreadable: Object.freeze({
    label: 'Could not be read',
    legend: 'Could not be read — SecVault failed to read this day, which is a fault to investigate',
    reason: 'SecVault could not read this day. It is not zero and it is not a day without '
      + 'matches — no figure was measured.',
  }),
});

const UNKNOWN_STATE_META = Object.freeze({
  label: 'Unrecognised',
  legend: 'Unrecognised — a day state this view does not know',
  reason: 'This day carries a state this view does not recognise, so no figure is shown for '
    + 'it. That is a disagreement between the engine and this view, not a statement about '
    + 'the day.',
});

/**
 * ⛔ AN UNRECOGNISED STATE IS ITS OWN ANSWER AND IS NEVER GIVEN THE BENEFIT OF
 * THE DOUBT. `DAY_STATES` is frozen in the engine and exported as data so a
 * view cannot invent a fourth — but if one ever arrives, reading it as
 * `watched` would plot a day nobody measured, and reading it as `not_watched`
 * would hide one that was.
 */
export function dayStateMeta(state) {
  return DAY_STATE_META[state] || UNKNOWN_STATE_META;
}

/* ── the plot's own data ────────────────────────────────────────────────── */

/**
 * The rows the columns and the ribbon are drawn from.
 *
 * ⛔ PURE, EXPORTED, AND THE PLACE THE ZERO TRAP IS PINNED. `matches` is a
 * number ONLY for a `watched` day; every other state carries `null`, and a
 * `null` draws no column at all. A test asserts that directly, because this is
 * the one function where the difference between a measured zero and an absent
 * measurement becomes a rectangle somebody reads.
 *
 * @param {object|null} series  a `buildMatchSeries()` result.
 */
export function trendData(series) {
  const cells = series && Array.isArray(series.cells) ? series.cells : [];
  return cells.map((cell) => {
    const state = cell && typeof cell.state === 'string' ? cell.state : null;
    const measured = state === 'watched';
    const raw = cell ? cell.matches : null;
    // ⛔ MEASURED AND NUMERIC, both tested. A `watched` cell whose `matches`
    // did not parse is not a zero either — the engine already nulls it and
    // this keeps that null rather than coercing it, because Number(null) is 0
    // and 0 is finite, which is the trap `countOrNull` and `ensureSpace`
    // already record in this repo.
    const matches = measured && raw !== null && raw !== undefined && Number.isFinite(Number(raw))
      ? Number(raw)
      : null;
    return {
      day: cell && cell.day ? cell.day : null,
      state,
      matches,
      // ⛔ GATED ON `measured` TOO, AND THIS WAS FOUND BY MUTATION TESTING. It
      // used to pass straight through, so a day that was NOT measured could
      // still print a recorded-row count — the same class of defect as a
      // fabricated match count, one column to the right, and just as
      // confident-looking. The engine nulls both on a non-watched cell, which
      // is exactly why nothing caught it: the guard was relying on the engine
      // rather than on the component's own contract.
      hitRows: measured && cell && cell.hitRows !== undefined ? cell.hitRows : null,
      armedOnDay: cell && cell.armedOnDay !== undefined ? cell.armedOnDay : null,
    };
  });
}

/** The tallest measured day, or null when nothing was measured. */
export function plotMax(rows) {
  let max = null;
  for (const r of rows) {
    if (r.matches === null) continue;
    if (max === null || r.matches > max) max = r.matches;
  }
  return max;
}

/** A column's pixel height. A measured zero is the tick; nothing else is. */
export function barHeight(matches, max) {
  if (matches === null) return 0;
  if (max === null || max <= 0) return ZERO_TICK;
  const usable = TRACK_HEIGHT - ZERO_TICK;
  return ZERO_TICK + Math.round((matches / max) * usable);
}

/**
 * The two labels on the y scale: the top of the scale, and the baseline.
 *
 * ⛔ THE TOP IS BLANK WHEN THERE IS NO SCALE. With `max` at 0 (every measured
 * day a measured zero) or null (nothing measured at all) the top label printed
 * `0` as well, so the axis read "0 … 0" — a scale from zero to zero, which
 * looks like a rendering fault rather than an empty window. Found by looking at
 * the rendered page; nothing in the suite could see it, which is why it is a
 * function with a test rather than an expression inside the JSX.
 */
export function axisLabels(max) {
  return [max === null || max === undefined || max <= 0 ? '' : num(max), '0'];
}

/* ── the sentences ──────────────────────────────────────────────────────── */

function plural(n, one, many) {
  return `${n} ${n === 1 ? one : many}`;
}

function num(n) {
  return Number(n).toLocaleString('en-GB');
}

/**
 * ⛔ THE WATCHLIST-SIZE SENTENCE, AND EVERY WORD OF IT IS A CONSTRAINT.
 *
 * `armedOnDay` is a running cumulative count of the `created_at` days of the
 * indicators that CURRENTLY EXIST, so it carries error in BOTH directions and
 * is neither an upper nor a lower bound on what was being matched:
 *
 *   * it OVER-COUNTS what was being matched, because neither `is_enabled` nor
 *     `expires_at` has any history — a row switched off or lapsed months ago
 *     still counts on every day since it was created; and
 *   * it UNDER-COUNTS the list as it was, because a DELETED indicator leaves no
 *     tombstone and vanishes from the history entirely. Measured, not
 *     hypothetical: the Phase 3 verification plant was created 2026-12-01 and
 *     removed on 2026-12-02, so this series reports 1,266 for 2026-12-01 when
 *     1,267 were genuinely on the watchlist that day.
 *
 * ⛔ SO IT IS WORDED AS A PROPERTY OF TODAY'S LIST, PROJECTED BACKWARDS, and
 * never as a measurement of a past day. A reader must not be able to take this
 * line as "we were watching N things on 1 December".
 *
 * ⛔ AND IT NEVER SAYS "ARMED". Everywhere else in this product that word means
 * the collector is matching against the indicator right now — `rowStateOf`'s
 * `armed`, `describeArmedState`, the state filter, the prefix ceiling that
 * counts armed rows only. Reusing it for a count that cannot answer that
 * question on any past day would be a measured overclaim on the one chart whose
 * job is to stop a coverage change reading as a threat change.
 */
export function watchlistSentence(series) {
  const min = series.armedMin;
  const max = series.armedMax;
  const unknown = series.armedUnknownDays;

  if (min === null && max === null) {
    if (unknown === null) return null;
    // ⛔ THIS BRANCH IS A FAILED READ AND STAYS WHOLE AND VISIBLE. Everything
    // below may be trimmed for length; a sentence saying SecVault could not
    // place the figure may not, because a reader who never opens a toggle must
    // not be able to take the chart as fully measured.
    return 'How many indicators are on today\'s watchlist could not be placed against these '
      + `days${unknown > 0 ? ` (${plural(unknown, 'day', 'days')} unknown)` : ''}, so the `
      + 'series carries no coverage figure. A rise in matches here could be a rise in what is '
      + 'being watched rather than a rise in activity, and nothing on this chart can tell you '
      + 'which.';
  }
  const range = min === max
    ? `${num(min)} of the indicators on today's watchlist had been added by every measured day shown here`
    : `between ${num(min)} and ${num(max)} of the indicators on today's watchlist had been added by the measured days shown here`;
  const gap = unknown !== null && unknown > 0
    ? ` ${plural(unknown, 'measured day', 'measured days')} could not be placed against the list at all.`
    : '';
  return `${range}. That is the list as it stands today, not what was on it then.${gap}`;
}

/**
 * ⛔ WHY THAT FIGURE IS NEITHER AN UPPER NOR A LOWER BOUND — THE MECHANISM, AND
 * THE ONLY PART OF THE WATCHLIST-SIZE STATEMENT THAT MOVES BEHIND A TOGGLE.
 *
 * `watchlistSentence` above keeps the REFUSAL on screen ("that is the list as
 * it stands today, not what was on it then"), so a reader who never opens
 * anything cannot take 1,266 as a measurement of 1 December. What is collapsed
 * is the two directions the error runs in, which explains WHY rather than
 * changing how the figure must be read — `components/ui/Disclosure.js`'s own
 * test for what may be collapsed.
 *
 * ⛔ NULL WHENEVER THERE IS NO FIGURE TO QUALIFY. On the unreadable-ramp branch
 * `watchlistSentence` is itself the disclosure and renders in full; a mechanism
 * paragraph beside it would describe a figure that is not on screen.
 */
export function watchlistLimits(series) {
  if (series.armedMin === null && series.armedMax === null) return null;
  return 'An entry deleted since leaves no trace in this history, and whether an entry was '
    + 'switched on or had lapsed on a past day is recorded nowhere — so this figure is '
    + 'neither an upper nor a lower bound on what was being matched on those days.';
}

/**
 * Every statement the caption makes, as named fields so a test can assert each
 * one rather than a paragraph.
 *
 * ⛔ THE TWO KINDS OF QUIET DAY ARE PRINTED AS TWO COUNTS AND ARE NEVER SUMMED.
 * A measured zero is evidence (the matcher ran and nothing matched, bounded by
 * the coverage caveat the page carries); a not-watched day is the absence of
 * evidence. One combined "quiet days" figure would destroy exactly the
 * distinction this chart exists to draw, and the engine carries a test
 * asserting no field of its own holds that sum.
 */
export function trendCaption(series) {
  const windowDays = series.windowDays;
  const last = series.cells.length > 0 ? series.cells[series.cells.length - 1].day : null;
  const first = series.cells.length > 0 ? series.cells[0].day : null;

  const parts = {
    window: windowDays === null
      ? null
      : `${plural(windowDays, 'day', 'days')}${first && last ? `, ${first} to ${last}` : ''}.`,
    coverage: [
      `${plural(series.watchedDays, 'day', 'days')} measured`,
      series.measuredZeroDays > 0
        ? `${num(series.measuredZeroDays)} of them with no match recorded`
        : null,
      series.notWatchedDays > 0
        ? `${plural(series.notWatchedDays, 'day', 'days')} not watched`
        : null,
      series.unreadableDays > 0
        ? `${plural(series.unreadableDays, 'day', 'days')} SecVault could not read`
        : null,
    ].filter((s) => s !== null).join(' · '),
    total: series.totalMatches === null
      ? null
      : `${plural(series.totalMatches, 'match', 'matches')} recorded in this window.`,
    peak: series.peakDay === null
      ? null
      : `Most in one day: ${plural(series.peakDay.matches, 'match', 'matches')} on ${series.peakDay.day}.`,
    watchlist: watchlistSentence(series),
    watchlistLimits: watchlistLimits(series),
    boundary: null,
    truncation: null,
    partial: null,
  };

  // ⛔ WHERE WATCHING BEGAN, AND THE THREE ANSWERS ARE WORDED APART. "It began
  // inside this window", "it began before this window" and "we do not know when
  // it began" send a reader to three different conclusions about the gap they
  // are looking at.
  if (series.boundarySkewed === true) {
    parts.boundary = 'The date watching began is later than the clock this series was built '
      + 'against, which is a clock disagreement rather than a measurement, so it was refused: '
      + 'no day is marked as not watched on the strength of it.';
  } else if (series.boundary === null) {
    parts.boundary = 'When watching began could not be read, so a day with no match cannot be '
      + 'told apart from a day nothing was being matched on. Those days are marked as unread '
      + 'rather than as zero.';
  } else if (series.boundaryBeforeWindow === true) {
    parts.boundary = `Watching began on ${series.boundary}, before this window starts, so every `
      + 'day shown here was watched.';
  } else {
    parts.boundary = `Watching began on ${series.boundary}. Every earlier day in this window is `
      + 'marked as not watched and carries no value at all.';
  }

  if (series.truncatedToRetention === true) {
    // ⛔ DISCLOSED, because beyond the retention window a day shows SURVIVOR
    // ROWS ONLY and under-reports while looking exactly like a measurement.
    // Retention keeps the newest row per (indicator, firewall) pair at any age,
    // so inside the window nothing has been deleted and a day's count is
    // complete — one day outside it, that stops being true.
    parts.truncation = `A longer window was asked for (${num(series.requestedDays)} days) than `
      + `can be charted. Matches are kept for ${num(series.windowDays)} days, after which only `
      + 'the newest row for each indicator and firewall pair survives — so an older day would '
      + 'show those survivors and nothing else, and would under-report while looking like a '
      + 'measurement. The window stops where the evidence stops.';
  }

  const partial = [];
  if (series.unreadableRows !== null && series.unreadableRows > 0) {
    partial.push(`${plural(series.unreadableRows, 'recorded day', 'recorded days')} could not be `
      + 'placed on the calendar, so the matches on them are not counted anywhere here');
  }
  if (series.outOfWindowRows !== null && series.outOfWindowRows > 0) {
    partial.push(`${plural(series.outOfWindowRows, 'recorded day', 'recorded days')} fall outside `
      + 'this window — there is older history than is shown');
  }
  if (partial.length > 0) parts.partial = `${partial.join('; ')}.`;

  return parts;
}

/* ── styles ─────────────────────────────────────────────────────────────── */

const CAPTION_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  fontVariantNumeric: 'tabular-nums',
};

const CLAIM_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  maxWidth: '82ch',
  lineHeight: 1.5,
};

const AXIS_LABEL_STYLE = {
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  fontVariantNumeric: 'tabular-nums',
  lineHeight: 1,
};

const LEGEND_ROW_STYLE = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: 'var(--s3)',
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
};

const HATCH_FILL = {
  background: 'var(--hatch)',
  backgroundColor: 'var(--surface-subtle)',
};

/* ── the marks ──────────────────────────────────────────────────────────── */

// ⛔ WHAT IS COLLAPSED HERE AND WHAT MAY NEVER BE. Measured off the rendered
// card at 1100px: the plot was ~110px of a ~580px card, so the card was mostly
// prose — on the surface whose complaint was "now i cant really see anything".
// The engine's claim paragraph restates the MECHANISM, which is exactly what
// Disclosure exists for, and components/ui/Disclosure.js states the test to
// apply: a reader who never opens it must not draw a WRONG CONCLUSION from the
// numbers on screen. They cannot — the legend already says "Not watched —
// nothing was on the watchlist yet, so nothing could be matched", and
// "Watching began on <date>. Every earlier day in this window is marked as not
// watched and carries no value at all" is rendered OUTSIDE it, as is the whole
// watchlist-size paragraph, the coverage counts, the measured-absence sentence
// and the retention-truncation warning.
//
// ⛔ NOTHING ELSE MOVES IN HERE. Every one of those is a caveat that changes
// how the numbers above it must be READ, not an explanation of why they are
// what they are. `tests/indicatorCharts.test.js` asserts each of them renders
// outside any <details> and that this paragraph renders inside one, so the next
// person tidying this card cannot collapse the sentence doing the work.
//
// ⛔ THE SUMMARY STATES THE CONCLUSION, so a reader who never opens it has
// already been told the thing the paragraph argues.
//
// ⛔ AND IT NOW CARRIES A SECOND PARAGRAPH: the two directions the
// watchlist-size figure errs in. That belongs HERE rather than in a third
// toggle of its own, because the engine's claim already ends on exactly that
// subject ("the watchlist grew over time, so a rise in matches can be a rise in
// what was being watched"), so the two are one argument and one summary covers
// both. The FIGURE and its refusal stay on screen — see `watchlistLimits`.
const CLAIM_SUMMARY = 'Why a gap in this series is not a quiet day';

function SeriesClaim({ claim, limits }) {
  const text = typeof claim === 'string' && claim.trim() !== '' ? claim : null;
  const tail = typeof limits === 'string' && limits.trim() !== '' ? limits : null;
  if (text === null && tail === null) return null;
  return (
    <Disclosure summary={CLAIM_SUMMARY}>
      {text === null ? null : <p style={{ margin: 0 }}>{text}</p>}
      {tail === null ? null : <p style={{ margin: 0 }}>{tail}</p>}
    </Disclosure>
  );
}

// ⛔ MODULE TOP LEVEL, NEVER NESTED. CLAUDE.md's first React Critical Rule: a
// component defined inside another remounts its whole subtree on every render.

function RibbonSwatch({ state }) {
  const base = {
    display: 'inline-block',
    width: 14,
    height: RIBBON_HEIGHT,
    flex: 'none',
    border: '1px solid var(--border)',
    borderRadius: 'var(--radius-bar)',
    verticalAlign: 'middle',
  };
  if (state === 'watched') {
    return (
      <span
        aria-hidden="true"
        style={{
          ...base,
          background: 'var(--surface-subtle)',
          borderBottom: `${ZERO_TICK}px solid var(--primary)`,
        }}
      />
    );
  }
  if (state === 'not_watched') {
    return <span aria-hidden="true" style={{ ...base, ...HATCH_FILL }} />;
  }
  if (state === 'unreadable') {
    return <span aria-hidden="true" style={{ ...base, background: 'var(--unmeasured)' }} />;
  }
  return <span aria-hidden="true" style={{ ...base, background: 'var(--border)' }} />;
}

function DayColumn({ row, max }) {
  const meta = dayStateMeta(row.state);
  const h = barHeight(row.matches, max);
  const title = row.matches === null
    ? `${row.day} — ${meta.label}. ${meta.reason}`
    : `${row.day} — ${plural(row.matches, 'match', 'matches')} recorded.`;
  return (
    <div
      title={title}
      style={{
        // ⛔ NO maxWidth ON THE CELL. The BAR is capped at BAR_MAX by its own
        // span below and centred by `alignItems`, so a cap here did nothing for
        // the bar and silently capped THE WHOLE TRACK: 30 cells could not exceed
        // 30*(24+2*gap) + 29*gap = 898px, while the axis labels beneath them are
        // laid out across the full container. Measured in a browser at a 1,575px
        // container: cells spanned 898px of a 1,543px track and the right-hand
        // date label sat 581px past the day it names, so a reader placed the
        // 2026-12-01 bar around 2026-11-21. An axis that does not line up with
        // its own marks is the chart lying about WHEN, on the one chart whose
        // entire subject is which days were watched.
        flex: `1 1 0`,
        minWidth: 0,
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'flex-end',
        alignItems: 'center',
        height: TRACK_HEIGHT,
      }}
    >
      {/* ⛔ A null draws NOTHING. Not a zero-height rect, not a flat grey
          block — the absence of a mark, with the ribbon beneath saying which
          kind of absence it is. */}
      {row.matches === null ? null : (
        <span
          aria-hidden="true"
          style={{
            display: 'block',
            width: '100%',
            maxWidth: BAR_MAX,
            height: h,
            background: 'var(--primary)',
            // 4px rounded data-end, square at the baseline — and no radius at
            // all on the 3px measured-zero tick, where a radius would round
            // the mark away.
            // ⛔ THE TOKEN, NOT A LITERAL: a hardcoded radius opts this bar out of
            // Settings -> Appearance -> square corners, which resets all five radius
            // tokens and cannot reach a px value. --radius-bar exists for exactly this
            // (its own comment names sparkline bar caps). v2.244.14 converted two
            // literals in THIS FILE and missed this one, because it is in a ternary and
            // the guard's regex only matched a value starting with a digit.
            borderRadius: h >= 6 ? 'var(--radius-bar) var(--radius-bar) 0 0' : 0,
          }}
        />
      )}
    </div>
  );
}

function RibbonCell({ row }) {
  const meta = dayStateMeta(row.state);
  const style = {
    // ⛔ NO maxWidth HERE EITHER, AND THIS ONE CONTRADICTED ITS OWN CONTRACT:
    // the ribbon's comment at the call site says it SPANS THE WHOLE WINDOW, and
    // a per-cell cap left it spanning 58% of it with the remainder rendering as
    // bordered, subtly-filled track carrying no state at all — a fourth
    // appearance that means nothing, on a strip whose whole job is to carry
    // exactly three.
    flex: '1 1 0',
    minWidth: 0,
    height: RIBBON_HEIGHT,
  };
  if (row.state === 'watched') {
    return (
      <span
        title={`${row.day} — ${meta.label}. ${meta.reason}`}
        style={{
          ...style,
          background: 'var(--surface-subtle)',
          borderBottom: `${ZERO_TICK}px solid var(--primary)`,
        }}
      />
    );
  }
  if (row.state === 'not_watched') {
    return (
      <span title={`${row.day} — ${meta.label}. ${meta.reason}`} style={{ ...style, ...HATCH_FILL }} />
    );
  }
  if (row.state === 'unreadable') {
    return (
      <span
        title={`${row.day} — ${meta.label}. ${meta.reason}`}
        style={{ ...style, background: 'var(--unmeasured)' }}
      />
    );
  }
  return (
    <span
      title={`${row.day} — ${meta.label}. ${meta.reason}`}
      style={{ ...style, background: 'var(--border)' }}
    />
  );
}

const DAY_CELL = {
  padding: 'var(--s2) var(--s3)',
  borderBottom: '1px solid var(--border-light)',
  fontSize: 'var(--text-sm)',
  textAlign: 'left',
};
const DAY_HEAD = { ...DAY_CELL, color: 'var(--text-muted)', fontWeight: 500, fontSize: 'var(--text-xs)' };

/**
 * ⛔ THE TABLE VIEW, AND IT IS NOT A DUPLICATE OF THE CHART. Thirty columns are
 * legible as a shape and not as thirty values, and a `title` on a cell is
 * unreachable on a touch device and invisible in print. So every day's state
 * and every day's count is here in words — which is also what makes the three
 * states assertable as rendered TEXT rather than as an attribute nobody looked
 * at.
 */
function DayTable({ rows }) {
  return (
    <Table>
      <colgroup>
        <col style={{ width: '26%' }} />
        <col style={{ width: '26%' }} />
        <col style={{ width: '24%' }} />
        <col style={{ width: '24%' }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">Day</th>
          <th scope="col">State</th>
          <th scope="col">Matches</th>
          <th scope="col">Recorded rows</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => {
          const meta = dayStateMeta(row.state);
          return (
            <tr key={row.day}>
              <th scope="row" style={{ fontWeight: 400 }}>{row.day}</th>
              <td>{meta.label}</td>
              <td>
                {row.matches === null
                  ? <NotMeasured reason={meta.reason} />
                  : <span style={{ fontVariantNumeric: 'tabular-nums' }}>{num(row.matches)}</span>}
              </td>
              <td>
                {row.hitRows === null || row.hitRows === undefined
                  ? (
                    <NotMeasured
                      reason={
                        'How many recorded rows this day holds was not read. Matches and rows '
                        + 'are two different units and only the matches are plotted.'
                      }
                    />
                  )
                  : <span style={{ fontVariantNumeric: 'tabular-nums' }}>{num(row.hitRows)}</span>}
              </td>
            </tr>
          );
        })}
      </tbody>
    </Table>
  );
}

/**
 * @param {object|null} series  a `buildMatchSeries()` result. ⛔ A missing one
 *   is a wiring fault and says so; it is never an empty chart.
 */
export default function IndicatorMatchTrend({ series }) {
  if (!series || typeof series !== 'object' || !Array.isArray(series.cells)) {
    return (
      <EmptyState
        title="The match history was not read"
        message={
          'No match history reached this view, so nothing is charted. This is a fault to '
          + 'investigate rather than a statement that no match has been recorded.'
        }
      />
    );
  }

  // ⛔ THE ENGINE'S OWN REFUSAL, VERBATIM. It distinguishes an unreadable window
  // from an absent clock, and a second wording here would be a sentence this
  // view could not justify.
  if (series.unavailableReason !== null && series.unavailableReason !== undefined) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <EmptyState title="The match history could not be built" message={series.unavailableReason} />
        <SeriesClaim claim={series.claim} />
      </div>
    );
  }

  const rows = trendData(series);

  if (rows.length === 0) {
    return (
      <EmptyState
        title="No day is covered by this window"
        message={
          'The window this series was asked for covers no day at all, so there is nothing to '
          + 'chart. This is a fault in the request rather than a statement about what matched.'
        }
      />
    );
  }

  const caption = trendCaption(series);

  // ⛔ THREE ABSENCES, THREE WORDINGS, NOT MERELY THREE BRANCHES. "The read
  // failed", "nothing was being matched in this window" and "the matcher ran
  // and recorded nothing" have three different first steps, and the last one
  // must never be able to read as either of the others — nor as an all-clear.
  if (series.watchedDays === 0 && series.unreadableDays > 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <EmptyState
          title="No day in this window could be read"
          message={
            'SecVault could not read a single day of this window, so no day can be shown as '
            + 'measured and none can be shown as empty. This is not a statement that nothing '
            + 'matched — no figure was measured at all.'
          }
        />
        <p style={CAPTION_STYLE}>{caption.boundary}</p>
        <SeriesClaim claim={series.claim} />
      </div>
    );
  }

  if (series.watchedDays === 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <EmptyState
          title="Nothing was being watched in this window"
          message={
            'Every day in this window falls before the first indicator existed, so no match '
            + 'could have been recorded however much traffic there was. The days carry no '
            + 'value rather than a zero.'
          }
        />
        <p style={CAPTION_STYLE}>{caption.boundary}</p>
        <SeriesClaim claim={series.claim} />
      </div>
    );
  }

  const max = plotMax(rows);
  const gap = rows.length > GAP_THRESHOLD ? 0 : 2;
  const first = rows[0].day;
  const last = rows[rows.length - 1].day;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
      {/* ⛔ VISIBLE, NOT A TOOLTIP. A 3-day window and a 365-day window draw
          identically; the only thing that tells them apart is this line. */}
      <p style={CAPTION_STYLE}>
        {caption.window}
        {caption.coverage ? ` ${caption.coverage}.` : ''}
        {caption.total ? ` ${caption.total}` : ''}
        {caption.peak ? ` ${caption.peak}` : ''}
      </p>

      {series.totalMatches === 0 ? (
        // ⛔ A MEASURED ZERO OVER THE WHOLE WINDOW IS STILL A MEASUREMENT, AND
        // IT IS STILL NOT AN ALL-CLEAR. The chart is drawn (the ticks are the
        // evidence that the matcher ran) and the sentence says exactly what was
        // and was not established.
        // ⛔ AND IT NO LONGER CARRIES ITS OWN COPY OF THE COVERAGE CAVEAT.
        // "only some firewalls forward hostname-bearing logs" was one of three
        // wordings of one measured fact on this page; `IndicatorCoverageNote`
        // is its single home, where the two figures are stated separately and
        // never averaged. What stays here is the clause that stops this
        // sentence reading as an all-clear — that it is NOT a statement about
        // what reached the fleet — which is a refusal, not a measurement, and
        // so does not depend on the figures living elsewhere.
        <p style={{ ...CLAIM_STYLE, color: 'var(--text-secondary)', fontSize: 'var(--text-sm)' }}>
          No match has been recorded in this window. The matcher ran on every measured day
          shown, so this is a measured absence of recorded matches on those days — not a
          statement about what reached the fleet, which the watchlist&rsquo;s own coverage
          figures bound.
        </p>
      ) : null}

      {series.totalMatches === null ? (
        <p style={{ ...CAPTION_STYLE, color: 'var(--tint-warn-fg)' }}>
          ⚠ The total for this window could not be computed, because at least one day could not
          be read. The columns show the days that were read; the total is not zero and is not a
          short sum of them.
        </p>
      ) : null}

      {/* ── the plot ──────────────────────────────────────────────────── */}
      <div style={{ display: 'flex', gap: 'var(--s2)', alignItems: 'stretch' }}>
        {/* The y scale. Two labels and a hairline baseline — the exact values
            live in the day table, so a full tick ladder would be chrome
            competing with a 30-cell strip. */}
        <div
          aria-hidden="true"
          style={{
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            height: TRACK_HEIGHT,
            paddingBottom: 1,
            textAlign: 'right',
            minWidth: 24,
            ...AXIS_LABEL_STYLE,
          }}
        >
          {/* ⛔ The top label is BLANK when there is no scale — see axisLabels. */}
          {axisLabels(max).map((label, i) => (
            // eslint-disable-next-line react/no-array-index-key
            <span key={i === 0 ? 'top' : 'base'}>{label}</span>
          ))}
        </div>

        <div style={{ flex: '1 1 auto', minWidth: 0 }}>
          <div
            style={{
              display: 'flex',
              alignItems: 'flex-end',
              gap,
              height: TRACK_HEIGHT,
              borderBottom: '1px solid var(--border)',
            }}
          >
            {rows.map((row) => <DayColumn key={row.day} row={row} max={max} />)}
          </div>

          {/* ── the coverage ribbon ────────────────────────────────────
              ⛔ IT SPANS THE WHOLE WINDOW, ALIGNED CELL FOR CELL WITH THE
              COLUMNS ABOVE. This is what makes "not watched" visually
              distinct without drawing a zero: a hatched run under the
              pre-boundary days, a dark solid cell under a day that could not
              be read, and the measured tick under every day the matcher ran. */}
          <div
            style={{
              display: 'flex',
              gap,
              marginTop: 'var(--s1)',
              border: '1px solid var(--border)',
              borderRadius: 'var(--radius-bar)',
              overflow: 'hidden',
              background: 'var(--surface-subtle)',
            }}
          >
            {rows.map((row) => <RibbonCell key={row.day} row={row} />)}
          </div>

          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              marginTop: 'var(--s1)',
              ...AXIS_LABEL_STYLE,
            }}
          >
            <span>{first}</span>
            <span>{last}</span>
          </div>
        </div>
      </div>

      {/* ⛔ A LEGEND, ALWAYS. Three states carried by three appearances need the
          words beside the marks, or identity is colour and texture alone. */}
      <div style={LEGEND_ROW_STYLE}>
        {['watched', 'not_watched', 'unreadable'].map((state) => (
          <span key={state} style={{ display: 'inline-flex', alignItems: 'center', gap: 'var(--s2)' }}>
            <RibbonSwatch state={state} />
            {dayStateMeta(state).legend}
          </span>
        ))}
      </div>

      <p style={CAPTION_STYLE}>{caption.boundary}</p>
      {caption.watchlist ? <p style={CLAIM_STYLE}>{caption.watchlist}</p> : null}
      {caption.truncation ? (
        <p style={{ ...CLAIM_STYLE, color: 'var(--tint-warn-fg)' }}>⚠ {caption.truncation}</p>
      ) : null}
      {caption.partial ? (
        <p style={{ ...CLAIM_STYLE, color: 'var(--tint-warn-fg)' }}>⚠ {caption.partial}</p>
      ) : null}

      <details>
        <summary style={{ ...CAPTION_STYLE, cursor: 'pointer' }}>Day by day</summary>
        <div style={{ marginTop: 'var(--s3)' }}>
          <div style={CHART_TITLE_STYLE}>Matches recorded per day</div>
          <DayTable rows={rows} />
        </div>
      </details>

      {/* ⛔ `limits` IS PASSED ONLY HERE, because this is the only branch that
          renders the watchlist-size FIGURE. In the three refusal branches above
          there is no figure on screen, so a paragraph explaining which way that
          figure errs would describe a number nobody can see. */}
      <SeriesClaim claim={series.claim} limits={caption.watchlistLimits} />
    </div>
  );
}
