// components/indicators/IndicatorMatchBreakdown.js
//
// Which firewall, and which field, the recorded matches came from. The view for
// `summariseMatchAxis()` in lib/engines/indicatorWatchlist.js.
//
// ⛔ THE BY-FIELD VIEW IS WHY THIS COMPONENT EXISTS, AND IT IS RENDERED FIRST.
// Only 7 of 17 firewalls on the reference fleet send hostname-bearing logs with
// usable volume, and Palo Alto records a URL only for a blocked or an alerted
// request — so a watchlist full of domains over this fleet produces a silence
// that looks like an answer. The field breakdown is the thing that converts
// that silence into a coverage statement: measured on production 2026-12-02,
// `src_ip` 14, `url_hostname` 1 and `dst_ip` a hard **0**. That zero is the
// most informative number on the surface, which is why the engine zero-fills
// the field vocabulary and this view renders a zero row rather than omitting
// it.
//
// ⛔ THE HOSTNAME AND ADDRESS COVERAGE FIGURES ARE NEVER AVERAGED, here either.
// `coverageNote().blended` is always null and a test pins it; a blended figure
// drawn as one bar would be the same overclaim in a picture.
//
// ⛔ RANKED HORIZONTAL BARS, ONE HUE, NOT A DONUT. These are nominal categories
// (a firewall name, a log field) whose values must be compared and ranked, and
// the fleet row count is small — bars on one baseline compare more exactly than
// segments laid end to end, and a two-slice or three-slice ring is a part-to-
// whole picture for a question nobody asked. Every bar takes the SAME hue: the
// identity channel is not spent re-encoding what the bar length already shows,
// and a per-row hue would be a palette the severity ramp would immediately be
// mistaken for.
//
// ⛔ AND THE HUE IS NOT FROM THE SEVERITY RAMP. A recorded match is not a
// severity — an indicator's own severity is a separate and frequently UNRATED
// field — so --sev-crit here would assert a rating nobody published. --primary
// measures 4.11-4.53:1 light and 8.04-8.84:1 dark against the three surfaces,
// clear of WCAG 1.4.11's 3:1 for a graphic object.
//
// ⛔ NO recharts: it renders nothing on the server (measured — see the header of
// IndicatorMatchTrend.js), so a bar list drawn with it is invisible on first
// paint and unassertable by this repo's only component harness. A name, a bar
// and a figure per row is the form this data wants anyway, and it is HTML.
//
// ⛔ EVERY FIGURE IS A COUNT. There is no percentage on this surface other than
// each row's share of the breakdown's OWN total, and that share is `null` — not
// 0 — whenever the total could not be read, because a share of a total nobody
// could read is not a small share.

import Disclosure from '../ui/Disclosure';
import EmptyState from '../ui/EmptyState';
import NotMeasured, { NotMeasuredBar } from '../ui/NotMeasured';
import { CHART_TITLE_STYLE } from '../ui/chartGrammar';
// ⛔ ONE WORDING PER FACT. "A count could not be read" is already worded in the
// pure row module and is already rendered by the watchlist table, so a second
// sentence here would be the same gap described two ways on one page.
import { COUNT_UNREADABLE_REASON } from './indicatorRows';

const AXIS_TITLES = Object.freeze({
  firewall: 'Matches by firewall',
  field: 'Matches by matched field',
});

const AXIS_SUBJECTS = Object.freeze({
  firewall: 'firewall',
  field: 'field',
});

const TRACK_HEIGHT = 8;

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

const WARN_STYLE = { ...CLAIM_STYLE, color: 'var(--tint-warn-fg)' };

// ⛔ `break-word`, NEVER `anywhere`, AND THIS WAS MEASURED IN A BROWSER RATHER
// THAN REASONED ABOUT. CLAUDE.md records the difference costing a layout
// already (v2.224.0): `anywhere` splits a word that would have fitted on the
// NEXT line, while `break-word` only breaks a word that cannot fit on a line of
// its own. At 390px with the row still a three-column grid, "Source address"
// rendered ONE CHARACTER PER LINE — nine lines for two words — which is why the
// row below wraps instead of squeezing.
const LABEL_STYLE = {
  fontSize: 'var(--text-sm)',
  color: 'var(--text-primary)',
  overflowWrap: 'break-word',
  // The name shares a line with the figure and grows to push it flush right.
  // ⛔ AN EXPLICIT BASIS WITH `minWidth: 0`, so the name's own LENGTH never
  // enters the layout — see BAR_CELL_STYLE for why that property is the
  // difference between a chart and a picture of one.
  flex: '1 1 150px',
  minWidth: 0,
};

const FIGURE_STYLE = {
  fontSize: 'var(--text-sm)',
  color: 'var(--text-primary)',
  fontWeight: 600,
  fontVariantNumeric: 'tabular-nums',
  textAlign: 'right',
  whiteSpace: 'nowrap',
};

/**
 * ⛔ THE BAR TRACK IS A WHOLE LINE OF ITS OWN, AND THAT IS NOT A STYLE CHOICE —
 * IT IS THE ONLY SHAPE IN WHICH THE BARS OF ONE AXIS SHARE A SCALE.
 *
 * A bar encodes its value as a LENGTH, which is a claim only against a track
 * every bar in the group shares. Until v2.244.2 the three cells sat on one
 * wrapping line as `label | bar | figure`, and the figure's basis was
 * `0 1 auto` — ITS OWN TEXT. So a row whose figure ran long pushed the figure
 * onto a second line and handed its bar the whole first line, while a row whose
 * figure fitted left its bar a narrow remainder. Every bar is drawn as a
 * PERCENTAGE of its own track, so two tracks of different widths means two
 * different scales and the lengths no longer compare.
 *
 * ⛔ MEASURED IN CHROMIUM against the real globals.css and the real IBM Plex
 * faces, production's 2026-12-02 rows (src_ip 14 / url_hostname 1 / dst_ip 0),
 * at a 1,152px card — the field axis:
 *
 *                      before                 after
 *     tracks      295.3 / 143.8 / 295.3   535 / 535 / 535
 *     bars drawn   272.8px vs 9.9px        495.7px vs 37.3px
 *     drawn ratio      27.6 : 1               13.3 : 1
 *     true ratio       14   : 1               14   : 1
 *
 * (13.3 rather than 14.0 is `barWidth`'s rounding to a whole percent — 93 ÷ 7 —
 * which is a stated, uniform quantisation of the SCALE rather than a different
 * scale per row, and the one place the sliver floor earns its keep.)
 *
 * ⛔ AND THE FIREWALL AXIS WAS EVEN AT THAT SAME WIDTH (295.3 × 3), so ONE of
 * the two breakdowns on one screen was honest and the other was not — and which
 * one moved with the container, because the whole thing turned on where a line
 * happened to wrap. Measured across ten card widths, the tracks were unequal at
 * 620, 760, 1152, 1400 and 1540 and even at the rest.
 *
 * ⛔ `flex-basis: 100%` IS THE FIX RATHER THAN A WIDER EXPLICIT BASIS, because
 * 100% of the row cannot share a line with anything — a second item would need
 * the line to be wider than itself. So the track is the row's content box, for
 * every row, at every container width, whatever any label or figure says. There
 * is no number to tune and no width at which it stops holding. A fixed px basis
 * on the FIGURE would also have equalised the tracks, and was rejected on a
 * measurement: it leaves the bar ~155px of a 535px row, so the chart would have
 * become correct and half as legible.
 *
 * ⛔ IT COSTS NO HEIGHT — IT SAVES SOME, which was measured rather than
 * assumed, because "a full-width bar makes every row taller" is the obvious
 * objection and it is wrong here. The figure ALREADY wrapped to its own line on
 * most rows at most widths, so the row was two lines before and is two lines
 * now: at a 1,152px card a row went 91px -> 73.3px, and the whole breakdown
 * 523px -> 471px.
 */
const BAR_CELL_STYLE = { flex: '1 1 100%', minWidth: 0 };

/**
 * ⛔ THE FIGURE KEEPS A CONTENT-DERIVED BASIS, AND THAT IS NOW SAFE RATHER THAN
 * OVERLOOKED. It shares a line with the NAME, never with the bar, so its text
 * can no longer reach the track: the worst it can do is wrap itself under the
 * name, which costs a line and distorts nothing. It grows so that `textAlign:
 * right` has space to work against on a line of its own.
 */
const FIGURE_CELL_STYLE = { ...FIGURE_STYLE, flex: '1 1 auto' };

const SUB_STYLE = {
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  fontVariantNumeric: 'tabular-nums',
};

/**
 * ⛔ THE SENTENCE FOR A ROW WITH A MEASURED ZERO, AND IT IS A FACT ABOUT
 * SECVAULT'S REACH RATHER THAN ABOUT THE FLEET. A field with no match in the
 * window is a field that produced no evidence here, which on `url_hostname`
 * usually means the firewalls that would carry it do not forward it.
 */
const ZERO_ROW_REASON =
  'No match has been recorded on this axis in this window. That is a measured zero for this '
  + 'axis rather than a statement about what reached the fleet: hostname matching only sees '
  + 'firewalls whose logs carry a hostname, and address matching only sees the addresses the '
  + 'vendor logs.';

const UNATTRIBUTED_ROW_REASON =
  'These matches were recorded against a firewall that is not in the inventory. SecVault read '
  + 'the events perfectly well; what is missing is an inventory row to attribute them to, so '
  + 'the sender is listed under Firewalls → Discovered. An unmanaged firewall whose traffic '
  + 'matched an indicator is a finding, not noise.';

/**
 * ⛔ A NULL `share` HAS THREE CAUSES AND THEY ARE NOT THE SAME SENTENCE. The
 * engine returns null when the TOTAL could not be read, when the MEMBER could
 * not be read, and when the total is a measured ZERO — "nothing for a share to
 * be a share OF". Printing "the total could not be read" over that third case
 * would report a measurement as a failed read, which is this codebase's
 * signature bug pointing the other way: a real answer presented as a gap.
 *
 * PURE AND EXPORTED, because which of the three sentences renders is the
 * decision, and a branch inside a cell can only be asserted against its own
 * source text.
 *
 * @returns {{measured: boolean, text: string, reason: string|null}}
 */
export function shareNote(item, total) {
  const width = barWidth(item ? item.share : null);
  if (width !== null) {
    return { measured: true, text: `${width}%`, reason: null };
  }
  if (item && (item.matches === null || item.matches === undefined)) {
    return { measured: false, text: 'share not measured', reason: COUNT_UNREADABLE_REASON };
  }
  if (total === null || total === undefined) {
    return {
      measured: false,
      text: 'share not measured',
      reason:
        'The total for this breakdown could not be read, so this row has no share to be a '
        + 'share of. That is not a share of zero.',
    };
  }
  return {
    measured: false,
    text: 'no share',
    reason:
      'No match has been recorded in this breakdown, so there is nothing for this row to be a '
      + 'share of. The zero beside it was measured.',
  };
}

/**
 * A row's share as a whole-number percentage, or null.
 *
 * ⛔ PURE AND EXPORTED so the one place a count becomes a bar WIDTH can be
 * exercised. A null share must never resolve to `width: 0%`, which renders as
 * a track with no fill — indistinguishable from a measured zero.
 */
export function barWidth(share) {
  if (share === null || share === undefined) return null;
  const n = Number(share);
  if (!Number.isFinite(n) || n < 0) return null;
  // A non-zero share always shows at least a sliver, or the smallest real
  // group on a large fleet is drawn as nothing.
  const pct = n * 100;
  if (pct > 0 && pct < 1) return 1;
  return Math.min(100, Math.round(pct));
}

function num(n) {
  return Number(n).toLocaleString('en-GB');
}

function plural(n, one, many) {
  return `${num(n)} ${n === 1 ? one : many}`;
}

/* ── the marks ──────────────────────────────────────────────────────────── */

// ⛔ MODULE TOP LEVEL, NEVER NESTED INSIDE THE COMPONENT — CLAUDE.md's first
// React Critical Rule.

function Bar({ item }) {
  // ⛔ THREE APPEARANCES FOR THREE FACTS, and the first two are the ones that
  // get confused: an unreadable count is HATCHED (the product's established
  // not-measured texture), a measured zero is an EMPTY TRACK, and a real value
  // is a filled bar. A hatched bar for a measured zero would claim we could
  // not read a number we did read; an empty track for an unreadable one would
  // claim a zero nobody measured.
  if (item.matches === null) {
    return <NotMeasuredBar reason={COUNT_UNREADABLE_REASON} height={TRACK_HEIGHT} />;
  }
  const width = barWidth(item.share);
  return (
    <span
      style={{
        display: 'block',
        width: '100%',
        height: TRACK_HEIGHT,
        borderRadius: 'var(--radius-pill)',
        background: 'var(--surface-subtle)',
        border: '1px solid var(--border)',
        overflow: 'hidden',
      }}
    >
      {width === null || width === 0 ? null : (
        <span
          aria-hidden="true"
          style={{
            display: 'block',
            width: `${width}%`,
            height: '100%',
            background: 'var(--primary)',
            borderRadius: 'var(--radius-pill)',
          }}
        />
      )}
    </span>
  );
}

function AxisRow({ item, axis, total }) {
  const unattributed = item.unattributed === true;
  const zero = item.matches === 0;
  const share = shareNote(item, total);
  return (
    <div
      style={{
        // ⛔ FLEX-WRAP, NOT A MEDIA QUERY AND NOT `auto-fit`. app/globals.css
        // owns every width breakpoint in this product and an inline style
        // cannot carry one; `auto-fit` on a row orphans a track at some width,
        // which is the defect KpiRow exists to prevent. Wrapping on the tracks'
        // own bases needs no threshold at all: the name and the figure share a
        // line while both fit and stack when they do not, and the bar takes a
        // line of its own at every width — see BAR_CELL_STYLE.
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        columnGap: 'var(--s3)',
        // ⛔ A TIGHTER GAP BETWEEN THE TWO LINES THAN BETWEEN THE CELLS ON ONE,
        // so a bar reads as belonging to the name above it rather than floating
        // between two rows. The row separator below is what divides the items.
        rowGap: 'var(--s2)',
        padding: 'var(--s2) 0',
        borderBottom: '1px solid var(--border-light)',
      }}
    >
      <span style={LABEL_STYLE}>
        {item.label}
        {unattributed ? (
          <span
            style={{ display: 'block', ...SUB_STYLE, color: 'var(--unmeasured)' }}
            title={UNATTRIBUTED_ROW_REASON}
          >
            not in the inventory
          </span>
        ) : null}
      </span>
      {/* ⛔ THE FIGURE IS MARKED UP BEFORE THE BAR AND RENDERS BESIDE THE NAME.
          Flex lines are filled in DOM order, so this is what puts the name and
          the figure on one line and leaves the bar the next; with the bar
          between them the name would take a line alone and the row would cost
          three. The bar still reads under the name it belongs to. */}
      <span style={FIGURE_CELL_STYLE}>
        {item.matches === null ? (
          <NotMeasured reason={COUNT_UNREADABLE_REASON} />
        ) : (
          <>
            {num(item.matches)}
            <span style={{ ...SUB_STYLE, fontWeight: 400 }}>
              {' '}
              {item.matches === 1 ? 'match' : 'matches'}
            </span>
          </>
        )}
        <span style={{ display: 'block', ...SUB_STYLE }}>
          {share.measured ? (
            `${share.text} of ${axis === 'firewall' ? 'the matches recorded' : 'this breakdown'}`
          ) : (
            <NotMeasured reason={share.reason} text={share.text} />
          )}
          {item.hitRows === null || item.hitRows === undefined ? null : (
            ` · ${plural(item.hitRows, 'recorded row', 'recorded rows')}`
          )}
        </span>
        {zero ? (
          <span style={{ display: 'block', ...SUB_STYLE, color: 'var(--unmeasured)' }} title={ZERO_ROW_REASON}>
            measured zero
          </span>
        ) : null}
      </span>
      <span style={BAR_CELL_STYLE}>
        <Bar item={item} />
      </span>
    </div>
  );
}

/**
 * One breakdown.
 *
 * ⛔ EXPORTED so a page that wants only one grain renders the same marks and the
 * same sentences as a page that wants both. Two spellings of this list would
 * eventually word the same gap two ways.
 *
 * @param {boolean} [showClaim]  ⛔ FALSE ONLY WHEN A CALLER IS RENDERING THE
 *   CLAIM ITSELF, which the two-axis wrapper below does because both axes carry
 *   the SAME sentence and printing it twice in one card is the defect v2.222.0
 *   records from OverviewExposureCard: identical prose repeated per row stops
 *   being a statement and becomes texture (there, 167 times under one widget).
 *   It defaults to TRUE, so a caller that forgets it loses no disclosure.
 */
export function MatchAxis({ axis, showClaim = true }) {
  if (!axis || typeof axis !== 'object' || !Array.isArray(axis.items)) {
    return (
      <EmptyState
        title="A breakdown was not read"
        message={
          'No breakdown reached this view, so nothing is shown. This is a fault to investigate '
          + 'rather than a statement that nothing matched.'
        }
      />
    );
  }

  const name = axis.axis;
  const title = AXIS_TITLES[name] || 'Matches by group';
  const subject = AXIS_SUBJECTS[name] || 'group';

  // ⛔ THE ENGINE'S OWN REFUSAL, VERBATIM, and `unreadable` is what every
  // consumer branches on — an unrecognised grain takes this path too, because
  // the alternative is a breakdown with no rows, which reads as "nothing
  // matched".
  if (axis.unreadable === true) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
        <div style={CHART_TITLE_STYLE}>{title}</div>
        <EmptyState
          title="This breakdown could not be computed"
          message={
            axis.unavailableReason
            || 'SecVault could not compute this breakdown. This is a fault to investigate rather '
              + 'than a statement that nothing matched.'
          }
        />
        {showClaim ? <AxisClaim claim={axis.claim} /> : null}
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
      <div style={CHART_TITLE_STYLE}>{title}</div>

      <p style={CAPTION_STYLE}>
        {axis.total === null ? (
          <NotMeasured
            reason={
              'The total for this breakdown could not be read, because at least one group could '
              + 'not be. It is not zero and it is not a short sum of the groups that did read.'
            }
            text="Total not measured"
          />
        ) : (
          `${plural(axis.total, 'match', 'matches')} across ${plural(axis.items.length, subject, `${subject}s`)}`
        )}
        {axis.totalRows === null || axis.totalRows === undefined
          ? null
          : ` · ${plural(axis.totalRows, 'recorded row', 'recorded rows')}`}
      </p>

      {axis.items.length === 0 ? (
        // ⛔ NOT AN ALL-CLEAR, AND WORDED SO IT CANNOT READ AS ONE. An empty
        // breakdown over a successful read means no match has been recorded in
        // it — which says nothing about what reached the fleet.
        <EmptyState
          title="No match has been recorded in this breakdown"
          message={ZERO_ROW_REASON}
        />
      ) : (
        <div>
          {axis.items.map((item) => (
            <AxisRow
              key={item.key === null ? '__unattributed__' : item.key}
              item={item}
              axis={name}
              total={axis.total}
            />
          ))}
        </div>
      )}

      {/* ⛔ THE UNATTRIBUTED FIGURE IS RENDERED FROM THE SUMMARY FIELD AS WELL
          AS FROM THE ROW, because the engine carries it TWICE on purpose: a
          consumer that only walks `items` still shows it, and a consumer that
          only reads the summary still shows it. Today's production figure is
          0, which is exactly why a renderer that quietly omitted it would
          never be caught until the day it was not 0 — and a NULL `device_id`
          is an unmanaged firewall whose traffic matched an indicator, which is
          a finding. On the field axis it is `null`, meaning this breakdown
          cannot answer that question, and that is said rather than printed as
          a zero. */}
      {name === 'firewall' ? (
        <p style={CAPTION_STYLE}>
          {axis.unattributed === null ? (
            <NotMeasured
              reason={
                'How many matches were recorded against a firewall outside the inventory could '
                + 'not be read. It is not zero.'
              }
              text="Matches not attributed to a managed firewall: not measured"
            />
          ) : (
            `Matches not attributed to a managed firewall: ${num(axis.unattributed)}`
          )}
          {axis.unattributedRows === null || axis.unattributedRows === undefined
            ? null
            : ` (${plural(axis.unattributedRows, 'recorded row', 'recorded rows')})`}
          {axis.unattributed === 0
            ? ' — every recorded match belongs to a firewall in the inventory.'
            : ''}
        </p>
      ) : (
        <p style={CAPTION_STYLE}>
          Taken by field, so it cannot say how many matches belong to a firewall outside the
          inventory — the breakdown by firewall answers that.
        </p>
      )}

      {axis.unreadableItems !== null && axis.unreadableItems > 0 ? (
        <p style={WARN_STYLE}>
          ⚠ {plural(axis.unreadableItems, 'recorded group', 'recorded groups')} could not be
          identified, so the matches on them are counted in no row here and the total above is
          withheld rather than summed short.
        </p>
      ) : null}

      {axis.partial === true ? (
        <p style={WARN_STYLE}>
          ⚠ At least one figure in this breakdown could not be read, so it is incomplete. The
          rows shown are real; what is missing is not zero.
        </p>
      ) : null}

      {Array.isArray(axis.unrecognisedKeys) && axis.unrecognisedKeys.length > 0 ? (
        // A field the matcher writes that the engine has no words for is a
        // disagreement between the two halves of one feature. It is kept,
        // named, and never dropped — dropping it would hide real evidence.
        <p style={WARN_STYLE}>
          ⚠ Shown under its raw name: this breakdown also holds{' '}
          {axis.unrecognisedKeys.join(', ')}, which SecVault has no operator-facing label for.
        </p>
      ) : null}

      {showClaim ? <AxisClaim claim={axis.claim} /> : null}
    </div>
  );
}

/**
 * ⛔ THE CLAIM IS BEHIND A TOGGLE, AND THE SUMMARY STATES ITS CONCLUSION.
 *
 * `MATCH_AXIS_CLAIM` is 597 characters and three of its four clauses are the
 * MECHANISM of a coverage gap — "hostname matching only sees firewalls whose
 * logs carry a hostname", "Palo Alto records a URL only for a blocked or an
 * alerted request", "reported separately and never averaged into one". Those
 * were one of THREE wordings of one measured fact on this page;
 * `IndicatorCoverageNote` is the single home where the two figures are stated,
 * so repeating the reasoning here made the card mostly prose on the surface
 * whose complaint was that there was too much of it.
 *
 * ⛔ WHAT A READER WHO NEVER OPENS IT STILL SEES, which is the test
 * `components/ui/Disclosure.js` sets: the summary states the conclusion the
 * paragraph argues ("a group with no matches is not a measurement that nothing
 * reached the fleet"); every measured zero still carries its own `measured
 * zero` marker and its own reason; the unattributed figure is still printed as
 * a tri-state count OUTSIDE this block, so the claim's fourth clause is not the
 * only place that row is disclosed; and every ⚠ incompleteness line is still on
 * screen. Nothing in here changes how a number above it must be read.
 */
const CLAIM_SUMMARY = 'Why a group with no matches is not a measurement that nothing reached the fleet';

// ⛔ MODULE TOP LEVEL, NEVER NESTED — CLAUDE.md's first React Critical Rule.
function AxisClaim({ claim }) {
  if (typeof claim !== 'string' || claim.trim() === '') return null;
  return (
    <Disclosure summary={CLAIM_SUMMARY}>
      <p style={{ margin: 0 }}>{claim}</p>
    </Disclosure>
  );
}

/**
 * ⛔ EVERY DISTINCT CLAIM, EXACTLY ONCE. Both axes carry the same sentence
 * today, so it is printed once beneath the pair; if the two ever diverge, both
 * are printed rather than one of them being dropped — a disclosure is never
 * lost to deduplication.
 */
function claimsOf(axes) {
  const out = [];
  for (const a of axes) {
    const claim = a && typeof a.claim === 'string' && a.claim.trim() !== '' ? a.claim : null;
    if (claim !== null && !out.includes(claim)) out.push(claim);
  }
  return out;
}

/**
 * ⛔ THE SENTENCE THAT PAYS FOR THE SIDE-BY-SIDE LAYOUT, AND IT IS MEASURED
 * RATHER THAN CAUTIOUS.
 *
 * The two axes are TWO PARTITIONS OF ONE SET, not two measurements: every row of
 * `indicator_hits` carries both a `device_id` and a `matched_field`, so the same
 * hit is counted once on each axis. Measured by running `summariseMatchAxis`
 * over the real 2026-12-02 production rows — **both axes total 15**, with
 * per-axis shares (field 0.93 / 0.07 / 0 against firewall 0.47 / 0.47 / 0.07).
 * So:
 *
 *   * ADDING them gives 30, which is twice the truth; and
 *   * LINING THEM UP row by row is meaningless — `src_ip` at 93% of its own
 *     total sits beside `TSR_EKM` at 47% of the same 15 matches, and the two
 *     percentages answer different questions.
 *
 * Stacked, nothing invited either error. ABREAST, BOTH ARE ONE GLANCE AWAY, so
 * the refusal this component already makes in its arithmetic (`shareNote` is
 * always a share of ONE axis's own total; `coverageNote().blended` is always
 * null) has to become VISIBLE. It renders only when BOTH axes are supplied —
 * with one on screen there is nothing to add it to — and it is never collapsed,
 * because it changes how the numbers beside it must be read.
 */
export const PARTITION_NOTE =
  'The same recorded matches, grouped two ways: every match carries both a firewall and a '
  + 'matched field, so these two groupings count the same matches and may not be added '
  + 'together or compared row by row.';

/**
 * ⛔ A FLEX BASIS, NOT A MEDIA QUERY, AND THAT IS WHAT KEEPS THIS OUT OF THE NAV
 * RAIL'S WAY. `lib/navLayout.js` owns 1024 and 1280 and `app/globals.css`
 * carries no copy of either, because a second copy would fork them AND measure
 * the viewport differently from the `innerWidth` the nav script reads. A flex
 * basis declares no threshold at all: two columns sit abreast exactly while two
 * of them fit, and wrap to full width when they do not. `AxisRow` one function
 * up already works this way and its comment states the same reason.
 *
 * ⛔ AND IT SIDESTEPS THE `auto-fit` BAN RATHER THAN ARGUING WITH IT. CLAUDE.md
 * forbids `auto-fit` for tile rows because it orphans the last tile at some
 * width; with n=2 it provably cannot, but a reader meeting `auto-fit` here would
 * have to reconstruct that exemption. Wrapping on a basis needs no exemption.
 *
 * ⛔ 380px WAS MEASURED, AND v2.244.2 MOVED THE THING IT WAS MEASURED AGAINST —
 * SO THE DERIVATION IS RESTATED HERE RATHER THAN LEFT STANDING. It used to be
 * "the narrowest column at which the TALLER of the two axes stops getting
 * taller", which under the old three-cells-on-one-line row was 380 (field) and
 * 350 (firewall). With the bar on a line of its own those knees moved: measured
 * in Chromium against the real globals.css and the real IBM Plex faces, in 10px
 * steps from 240 to 580, the field axis flattens at 400px (349px tall) and the
 * firewall axis at 430px (330px tall).
 *
 * ⛔ THE BASIS WAS KEPT AT 380 ANYWAY, AND THAT IS A MEASUREMENT TOO, NOT
 * INERTIA. The knee is a legibility floor, not the wrap criterion: what the
 * wrap has to beat is STACKING, and abreast wins at every width where it
 * applies — at an 850px card the pair is 541px abreast against 796px stacked,
 * and at 1,152px 471px against 796px. Between 380 and 430 the columns are at
 * most ~70px taller than their flattest, which is far cheaper than the 255px a
 * stack costs. Raising the basis to 430 would buy those 70px by stacking at
 * 850, which is the worse trade. They wrap back to full width at a 790px
 * container (2*380 + the 32px gutter = 792).
 */
const AXIS_COLUMN = { flex: '1 1 380px', minWidth: 0 };

/**
 * ⛔ THE GUTTER IS SPACE, AND IT IS WIDER THAN THE GAP INSIDE EITHER COLUMN ON
 * PURPOSE — `--s6` (32px) against the `--s2`/`--s3` rhythm within an axis. A
 * NARROW gutter is what makes two columns read as one chart in two halves, which
 * is the misreading this layout must not create; the Overview band makes the
 * same call ("A DIVIDER IS MADE OF SPACE, NOT INK"), and for the same reason it
 * is not a rule: a hairline between two bar groups would read as a shared axis.
 *
 * ⛔ `flex-start`, SO THE BOTTOM EDGE IS RAGGED. Stretching the shorter column
 * to the taller one's height would box the pair into one frame — the v2.222.0
 * call, where equal heights were buying tidiness with empty space. Here the cost
 * would be worse than empty space: a shared frame implies a shared scale.
 */
const AXIS_ROW = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'flex-start',
  gap: 'var(--s6)',
};

/**
 * @param {object|null} byField     a `summariseMatchAxis(rows, {axis:'field'})` result.
 * @param {object|null} byFirewall  a `summariseMatchAxis(rows, {axis:'firewall'})` result.
 *
 * ⛔ BOTH ARE RENDERED WHENEVER BOTH ARE SUPPLIED, AND NEITHER IS DROPPED FOR
 * BEING EMPTY. An absent grain reads as "this question was not asked", and the
 * one most likely to be empty — the field axis — is the one whose zero carries
 * the most information.
 */
export default function IndicatorMatchBreakdown({ byField, byFirewall }) {
  if (!byField && !byFirewall) {
    return (
      <EmptyState
        title="No breakdown was read"
        message={
          'Neither breakdown of the recorded matches reached this view, so nothing is shown. '
          + 'This is a fault to investigate rather than a statement that nothing matched.'
        }
      />
    );
  }
  const pair = !!byField && !!byFirewall;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s5)' }}>
      {/* ⛔ BEFORE EITHER GROUPING, NOT UNDER THEM. It says what the two columns
          are to each other, so it has to be read before they are — and it is
          the price of standing them abreast at all. See PARTITION_NOTE. */}
      {pair ? <p style={CLAIM_STYLE}>{PARTITION_NOTE}</p> : null}

      <div style={AXIS_ROW}>
        {/* ⛔ THE FIELD AXIS FIRST, which abreast means LEFTMOST and still means
            first. It is the honesty view: which axis produced evidence at all,
            and therefore whether a silence on the other one is a result or a
            coverage gap. ⛔ EACH COLUMN KEEPS ITS OWN TITLE AND ITS OWN STATED
            TOTAL — `MatchAxis` renders both, unchanged — because those are what
            tell a reader the two columns have different subjects and no shared
            denominator. Nothing here introduces a shared axis, a shared maximum
            or a frame around the pair. */}
        {byField ? (
          <div style={AXIS_COLUMN}><MatchAxis axis={byField} showClaim={false} /></div>
        ) : null}
        {byFirewall ? (
          <div style={AXIS_COLUMN}><MatchAxis axis={byFirewall} showClaim={false} /></div>
        ) : null}
      </div>

      {claimsOf([byField, byFirewall]).map((claim) => (
        <AxisClaim key={claim.slice(0, 40)} claim={claim} />
      ))}
    </div>
  );
}
