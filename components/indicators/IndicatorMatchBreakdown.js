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
  // A name, a bar and a figure per row: the bar drops UNDER the name where the
  // list is narrow rather than the name being compressed to nothing.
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
        // cannot carry one; `auto-fit` on a three-track row orphans a track at
        // some width, which is the defect KpiRow exists to prevent. Wrapping on
        // the tracks' own minimum widths needs no threshold at all: at 390px
        // the name takes its own line and the bar and the figure share the
        // next, and at 1100px all three sit on one.
        display: 'flex',
        flexWrap: 'wrap',
        alignItems: 'center',
        gap: 'var(--s3)',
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
      <span style={{ flex: '2 1 140px', minWidth: 0 }}>
        <Bar item={item} />
      </span>
      <span style={{ ...FIGURE_STYLE, flex: '0 1 auto' }}>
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
        {showClaim ? <p style={CLAIM_STYLE}>{axis.claim}</p> : null}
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
          This breakdown is taken by field, so it cannot say how many matches belong to a
          firewall outside the inventory. The breakdown by firewall answers that.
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

      {showClaim ? <p style={CLAIM_STYLE}>{axis.claim}</p> : null}
    </div>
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
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s5)' }}>
      {/* ⛔ THE FIELD AXIS FIRST. It is the honesty view: which axis produced
          evidence at all, and therefore whether a silence on the other one is
          a result or a coverage gap. */}
      {byField ? <MatchAxis axis={byField} showClaim={false} /> : null}
      {byFirewall ? <MatchAxis axis={byFirewall} showClaim={false} /> : null}
      {claimsOf([byField, byFirewall]).map((claim) => (
        <p key={claim.slice(0, 40)} style={CLAIM_STYLE}>{claim}</p>
      ))}
    </div>
  );
}
