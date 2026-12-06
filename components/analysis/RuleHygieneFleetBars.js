// components/analysis/RuleHygieneFleetBars.js
//
// The fleet's rule findings as ONE PICTURE: a stacked bar per firewall,
// segmented by severity, in the order the caller hands them (which on
// /analysis is the SQL's own `critical DESC, high DESC, total DESC, name ASC`).
// Roadmap 89g: "rule hygiene's four boxes plus a 17x5 numeric matrix becoming a
// stacked bar per device sorted by critical count, table beneath."
//
// ⛔ A STACKED BAR IS A PARTITION, AND THAT IS WHY 89g's OTHER HALF WAS REFUSED.
// The ruleset composition bar (`unused`/`shadow`/`redundant`/`any_any`) was
// refused on a production measurement: one RULE can carry several finding
// types, so 1,158 finding rows sit on 1,022 distinct rules and a bar built from
// them would have asserted 1,158 problem rules — a 13% over-statement. Segments
// of one bar assert mutual exclusivity; that is the whole grammar of the form.
//
// ⛔ HERE THE PARTITION IS REAL, AND IT IS VERIFIED PER ROW RATHER THAN
// ASSUMED. Every `rule_analysis_results` row carries exactly one `severity`, so
// critical+high+medium+info genuinely partitions the per-device finding count.
// Measured on production 2026-12-06 over all 17 active firewalls: the four
// counts sum to `total` on every one of them (`unaccounted = 0` throughout) and
// the whole table holds only those four values. **But `severity` has no CHECK
// constraint** — schema.sql merely COMMENTS the four — so a fifth value is
// storable, and the day one appears the four segments would silently draw less
// than the whole. `rowPartition()` therefore re-checks the sum for each row at
// render time and `barGeometry()` REFUSES to draw a bar that does not add up.
// The row then says so, hueless, instead of under-drawing a firewall's problem.
//
// ⛔ NOT recharts: it renders a 127-byte empty wrapper under
// renderToStaticMarkup (it computes geometry in a layout effect), and /analysis
// is `force-dynamic`, so a recharts bar would be a blank first paint AND would
// make every honesty property below assertable only as SOURCE TEXT. Drawn with
// CSS, the way components/indicators/IndicatorMatchTrend.js and
// IndicatorMatchBreakdown.js are, so tests/ruleHygieneFleetBars.test.js can read
// the emitted rectangle.
//
// ⛔ THE GRAMMAR COMES FROM components/ui/chartGrammar.js, NOT FROM
// components/analysis/chartGrammar.js. The latter is `'use client'` and only
// re-exports CHART_TITLE_STYLE under its old name CHART_HEADING_STYLE; this is a
// SERVER component on a server page, and tests/indicatorCharts.test.js calls
// `from '../ui/chartGrammar'` "the canonical grammar". Same import the two
// indicator charts make.

import Card, { CardBody, CardHeader, CardTitle } from '../ui/Card';
import EmptyState from '../ui/EmptyState';
import NotMeasured, { NotMeasuredBar } from '../ui/NotMeasured';
import { CHART_TITLE_STYLE } from '../ui/chartGrammar';
import { SEVERITY_FILL, SEVERITY_LABEL } from './severityRamp';

// ⛔ THE FOUR SEVERITIES THE QUERY COUNTS, WORST FIRST — and the test asserts
// this set equals the set of `rar.severity = '...'` filters in
// app/(dashboard)/analysis/page.js. A segment vocabulary that drifts from the
// query's is a bar that draws less than the total it is a picture of.
export const SEVERITY_ORDER = Object.freeze(['critical', 'high', 'medium', 'info']);

// ⛔ A NON-ZERO SEVERITY IS NEVER INVISIBLE. On a shared scale the fleet spans
// 4 findings to 785, so TSR-TL's 5 criticals are 0.6% of the longest bar and
// would round away to nothing. Under-drawing a critical is the dangerous
// direction (CLAUDE.md: widen an uncertain bound, never narrow it), and the
// exact counts are in the table beneath, so a floor is the right trade. It is
// applied to the WRAPPER too, or a 4-finding device's 0.5%-wide bar could not
// contain its own three segments.
const MIN_SEGMENT_PX = 2;

// 10px: inside the 4-10px band --radius-bar (3px) exists for.
const TRACK_HEIGHT = 10;

const CAPTION_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  lineHeight: 1.5,
  maxWidth: '96ch',
};

const WARN_STYLE = { ...CAPTION_STYLE, color: 'var(--tint-warn-fg)' };

const LABEL_STYLE = {
  fontSize: 'var(--text-sm)',
  color: 'var(--text-primary)',
  overflowWrap: 'break-word',
  flex: '1 1 150px',
  minWidth: 0,
};

const FIGURE_STYLE = {
  flex: '0 0 auto',
  fontSize: 'var(--text-sm)',
  color: 'var(--text-primary)',
  fontWeight: 600,
  fontVariantNumeric: 'tabular-nums',
  textAlign: 'right',
  whiteSpace: 'nowrap',
  minWidth: '7ch',
};

const UNMEASURED_REASON =
  'No rule finding has been recorded for this firewall, so there is no severity composition to '
  + 'draw. That is a gap in SecVault’s evidence, not a measured zero — run a rule '
  + 'analysis on it. (A firewall analysed and found completely clean would hold no finding row '
  + 'either, so this does not claim which of the two it is.)';

function num(n) {
  return Number(n).toLocaleString('en-GB');
}

function plural(n, one, many) {
  return `${num(n)} ${n === 1 ? one : many}`;
}

/* ── Readers ──────────────────────────────────────────────────────────────
   ⛔ STRICT, BECAUSE `Number()` IS NOT. Number(null), Number('') and Number([])
   are all 0 and all finite, which is the trap CLAUDE.md records on `maxDevices`
   and on readScore([]). A count that could not be read must come back null so
   the row refuses a bar, never as a confident zero segment. */

export function readCount(v) {
  if (typeof v === 'number') return Number.isInteger(v) && v >= 0 ? v : null;
  if (typeof v === 'string') {
    const t = v.trim();
    return /^\d+$/.test(t) ? Number(t) : null;
  }
  return null;
}

/**
 * Per-row verdict: is this firewall measured, and do its four severity counts
 * account for every finding recorded against it?
 *
 * ⛔ `measured` IS `Boolean(row.last_analyzed_at)` AND NEVER `total > 0`.
 * Deriving it from the count makes every genuine zero indistinguishable from an
 * absent measurement, which is this codebase's signature bug. The predicate is
 * byte-for-byte the one the page's own Risk cell already uses
 * (`r.last_analyzed_at ? <band> : 'Not analysed'`), deliberately: a second
 * definition here would let the bar and the badge disagree about one firewall.
 */
export function rowPartition(row) {
  const counts = {};
  let sum = 0;
  let readable = true;
  for (const key of SEVERITY_ORDER) {
    const n = readCount(row ? row[key] : null);
    counts[key] = n;
    if (n === null) readable = false;
    else sum += n;
  }
  const counted = readable ? sum : null;
  const total = readCount(row ? row.total : null);
  const unaccounted = counted !== null && total !== null ? total - counted : null;
  return {
    measured: Boolean(row && row.last_analyzed_at),
    counts,
    counted,
    total,
    unaccounted,
    // ⛔ `=== 0`, so an unreadable count (null) can never satisfy it.
    partitions: unaccounted === 0,
    unreadable: counted === null || total === null,
  };
}

/** The shared scale's top: the largest DRAWABLE total, or null if none is. */
export function fleetMax(rows) {
  let max = null;
  for (const row of Array.isArray(rows) ? rows : []) {
    const p = rowPartition(row);
    // ⛔ A row that cannot be drawn must not set the scale every other row is
    // measured against.
    if (!p.measured || !p.partitions) continue;
    if (max === null || p.total > max) max = p.total;
  }
  return max;
}

/**
 * The rectangle, or null when this row may not have one.
 *
 * Bar WIDTH encodes the finding count on one shared scale; the segments inside
 * it are that firewall's own severity split. Widths are never unioned or
 * renormalised per device: a 4-finding firewall drawn full width would read as
 * "entirely critical" beside a 785-finding one.
 */
export function barGeometry(row, max) {
  const p = rowPartition(row);
  if (!p.measured || !p.partitions) return null;
  if (!(typeof max === 'number' && max > 0)) {
    return { widthPct: 0, segments: [], total: p.total };
  }
  const widthPct = Math.min(100, Math.round((p.total / max) * 1000) / 10);
  const segments = SEVERITY_ORDER
    .filter((key) => p.counts[key] > 0)
    .map((key) => ({ key, count: p.counts[key] }));
  return { widthPct, segments, total: p.total };
}

/**
 * Fleet-level counts for the caption.
 *
 * ⛔ THE THREE GAPS ARE THREE LISTS AND ARE NEVER SUMMED INTO ONE FIGURE.
 * "No finding has been recorded" is a gap in the ANALYSIS of that firewall;
 * "the four counts disagree with the total" is a fault in SecVault's own data;
 * "a count could not be read" is a failed read. Three different first steps, so
 * three sentences — the call `capacityForecast.js` makes between
 * `no_log_coverage` and `bytes_not_summable`.
 *
 * ⛔ THE DISAGREEMENT LIST CARRIES THE FIGURES, because the per-row sentence
 * lives in a `title` and a `title` is hover-only: unreachable by keyboard and
 * invisible on touch, which this codebase already records as the defect behind
 * ReachabilityTab's risk tier. The numbers have to be in the visible caption or
 * they are not stated at all. (Caught by this component's own test, which reads
 * the rendered TEXT and not the attributes.)
 */
export function summariseFleetBars(rows) {
  const list = Array.isArray(rows) ? rows : [];
  const unmeasured = [];
  const disagreed = [];
  const unread = [];
  let drawn = 0;
  let max = null;
  let maxName = null;
  for (const row of list) {
    const p = rowPartition(row);
    const name = row && row.name ? String(row.name) : null;
    if (!p.measured) {
      unmeasured.push({ name });
      continue;
    }
    if (!p.partitions) {
      if (p.unreadable) unread.push({ name });
      else disagreed.push({ name, counted: p.counted, total: p.total });
      continue;
    }
    drawn += 1;
    if (max === null || p.total > max) {
      max = p.total;
      maxName = name;
    }
  }
  return { devices: list.length, drawn, unmeasured, disagreed, unread, max, maxName };
}

/** At most three names, then a remainder — a caption, not a second table. */
export function nameList(items) {
  const names = (items || []).map((i) => (i && i.name ? i.name : 'an unnamed firewall'));
  if (names.length <= 3) return names.join(', ');
  return `${names.slice(0, 3).join(', ')} and ${plural(names.length - 3, 'other', 'others')}`;
}

/* ── The marks ────────────────────────────────────────────────────────────── */

const ROW_STYLE = {
  display: 'flex',
  flexWrap: 'wrap',
  alignItems: 'center',
  columnGap: 'var(--s3)',
  rowGap: 'var(--s1)',
  padding: 'var(--s2) 0',
};

const BAR_CELL_STYLE = { flex: '1 1 100%', minWidth: 0 };

function Track({ children }) {
  return (
    <span
      style={{
        display: 'flex',
        width: '100%',
        height: TRACK_HEIGHT,
        borderRadius: 'var(--radius-bar)',
        background: 'var(--surface-subtle)',
        border: '1px solid var(--border-light)',
        overflow: 'hidden',
      }}
    >
      {children}
    </span>
  );
}

// ⛔ role="img" + aria-label, NOT aria-hidden. The severity COMPOSITION lives
// nowhere else on this row — the visible figure is the total — so hiding the bar
// from the accessibility tree would make colour the only carrier of it
// (WCAG 1.4.1). The label names every severity INCLUDING the zeroes: "no
// critical" is a fact, and only the non-zero ones get a segment.
function StackedBar({ row, geometry }) {
  const { counts } = rowPartition(row);
  const parts = SEVERITY_ORDER.map(
    (key) => `${num(counts[key])} ${SEVERITY_LABEL[key].toLowerCase()}`
  );
  const label = `${row.name || 'This firewall'}: ${parts.join(', ')} — ${plural(geometry.total, 'finding', 'findings')}`;
  return (
    <Track>
      <span
        role="img"
        aria-label={label}
        title={label}
        style={{
          display: 'flex',
          height: '100%',
          width: `${geometry.widthPct}%`,
          minWidth: geometry.segments.length * MIN_SEGMENT_PX,
          borderRadius: 'var(--radius-bar)',
          overflow: 'hidden',
        }}
      >
        {geometry.segments.map((seg) => (
          <span
            key={seg.key}
            aria-hidden="true"
            style={{
              display: 'block',
              height: '100%',
              // flexGrow = the count, basis 0, no shrink: the segments split
              // the wrapper in exact proportion, and minWidth keeps a non-zero
              // severity visible without the others absorbing it.
              flex: `${seg.count} 0 0`,
              minWidth: MIN_SEGMENT_PX,
              background: SEVERITY_FILL[seg.key],
            }}
          />
        ))}
      </span>
    </Track>
  );
}

function Row({ row, max }) {
  const p = rowPartition(row);
  const geometry = barGeometry(row, max);

  // ── 1. Not measured. Hatched, hueless, and never an empty bar.
  if (!p.measured) {
    return (
      <div data-hygiene-row="" data-state="unmeasured" style={ROW_STYLE}>
        <span style={LABEL_STYLE}>{row.name || '—'}</span>
        <span style={BAR_CELL_STYLE}>
          <NotMeasuredBar reason={UNMEASURED_REASON} height={TRACK_HEIGHT} />
        </span>
        <span style={FIGURE_STYLE}>
          <NotMeasured reason={UNMEASURED_REASON} text="Not measured" />
        </span>
      </div>
    );
  }

  // ── 2. Measured, but the four severities do not account for the total. The
  //      bar's own claim is false for this row, so there is no bar. Two
  //      sentences, because a count that could not be READ and counts that
  //      genuinely DISAGREE send an operator to different places.
  if (!geometry) {
    const reason = p.unreadable
      ? 'At least one of this firewall’s finding counts could not be read, so its severity '
        + 'split cannot be drawn. The missing figure is not zero.'
      : `This firewall’s four severity counts add up to ${num(p.counted)} of `
        + `${num(p.total)} findings recorded against it, so they do not partition it. A stacked `
        + 'bar asserts that its segments are the whole, which would be false here — so none '
        + 'is drawn. The counts are in the table below.';
    return (
      <div data-hygiene-row="" data-state="unpartitioned" style={ROW_STYLE}>
        <span style={LABEL_STYLE}>{row.name || '—'}</span>
        <span style={BAR_CELL_STYLE}>
          <NotMeasuredBar reason={reason} height={TRACK_HEIGHT} />
        </span>
        <span style={FIGURE_STYLE}>
          <NotMeasured reason={reason} text="Not drawn" />
        </span>
      </div>
    );
  }

  // ── 3. Drawable. A measured zero still renders: an empty TRACK, flat rather
  //      than hatched, with an earned 0 beside it.
  return (
    <div data-hygiene-row="" data-state="drawn" style={ROW_STYLE}>
      <span style={LABEL_STYLE}>{row.name || '—'}</span>
      <span style={BAR_CELL_STYLE}>
        <StackedBar row={row} geometry={geometry} />
      </span>
      <span style={FIGURE_STYLE}>{num(geometry.total)}</span>
    </div>
  );
}

function Legend() {
  return (
    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s3)', alignItems: 'center' }}>
      <span style={{ ...CHART_TITLE_STYLE, marginBottom: 0 }}>Severity</span>
      {SEVERITY_ORDER.map((key) => (
        <span
          key={key}
          style={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 'var(--s2)',
            fontSize: 'var(--text-xs)',
            color: 'var(--text-secondary)',
          }}
        >
          <span
            aria-hidden="true"
            style={{
              width: 14,
              height: 8,
              flex: 'none',
              borderRadius: 'var(--radius-bar)',
              background: SEVERITY_FILL[key],
            }}
          />
          {SEVERITY_LABEL[key]}
        </span>
      ))}
    </div>
  );
}

export default function RuleHygieneFleetBars({ rows, titleAs = 'h2' }) {
  // ⛔ A FAULT IS NAMED, NOT SWALLOWED. An absent array is not an empty fleet;
  // returning null here would leave the page looking as though there were
  // nothing to draw.
  if (!Array.isArray(rows)) {
    return (
      <Card>
        <CardHeader>
          <CardTitle titleAs={titleAs}>Findings by firewall</CardTitle>
        </CardHeader>
        <CardBody>
          <EmptyState
            title="The fleet rows did not reach this chart"
            message={
              'Nothing is drawn. This is a fault to investigate rather than a statement that no '
              + 'firewall has a rule finding.'
            }
          />
        </CardBody>
      </Card>
    );
  }
  if (rows.length === 0) return null;

  const summary = summariseFleetBars(rows);
  const max = fleetMax(rows);

  return (
    <Card>
      <CardHeader>
        <CardTitle titleAs={titleAs}>Findings by firewall</CardTitle>
      </CardHeader>
      <CardBody style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <Legend />

        {/* ⛔ THE CAPTION IS THE CHART'S DENOMINATOR AND ITS READING
            INSTRUCTIONS. Bar length is a COUNT on a shared scale, not a
            percentage, and the top of that scale has to be named or every bar
            is a ratio to nothing. The ordering is stated because it is NOT the
            length ordering: ranked by critical findings, the first row can be
            one of the shortest bars, which is the whole diagnostic the numeric
            matrix hides. */}
        <p style={CAPTION_STYLE}>
          {plural(summary.devices, 'firewall', 'firewalls')}, ranked by critical findings, then
          high, then total. Bar length is the number of rule findings on one shared scale
          {summary.max === null || summary.max === 0
            ? ''
            : ` (the longest is ${plural(summary.max, 'finding', 'findings')}${summary.maxName ? ` on ${summary.maxName}` : ''})`}
          ; the segments are the severity of those findings. Exact counts per severity are in the
          table below.
        </p>

        <div>
          {rows.map((row, i) => (
            // ⛔ RENDERED IN THE ORDER GIVEN, never re-sorted here. The table
            // beneath walks the SAME array, so the chart and the table cannot
            // put one firewall in two places.
            <Row key={row.id || `${row.name || 'row'}-${i}`} row={row} max={max} />
          ))}
        </div>

        {/* ⛔ THE TWO GAPS ARE COUNTED SEPARATELY AND NEVER SUMMED. "No finding
            has been recorded" is a collection/analysis gap on that firewall;
            "the counts do not partition" is a fault in SecVault's own data, and
            they have different first steps. */}
        {summary.unmeasured.length > 0 ? (
          <p style={WARN_STYLE}>
            &#9888; {plural(summary.unmeasured.length, 'firewall has', 'firewalls have')} no rule
            finding recorded and {summary.unmeasured.length === 1 ? 'is' : 'are'} drawn hatched
            rather than as an empty bar: a firewall SecVault holds no finding for is not a firewall
            with none. {nameList(summary.unmeasured)}.
          </p>
        ) : null}

        {summary.disagreed.length > 0 ? (
          <p style={WARN_STYLE}>
            &#9888; {plural(summary.disagreed.length, 'firewall is', 'firewalls are')} not drawn
            because {summary.disagreed.length === 1 ? 'its' : 'their'} four severity counts do not
            add up to every finding recorded against{' '}
            {summary.disagreed.length === 1 ? 'it' : 'them'}:{' '}
            {summary.disagreed
              .map((d) => `${d.name || 'an unnamed firewall'} (${num(d.counted)} of ${num(d.total)} findings)`)
              .join(', ')}
            . A stacked bar asserts its segments are the whole, so drawing one here would
            understate the problem.
          </p>
        ) : null}

        {summary.unread.length > 0 ? (
          <p style={WARN_STYLE}>
            &#9888; {plural(summary.unread.length, 'firewall is', 'firewalls are')} not drawn
            because at least one of {summary.unread.length === 1 ? 'its' : 'their'} finding counts
            could not be read: {nameList(summary.unread)}. The missing figure is not zero, and this
            is a fault to investigate rather than a statement about those firewalls.
          </p>
        ) : null}
      </CardBody>
    </Card>
  );
}
