import Link from 'next/link';
import { vendorLabel } from '../../../components/devices/vendorMeta';
import { pool } from '../../../lib/db';
import Table from '../../../components/ui/Table';
import Badge from '../../../components/ui/Badge';
import EmptyState from '../../../components/ui/EmptyState';
import StatCard from '../../../components/ui/StatCard';
import KpiRow from '../../../components/ui/KpiRow';
import { Suspense } from 'react';
import PendingRegion from '../../../components/ui/PendingRegion';
import PageHeader from '../../../components/ui/PageHeader';
import AnswerHeader from '../../../components/ui/AnswerHeader';
import { buildRuleHygieneAnswer } from '../../../lib/answers';
import { ruleHygieneEvidence } from '../../../lib/evidence';
import { computeRiskScoreFromCounts } from '../../../lib/engines/riskScore';
import {
  BAND_BADGE_COLOR,
  BAND_LABEL,
  SEVERITY_FILL,
  SEVERITY_TEXT_COLOR,
} from '../../../components/analysis/severityRamp';
import RuleHygieneFleetBars from '../../../components/analysis/RuleHygieneFleetBars';

export const dynamic = 'force-dynamic';

// ⛔ Band colours and labels come from components/analysis/severityRamp.js
// and are NOT redeclared here. The private copy this file used to hold was the
// pre-v2.87.0 ramp: `medium` rendered BLUE (one step from --primary teal, which
// the palette rewrite forbade on any severity) and `high` rendered --yellow,
// the ramp's MEDIUM hue, so a high-risk device and a medium-risk one argued
// over one colour.

// One row per active device, with per-severity finding counts. LEFT JOIN so
// devices with zero findings still appear (all counts render as 0).
async function getFleetRows(dbPool) {
  const result = await dbPool.query(
    `SELECT
       d.id,
       d.name,
       d.vendor,
       d.site,
       COUNT(rar.id) FILTER (WHERE rar.severity = 'critical')::int AS critical,
       COUNT(rar.id) FILTER (WHERE rar.severity = 'high')::int AS high,
       COUNT(rar.id) FILTER (WHERE rar.severity = 'medium')::int AS medium,
       COUNT(rar.id) FILTER (WHERE rar.severity = 'info')::int AS info,
       COUNT(rar.id)::int AS total,
       MAX(rar.analyzed_at) AS last_analyzed_at
     FROM devices d
     LEFT JOIN rule_analysis_results rar ON rar.device_id = d.id
     WHERE d.active = true
     GROUP BY d.id, d.name, d.vendor, d.site
     ORDER BY critical DESC, high DESC, total DESC, d.name ASC`
  );
  return result.rows;
}

// ⛔ THE TRI-STATE, COUNTED. hit_count is a real count, a MEASURED zero, or
// NULL meaning the vendor/transport cannot report it at all (Fortinet over
// SSH, Palo Alto over SSH, Sangfor). Only a MEASURED zero can produce an
// `unused` finding, so the NULL bucket is the honest limit on this page's
// most actionable output — and the one number every competing product
// renders as a zero before recommending you delete those rules.
//
// Read-time only: one grouped count, no schema change, no new job.
async function getHitCountCoverage(dbPool) {
  const { rows } = await dbPool.query(
    `SELECT COUNT(*)::int                                        AS total,
            COUNT(*) FILTER (WHERE fr.hit_count IS NULL)::int     AS not_measured,
            COUNT(*) FILTER (WHERE fr.hit_count = 0)::int         AS measured_zero,
            COUNT(*) FILTER (WHERE fr.hit_count > 0)::int         AS with_hits
       FROM firewall_rules fr
       JOIN devices d ON d.id = fr.device_id
      WHERE d.active = true`
  );
  return rows[0] || { total: 0, not_measured: 0, measured_zero: 0, with_hits: 0 };
}

// ⛔ ═══ THE SHELL FLUSHES BEFORE THE DATA (roadmap 89c, the cache half) ════
// This page awaited two fleet-wide reads before emitting a byte, so a hard load
// or a refresh showed nothing at all — `app/(dashboard)/loading.js` only covers
// a NAVIGATION. The page component is now synchronous; the reads moved into an
// async child behind a `<Suspense>`.
//
// ⛔ MEASURED, NOT ASSUMED — probed on a running server with a 4s delay in the
// data region: the `<h1>` flushed at 54ms and the data at 4,123ms. v2.244.10's
// own lesson is why a probe came first.
//
// ⛔ THE FALLBACK CARRIES THE PAGE NAME AND NOTHING ELSE. The eyebrow here
// COUNTS findings and the subtitle is longer than a name, so neither is known
// before the read; `loading.js`'s rule is that a page's NAME is the one thing
// that is, and is not a claim about the answer.
export default function FleetAnalysisPage() {
  return (
    <Suspense
      fallback={(
        <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
          <PageHeader title="Rule hygiene" />
          <PendingRegion
            label="Reading every firewall's rule findings…"
            note={'Findings are counted per severity across the fleet, with the hit-count coverage '
              + 'behind them.'}
          />
        </div>
      )}
    >
      <FleetAnalysisData />
    </Suspense>
  );
}

async function FleetAnalysisData() {
  const [rawRows, hitCoverage] = await Promise.all([
    getFleetRows(pool),
    getHitCountCoverage(pool),
  ]);
  const rows = rawRows.map((r) => ({ ...r, risk: computeRiskScoreFromCounts(r) }));

  const totals = rows.reduce(
    (acc, r) => ({
      critical: acc.critical + r.critical,
      high: acc.high + r.high,
      medium: acc.medium + r.medium,
      info: acc.info + r.info,
      total: acc.total + r.total,
    }),
    { critical: 0, high: 0, medium: 0, info: 0, total: 0 }
  );

  const answer = buildRuleHygieneAnswer(totals, hitCoverage);
  const evidence = ruleHygieneEvidence(totals, hitCoverage);

  // ⛔ THE SITE COLUMN COLLAPSES ONLY WHEN EVERY VALUE IN IT IS ABSENT.
  // Measured by an outside review of the running console: an em-dash on 16 of
  // 17 rows, i.e. a column of nothing taking 13% of a nine-column table.
  // `devices.site` is nullable and nothing in the product requires it.
  //
  // ⛔ ONE value makes the column stay. CLAUDE.md's density rule is that
  // nothing may hide a value — a table may be narrower, never wrong — so this
  // is "the column is empty", never "the column is mostly empty".
  //
  // ⛔ THE PREDICATE IS BYTE-FOR-BYTE THE CELL'S OWN TEST. The cell renders
  // `r.site || '—'`, so `Boolean(r.site)` is exactly "this cell would print
  // something". A stricter gate here (trimming, say) could hide a cell that
  // still renders content; a looser one keeps a column of dashes.
  //
  // ⛔ AND THE colgroup, THE <th> AND THE <td> ARE ALL GATED ON THIS ONE
  // CONST. Gating the header without the cells shifts every row one column
  // left — a table that is WRONG rather than narrow — and a colgroup with one
  // <col> too many is how ComplianceMatrix ended up sizing eight columns with
  // seven (tests/tableColumns.test.js records both).
  const showSite = rows.some((r) => Boolean(r.site));

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* ⛔ THE SCOPE MOVED OUT OF THE TITLE AND INTO THE EYEBROW. The title
          was "Rule hygiene — Fleet" while the nav entry that leads here reads
          "Rule hygiene", so the page an operator landed on was never quite the
          one they clicked. "Fleet" is a SCOPE, not part of the page's name —
          which is exactly what PageHeader's eyebrow is for. */}
      <PageHeader
        title="Rule hygiene"
        eyebrow={`Whole fleet · ${totals.total} findings`}
        subtitle="Rule findings across every active firewall. Open a firewall to see its cleanup, optimization and reorder detail."
      />

      {/* ⛔ The coverage line under this sentence is the page's most important
          claim: rules with no usage data can never be judged unused. */}
      <AnswerHeader answer={answer} evidence={evidence} />

      {/* ⛔ FOUR SEVERITIES, AND "Total Findings" IS NOT A FIFTH. It was the
          SUM of the other four presented as a peer of them, so the row both
          double-counted on screen and could not divide into any column count —
          five tiles render ragged at every intermediate width. The total is
          the page's SCOPE, so it moved to the header eyebrow, where the
          firewall count already lives. */}
      <KpiRow cols={4}>
        {/* ⛔ THIS COMMENT USED TO SAY "tile accents are GRAPHICS (a 4px left
            border), so they take the raw --sev-* hues via SEVERITY_FILL".
            That stopped being true in v2.200.0, when the accent edge was
            removed and the tile border went neutral on all four sides.
            SEVERITY_FILL is still passed — but it now lands on TEXT, because
            StatCard's `color` is only an input to the value's colour.
            Passing it stays correct ONLY because StatCard's TEXT_SAFE_VALUE
            remaps every --sev-* to its --tint-*-fg pair; the raw ramp
            measures ~3.6:1 and would fail WCAG 1.4.3 on a number. Do not
            "simplify" that remap away. */}
        <StatCard label="Critical" value={totals.critical} color={totals.critical > 0 ? SEVERITY_FILL.critical : 'var(--text-muted)'} />
        <StatCard label="High" value={totals.high} color={totals.high > 0 ? SEVERITY_FILL.high : 'var(--text-muted)'} />
        <StatCard label="Medium" value={totals.medium} color={totals.medium > 0 ? SEVERITY_FILL.medium : 'var(--text-muted)'} />
        <StatCard label="Info" value={totals.info} color={totals.info > 0 ? SEVERITY_FILL.info : 'var(--text-muted)'} />
      </KpiRow>

      {/* ⛔ THE PICTURE FIRST, THE NUMBERS UNDERNEATH, AND THE TABLE IS NOT
          TOUCHED (roadmap 89g). Four tiles plus a 17x5 numeric matrix is a wall
          of 85 numbers with no comparison in it: the question an operator
          arrives with — which firewall is worst, and is it worst because of
          CRITICALS or merely because it is big — is answerable from it only by
          reading every cell. The bars answer that; the table is still what
          holds the exact per-severity counts, and the chart's caption says so
          rather than leaving the reader to hover a segment.

          ⛔ THE SAME `rows` ARRAY, IN THE SAME ORDER. The chart does not
          re-sort, so a firewall cannot appear in one place in the picture and
          another in the table. The SQL's own `critical DESC, high DESC, total
          DESC, name ASC` IS the "sorted by critical count" the roadmap asked
          for — the ordering already existed and only the picture was missing.

          ⛔ AND THE STACKED BAR'S PARTITION CLAIM IS VERIFIED PER ROW, NOT
          ASSUMED. See the component header: 89g's OTHER composition bar was
          refused precisely because its categories overlap, and the component
          refuses to draw any row whose four severity counts do not add up to
          the `total` this table prints. */}
      {rows.length === 0 ? null : <RuleHygieneFleetBars rows={rows} />}

      {rows.length === 0 ? (
        <EmptyState message="No active devices — add one to see rule hygiene." />
      ) : (
        <Table>
          {/* Site's 13% is redistributed across Device, Vendor, Risk and Total
              when it collapses, so the widths still total 100 and the table
              does not leave a gap where the column was. */}
          <colgroup>
            <col style={{ width: showSite ? '20%' : '26%' }} />
            <col style={{ width: showSite ? '11%' : '13%' }} />
            {showSite ? <col style={{ width: '13%' }} /> : null}
            <col style={{ width: showSite ? '13%' : '15%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: '8%' }} />
            <col style={{ width: showSite ? '11%' : '14%' }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">Device</th>
              <th scope="col">Vendor</th>
              {showSite ? <th scope="col">Site</th> : null}
              <th scope="col">Risk</th>
              <th scope="col">Critical</th>
              <th scope="col">High</th>
              <th scope="col">Medium</th>
              <th scope="col">Info</th>
              <th scope="col">Total</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td title={r.name}>
                  <Link href={`/devices/${r.id}/analysis`} className="link-quiet">
                    {r.name}
                  </Link>
                </td>
                <td style={{ color: 'var(--text-secondary)' }} title={r.vendor || ''}>
                  {vendorLabel(r.vendor, { short: true }) || '—'}
                </td>
                {/* Same `showSite` const as the <col> and the <th> above. */}
                {showSite ? (
                  <td style={{ color: 'var(--text-secondary)' }} title={r.site || ''}>
                    {r.site || '—'}
                  </td>
                ) : null}
                <td>
                  {/* ⛔ "never analysed" is a REAL state, distinct from "low". A
                      device with no rule_analysis_results rows has earned no band
                      at all and must not be filed under the BEST one:
                      computeRiskScoreFromCounts returns {'{score:0, band:"low"}'} for
                      all-zero counts, so an unanalysed firewall rendered a green
                      "Low (0)" identical to the cleanest device in the fleet.
                      app/(dashboard)/devices/page.js already documents and
                      implements the correct behaviour — these two fleet pages
                      disagreed. Invisible today only because all 15 devices have
                      findings; it fires the day someone adds a firewall, which is
                      exactly when someone is watching. */}
                  {r.last_analyzed_at ? (
                    <Badge color={BAND_BADGE_COLOR[r.risk.band] || 'muted'}>
                      {BAND_LABEL[r.risk.band] || r.risk.band} ({r.risk.score})
                    </Badge>
                  ) : (
                    <Badge
                      color="muted"
                      title="This device has never been analysed, so it has no rule-hygiene band yet"
                    >
                      Not analysed
                    </Badge>
                  )}
                </td>
                {/* ⛔ TABLE-CELL TEXT, not a graphic. --red/--yellow/--blue are
                    the raw ramp hues, and globals.css measures --yellow at
                    3.64:1 on white — it clears 1.4.11's 3:1 for a graphical
                    object and FAILS 1.4.3's 4.5:1 for text. The --tint-*-fg
                    pairs in SEVERITY_TEXT_COLOR clear 4.5:1 in both themes by
                    construction. (⛔ The parenthetical here used to read "the
                    StatCards above are 32px/800 and clear the large-text
                    threshold on the raw hue, so they keep it." Both halves
                    were wrong by v2.200.0: .stat-value is --text-xl/600, not
                    32px/800 — and 800 never had a vendored face to begin with
                    — and the tiles do NOT keep the raw hue, because
                    TEXT_SAFE_VALUE remaps it. The two surfaces now agree.) */}
                <td
                  style={{
                    color: r.critical > 0 ? SEVERITY_TEXT_COLOR.critical : 'var(--text-muted)',
                    fontWeight: r.critical > 0 ? 600 : 400,
                  }}
                >
                  {r.critical}
                </td>
                <td
                  style={{
                    color: r.high > 0 ? SEVERITY_TEXT_COLOR.high : 'var(--text-muted)',
                    fontWeight: r.high > 0 ? 600 : 400,
                  }}
                >
                  {r.high}
                </td>
                <td style={{ color: r.medium > 0 ? SEVERITY_TEXT_COLOR.medium : 'var(--text-muted)' }}>{r.medium}</td>
                <td style={{ color: 'var(--text-muted)' }}>{r.info}</td>
                <td>{r.total}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </div>
  );
}
