import Link from 'next/link';
import { pool } from '../../lib/db';
import Card, { CardHeader, CardTitle, CardBody } from '../ui/Card';
import Badge from '../ui/Badge';
import Table from '../ui/Table';
// ⛔ THE TEXT-SAFE RAMP IS IMPORTED, NOT RE-DECLARED. severityRamp.js's own
// header forbids an eighth local map, and the --tint-*-fg pairs are the only
// ones globals.css guarantees at >=4.5:1 in BOTH themes — the raw --sev-*
// aliases measure ~3.6:1 and fail WCAG 1.4.3 the moment they land on a number
// rather than a bar. `rankTone` below stays the GRAPHICS half (3:1 applies to
// a bar); this is the TEXT half, and the two must not be conflated.
import { SEVERITY_TEXT_COLOR } from '../analysis/severityRamp';
import {
  informativeVendorWords,
  getTopAttackers,
  getTopTargets,
  getTopThreats,
  getThreatsBySeverity,
  getThreatCoverage,
  getDeviceThreatSummary,
} from '../../lib/syslog/threatStats';

export const dynamic = 'force-dynamic';

// Security-tab widgets built from log evidence — the ManageEngine Firewall
// Analyzer attack/virus/security report families the decommission review found
// missing (Top Attackers, Top Targets, Top Threats, threats by priority, and a
// per-device security summary).
//
// ⛔ These read syslog_events directly while every traffic widget reads a
// rollup. That is deliberate, not an oversight: threat events are 1.31% of the
// stream and are covered by a PARTIAL index over exactly the non-traffic rows,
// so a raw read is cheap AND keeps the attacker/target detail an aggregate
// destroys. See lib/syslog/threatStats.js.
//
// ⛔ Severity is the vendor's own word. Palo Alto and FortiOS use different
// vocabularies, mapped onto one scale by threatSeverityRank(); words it does
// not recognize are counted separately rather than guessed into a level.

const rowLabel = {
  fontSize: 'var(--text-base)',
  overflow: 'hidden',
  textOverflow: 'ellipsis',
  whiteSpace: 'nowrap',
};

function Num({ value }) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) {
    return <span style={{ color: 'var(--text-muted)' }}>—</span>;
  }
  return <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Number(value).toLocaleString()}</span>;
}

function Bar({ pct, tone, height = 5 }) {
  return (
    <div aria-hidden="true" style={{ height, borderRadius: 'var(--radius-bar)', background: 'var(--border)', overflow: 'hidden' }}>
      <div style={{ width: `${Math.max(0, Math.min(100, pct))}%`, height: '100%', background: tone }} />
    </div>
  );
}

function Empty({ children }) {
  return <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>{children}</div>;
}

// ⛔ AN EMPTY RESULT IS TWO DIFFERENT FACTS AND THEY MUST NOT SHARE A SENTENCE.
//
// Every widget here reads syslog_threat_hourly. An unpopulated rollup answers
// all of them with a confident zero — "no attackers", "no threats", "0
// critical" — which is a security dashboard asserting calm because its own
// aggregation has not run. Not hypothetical: that was the live state for the
// first minutes after the rollup shipped, before the first sweep.
//
// getThreatCoverage() answers it from syslog_rollup_hourly, which the SAME
// sweep writes in the SAME transaction — so a bucket there proves the hour
// was aggregated, and a zero over an aggregated hour is a real measurement.
// ⛔ EXPORTED FOR THE TEST THAT PINS THE DEFENSIVE BRANCH, and that is not a
// convenience. The dangerous input is an ABSENT or MALFORMED coverage object —
// a caller that forgot the read, which is exactly the defect being fixed here —
// and no widget can be made to produce one, so the only way to assert the
// OUTCOME for it is to render this component directly. A guard whose "default
// it to fine" arm nothing exercises is where that default survives review.
export function ThreatEmpty({ coverage, measured }) {
  // ⛔ `=== true`, not merely truthy. getThreatCoverage() returns a real
  // boolean, so this costs nothing — and a malformed object carrying
  // `evaluable: 'yes'` is a shape nobody measured, which must fail to the gap
  // rather than to the calm sentence.
  if (coverage && coverage.evaluable === true) {
    return (
      <Empty>
        {measured}
        {coverage.aggregatedHours < coverage.windowHours && (
          <span style={{ display: 'block', marginTop: 'var(--s1)', fontSize: 'var(--text-sm)' }}>
            Threat aggregation currently covers {coverage.aggregatedHours} of the last{' '}
            {coverage.windowHours} hours.
          </span>
        )}
      </Empty>
    );
  }
  return (
    <div style={{ fontSize: 'var(--text-base)', color: 'var(--unmeasured)' }}>
      Not measured — no syslog has been aggregated for this window yet, so this is
      <strong> not</strong> a report of zero threats. It fills in once the collector&rsquo;s
      next rollup sweep completes.
    </div>
  );
}

// The same distinction for the per-device table's closing sentence, where the
// subject is the WHOLE FLEET rather than one widget's list.
//
// ⛔ "No device reported any threat events in this window" is the single most
// reassuring sentence this product can print, and over an unswept rollup it is
// not a measurement at all — it is the shape of the absent aggregation. The
// evaluable branch says it; the unevaluable branch says the dashes above are
// absent measurements and names what fills them in.
//
// ⛔ Defined at module top level, not inside DeviceThreatTable — CLAUDE.md's
// first React rule. It takes `coverage` rather than reading it, so a caller
// that forgot the read cannot get the calm sentence by default: an absent or
// malformed coverage object falls to the unevaluable branch.
export function FleetThreatEmptyNote({ coverage }) {
  // ⛔ `=== true`, for the same reason as ThreatEmpty above.
  const evaluable = Boolean(coverage) && coverage.evaluable === true;
  if (!evaluable) {
    return (
      <div style={{ marginTop: 'var(--s2)', fontSize: 'var(--text-sm)', color: 'var(--unmeasured)' }}>
        Not measured — no syslog has been aggregated for this window yet, so every dash above is an
        absent measurement rather than a report of zero threats, and this is
        <strong> not</strong> an all-clear for the fleet. It fills in once the collector&rsquo;s next
        rollup sweep completes.
      </div>
    );
  }
  const partial = coverage.aggregatedHours < coverage.windowHours;
  return (
    <div style={{ marginTop: 'var(--s2)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
      No device reported any threat events in this window
      {partial
        ? `, across the ${coverage.aggregatedHours} of ${coverage.windowHours} hours threat aggregation currently covers.`
        : '.'}
    </div>
  );
}

// Rank -> tone. Only ranks the mapper produced; nothing is inferred.
// Severity ALIASES, never raw hues: these ARE the severity ramp, so they have
// to move with it. Rank 2 ("low") is now slate rather than blue — blue is off
// the ramp entirely in the current palette (see globals.css).
// Ranks 0-1 (debug/informational) are MEASURED levels that simply do not earn
// a hue, which is a different thing from an unranked word (--unmeasured).
function rankTone(rank) {
  if (rank >= 5) return 'var(--sev-crit)';
  if (rank === 4) return 'var(--sev-high)';
  if (rank === 3) return 'var(--sev-med)';
  if (rank === 2) return 'var(--sev-low)';
  return 'var(--text-muted)';
}

// Rank -> the key severityRamp.js files that level under, so the TEXT colour
// comes from the shared map rather than a private one. Ranks 0-1
// (debug/informational) resolve to `info`, which is --text-muted there: a
// MEASURED level that simply does not earn a hue, which is a different thing
// from an unranked word (--unmeasured).
const RANK_SEVERITY_KEY = { 5: 'critical', 4: 'high', 3: 'medium', 2: 'low', 1: 'info', 0: 'info' };

function rankTextTone(rank) {
  return SEVERITY_TEXT_COLOR[RANK_SEVERITY_KEY[rank]] || 'var(--text-muted)';
}

// ⛔ TWO GROUPS ON THE SEVERITY PANEL, AND THEY ARE NOT ON ONE SCALE.
//
// Measured on production: Critical 2, High 42, Medium 825,202, Low 161,670,
// Informational 1,254,905. Drawn as five LINEAR bars against one total — which
// is what this widget did — the two CRITICAL threats are 0.00008% of the
// window, i.e. a bar a fraction of a pixel wide and visually identical to
// zero, on the panel whose entire job is to show them. The panel was most
// wrong about exactly the number it existed to carry.
//
// ⛔ A LOG AXIS WAS CONSIDERED AND IS REFUSED. Readers routinely read bar
// LENGTH as a linear quantity, so a log scale would make 2 look like a
// meaningful fraction of 1.25M — trading an invisible bar for a confidently
// misread one, which on a security dashboard is the worse of the two.
//
// ⛔ NOTHING IS DROPPED. This is a RE-GROUPING, not a truncation: every level
// the engine measured still prints its exact count, and so do `unranked` and
// `unreported`. The actionable levels are scaled against EACH OTHER (2 against
// 42 is readable) and the volume levels are counted rather than drawn.
//
// ⛔ AND THE SPLIT IS STATED ON SCREEN. Two groups of bars at two scales, with
// nothing saying so, is its own misreading — so neither group is drawn without
// the sentence naming the scale it is on.
const ACTIONABLE_MIN_RANK = 4; // High (4) and Critical (5)

function logsHref(params) {
  const q = new URLSearchParams(params).toString();
  return `/logs?${q}`;
}

// ---------------------------------------------------------------------------

export async function TopAttackersWidget() {
  const [rows, coverage] = await Promise.all([
    getTopAttackers(pool, 24, 8),
    getThreatCoverage(pool, 24),
  ]);
  const max = rows.reduce((n, r) => Math.max(n, r.events), 0);

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Top attackers (24h)</CardTitle>
      </CardHeader>
      <CardBody>
        {rows.length === 0 ? (
          <ThreatEmpty coverage={coverage} measured="No threat events with a source address in the last 24 hours." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
            {rows.map((r) => (
              <div key={r.srcIp}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 2 }}>
                  <span style={rowLabel}>
                    {/* Straight into the raw evidence for this host. */}
                    <Link
                      href={logsHref({ srcIp: r.srcIp.replace('/32', ''), logClass: 'threat', limit: '250' })}
                      style={{ color: 'var(--text-primary)' }}
                    >
                      {r.srcIp.replace('/32', '')}
                    </Link>
                    {r.srcCountry ? (
                      <span style={{ marginLeft: 6, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                        {r.srcCountry}
                      </span>
                    ) : null}
                  </span>
                  <span style={{ fontSize: 'var(--text-base)', whiteSpace: 'nowrap' }}>
                    <Num value={r.events} />
                    {/* One host hitting 400 targets and one hitting 1 are
                        different problems at the same event count. */}
                    <span style={{ color: 'var(--text-muted)', marginLeft: 8, fontSize: 'var(--text-sm)' }}>
                      {r.targets.toLocaleString()} target{r.targets === 1 ? '' : 's'}
                    </span>
                  </span>
                </div>
                <Bar pct={max > 0 ? (r.events / max) * 100 : 0} tone="var(--red)" />
              </div>
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export async function TopTargetsWidget() {
  const [rows, coverage] = await Promise.all([
    getTopTargets(pool, 24, 8),
    getThreatCoverage(pool, 24),
  ]);
  const max = rows.reduce((n, r) => Math.max(n, r.events), 0);

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Most targeted hosts (24h)</CardTitle>
      </CardHeader>
      <CardBody>
        {rows.length === 0 ? (
          <ThreatEmpty coverage={coverage} measured="No threat events with a destination address in the last 24 hours." />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
            {rows.map((r) => (
              <div key={r.dstIp}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 2 }}>
                  <span style={rowLabel}>
                    <Link
                      href={logsHref({ dstIp: r.dstIp.replace('/32', ''), logClass: 'threat', limit: '250' })}
                      style={{ color: 'var(--text-primary)' }}
                    >
                      {r.dstIp.replace('/32', '')}
                    </Link>
                  </span>
                  <span style={{ fontSize: 'var(--text-base)', whiteSpace: 'nowrap' }}>
                    <Num value={r.events} />
                    <span style={{ color: 'var(--text-muted)', marginLeft: 8, fontSize: 'var(--text-sm)' }}>
                      from {r.attackers.toLocaleString()}
                    </span>
                  </span>
                </div>
                <Bar pct={max > 0 ? (r.events / max) * 100 : 0} tone="var(--orange)" />
              </div>
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export async function TopThreatsWidget() {
  const [rows, coverage] = await Promise.all([
    getTopThreats(pool, 24, 8),
    getThreatCoverage(pool, 24),
  ]);
  const max = rows.reduce((n, r) => Math.max(n, r.events), 0);

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Top threats (24h)</CardTitle>
      </CardHeader>
      <CardBody>
        {rows.length === 0 ? (
          /* ⛔ THIS WIDGET AWAITED `coverage` AND NEVER READ IT, so it was the
             one of the four that asserted calm from a read it did not consult:
             its three siblings rendered <ThreatEmpty coverage={...}/> while
             this one printed a flat "No named threats in the last 24 hours."
             over the identical empty rollup. threatStats.js's own comment names
             that exact shape as what getThreatCoverage() exists to prevent. */
          <ThreatEmpty
            coverage={coverage}
            measured={
              'No named threats in the last 24 hours. Signature names come from the '
              + 'firewall’s own IPS, antivirus and URL-filtering engines.'
            }
          />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
            {rows.map((r) => (
              <div key={`${r.threatName}-${r.severity}-${r.subtype}`}>
                <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 2 }}>
                  <span style={rowLabel}>
                    <Link
                      href={logsHref({ threatName: r.threatName, limit: '250' })}
                      style={{ color: 'var(--text-primary)' }}
                    >
                      {r.threatName}
                    </Link>
                    {r.subtype ? (
                      <span style={{ marginLeft: 6, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                        {r.subtype}
                      </span>
                    ) : null}
                  </span>
                  <span style={{ fontSize: 'var(--text-base)', whiteSpace: 'nowrap' }}>
                    <Num value={r.events} />
                    <span style={{ color: 'var(--text-muted)', marginLeft: 8, fontSize: 'var(--text-sm)' }}>
                      {r.sources} src
                    </span>
                  </span>
                </div>
                {/* ⛔ An unranked severity word is NOT MEASURED, so it takes the
                    no-hue --unmeasured token rather than any point on the ramp —
                    colouring it would file it under a guessed level. */}
                <Bar
                  pct={max > 0 ? (r.events / max) * 100 : 0}
                  tone={r.severityRank === null ? 'var(--unmeasured)' : rankTone(r.severityRank)}
                />
              </div>
            ))}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export async function ThreatSeverityWidget() {
  const [{ levels, unranked, unreported }, coverage] = await Promise.all([
    getThreatsBySeverity(pool, 24),
    getThreatCoverage(pool, 24),
  ]);
  // ⛔ SORTED RANK-DESC BY THE ENGINE, and the split preserves that order
  // within each group rather than re-sorting by count — severity is the axis.
  const actionable = levels.filter((l) => l.rank >= ACTIONABLE_MIN_RANK);
  const volume = levels.filter((l) => l.rank < ACTIONABLE_MIN_RANK);
  // ⛔ The actionable bars are scaled against the LARGEST ACTIONABLE count, not
  // against the window total. That is the whole fix: it is what makes 2
  // against 42 readable instead of both being zero-width next to 1.25M.
  const actionableMax = actionable.reduce((n, l) => Math.max(n, l.events), 0);
  // ⛔ A LEVEL ABSENT FROM `levels` IS NOT SYNTHESISED AS A ZERO ROW. The
  // engine emits a level only for a severity it actually aggregated, so
  // inventing a "Critical 0" row would print a measured-looking zero nobody
  // measured. An empty actionable group gets a sentence instead.
  const measuredWindow = Boolean(coverage) && coverage.evaluable === true;
  const partialWindow = measuredWindow && coverage.aggregatedHours < coverage.windowHours;

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Threats by severity (24h)</CardTitle>
      </CardHeader>
      <CardBody>
        {levels.length === 0 && unranked === 0 && unreported === 0 ? (
          <ThreatEmpty coverage={coverage} measured="No threat events in the last 24 hours." />
        ) : (
          <>
            {actionable.length === 0 ? (
              measuredWindow ? (
                <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>
                  No critical or high-severity threat events were recorded in this window
                  {partialWindow
                    ? `, across the ${coverage.aggregatedHours} of ${coverage.windowHours} hours threat aggregation currently covers.`
                    : '.'}
                </div>
              ) : (
                /* ⛔ Threat rows exist for this window while syslog_rollup_hourly
                   has no bucket in it, so the sweep cannot be shown to have
                   covered the window — a zero here would be the shape of the
                   absent aggregation rather than a measurement. */
                <div style={{ fontSize: 'var(--text-base)', color: 'var(--unmeasured)' }}>
                  The critical and high levels cannot be reported for a window whose syslog has
                  not been aggregated, so this is<strong> not</strong> a report of zero.
                </div>
              )
            ) : (
              <>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
                  {actionable.map((l) => (
                    <div key={l.rank}>
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'baseline',
                          gap: 8,
                          marginBottom: 2,
                        }}
                      >
                        <span style={rowLabel}>
                          {l.label}
                          {/* ⛔ The vendor's own words are shown so a merged level is
                              visibly a merge, not a silent relabelling — but ONLY the
                              words that are not an echo of the level name. Palo Alto
                              says "critical" and the level is "Critical", so this
                              printed "Critical critical" and read as a rendering
                              fault rather than a disclosure (roadmap 89f). The
                              filtering is the shared pure rule, not a local one, so
                              the row and any other consumer cannot disagree about
                              what counts as informative. */}
                          {informativeVendorWords(l.label, l.vendorWords).length > 0 && (
                            <span style={{ marginLeft: 6, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                              {informativeVendorWords(l.label, l.vendorWords).join(', ')}
                            </span>
                          )}
                        </span>
                        {/* ⛔ A ZERO COUNT GETS NO HUE: zero events of a severity is
                            the ABSENCE of that risk, and "Colour means RISK". */}
                        <span
                          style={{
                            fontSize: 'var(--text-lg)',
                            fontWeight: 600,
                            fontVariantNumeric: 'tabular-nums',
                            color: l.events > 0 ? rankTextTone(l.rank) : 'var(--text-muted)',
                          }}
                        >
                          <Num value={l.events} />
                        </span>
                      </div>
                      <Bar
                        pct={actionableMax > 0 ? (l.events / actionableMax) * 100 : 0}
                        tone={l.events > 0 ? rankTone(l.rank) : 'var(--text-muted)'}
                        height={8}
                      />
                    </div>
                  ))}
                </div>
                {volume.length > 0 && (
                  <div style={{ marginTop: 'var(--s2)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                    These bars are scaled against each other, not against the volume levels below.
                  </div>
                )}
              </>
            )}

            {volume.length > 0 ? (
              <div
                style={{
                  marginTop: 'var(--s3)',
                  paddingTop: 'var(--s2)',
                  borderTop: '1px solid var(--border)',
                }}
              >
                {/* ⛔ COUNTED, NOT DRAWN, AND THE PANEL SAYS WHICH. Two groups of
                    bars at two scales with nothing naming the difference is a
                    second misreading dressed as a fix, so the volume levels get
                    no bar at all and the sentence states why. */}
                {/* ⛔ The sentence may not point at bars that are not there. With
                    no critical or high level measured there is nothing above to
                    compare against, and "not on the same scale as the bars
                    above" would be a dangling reference. */}
                <div style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                  Volume levels — counted, not drawn.{' '}
                  {actionable.length > 0 ? (
                    <>
                      These are<strong> not</strong> on the same scale as the bars above: they run
                      orders of magnitude larger, which is what reduced the critical and high bars
                      to nothing when all five levels shared one axis.
                    </>
                  ) : (
                    <>
                      These run orders of magnitude larger than the critical and high levels, which
                      is what reduced those bars to nothing when all five levels shared one axis.
                    </>
                  )}
                </div>
                <div
                  style={{
                    marginTop: 'var(--s2)',
                    display: 'flex',
                    flexWrap: 'wrap',
                    columnGap: 'var(--s4)',
                    rowGap: 'var(--s1)',
                  }}
                >
                  {volume.map((l) => (
                    <span key={l.rank} style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                      {l.label}
                      {informativeVendorWords(l.label, l.vendorWords).length > 0 && (
                        <span style={{ marginLeft: 4 }}>
                          {informativeVendorWords(l.label, l.vendorWords).join(', ')}
                        </span>
                      )}
                      {/* The exact count, never rounded or abbreviated. */}
                      <span style={{ marginLeft: 6, color: 'var(--text-secondary)', fontWeight: 600 }}>
                        <Num value={l.events} />
                      </span>
                    </span>
                  ))}
                </div>
              </div>
            ) : null}

            {unranked > 0 || unreported > 0 ? (
              <div style={{ marginTop: 8, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                {/* ⛔ Counted and named rather than folded into a level: a threat
                    filed under a guessed severity silently changes where it
                    sorts in a prioritized list. */}
                {unranked > 0
                  ? `${unranked.toLocaleString()} event${unranked === 1 ? '' : 's'} used a severity word SecVault does not rank. `
                  : ''}
                {unreported > 0
                  ? `${unreported.toLocaleString()} carried no severity at all.`
                  : ''}
              </div>
            ) : null}
          </>
        )}
      </CardBody>
    </Card>
  );
}

export async function DeviceThreatTable() {
  // ⛔ THIS TABLE IS THE CASE threatStats.js DELEGATED AND NOBODY PICKED UP.
  // getDeviceThreatSummary()'s own comment says of its coalesce(...,0): "the
  // 'we have no coverage' case is carried separately by the widget, not by a
  // NULL here." This widget never fetched coverage at all, so over an
  // unpopulated rollup every device rendered a dash and the caption closed
  // with "No device reported any threat events in this window." — a
  // fleet-wide all-clear produced by an aggregation that had not run.
  const [rows, coverage] = await Promise.all([
    getDeviceThreatSummary(pool, 24),
    getThreatCoverage(pool, 24),
  ]);
  const anyThreat = rows.some((r) => r.threatEvents > 0);

  // ⛔ 8 OF 17 ROWS WERE ENTIRELY EM-DASHES (measured by an outside review of
  // the running console), so half this table carried no information at all
  // while occupying half its height. Those rows are collapsed into one line.
  //
  // ⛔ THE PREDICATE IS "THIS ROW RENDERS AS NOTHING", not "zero threat
  // events". All three numeric cells must be zero, so a device that somehow
  // reported attackers or signatures without a threat-event sum still gets a
  // row — collapsing it would hide a measurement.
  //
  // ⛔ AND IT ONLY HAPPENS OVER A SWEPT WINDOW. The whole point of
  // getThreatCoverage() is that over an unaggregated window a zero is not a
  // measurement, so "these N firewalls recorded no detections" would be a
  // claim about devices invented out of an aggregation that never ran. When
  // the window is unevaluable every row stays, every cell stays a dash, and
  // FleetThreatEmptyNote below names them as absent measurements — which is
  // the behaviour this table already had and must not lose.
  const measuredWindow = Boolean(coverage) && coverage.evaluable === true;
  const rendersAsNothing = (r) =>
    r.threatEvents === 0 && r.attackers === 0 && r.distinctThreats === 0;
  const collapsed = measuredWindow ? rows.filter(rendersAsNothing) : [];
  const shown = measuredWindow ? rows.filter((r) => !rendersAsNothing(r)) : rows;

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Security events by device (24h)</CardTitle>
      </CardHeader>
      <CardBody>
        {rows.length === 0 ? (
          <Empty>No active devices.</Empty>
        ) : (
          <>
            {shown.length > 0 ? (
              <Table minWidth={620}>
                <thead>
                  <tr>
                    <th scope="col" style={{ width: '32%' }}>Device</th>
                    <th scope="col" style={{ width: '14%' }}>Vendor</th>
                    <th scope="col" style={{ width: '18%', textAlign: 'right' }}>Threat events</th>
                    <th scope="col" style={{ width: '18%', textAlign: 'right' }}>Distinct sources</th>
                    <th scope="col" style={{ width: '18%', textAlign: 'right' }}>Signatures</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.deviceId}>
                      <td style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        <Link href={`/devices/${r.deviceId}`} style={{ color: 'var(--text-primary)' }}>
                          {r.name}
                        </Link>
                      </td>
                      <td style={{ color: 'var(--text-muted)' }}>{r.vendor}</td>
                      <td style={{ textAlign: 'right', color: r.threatEvents > 0 ? 'var(--red)' : undefined }}>
                        <Num value={r.threatEvents || null} />
                      </td>
                      <td style={{ textAlign: 'right' }}><Num value={r.attackers || null} /></td>
                      <td style={{ textAlign: 'right' }}><Num value={r.distinctThreats || null} /></td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            ) : null}
            <div style={{ marginTop: 8, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
              {/* A dash rather than a zero: a device with no threat events may
                  genuinely be clean, or may simply not be sending its IPS and
                  antivirus logs. Those are different, and this does not claim
                  to tell them apart. */}
              {/* ⛔ AND OVER AN UNSWEPT WINDOW A DASH IS NOT A ZERO. Gating the
                  collapse on `measuredWindow` is what puts dash rows on screen
                  in that state, so this sentence must not go on calling them
                  "no detections recorded" — that is the all-clear-from-unread-
                  data defect this widget was fixed for. It is reachable only
                  when some device DID report (so FleetThreatEmptyNote is
                  correctly withheld) while the rollup sweep covered no hour. */}
              {shown.length === 0
                ? ''
                : measuredWindow
                  ? 'A dash means no security detections were recorded for this device in the window. '
                  : 'A dash is an absent measurement rather than a zero: no syslog has been aggregated for this window yet. '}
              Counted for every vendor: a BLOCK by a security profile — Palo Alto
              threat events (including URL filtering) and Fortinet web-category blocks.
              Not counted: sandbox submissions, informational SSL anomalies, and traffic a
              profile explicitly allowed.
            </div>
            {collapsed.length > 0 ? (
              <div style={{ marginTop: 'var(--s3)' }}>
                {/* ⛔ THIS IS NOT AN ALL-CLEAR AND IS WORDED SO IT CANNOT READ AS
                    ONE. The subject is what SecVault RECEIVED, never what is on
                    those firewalls. The claim and its qualification are both
                    always visible — only the NAMES are one click away, never the
                    caveat and never behind a hover. */}
                <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                  SecVault recorded no security detections from {collapsed.length} firewall
                  {collapsed.length === 1 ? '' : 's'} in this window.
                </div>
                {/* ⛔ THE TWO FACTS THIS PANEL CANNOT SEPARATE, STATED RATHER THAN
                    GUESSED. getDeviceThreatSummary() is devices LEFT JOIN
                    syslog_threat_hourly: it knows whether a firewall produced
                    THREAT rows and nothing at all about whether it is sending
                    syslog. So "detected nothing" and "sends no IPS/AV/URL logs"
                    arrive here as the same zero, and they are NOT summed into
                    one count on the strength of a guess — the line says the
                    panel cannot tell them apart. Separating them needs a
                    per-device syslog-presence read, which is a change to
                    lib/syslog/threatStats.js, not to this component. */}
                <div style={{ marginTop: 'var(--s1)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                  That is a statement about what reached SecVault, not an all-clear: this panel
                  cannot tell a firewall that detected nothing from one that is not sending its
                  IPS, antivirus and URL-filtering logs at all, so it does
                  <strong> not</strong> report these {collapsed.length} as clean.
                </div>
                {/* ⛔ EVERY FIREWALL IS ACCOUNTED FOR, AND THE PANEL SAYS SO. A
                    collapsed list that does not add up is a shorter table that
                    looks complete — the failure PER_SOURCE_CAP's disclosure
                    exists for, one widget over. */}
                <div style={{ marginTop: 'var(--s1)', fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
                  {shown.length > 0 ? (
                    <>
                      {shown.length} of {rows.length} firewall{rows.length === 1 ? '' : 's'} listed
                      above; the other {collapsed.length}{' '}
                      {collapsed.length === 1 ? 'is' : 'are'} named here.
                    </>
                  ) : (
                    /* "0 of 17 listed above" is arithmetic nobody needs; the
                       accounting still has to close, so it closes the other way
                       round — every firewall is named, and none is above. */
                    <>
                      That is every one of the {rows.length} active firewall
                      {rows.length === 1 ? '' : 's'}; none is listed above.
                    </>
                  )}
                </div>
                <details className="sv-disclosure" style={{ marginTop: 'var(--s1)' }}>
                  <summary
                    style={{
                      cursor: 'pointer',
                      fontSize: 'var(--text-sm)',
                      fontWeight: 600,
                      color: 'var(--text-secondary)',
                      padding: 'var(--s1) 0',
                    }}
                  >
                    Which firewall{collapsed.length === 1 ? '' : 's'} ({collapsed.length})
                  </summary>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s1) var(--s3)', paddingTop: 'var(--s1)' }}>
                    {collapsed.map((r) => (
                      <span key={r.deviceId} style={{ fontSize: 'var(--text-sm)' }}>
                        <Link href={`/devices/${r.deviceId}`} style={{ color: 'var(--text-primary)' }}>
                          {r.name}
                        </Link>
                        <span style={{ marginLeft: 4, color: 'var(--text-muted)' }}>{r.vendor}</span>
                      </span>
                    ))}
                  </div>
                </details>
              </div>
            ) : null}
            {anyThreat ? null : <FleetThreatEmptyNote coverage={coverage} />}
          </>
        )}
      </CardBody>
    </Card>
  );
}
