import Link from 'next/link';
import { pool } from '../../lib/db';
import Card, { CardHeader, CardTitle, CardBody } from '../ui/Card';
import Badge from '../ui/Badge';
import Table from '../ui/Table';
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

function Bar({ pct, tone }) {
  return (
    <div aria-hidden="true" style={{ height: 5, borderRadius: 3, background: 'var(--border)', overflow: 'hidden' }}>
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
  const total = levels.reduce((n, l) => n + l.events, 0);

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
            <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
              {levels.map((l) => (
                <div key={l.rank}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, marginBottom: 2 }}>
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
                    <span style={{ fontSize: 'var(--text-base)' }}><Num value={l.events} /></span>
                  </div>
                  <Bar pct={total > 0 ? (l.events / total) * 100 : 0} tone={rankTone(l.rank)} />
                </div>
              ))}
            </div>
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
                {rows.map((r) => (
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
            <div style={{ marginTop: 8, fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
              {/* A dash rather than a zero: a device with no threat events may
                  genuinely be clean, or may simply not be sending its IPS and
                  antivirus logs. Those are different, and this does not claim
                  to tell them apart. */}
              A dash means no security detections were recorded for this device in the
              window. Counted for every vendor: a BLOCK by a security profile — Palo Alto
              threat events (including URL filtering) and Fortinet web-category blocks.
              Not counted: sandbox submissions, informational SSL anomalies, and traffic a
              profile explicitly allowed.
            </div>
            {anyThreat ? null : <FleetThreatEmptyNote coverage={coverage} />}
          </>
        )}
      </CardBody>
    </Card>
  );
}
