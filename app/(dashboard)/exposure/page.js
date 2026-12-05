import Link from 'next/link';
import { pool } from '../../../lib/db';
import PageHeader from '../../../components/ui/PageHeader';
import StatCard from '../../../components/ui/StatCard';
import AnswerHeader from '../../../components/ui/AnswerHeader';
import { buildExposureAnswer } from '../../../lib/answers';
import { exposureEvidence } from '../../../lib/evidence';
import Card, { CardBody } from '../../../components/ui/Card';
import Badge from '../../../components/ui/Badge';
import EmptyState from '../../../components/ui/EmptyState';
import { computeFleetExposure } from '../../../lib/engines/exposureQuery';
import { SEVERITY_BADGE_COLOR, SEVERITY_LABEL } from '../../../components/analysis/severityRamp';
import Pagination from '../../../components/ui/Pagination';
import ExposureFilters from '../../../components/exposure/ExposureFilters';
import { resolvePage, resolvePageSize, paginateArray, DEFAULT_PAGE_SIZE } from '../../../lib/pagination';

export const dynamic = 'force-dynamic';

// A repeated query parameter arrives as an array; narrow on its first value
// rather than letting the whole filter fall away. Same call `lib/pagination.js`
// and `/logs`' own `first()` already make.
function firstParam(v) {
  const x = Array.isArray(v) ? v[0] : v;
  return typeof x === 'string' ? x : '';
}

// Internet Exposure & Attack Surface.
//
// Answers "what is reachable from the internet, through which rule, to which
// internal host" — and, where syslog covers the device, whether it was
// actually reached.
//
// ⛔ THE THREE-STATE OBSERVATION IS THE POINT OF THIS PAGE, and the single
// thing most likely to be quietly broken by a later edit:
//
//   Reached      allowed traffic from a public source was seen arriving.
//   Not seen     we WERE watching and saw none. The path is still open.
//   Unmeasured   we could not pose the question at all -- no syslog from the
//                device, no inbound traffic we can match against its own
//                addresses, or a service that resolved to no port range. NOT
//                the same as "not seen", and the two must never be rendered
//                alike or merged into one column.
//
// A quiet path is NOT filtered out, dimmed to invisibility, or sorted to
// oblivion: an unused open door is still open, and treating quiet as closed is
// how a forgotten vendor rule survives an audit.

// ⛔ ROW GEOMETRY COMES FROM THE DENSITY TOKENS, never a hardcoded padding.
// These cells used to be '10px 12px' / '9px 12px' with a literal 10px heading,
// so Settings → Appearance → Density did nothing to this table while every
// shared <Table> around it changed height. --row-pad-y/--row-pad-x/--row-font
// are exactly what globals.css's own th/td rules use, so a hand-rolled table
// tracks the switch identically to a shared one.
const CELL = {
  padding: 'var(--row-pad-y) var(--row-pad-x)',
  verticalAlign: 'top',
  fontSize: 'var(--row-font)',
};

const TH = {
  textAlign: 'left',
  padding: 'var(--row-pad-y) var(--row-pad-x)',
  fontSize: 'var(--text-xs)',
  letterSpacing: '0.07em',
  textTransform: 'uppercase',
  color: 'var(--text-muted)',
  borderBottom: '1px solid var(--border)',
  whiteSpace: 'nowrap',
};

// ⛔ A PLAIN GAPPED GRID, matching every other KPI row in the product. This
// used to fake a joined row — gap:1 over a border-coloured background, clipped
// by overflow:hidden — which was the only place in SecVault that drew KPI tiles
// that way. Uniformity is the point: the same fact should not change appearance
// because of which page it is on. It also could not host the shared StatCard,
// whose own border, radius and 4px accent would have double-drawn inside it.
const KPI_GRID = {
  display: 'grid',
  gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
  gap: 12,
  marginBottom: 18,
};

const MONO = {
  // ⛔ No fallback list: --font-mono is defined unconditionally in :root and
  // already carries its own stack. A second stack here reads as though the
  // token might be absent, and it is the only mono site in the repo that does.
  fontFamily: 'var(--font-mono)',
  fontSize: 'var(--text-sm)',
};

// ⛔ A THIN WRAPPER OVER StatCard, not a hand-rolled tile. This used to set its
// own `fontSize: 26` and `padding: 14px 16px`, which is exactly why this page
// rendered its KPI row at a different height from every other page: a component
// that invents its own geometry opts itself out of every future change to the
// shared geometry, silently and permanently.
//
// The tone -> hue mapping is KEPT, because it is this page's own vocabulary
// (`bad` means "reached from the internet"). The geometry is not this page's to
// choose.
//
// ⛔ The accent BORDER and the VALUE TEXT take different tokens. A raw ramp hue
// is correct as a 4px border and fails contrast as text — the split StatCard
// documents at length, and the reason --yellow measured 3.64:1 before it.
const TONE_BORDER = {
  bad: 'var(--sev-crit)',
  warn: 'var(--sev-med)',
  muted: 'var(--border)',
};
const TONE_TEXT = {
  bad: 'var(--tint-danger-fg)',
  warn: 'var(--tint-warn-fg)',
  muted: 'var(--text-muted)',
};

function kpi(value, label, sub, tone) {
  return (
    <StatCard
      key={label}
      label={label}
      value={value}
      sub={sub}
      color={TONE_BORDER[tone] || 'var(--border)'}
      textColor={TONE_TEXT[tone] || 'var(--text-primary)'}
    />
  );
}

// ⛔ Module top level, a plain function returning JSX called imperatively.
//
// observed + notObserved + unmeasured === paths, but they were four peer tiles
// of identical weight, so the thing this page exists to say — what fraction of
// the attack surface we cannot see at all — had to be computed by the reader.
// The paragraph of prose underneath was the tell that the number needed a shape.
//
// ⛔ The three segments differ in KIND, not just hue, so "we could not look"
// cannot be mistaken for a measured quiet result at a glance or in greyscale:
//   reached      solid red      — measured, and in use
//   not seen     solid grey     — measured, and quiet. Still an open door.
//   unmeasured   HATCHED yellow — not a measurement at all
//
// ⛔ A zero-width segment still renders its label. A state that vanishes when
// its count is 0 reads as "that state does not apply here", which is a
// different claim from "zero".
function exposureProportionBar(totals) {
  const total = totals.observed + totals.notObserved + totals.unmeasured;
  if (total <= 0) return null;

  const pct = (n) => `${(n / total) * 100}%`;
  const segments = [
    { key: 'observed', n: totals.observed, label: 'reached', bg: 'var(--red)' },
    { key: 'notObserved', n: totals.notObserved, label: 'not seen', bg: 'var(--border)' },
    {
      key: 'unmeasured',
      n: totals.unmeasured,
      label: 'unmeasured',
      // ⛔ --hatch, the shared hueless token, NOT a hand-rolled yellow one.
      // This drew the same 45° pattern in --yellow until 2026-09-09, and
      // --yellow is the MEDIUM step of the severity ramp — so "we could not
      // look at this" rendered as a medium-severity finding sitting between a
      // red measured-reached and a grey measured-quiet. CLAUDE.md's design
      // system is explicit that a not-measured state has NO HUE: --unmeasured
      // for text, --hatch for a bar segment or swatch. The KIND distinction
      // this bar's comment above relies on survives intact — hatched versus
      // solid is what carries it, and it still works in greyscale.
      bg: 'var(--hatch)',
    },
  ];

  return (
    <div style={{ marginBottom: 18 }}>
      <div
        style={{
          display: 'flex',
          height: 12,
          borderRadius: 'var(--radius-pill)',
          overflow: 'hidden',
          background: 'var(--bg-primary)',
          border: '1px solid var(--border)',
        }}
      >
        {segments
          .filter((s) => s.n > 0)
          .map((s) => (
            <div
              key={s.key}
              title={`${s.n.toLocaleString()} ${s.label}`}
              style={{ width: pct(s.n), background: s.bg, height: '100%' }}
            />
          ))}
      </div>
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 14,
          marginTop: 6,
          fontSize: 'var(--text-xs)',
          color: 'var(--text-muted)',
        }}
      >
        {segments.map((s) => (
          <span key={s.key} style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span
              aria-hidden="true"
              style={{
                width: 10,
                height: 10,
                borderRadius: 'var(--radius-bar)',
                border: '1px solid var(--border)',
                background: s.bg,
                display: 'inline-block',
              }}
            />
            {s.n.toLocaleString()} {s.label}
          </span>
        ))}
      </div>
    </div>
  );
}

// ⛔ THE RAMP, from components/analysis/severityRamp.js — not a local map.
// 'critical' and 'high' both returned `danger` here, so the most exposed path
// on the fleet was indistinguishable from the one below it and the sort order
// was the only thing carrying the difference. 'high' is --orange on this
// product's ramp; red stays reserved for the top band.
function severityBadge(sev) {
  const key = SEVERITY_BADGE_COLOR[sev] ? sev : 'low';
  return <Badge color={SEVERITY_BADGE_COLOR[key]}>{SEVERITY_LABEL[key]}</Badge>;
}

// ⛔ Three distinct renderings for three distinct states. "Not seen" and
// "Unmeasured" must never collapse into one another — see the file header.
function observationBadge(observation) {
  if (observation === 'observed') return <Badge color="danger">Reached</Badge>;
  if (observation === 'not_observed') return <Badge color="muted">Not seen</Badge>;
  return <Badge color="warning">Unmeasured</Badge>;
}

export default async function ExposurePage({ searchParams }) {
  const fleet = await computeFleetExposure(pool, { lookbackDays: 7 });
  const { totals } = fleet;

  // ⛔ fleet.errors is passed in: those devices are NOT represented in any
  // total, so a sentence built from totals alone would describe a smaller
  // fleet than the one on screen without saying so.
  const exposureAnswer = buildExposureAnswer(totals, fleet.errors.length);
  const exposureEv = exposureEvidence(totals, fleet.errors.length);

  // ⛔ `allRows` IS THE FLEET, and several things below must keep using it
  // rather than the current page: the KPI tiles, the unmeasured caveat, and the
  // "why the top paths scored as they did" panel, which is about the highest-
  // severity paths ANYWHERE — not the highest-severity paths that happen to be
  // on page 3. Scoping either of those to the page would turn a fleet statement
  // into a per-page one without changing a word of its label.
  const allRows = fleet.devices
    .flatMap((d) => d.paths.map((p) => ({ ...p, deviceName: d.name, deviceId: d.deviceId })))
    .sort((a, b) => b.score - a.score);

  // ⛔ THE FIREWALL FILTER SCOPES THE TABLE ONLY, AND DELIBERATELY NOT THE
  // FIGURES ABOVE IT. The KPI tiles, the answer sentence and the unmeasured
  // caveat are FLEET statements — see the note on allRows. Recomputing them for
  // one device would silently turn "156 exposure paths across 8 devices" into a
  // subset wearing a fleet label, which is precisely the failure that comment
  // exists to prevent. The scope is instead STATED next to the table, so a
  // filtered view can never be mistaken for the whole estate.
  //
  // ⛔ EVERY ACTIVE DEVICE IS OFFERED, INCLUDING THOSE WITH ZERO PATHS. A
  // firewall missing from the list is indistinguishable from one that is not
  // monitored, and "this firewall has no internet-facing paths" is the answer
  // an operator most often came for.
  const deviceOptions = fleet.devices
    .map((d) => ({ deviceId: d.deviceId, name: d.name, paths: d.paths.length }))
    .sort((a, b) => a.name.localeCompare(b.name));

  // ⛔ A FIREWALL THAT COULD NOT BE ASSESSED IS ABSENT FROM fleet.devices, AND
  // THEREFORE WAS ABSENT FROM THE DROPDOWN ENTIRELY. The list already makes a
  // point of offering devices with ZERO paths, because a firewall missing from
  // it is indistinguishable from one that is not monitored -- and an errored
  // device was missing from it for exactly that reason. It is listed, named,
  // and NOT selectable: selecting it would produce an empty table, which is the
  // one rendering an exposure page must never give to an unmeasured device.
  const unassessed = fleet.errors
    .filter((e) => e.name)
    .map((e) => ({ deviceId: e.deviceId || null, name: e.name, error: e.error }))
    .sort((a, b) => a.name.localeCompare(b.name));

  // ⛔ A REPEATED PARAM IS AN ARRAY, AND THE OLD GUARD FELL TO THE WRONG SIDE.
  // Next hands `?device_id=a&device_id=b` back as `['a','b']`, which is not a
  // string, so this resolved to `''` — `selectedDevice` became null and the
  // table fell back to EVERY path on the fleet, with no scope sentence, under
  // two chips naming two firewalls. That is precisely what the comment below
  // forbids, reached by widening rather than by an unknown id. Taking the
  // first value keeps the refusal below intact: an id that is real narrows, an
  // id that is not yields an empty table.
  const selectedDeviceId = firstParam(searchParams?.device_id);
  // ⛔ An unknown device_id yields an EMPTY table, never a silent fall-back to
  // the whole fleet: showing every path under a filter the operator believes is
  // applied is the dangerous direction on an exposure report.
  const selectedDevice = deviceOptions.find((d) => d.deviceId === selectedDeviceId) || null;
  const tableRows = selectedDeviceId
    ? allRows.filter((r) => r.deviceId === selectedDeviceId)
    : allRows;

  // Paginated in memory: exposure paths are COMPUTED per request from rules,
  // interfaces and NAT, not selected from a table, so there is no LIMIT to push
  // down to SQL. paginateArray clamps a past-the-end ?page= to the last page
  // rather than rendering an empty table, which would read as "no exposure".
  const pageSize = resolvePageSize(searchParams?.limit, DEFAULT_PAGE_SIZE);
  const paged = paginateArray(tableRows, resolvePage(searchParams?.page), pageSize);
  const rows = paged.rows;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <PageHeader
        title="Exposure"
        subtitle={
          'What is reachable from the internet, through which rule, to which internal host — ' +
          'and whether traffic was actually observed arriving.'
        }
      />

      <AnswerHeader answer={exposureAnswer} evidence={exposureEv} />

      {totals.devices === 0 ? (
        <Card>
          <CardBody>
            <EmptyState message="No active devices. Add a firewall to see its internet-facing attack surface." />
          </CardBody>
        </Card>
      ) : (
        <>
          <div style={KPI_GRID}>
            {kpi(String(totals.paths), 'exposure paths', `across ${totals.devicesWithExposure} device(s)`)}
            {kpi(
              String(totals.critical + totals.high),
              'critical or high',
              'broad source or service',
              totals.critical + totals.high > 0 ? 'bad' : null
            )}
            {kpi(
              String(totals.observed),
              'reached',
              'allowed, from the internet',
              totals.observed > 0 ? 'bad' : null
            )}
            {kpi(String(totals.notObserved), 'not seen', 'no traffic — still open', 'muted')}
            {kpi(
              String(totals.unmeasured),
              'unmeasured',
              'not measured — not "clean"',
              totals.unmeasured > 0 ? 'warn' : null
            )}
            {kpi(String(totals.publicIps), 'public addresses', 'on device interfaces')}
          </div>

          {exposureProportionBar(totals)}

          {totals.unmeasured > 0 ? (
            <Card>
              <CardBody>
                {/* ⛔ Stated up front rather than buried in a tooltip. A reader
                    who does not know these paths are unmeasured will read the
                    "reached" count as the whole story.
                    ⛔ Two DISTINCT gaps, deliberately not merged: a device we
                    cannot hear at all, and one we can hear but whose own
                    addresses we cannot match traffic against. The second used
                    to be reported as "watched, saw nothing". */}
                <div style={{ fontSize: 'var(--text-sm)', lineHeight: 1.6 }}>
                  <strong>{totals.unmeasured}</strong> of these paths cannot be measured, so
                  SecVault does not say whether they were reached.
                  {totals.devicesWithoutSyslog > 0 ? (
                    <>
                      {' '}
                      <strong>{totals.devicesWithoutSyslog}</strong> device(s) sent no syslog at all
                      in the window.
                    </>
                  ) : null}
                  {totals.devicesWithoutInboundCoverage > 0 ? (
                    <>
                      {' '}
                      <strong>{totals.devicesWithoutInboundCoverage}</strong> device(s) are sending
                      syslog, but none of it is addressed to an interface or NAT address SecVault
                      has collected — so there is nothing to match against. Collecting interfaces
                      for those devices is what turns these into real measurements.
                    </>
                  ) : null}{' '}
                  They are shown as <em>Unmeasured</em>, never as unused — absence of an
                  observation is not evidence of absence.
                </div>
              </CardBody>
            </Card>
          ) : null}

          {/* GATED ON THE FLEET, NOT ON THE FILTERED PAGE. This tested
              rows.length — the filtered, paginated count — so selecting a
              firewall with no exposure paths rendered the FLEET-WIDE all-clear
              ("No internet-facing exposure paths were found"), and because the
              filter control lives in the else arm, the dropdown and Clear button
              vanished with it: no indication a filter was active and no way back
              except editing the URL. The per-device empty state below was
              therefore unreachable dead code, describing the exact behaviour
              that was shipping. */}
          {allRows.length === 0 ? (
            <Card>
              <CardBody>
                <EmptyState message="No internet-facing exposure paths were found. This means no enabled allow rule was matched to a public interface address or a destination-NAT published address — not that the fleet has no public presence." />
              </CardBody>
            </Card>
          ) : (
            <Card>
              <CardBody>
                <div
                  style={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 'var(--s4)',
                    flexWrap: 'wrap',
                    marginBottom: 'var(--s4)',
                  }}
                >
                  {/* ⛔ `currentLimit` IS GONE AND ITS ABSENCE IS THE FIX.
                      The filter used to need telling about rows-per-page so it
                      could re-add it to a query it rebuilt from scratch; it
                      now MERGES, so `limit` survives because nothing deletes
                      it. A parameter carried by hand is one the next
                      parameter's author forgets. */}
                  <ExposureFilters
                    currentDeviceId={selectedDeviceId}
                    devices={deviceOptions}
                    unassessed={unassessed}
                  />
                  {/* ⛔ NAMES THE SCOPE WHENEVER ONE IS APPLIED. Without this the
                      table below reads as the whole estate while the tiles above
                      genuinely are — two different scopes, identically styled. */}
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)' }}>
                    {selectedDeviceId ? (
                      <>
                        <strong>{tableRows.length}</strong> of {allRows.length} path(s) match —{' '}
                        <strong>{selectedDevice ? selectedDevice.name : 'unknown firewall'}</strong> only.
                        The figures above remain fleet-wide.
                      </>
                    ) : (
                      <>
                        {/* "Showing" read as "on screen" while the pager
                            immediately below said "1-50 of 300" — two labels
                            contradicting each other on the same card. This one
                            describes what MATCHES; the pager describes the page. */}
                        <strong>{allRows.length}</strong> path(s) across the fleet.
                      </>
                    )}
                  </div>
                </div>
                {selectedDeviceId && tableRows.length === 0 ? (
                  /* ⛔ An empty FILTERED table is not an all-clear and must not
                     look like one. It says which firewall, and that the filter
                     is what emptied it. */
                  <EmptyState
                    message={
                      selectedDevice
                        ? `${selectedDevice.name} has no internet-facing exposure paths. `
                          + 'Other firewalls may still have them — clear the filter to see the fleet.'
                        : 'That firewall is not in the current exposure set. Clear the filter to see the fleet.'
                    }
                  />
                ) : (
                <div style={{ overflowX: 'auto' }}>
                  <table style={{ width: '100%', borderCollapse: 'collapse', minWidth: 980 }}>
                    <thead>
                      <tr>
                        <th scope="col" style={TH}>Severity</th>
                        <th scope="col" style={TH}>Device</th>
                        <th scope="col" style={TH}>Public address</th>
                        <th scope="col" style={TH}>Service</th>
                        <th scope="col" style={TH}>Internal target</th>
                        <th scope="col" style={TH}>Permitted by</th>
                        <th scope="col" style={TH}>Observed</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rows.map((p, i) => (
                        <tr
                          key={`${p.deviceId}-${p.publicIp}-${p.ruleName}-${i}`}
                          style={{ borderBottom: '1px solid var(--border)' }}
                        >
                          <td style={{ ...CELL, whiteSpace: 'nowrap' }}>
                            {severityBadge(p.severity)}
                            <div
                              style={{
                                fontSize: 'var(--text-xs)',
                                color: 'var(--text-muted)',
                                marginTop: 4,
                                fontVariantNumeric: 'tabular-nums',
                              }}
                            >
                              score {p.score}
                            </div>
                          </td>
                          <td style={{ ...CELL, whiteSpace: 'nowrap' }}>
                            <Link
                              href={`/devices/${p.deviceId}`}
                              style={{ color: 'var(--text-primary)', fontWeight: 600 }}
                            >
                              {p.deviceName}
                            </Link>
                          </td>
                          <td style={{ ...CELL, ...MONO, whiteSpace: 'nowrap' }}>
                            {p.publicIp}
                            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {p.via === 'nat' ? 'via destination NAT' : p.interfaceName || 'interface'}
                            </div>
                          </td>
                          <td style={{ ...CELL, ...MONO }}>
                            {p.service.isAny ? (
                              <span style={{ color: 'var(--red)' }}>any</span>
                            ) : (
                              p.service.label
                            )}
                          </td>
                          <td style={{ ...CELL, ...MONO }}>
                            {/* ⛔ Em-dash, not a guess. The roadmap's graph
                                continues into applications and data stores;
                                SecVault has no asset inventory, so the path
                                honestly stops at the last collected fact. */}
                            {p.internal ? (
                              p.internal.join(', ')
                            ) : (
                              <span style={{ color: 'var(--text-muted)' }}>the device itself</span>
                            )}
                          </td>
                          <td style={{ ...CELL, maxWidth: 220 }}>
                            <div style={{ fontWeight: 600 }}>{p.ruleName || '(unnamed rule)'}</div>
                            <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                              {p.ruleSequence !== null ? `seq ${p.ruleSequence}` : null}
                              {p.vdom ? ` · ${p.vdom}` : ''}
                              {p.logEnabled ? '' : ' · logging off'}
                            </div>
                            {/* ⛔ A path we could not direction-check is still
                                listed — under-reporting exposure is the worse
                                error — but it must not look confirmed. */}
                            {p.directionVerified === false ? (
                              <div
                                style={{
                                  fontSize: 'var(--text-xs)',
                                  // ⛔ hueless: both captions say a check could NOT be
                                  // made, which is this file's own point above.
                                  color: 'var(--unmeasured)',
                                  marginTop: 4,
                                }}
                              >
                                direction unverified
                              </div>
                            ) : null}
                            {/* ⛔ A SEPARATE caveat, not a shared one. "direction
                                unverified" means no zone data was collected;
                                this means the rule's own source objects could
                                not be resolved. Different gaps, different first
                                steps — collapsing them into one label would
                                send an operator to the wrong place. */}
                            {p.sourceResolved === false ? (
                              <div
                                style={{
                                  fontSize: 'var(--text-xs)',
                                  // ⛔ hueless: both captions say a check could NOT be
                                  // made, which is this file's own point above.
                                  color: 'var(--unmeasured)',
                                  marginTop: 4,
                                }}
                                title={
                                  "This rule's source is object names SecVault could not resolve "
                                  + 'to addresses, so it cannot confirm the source side is '
                                  + 'public. The path is listed rather than dropped, and scores '
                                  + 'nothing for the source.'
                                }
                              >
                                source unresolved
                              </div>
                            ) : null}
                          </td>
                          <td style={{ ...CELL, whiteSpace: 'nowrap' }}>
                            {observationBadge(p.observation)}
                            {p.evidence ? (
                              <div
                                style={{
                                  fontSize: 'var(--text-xs)',
                                  color: 'var(--text-muted)',
                                  marginTop: 4,
                                }}
                              >
                                {p.evidence.sources} source(s)
                                {p.evidence.ports.length > 0
                                  ? ` · port ${p.evidence.ports.slice(0, 4).join(', ')}`
                                  : ''}
                              </div>
                            ) : null}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                )}

                {/* ⛔ The label says "exposure paths" and the total is the total of
                    the SET BEING PAGED — the fleet when no firewall filter is
                    applied, and that firewall's paths when one is. A pager that
                    says "1-50 of 50" over a 300-path fleet would be the same class
                    of error as a filtered view reporting itself as the whole set,
                    which is why the scope is named in the line above the table
                    rather than left to be inferred from this number. */}
                <Pagination
                  basePath="/exposure"
                  searchParams={searchParams}
                  page={paged.page}
                  pageSize={paged.pageSize}
                  total={paged.total}
                  label="exposure paths"
                  pageSizes={[25, 50, 100, 200]}
                />

                <div
                  style={{
                    marginTop: 12,
                    paddingTop: 12,
                    borderTop: '1px solid var(--border)',
                    fontSize: 'var(--text-sm)',
                    color: 'var(--text-muted)',
                    lineHeight: 1.6,
                  }}
                >
                  Every score is explainable — the reasons for the highest-severity paths are
                  listed below. <strong>Not seen</strong> means the path is open but unused in
                  the last {fleet.devices[0] ? fleet.devices[0].lookbackDays : 7} days; it is
                  never treated as closed.
                </div>
              </CardBody>
            </Card>
          )}

          {rows.length > 0 ? (
            <Card>
              <CardBody>
                <div style={{ fontWeight: 700, marginBottom: 10 }}>
                  Why the top paths scored as they did
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  {allRows.slice(0, 8).map((p, i) => (
                    <div key={`why-${i}`}>
                      <div style={{ ...MONO, fontWeight: 600, marginBottom: 4 }}>
                        {p.deviceName} · {p.publicIp} · {p.service.label} ·{' '}
                        {p.ruleName || '(unnamed rule)'}{' '}
                        <span style={{ color: 'var(--text-muted)', fontWeight: 400 }}>
                          ({p.severity}, {p.score})
                        </span>
                      </div>
                      <ul
                        style={{
                          margin: 0,
                          paddingLeft: 18,
                          fontSize: 'var(--text-sm)',
                          color: 'var(--text-secondary)',
                          lineHeight: 1.6,
                        }}
                      >
                        {p.reasons.map((r, j) => (
                          <li key={j}>{r}</li>
                        ))}
                      </ul>
                    </div>
                  ))}
                </div>
              </CardBody>
            </Card>
          ) : null}

          {fleet.errors.length > 0 ? (
            <Card>
              <CardBody>
                {/* ⛔ Surfaced, never swallowed. A device that failed to
                    compute is not a device with no exposure.

                    This was one semicolon-joined run-on sentence: with more
                    than two failures the device names and the Postgres error
                    text ran together into a paragraph nobody could pick a
                    single device out of. Same facts, one row each, name
                    separated from reason — and the name is a link, because the
                    next thing you do with a failed device is go and look at
                    it. */}
                <div
                  style={{
                    fontSize: 'var(--text-sm)',
                    color: 'var(--text-secondary)',
                    marginBottom: 8,
                  }}
                >
                  <strong style={{ color: 'var(--red)' }}>
                    {fleet.errors.length} device{fleet.errors.length === 1 ? '' : 's'} could not be
                    analysed
                  </strong>{' '}
                  and {fleet.errors.length === 1 ? 'is' : 'are'} NOT represented in the totals
                  above.
                </div>
                <table style={{ width: '100%', tableLayout: 'fixed', borderCollapse: 'collapse' }}>
                  <colgroup>
                    <col style={{ width: '30%' }} />
                    <col style={{ width: '70%' }} />
                  </colgroup>
                  <tbody>
                    {fleet.errors.map((e, i) => (
                      <tr key={e.deviceId || i}>
                        <td
                          style={{
                            padding: '4px 8px 4px 0',
                            verticalAlign: 'top',
                            fontSize: 'var(--text-sm)',
                            fontWeight: 600,
                          }}
                        >
                          {/* computeFleetExposure() also reports a
                              WHOLE-RUN failure, which carries no deviceId and
                              no name (exposureQuery.js:276). That row must not
                              render as a device called "undefined". */}
                          {e.deviceId && e.name ? (
                            <Link href={`/devices/${e.deviceId}`} className="link-quiet">
                              {e.name}
                            </Link>
                          ) : (
                            <span style={{ color: 'var(--text-muted)' }}>Fleet computation</span>
                          )}
                        </td>
                        <td
                          style={{
                            padding: '4px 0',
                            verticalAlign: 'top',
                            fontSize: 'var(--text-sm)',
                            color: 'var(--red)',
                            wordBreak: 'break-word',
                          }}
                        >
                          {e.error}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </CardBody>
            </Card>
          ) : null}
        </>
      )}
    </div>
  );
}
