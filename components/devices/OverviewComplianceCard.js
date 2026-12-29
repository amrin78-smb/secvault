import Link from 'next/link';
import { pool } from '../../lib/db';
import Card, { CardBody } from '../ui/Card';
import EmptyState from '../ui/EmptyState';
import StandardDonut from '../compliance/StandardDonut';
import { standardNullReason } from '../../lib/complianceDonutReason';
import { STANDARDS, STANDARD_META, DeviceCoverageStrip } from '../compliance/ComplianceMatrix';
import { buildDeviceCoverage } from '../../lib/engines/complianceCoverage';
import { blendStandards, BLEND_CLAIM } from '../../lib/engines/complianceBlend';
import { vendorLabel } from './vendorMeta';

// Overview-tab card: a CONDENSED version of the already-built per-device
// Compliance page (app/(dashboard)/compliance/[deviceId]/page.js) — same
// "widget owns its DB access" convention as the other Overview cards
// (OverviewCveCard.js, OverviewConfigChangesCard.js). Deliberately does NOT
// duplicate that page's full StandardCard (failed-checks lists, description
// blurbs, reference links) — this needs to fit as one card among several on
// a tab, not a whole page. Reuses StandardDonut directly rather than
// building a second gauge.
//
// Query/aggregation logic mirrored EXACTLY from
// compliance/[deviceId]/page.js's own getFindings()/aggregateStandards()/
// scorePctFromCounts() (same tri-state-honesty rule documented in CLAUDE.md
// under "Compliance Engine (Phase 7)": scorePct = round(100 * pass /
// (pass+fail+warning)), 'na' excluded from the denominator, null — never 0
// — when nothing is measurable for that standard). Not imported from that
// page (it has no exports) — duplicated per this app's established
// per-file-duplication convention for small per-page query/aggregation
// logic (see CLAUDE.md's Alerts/Compliance query-triplication notes).
//
// ⚠️ Previously this card deliberately rendered NO single blended "overall
// compliance score" — that concept didn't exist anywhere else in this app
// (only independent per-standard scores). A real, user-decided product
// change now adds one below: a simple, unweighted average of whichever
// standards currently have a real (non-null) scorePct. This was a deliberate
// decision made BY the user (not invented here).
//
// ⛔ AND IT PUT A SECOND COMPLIANCE PERCENTAGE ON ONE SCREEN, DISAGREEING WITH
// THE FIRST. The device context header directly above this card renders
// lib/deviceContext.js's `compliance_pct` — one increment per (device, check)
// PAIR, counted once, which is v2.228.12's corrected unit. This card renders
// the MEAN of five per-standard scores, each computed over STANDARD-EXPANDED
// counts. Measured on secvault_mock 2026-12-29: MOCK-SANGFOR-Branch-06 reads
// header 78 / card 87, while MOCK-CP-Perimeter-04 and MOCK-FP-DC-07 read
// header 70 / card 68 — THE GAP GOES BOTH WAYS, so it is not an offset a
// reader could learn once and apply.
//
// ⛔ THE FIX IS A LABEL, NOT A UNIFICATION, AND THAT IS THE USER'S DECISION
// RATHER THAN A JUDGEMENT MADE HERE. Both figures are correct answers to
// different questions, so neither is presented as the better one — a reader
// told one number is the "real" score stops trusting the other. The
// arithmetic is UNCHANGED and lifted verbatim into
// lib/engines/complianceBlend.js's `blendStandards`, which
// tests/complianceBlend.test.js compares DIRECTLY against the inline function
// it replaced rather than against hand-written numbers.
//
// ⛔ `BLEND_CLAIM` IS RENDERED AS VISIBLE TEXT, never only in a `title=` and
// never inside a `<details>`. A percentage with no unit beside it is a figure
// a reader reconciles against the nearest other percentage, and on this screen
// that reconciliation is wrong. v2.244.0's lesson cuts the other way too, so
// it is ONE sentence pair, not a paragraph of hedging.

function scorePctFromCounts(counts) {
  const measurable = counts.pass + counts.fail + counts.warning;
  return measurable > 0 ? Math.round((counts.pass / measurable) * 100) : null;
}

async function getFindings(dbPool, deviceId) {
  const result = await dbPool.query(
    `SELECT ac.check_id AS check_slug, ac.standards, af.status
     FROM audit_findings af
     JOIN audit_checks ac ON ac.id = af.check_id
     WHERE af.device_id = $1`,
    [deviceId]
  );
  return result.rows.map((r) => ({
    checkSlug: r.check_slug,
    standards: Array.isArray(r.standards) ? r.standards : [],
    status: r.status,
  }));
}

// ⛔ THE DENOMINATOR BEHIND THIS CARD'S SIX DONUTS, AND IT HAD NO READER HERE
// AT ALL — WHILE THE PAGE ONE CLICK AWAY HAS CARRIED IT SINCE v2.225.0.
//
// This card drew a 96px blended donut plus six per-standard donuts and said
// nothing about how many checks any of them rest on, although that number is a
// property of the VENDOR rather than of the firewall. Measured on the
// secvault_mock fleet (74-check library, 2026-11-15): MOCK-SANGFOR-Branch-06
// scores on 9 gradeable checks of 19 applicable and is the HIGHEST-scoring
// firewall on the fleet, while MOCK-CP-Perimeter-04 and MOCK-FP-DC-07 score on
// 10 of 20 — the three vendors the library covers least. Opening this tab gave
// a bare percentage; clicking "View full report" gave the SAME assessment WITH
// a "thin" grade and "9 of 19" beside it, so the two screens disagreed about
// what the number was worth.
//
// ⛔ NOTHING IS RECOMPUTED AND NO SECOND GRADING SCALE IS INVENTED. The
// judgement is buildDeviceCoverage()'s, byte for byte the call
// app/(dashboard)/compliance/[deviceId]/page.js makes, so this card and that
// page can never report a different basis for the same firewall. The bands,
// the absolute-count rule and the inconsistent -> `unknown` degrade live beside
// DEVICE_GRADE_THIN_MAX in lib/engines/complianceCoverage.js; do not copy the
// numbers here.
//
// ⛔ A FAILED READ RETURNS null, never a zeroed map. "0 checks apply to this
// firewall" is a claim, and a false one — the strip then reports the basis as
// unread rather than as zero.
async function getApplicableCheckCount(dbPool, vendor) {
  if (!vendor) return null;
  try {
    const { rows } = await dbPool.query(
      `SELECT count(*)::int AS applicable,
              (SELECT count(*)::int FROM audit_checks) AS library_total
       FROM audit_checks WHERE vendor IS NULL OR vendor = $1`,
      [vendor]
    );
    if (rows.length === 0) return null;
    const applicable = Number(rows[0].applicable);
    const libraryTotal = Number(rows[0].library_total);
    if (!Number.isFinite(applicable) || !Number.isFinite(libraryTotal)) return null;
    return { applicable, libraryTotal };
  } catch (err) {
    console.warn(
      `[overview-compliance/${vendor}] applicable check count read failed, coverage will report as unread:`,
      err.message
    );
    return null;
  }
}

// The vendor is what decides the denominator, so it has to be read. ⛔ A failed
// read returns null and the coverage strip says the basis could not be
// established — it must never fall back to a vendor, because the applicable
// count of the WRONG vendor is a confident number that cannot be right.
async function getDeviceVendor(dbPool, deviceId) {
  try {
    const { rows } = await dbPool.query('SELECT name, vendor FROM devices WHERE id = $1', [deviceId]);
    return rows[0] || null;
  } catch (err) {
    console.warn(
      `[overview-compliance/${deviceId}] device read failed, coverage will report as unread:`,
      err.message
    );
    return null;
  }
}

// ⛔ DISTINCT CHECKS, NEVER THE PER-STANDARD ROWS SUMMED. `audit_checks.standards`
// is an ARRAY, so aggregateStandards() above counts one check once per standard
// it is mapped to — summing those five tallies gives 26 for a firewall with 20
// applicable checks. buildDeviceCoverage() catches that shape and degrades to
// `unknown`; the point of computing it here is not to hand it that at all.
function deviceCheckCounts(findings) {
  const evaluated = new Set();
  const answered = new Set();
  const statusCounts = { pass: 0, fail: 0, warning: 0, na: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(statusCounts, f.status)) statusCounts[f.status] += 1;
    if (!f.checkSlug) continue;
    evaluated.add(f.checkSlug);
    if (f.status && f.status !== 'na') answered.add(f.checkSlug);
  }
  return { evaluated: evaluated.size, answered: answered.size, statusCounts };
}

// Same zone-dependent check slug as the full Compliance page's own
// ZONE_DEPENDENT_CHECK_SLUG constant. This condensed card shows a small
// inline note instead of the full ZoneClassificationBanner (no room for a
// whole banner box among several Overview-tab cards) -- see that
// component's own header comment for the full reasoning.
const ZONE_DEPENDENT_CHECK_SLUG = 'rule-no-external-to-internal-access';

function aggregateStandards(findings) {
  const counts = {};
  for (const s of STANDARDS) counts[s.key] = { pass: 0, fail: 0, warning: 0, na: 0, total: 0 };
  for (const f of findings) {
    for (const key of f.standards) {
      if (!counts[key]) continue;
      counts[key][f.status] = (counts[key][f.status] || 0) + 1;
      counts[key].total += 1;
    }
  }
  const result = {};
  for (const s of STANDARDS) {
    result[s.key] = { ...counts[s.key], scorePct: scorePctFromCounts(counts[s.key]) };
  }
  return result;
}

export default async function OverviewComplianceCard({ deviceId }) {
  const [findings, device] = await Promise.all([
    getFindings(pool, deviceId),
    getDeviceVendor(pool, deviceId),
  ]);
  const standards = aggregateStandards(findings);

  const neverAudited = STANDARDS.every((s) => standards[s.key].total === 0);
  // ⛔ `findings` is handed in ONLY so the blend can COUNT what it leaves out —
  // a gradeable finding whose check maps to none of the five scored frameworks
  // enters no bucket and vanishes from this average. Latent today (0 of 85
  // checks on secvault_mock) and structural in the schema: `standards` is
  // TEXT[] NOT NULL, which permits '{}', and schema.sql names 'CUSTOM' as a
  // legitimate value outside the five. It never changes the score.
  const blend = blendStandards(standards, STANDARDS, { findings });
  const overall = neverAudited ? null : blend;
  const zoneCheck = findings.find((f) => f.checkSlug === ZONE_DEPENDENT_CHECK_SLUG);
  const zoneCheckIsNa = Boolean(zoneCheck) && zoneCheck.status === 'na';

  const counts = deviceCheckCounts(findings);
  const library = await getApplicableCheckCount(pool, device ? device.vendor : null);
  // ⛔ `scorePct` IS THE FIGURE ACTUALLY ON THIS CARD — the blended average, not
  // the device-wide pass/(pass+fail+warning) the per-device page qualifies.
  // Measured on secvault_mock: those two disagree by 9 points on
  // MOCK-SANGFOR-Branch-06 (blend 87%, device-wide 78%), so handing the strip
  // the device-wide figure would put a SECOND, different percentage on the same
  // screen as the donut — the one thing CLAUDE.md forbids a coverage statement
  // from doing. Passing the figure that is on screen makes the strip restate
  // ONE number with its denominator instead. ⛔ null exactly when `overall` is
  // null, which is exactly when nothing is gradeable — the state the engine
  // reads a null `scorePct` as.
  const deviceCoverage = buildDeviceCoverage({
    deviceId,
    deviceName: device ? device.name : null,
    vendor: device ? device.vendor : null,
    vendorLabel: device && device.vendor ? vendorLabel(device.vendor) : null,
    libraryTotal: library ? library.libraryTotal : null,
    applicable: library ? library.applicable : null,
    evaluatedChecks: counts.evaluated,
    answeredChecks: counts.answered,
    findings: counts.statusCounts,
    scorePct: overall ? overall.scorePct : null,
  });

  return (
    <Card>
      <CardBody>
        <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)', marginBottom: 16 }}>
          Compliance Overview
        </div>

        {/* ⛔ ABOVE the donuts, not under them, and in BOTH branches: how many
            checks this firewall could be asked at all qualifies every
            percentage below, and the figure may never be read before its
            basis. In the never-audited branch it is the more informative of
            the two lines — the EmptyState says no audit has run, this says how
            many checks there would be to run. */}
        <div style={{ marginBottom: 16 }}>
          <DeviceCoverageStrip coverage={deviceCoverage} />
        </div>

        {neverAudited ? (
          <EmptyState
            message={
              'No compliance audit has run for this device, so every standard is unscored rather than scored zero. ' +
              'Checks are evaluated against a collected configuration — run Collect Now on the Manage tab, then an audit.'
            }
          />
        ) : (
          <>
            {/* Overall blended score — visually distinct (bordered panel, larger
                donut) from the per-standard grid below so it reads as ONE derived
                summary number, not a 6th independent standard sitting alongside
                real ones. */}
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 16,
                // Spacing scale, not a literal pair (--s3/--s4 are 12/16px).
                padding: 'var(--s3) var(--s4)',
                marginBottom: 16,
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius)',
                background: 'var(--bg-primary)',
              }}
            >
              {/* ⛔ A FLEET-OF-STANDARDS REASON, not a per-standard one: this ring
                  is the blended average across standards, so "never audited"
                  here means no standard has been audited on this firewall at
                  all. `neverAudited` is already computed above for exactly
                  that question. */}
              <StandardDonut
                pct={overall ? overall.scorePct : null}
                size={96}
                reason={
                  neverAudited
                    ? 'Not measured: no compliance framework has been audited on this firewall yet.'
                    : 'Not measured: every audited framework resolved N/A — questions SecVault could not ask of this firewall, excluded from the score.'
                }
              />
              <div>
                {/* ⛔ THE LABEL NAMES WHAT THIS IS AN AVERAGE OF. It read
                    "Compliance Score" — which on a screen that also carries the
                    header's per-check figure reads as THE compliance figure for
                    this firewall, and is the half of the defect a reader
                    actually meets. */}
                <div style={{ fontSize: 'var(--text-base)', fontWeight: 700, color: 'var(--text-primary)' }}>
                  Average of framework scores
                </div>
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', marginTop: 2 }}>
                  {overall && overall.scorePct !== null
                    ? `Mean of ${overall.auditedCount} audited framework${overall.auditedCount === 1 ? '' : 's'}`
                    : 'No framework currently has a measurable score'}
                </div>
                {/* ⛔ VISIBLE TEXT, never a `title=` and never behind a
                    `<details>`: the unit is the point, and a caveat behind a
                    hover is one keyboard and touch never reach. */}
                <div
                  style={{
                    fontSize: 'var(--text-2xs)',
                    color: 'var(--text-muted)',
                    marginTop: 'var(--s2)',
                    lineHeight: 1.5,
                    maxWidth: '52ch',
                  }}
                >
                  {BLEND_CLAIM}
                </div>
                {/* ⛔ A POSITIVE EXCLUSION COUNT IS NAMED AND COUNTED; a null
                    says the basis could not be read. 0 prints NOTHING — "none
                    were excluded" is not news and would be one more line on a
                    page v2.244.0 records as already too long. ⛔ 0 and null are
                    never rendered the same way: one is a measurement. */}
                {typeof blend.excludedGradeable === 'number' && blend.excludedGradeable > 0 && (
                  <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--tint-warn-fg)', marginTop: 4, maxWidth: '52ch' }}>
                    {`⚠ ${blend.excludedGradeable} answered check${blend.excludedGradeable === 1 ? '' : 's'} `}
                    {`map${blend.excludedGradeable === 1 ? 's' : ''} to no scored framework, so `}
                    {blend.excludedGradeable === 1 ? 'it is' : 'they are'}
                    {' absent from this average and from every ring below.'}
                  </div>
                )}
                {blend.excludedGradeable === null && (
                  <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--unmeasured)', marginTop: 4, maxWidth: '52ch' }}>
                    Whether any answered check falls outside these five frameworks could not be read, so this
                    average may rest on fewer checks than were answered.
                  </div>
                )}
              </div>
            </div>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(90px, 1fr))',
                gap: 12,
                justifyItems: 'center',
                textAlign: 'center',
              }}
            >
            {STANDARDS.map((s) => {
              const meta = STANDARD_META[s.key] || {};
              return (
                <div key={s.key} style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
                  {/* ⛔ The per-standard reason, shared with StandardCard so the
                      same em-dash never carries two different explanations.
                      These six are the worst place to omit it: each has only a
                      label beneath, so a null ring is otherwise a bare dash. */}
                  <StandardDonut
                    pct={standards[s.key].scorePct}
                    size={64}
                    reason={standardNullReason(standards[s.key])}
                  />
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-secondary)', fontWeight: 600 }} title={meta.description}>
                    {s.label}
                  </div>
                </div>
              );
            })}
            </div>
          </>
        )}

        {zoneCheckIsNa && (
          <div style={{ marginTop: 12, fontSize: 'var(--text-xs)', color: 'var(--tint-warn-fg)' }}>
            Zones not classified — the External-to-Internal check is excluded.{' '}
            <Link href={`/devices/${deviceId}?tab=manage`} style={{ fontWeight: 600, color: 'inherit', textDecoration: 'underline' }}>
              Classify →
            </Link>
          </div>
        )}

        <div style={{ marginTop: 16 }}>
          <Link href={`/compliance/${deviceId}`} style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}>
            View full report →
          </Link>
        </div>
      </CardBody>
    </Card>
  );
}
