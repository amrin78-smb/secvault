import Link from 'next/link';
import { pool } from '../../lib/db';
import Card, { CardHeader, CardTitle, CardBody } from '../ui/Card';
import NotMeasured from '../ui/NotMeasured';
// ⛔ scoreColor AND SCORE_COLOR_VAR COME FROM HERE, exactly as STANDARDS does.
// See the ⛔ block above SCORE_TEXT_COLOR for what a local copy of the banding
// cost on this card's own screen.
import { STANDARDS, scoreColor, SCORE_COLOR_VAR } from '../compliance/ComplianceMatrix';

export const dynamic = 'force-dynamic';

// Fleet compliance score per standard — the "which framework are we weakest
// against" view, which the single fleet-average ComplianceScoreWidget cannot
// answer.
//
// ⛔ STANDARDS is imported from ComplianceMatrix, never redeclared. A local
// copy is how the matrix ended up with 7 <col> elements for 8 columns; the
// list has five entries and every consumer must iterate the same five.
//
// ⛔ scorePct = 100 * pass / (pass + fail + warning), with `na` EXCLUDED from
// the denominator, and `null` (rendered as a dash) when nothing is measurable
// — never 0. This is the same formula as /api/compliance/fleet and
// /api/compliance/[deviceId]; the duplication is this app's established
// "server components query the DB directly" pattern, and ComplianceMatrix's
// own header comment documents it. A 0 here would report "nothing has been
// audited yet" as "you fail every control", which is the failed-read-as-a-
// measurement class CLAUDE.md now names as a Critical Rule.

// ⛔ ONE SENTENCE, read by the number AND the hatched bar below it. They each
// had their own copy of this before; two copies of a reason drift and then the
// row explains its own absence two different ways.
const UNMEASURABLE_REASON =
  'No check for this standard produced a pass, fail or warning on any active device — '
  + 'nothing measurable to score.';

function scorePctFrom(counts) {
  const denom = counts.pass + counts.fail + counts.warning;
  if (denom <= 0) return null;
  return Math.round((100 * counts.pass) / denom);
}

// ── ⛔ THE BANDS ARE ComplianceMatrix's, NOT THIS FILE'S ───────────────────
//
// This file declared its own four-band ramp — `>=90 green / >=75 accent-teal /
// >=50 yellow / else red` — and it was wrong twice over (fixed v2.228.12).
//
// ⛔ (1) THE MIDDLE BAND WAS THE BRAND HUE. `--accent-teal: var(--primary)` in
// app/globals.css, byte-identical in both themes (measured: #098294 light,
// #22C1D6 dark). --primary is the token reserved for "this is interactive", so
// the ramp read green -> brand-teal -> amber -> red and a standard scoring 82%
// was drawn in exactly the colour of the "Compare devices" link at the bottom
// of this same card. CLAUDE.md's "Colour means RISK" exists for that: red is
// danger, teal is affordance, and a score is neither.
//
// ⛔ (2) THE CUT POINTS DISAGREED WITH THE WIDGET BESIDE IT, ON ONE SCREEN.
// `scoreColor` in components/compliance/ComplianceMatrix.js is the canonical
// banding — `>80 success / >=60 warning / else danger`, null -> muted — and it
// is exported specifically "so the per-device page can reuse the same bands
// instead of re-deriving the cut points a second time". ComplianceMatrix, the
// StandardDonut, the compliance PDF, the print page AND
// ComplianceScoreWidget all use it. app/(dashboard)/page.js renders
// ComplianceScoreWidget and this component as SIBLINGS in one
// `dashboard-widget-grid`, both listing the SAME five STANDARDS with a
// per-standard percentage. So a standard at 55% was a RED badge in the widget
// (55 < 60) and a YELLOW bar here, and one at 85% was GREEN there and BRAND
// TEAL here — the same number, two colours, side by side.
//
// ⛔ THIS FILE'S OWN HEADER ALREADY NAMED THE DEFECT ONE FUNCTION UP: "STANDARDS
// is imported from ComplianceMatrix, never redeclared. A local copy is how the
// matrix ended up with 7 <col> elements for 8 columns." The score banding was a
// local copy of the same module's other export.
//
// ⛔ TWO FUNCTIONS, BECAUSE A FILL AND A LABEL HAVE DIFFERENT CONTRAST FLOORS.
// `toneFor` was used for BOTH the 16px/700 percentage and the bar fill. WCAG
// 1.4.11 asks 3:1 of a graphic and 1.4.3 asks 4.5:1 of text, and 16px bold is
// NOT large text (the exemption starts at 18.66px bold). Measured against
// --bg-card in the DEFAULT light theme: --yellow is **3.64:1** — so every
// standard in the middle band printed its number below the minimum. The raw
// ramp stays on the bar; the number takes the --tint-*-fg counterpart, which is
// the same remap StatCard's TEXT_SAFE_VALUE and severityRamp's
// SEVERITY_TEXT_COLOR already apply for exactly this reason.
const SCORE_TEXT_COLOR = {
  success: 'var(--tint-success-fg)',
  warning: 'var(--tint-warn-fg)',
  danger: 'var(--tint-danger-fg)',
  // ⛔ --unmeasured, NOT --text-muted. A standard with nothing gradeable is the
  // NotMeasured vocabulary's own case, and --text-muted is the CAPTION token —
  // the sub-line under this very number uses it, so an unmeasurable score and
  // its own caption would have been the same colour.
  muted: 'var(--unmeasured)',
};

/** Bar fill: a decorative graphic, so the raw ramp hue at WCAG 1.4.11's 3:1. */
function barFillFor(pct) {
  return SCORE_COLOR_VAR[scoreColor(pct)] || SCORE_COLOR_VAR.muted;
}

/** The percentage LABEL: text, so the contrast-safe counterpart at 4.5:1. */
function textToneFor(pct) {
  return SCORE_TEXT_COLOR[scoreColor(pct)] || SCORE_TEXT_COLOR.muted;
}

async function getPerStandard(dbPool) {
  const { rows } = await dbPool.query(
    `SELECT af.status, ac.standards
       FROM audit_findings af
       JOIN audit_checks ac ON ac.id = af.check_id
       JOIN devices d ON d.id = af.device_id
      WHERE d.active = true`
  );

  const stats = {};
  for (const s of STANDARDS) {
    stats[s.key] = { pass: 0, fail: 0, warning: 0, na: 0 };
  }

  for (const row of rows) {
    const list = Array.isArray(row.standards) ? row.standards : [];
    for (const standard of list) {
      const bucket = stats[standard];
      // A standard present in the data but not in STANDARDS is curated-data
      // drift, not something to silently fold into another standard's score.
      if (!bucket) continue;
      if (row.status === 'pass') bucket.pass += 1;
      else if (row.status === 'fail') bucket.fail += 1;
      else if (row.status === 'warning') bucket.warning += 1;
      else if (row.status === 'na') bucket.na += 1;
    }
  }

  return STANDARDS.map((s) => ({
    key: s.key,
    label: s.label,
    counts: stats[s.key],
    scorePct: scorePctFrom(stats[s.key]),
  }));
}

export default async function ComplianceStandardsBreakdown() {
  const standards = await getPerStandard(pool);
  const anyMeasured = standards.some((s) => s.scorePct !== null);

  return (
    <Card>
      <CardHeader>
        <CardTitle compact>Score by standard (fleet)</CardTitle>
      </CardHeader>
      <CardBody>
        {!anyMeasured ? (
          <div style={{ fontSize: 'var(--text-base)', color: 'var(--text-muted)' }}>
            No compliance audit has run yet. Run one from a device&apos;s Compliance page.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {standards.map((s) => (
              <div key={s.key}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'baseline',
                    gap: 8,
                    marginBottom: 3,
                  }}
                >
                  <span style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                    {s.label}
                  </span>
                  <span
                    style={{
                      fontSize: 'var(--text-base)',
                      fontWeight: 700,
                      fontVariantNumeric: 'tabular-nums',
                      color: textToneFor(s.scorePct),
                    }}
                  >
                    {/* ⛔ Em-dash, never 0 — see this file's header. Rendered
                        through NotMeasured so it carries the SAME reason the
                        hatched bar below already had, on hover and to a screen
                        reader; a bare em-dash left the number the one part of
                        this row that could not say why it was absent. */}
                    {s.scorePct === null ? (
                      <NotMeasured reason={UNMEASURABLE_REASON} />
                    ) : (
                      `${s.scorePct}%`
                    )}
                  </span>
                </div>
                {/* ⛔ FAILED READ RENDERED AS A VALUE. The number above already
                    renders an unmeasurable standard as an em-dash — but the bar
                    under it drew a 0%-wide fill in a plain --border track,
                    which is pixel-identical to a standard that genuinely scores
                    0%. The eye reads the bars before the numbers, so the row
                    said "you fail every control" while the number said "we have
                    not audited this". The unmeasurable track is now hatched,
                    which is the vocabulary NotMeasuredBar defines for exactly
                    this: a texture, never a hue, because a flat grey fill reads
                    as a real category with a muted colour. */}
                {s.scorePct === null ? (
                  <div
                    title={UNMEASURABLE_REASON}
                    style={{
                      height: 6,
                      borderRadius: 'var(--radius-pill)',
                      border: '1px solid var(--border)',
                      background: 'var(--hatch)',
                      backgroundColor: 'var(--surface-subtle)',
                    }}
                  />
                ) : (
                  <div
                    // Decorative: the number above is the accessible value.
                    aria-hidden="true"
                    style={{
                      height: 6,
                      borderRadius: 'var(--radius-bar)',
                      background: 'var(--border)',
                      overflow: 'hidden',
                    }}
                  >
                    <div
                      style={{
                        width: `${s.scorePct}%`,
                        height: '100%',
                        background: barFillFor(s.scorePct),
                      }}
                    />
                  </div>
                )}
                <div
                  style={{
                    marginTop: 2,
                    fontSize: 'var(--text-sm)',
                    color: 'var(--text-muted)',
                    fontVariantNumeric: 'tabular-nums',
                  }}
                >
                  {s.counts.pass} pass · {s.counts.fail} fail · {s.counts.warning} warning
                  {s.counts.na > 0 ? ` · ${s.counts.na} n/a (excluded)` : ''}
                </div>
              </div>
            ))}
            <div
              style={{
                marginTop: 4,
                paddingTop: 8,
                borderTop: '1px solid var(--border)',
                fontSize: 'var(--text-sm)',
              }}
            >
              <Link href="/compliance?view=table" style={{ color: 'var(--primary)' }}>
                Compare devices
              </Link>
            </div>
          </div>
        )}
      </CardBody>
    </Card>
  );
}
