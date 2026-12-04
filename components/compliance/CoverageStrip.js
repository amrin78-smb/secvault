import { EvidenceMark } from '../ui/Evidence';
import { coveragePips as sharedCoveragePips } from './ComplianceMatrix';
import { coverageEvidence } from '../../lib/engines/complianceCoverage';

// ⛔ EXTRACTED FROM `app/(dashboard)/compliance/page.js` IN v2.244.7 SO IT COULD
// BE EXERCISED, AND THAT WAS NOT THE ORIGINAL PLAN — it was forced by a
// mutation that SURVIVED. While it lived in the page it could only ever be
// asserted against SOURCE TEXT (the page is an async server component that
// opens a pool, so it cannot be required into `npm test`), and a source scan
// for `coverage.gaps` is satisfied by the identifier being PRESENT: neutralising
// the render with `{false && (…)}` left the whole suite green while an absence
// claim silently stopped appearing on screen. That is the trap this repo has
// now hit three times — a guard satisfied by a mention. Rendered, the wrong
// answer is an EMPTY output, which is invisible in source and obvious in
// markup. Project memory: verify the outcome, not the mechanism.
//
// ⛔ THE FIGURE MAY NEVER APPEAR NAKED. This sits in the same grid cell as the
// card whose percentage it qualifies, in the same reading motion — not in a
// footnote, not behind a tooltip, and not once at the top of the page for five
// different denominators. AnswerHeader's own coverage line established the
// rule; this applies it per standard.

export function CoveragePips(coverage) {
  // The 4px nudge aligns the meter with the first line of the text beside it
  // under `alignItems: flex-start`; it is this caller's layout, not the meter's.
  return (
    <span style={{ display: 'inline-flex', marginTop: 4 }}>
      {sharedCoveragePips(
        coverage,
        `${coverage.gradeLabel}: ${coverage.answeredChecks === null ? 'an unknown number of' : coverage.answeredChecks} SecVault checks behind this figure`
      )}
    </span>
  );
}

// ⛔ THE FIGURE MAY NEVER APPEAR NAKED. This sits in the same grid cell as the
// card whose percentage it qualifies, in the same reading motion — not in a
// footnote, not behind a tooltip, and not once at the top of the page for five
// different denominators. AnswerHeader's own coverage line established the
// rule; this applies it per standard.
export default function CoverageStrip({ coverage }) {
  if (!coverage) return null;
  const evidence = coverageEvidence(coverage);
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: 'var(--s2)',
        padding: 'var(--s2) var(--s3)',
        fontSize: 'var(--text-xs)',
        lineHeight: 1.5,
        color: 'var(--text-muted)',
        borderLeft: '2px solid var(--unmeasured)',
        background: 'var(--surface-subtle)',
        borderRadius: 'var(--radius-sm)',
      }}
    >
      {CoveragePips(coverage)}
      {/* ⛔ WHAT STAYS ON SCREEN, AND WHY ONLY THIS (v2.244.7, roadmap 89b).
          This strip renders FIVE TIMES, and it used to carry the grade, the
          mapping headline, the whole derivation AND the per-standard refusal —
          ~60 words a card, ~300 on the page, of which the only thing that
          varied between them was four numbers. An external review of the live
          console measured the result and it is the v2.244.0 finding again, one
          page over: past some density, stacking qualifications is the same
          failure as omitting them, because a page nobody reads to the bottom
          carries no caveats at all.

          KEPT, always visible:
            · the evidence grade, which is the whole point of v2.163.0/v2.225.0
            · `denominator` — what the figure rests on. Without it the
              percentage stands alone, which is the overclaim those two
              releases exist to prevent.
            · `gaps` — the ABSENCE CLAIMS. These may never be the part that
              moves, and v2.244.0's test is the precedent: every failure, gap
              and absence claim renders OUTSIDE the disclosure.
          MOVED one click away, into the evidence drawer that was ALREADY here:
            · the arithmetic derivation (mapped → applicable → ran), every
              number of which the drawer already carries as its own row. No new
              disclosure mechanism was invented, and nothing went into a hover.
          HOISTED to ONE page-level note above the grid:
            · the refusal, which is the SAME sentence five times with only the
              standard's name changing. `complianceCoverage.js`'s own comment
              called this before anyone measured it: repeating one disclaimer
              five times in an eyeful "is how a reader learns to skip it — and
              the one they then skip is the one that matters." */}
      <span style={{ flex: '1 1 auto' }}>
        <b style={{ color: 'var(--unmeasured)', fontWeight: 600 }}>{coverage.gradeLabel}</b>
        {coverage.denominator ? ` · ${coverage.denominator}` : ''}
        {coverage.gaps.length > 0 && (
          <span style={{ display: 'block', marginTop: 2 }}>{`${coverage.gaps.join('; ')}.`}</span>
        )}
      </span>
      {evidence && <EvidenceMark evidence={evidence} subject={`${coverage.label} coverage`} />}
    </div>
  );
}

