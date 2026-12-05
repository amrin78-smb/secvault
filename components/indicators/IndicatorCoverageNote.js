// components/indicators/IndicatorCoverageNote.js
//
// ⛔ THE CAVEAT THAT HAS TO SHIP ON SCREEN, IN WORDS.
//
// `.ai-codex/indicator-watchlist-proposal.md` heads its coverage section
// exactly that way: "the caveat that must ship ON SCREEN, not in a comment". A
// watchlist with no recorded match is NOT proof that nothing on this estate
// contacted the indicator, and the reasons are measured rather than theoretical:
//
//   * 7 of 17 firewalls send hostname-bearing logs with usable volume
//     (measured 2026-11-27). Five send nothing at all.
//   * Palo Alto writes a URL row only for `block-url` and `alert`. There is NO
//     plain-allow URL row, so a hostname indicator sees blocked and alerted
//     requests — not all web traffic.
//   * IP indicators read `src_ip`/`dst_ip`, which every traffic row carries, so
//     they reach materially more of the fleet than the hostname matcher does.
//
// ⛔ THE TWO FIGURES ARE STATED SEPARATELY AND ARE NEVER AVERAGED, AND THAT IS
// MEASURED RATHER THAN CAUTIOUS. On production 2026-11-30, in the SAME window,
// the hostname plant reached 1 firewall and the IP plant reached 3 — a 3x
// difference inside one feature. One reassuring blended number covering two very
// different coverage levels is precisely the failure the proposal's paragraph
// exists to prevent, which is why `coverageNote()` returns `blended: null` and
// why NOTHING in this file reads that field. Feeding it a number must not put a
// number on screen, and tests/indicatorSurface.test.js poisons it to prove that.
//
// ⛔ A MISSING COVERAGE OBJECT IS A GAP, NOT FULL COVERAGE. This is the
// `getThreatCoverage` defect in CLAUDE.md: a widget awaited a coverage read and
// then never referenced it, rendering a flat all-clear instead. A caller that
// forgets the read is the dangerous input here, so `coverage == null` has its own
// sentence and the component cannot be made to omit the caveat.

import Disclosure from '../ui/Disclosure';
import NotMeasured from '../ui/NotMeasured';

// ⛔ A COVERAGE SHORTFALL IS A GAP IN OUR REACH, NEVER A SEVERITY OF THE
// CUSTOMER'S, so every figure and every sentence in this panel is hueless. The
// whole panel is the "not measured" vocabulary: --unmeasured for the text and
// --hatch for the swatch, exactly as NotMeasuredBar does.
const PANEL_STYLE = {
  display: 'flex',
  flexDirection: 'column',
  gap: 'var(--s2)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius)',
  background: 'var(--surface-subtle)',
  padding: 'var(--s4)',
  fontSize: 'var(--text-sm)',
  color: 'var(--text-secondary)',
  maxWidth: '82ch',
};

const HEAD_STYLE = {
  display: 'flex',
  alignItems: 'center',
  gap: 'var(--s2)',
  fontSize: 'var(--text-xs)',
  fontWeight: 600,
  letterSpacing: '0.08em',
  textTransform: 'uppercase',
  color: 'var(--unmeasured)',
};

const SWATCH_STYLE = {
  width: 14,
  height: 8,
  flex: 'none',
  borderRadius: 'var(--radius-bar)',
  border: '1px solid var(--border)',
  background: 'var(--hatch)',
  backgroundColor: 'var(--bg-card)',
};

const LINE_STYLE = { margin: 0, lineHeight: 1.55 };

// ⛔ THIS PANEL IS THE ONE HOME OF THE COVERAGE CAVEAT (wave 3). The trend, the
// breakdown and the hit list each carried their own wording of the same measured
// fact — three versions of one sentence, none of them carrying the figures — and
// all three have dropped theirs. So everything below is the only place on the
// page a reader meets the plain-allow row or the reason the two axes differ, and
// nothing here may be shortened AWAY. What it may be is collapsed.
//
// ⛔ THE SPLIT IS FIGURE OUTSIDE, MECHANISM INSIDE, AND THE LINE IS DRAWN BY
// `components/ui/Disclosure.js`'s OWN TEST: would a reader who never opens the
// block draw a WRONG CONCLUSION from what is on screen?
//
//   OUTSIDE, always: "reaches 7 of 17 firewalls" and "reaches 16 of 17" — two
//     figures, stated separately, with the never-averaged line beside them. Those
//     bound every number on the screen above this panel, and a reader who sees
//     7 of 17 already knows the coverage is partial. Also outside, in full:
//     every "coverage not measured" and "Coverage could not be measured"
//     sentence, because a failed read must never need a click to be discovered.
//   INSIDE: WHY the hostname axis is the narrower one (Palo Alto writes no
//     plain-allow URL row), why the address axis reaches further (every traffic
//     row carries an address), and what a recorded match proves. None of those
//     changes how the figures must be read; they explain how the figures came
//     to differ.
//
// ⛔ AND THE SUMMARY STATES BOTH CONCLUSIONS, so a reader who never opens it has
// been told that the two figures differ for a reason and that a match proves
// something narrower than it looks.
//
// ⛔ NOT A `title`, EVER. CLAUDE.md: "a coverage caveat behind a hover is one
// most readers never meet." A <details> is a control a reader can open, reachable
// by keyboard and by touch; a tooltip is neither, which is why the mechanism went
// into one rather than onto the figure it explains.
export const HOSTNAME_CAVEAT =
  'Palo Alto writes no plain-allow URL row, so this axis sees blocked and '
  + 'alerted web requests, not all web traffic.';

// ⛔ THE LOWERCASE "which every traffic row carries" IS KEPT ON PURPOSE. It is
// the clause tests/indicatorSurface.test.js pins, and it is what stops the two
// coverage figures being read as interchangeable. Promoting it to the head of
// the sentence read better and silently broke that guard — a shorter sentence
// is not worth weakening the assertion that the distinction is stated.
export const IP_CAVEAT =
  'An IP indicator reads the source and destination address, which every '
  + 'traffic row carries, so it reaches more of the fleet.';

// ⛔ THE TWO FIGURES ARE NEVER ADDED, AVERAGED OR COMBINED INTO A SHARE, AND
// THIS SENTENCE SAYS SO ON SCREEN RATHER THAN ONLY HERE. A reader who sees two
// coverage figures will try to combine them unless told not to.
export const SEPARATE_NOTE =
  'Reported separately and never averaged: the two measure different log fields '
  + 'and reach different firewalls.';

/**
 * ⛔ THE SENTENCE FOR A COVERAGE READ THAT FAILED, AND IT LIVES HERE BECAUSE THE
 * PANEL OWNS THE CAVEAT AND BOTH PAGES OWN THE BANNER.
 *
 * `getHitCoverage` is the one read on either indicator page that reports its
 * failure in an `errors` ARRAY rather than through `ok: false` or an `error`
 * string — so the shape of every other banner test on those pages (`read.ok ===
 * false`, `read.error`) sails straight past it. Both pages carried a comment
 * claiming "EVERY READ ON THE PAGE IS IN HERE" and neither read this one, so a
 * coverage query that timed out rendered as two "coverage not measured"
 * em-dashes inside this panel and nothing anywhere saying a read had failed.
 * That is this codebase's signature bug aimed at the panel that exists to bound
 * every other figure on the screen.
 *
 * ⛔ ONE DEFINITION, TWO CALL SITES. `/indicators` and `/indicators/[id]` each
 * compose their own banner, and two spellings of "the coverage read failed"
 * would drift — the list page and the detail page would describe one fault in
 * two ways to an operator who clicked from one to the other.
 */
export const COVERAGE_UNREADABLE_REASON =
  'How much of the fleet either indicator matcher can see could not be read, so every '
  + 'figure on this page covers an unknown share of the fleet.';

/**
 * The banner sentence(s) a `getHitCoverage` result owes, as an array to spread.
 *
 * ⛔ IT RETURNS AN ARRAY SO A CALLER CANNOT ACCIDENTALLY BANNER A FALSY VALUE AS
 * A SENTENCE, and so the empty case is `[]` — spreading nothing — rather than a
 * null the caller has to remember to test.
 *
 * ⛔ THREE OUTCOMES, AND THE MIDDLE ONE IS THE POINT:
 *   · the read reported errors            -> banner, naming them;
 *   · the read CANNOT report errors       -> banner, because a read that cannot
 *     say whether it failed has not said it succeeded. `getHitCoverage` always
 *     returns an `errors` array, so this fires only when something upstream
 *     stopped honouring that contract — and the alternative is to read a missing
 *     field as a clean bill of health, which is the `hit_count DEFAULT 0` bug in
 *     a different column;
 *   · `errors: []`                        -> nothing. A measured clean read.
 *
 * ⛔ A GETTER THAT THROWS IS AN UNREADABLE RESULT, not a crash on a page. Same
 * contract as the engine's own `readProp`, and for the same reason: these
 * objects come back from a data layer this function does not own.
 *
 * ⛔ A NON-ARRAY `errors` IS NOT IGNORED. A bare string is reported verbatim
 * (one error, awkwardly shaped), and anything else is reported as unreadable —
 * never silently dropped, which would turn a contract change into silence on the
 * one panel whose job is to say what cannot be seen.
 */
export function coverageErrors(read) {
  if (read === null || read === undefined || typeof read !== 'object') {
    return [`${COVERAGE_UNREADABLE_REASON} The coverage read did not reach the page at all.`];
  }
  let raw;
  try {
    raw = read.errors;
  } catch {
    return [`${COVERAGE_UNREADABLE_REASON} The coverage read could not be inspected.`];
  }
  if (typeof raw === 'string') {
    const one = raw.trim();
    return one === '' ? [] : [`${COVERAGE_UNREADABLE_REASON} ${one}`];
  }
  if (!Array.isArray(raw)) {
    return [`${COVERAGE_UNREADABLE_REASON} The coverage read reported neither figures nor a reason.`];
  }
  const named = raw
    .filter((e) => typeof e === 'string' && e.trim() !== '')
    .map((e) => e.trim());
  if (named.length === 0) {
    // ⛔ A NON-EMPTY ARRAY OF UNNAMEABLE ENTRIES IS STILL A FAILURE. Reporting
    // `[]` here because nothing in it was a usable string would discard the only
    // evidence that the read went wrong.
    return raw.length === 0
      ? []
      : [`${COVERAGE_UNREADABLE_REASON} The reason could not be read.`];
  }
  return [`${COVERAGE_UNREADABLE_REASON} ${named.join('; ')}`];
}

/**
 * Is one axis's figure a measurement, or an absence of one?
 *
 * ⛔ IT DECIDES ON THE NUMBERS AND FAILS TOWARD "WE DO NOT KNOW". An explicitly
 * unknown/unreadable state is unmeasured; so is a non-numeric `n` or `of`; and
 * so is a `state` string this component does not recognise, because claiming
 * less than the engine meant is recoverable and claiming more is not.
 */
function axisIsMeasured(axis) {
  if (!axis || typeof axis !== 'object') return false;
  if (axis.state === 'unknown' || axis.state === 'unreadable') return false;
  return Number.isFinite(Number(axis.n))
    && axis.n !== null
    && axis.n !== true
    && axis.n !== false
    && Number.isFinite(Number(axis.of))
    && axis.of !== null;
}

/**
 * One axis's FIGURE. A plain function called imperatively, never a component
 * defined inside a component (CLAUDE.md's first Critical Rule).
 *
 * ⛔ THE CAVEAT NO LONGER RIDES ON THIS LINE, and the figure is all the poorer
 * for it only if a reader never opens the block — which is why the figure is
 * what stayed. "reaches 7 of 17 firewalls" is the measurement; the mechanism
 * behind it renders in the disclosure below, headed with the same words, so the
 * two can still be matched up.
 *
 * ⛔ THE UNMEASURED BRANCH IS UNCHANGED AND STAYS WHOLE. "coverage not measured"
 * with its reason is a failed read, and a failed read may not need a click.
 */
function axisLine(key, heading, axis) {
  if (!axisIsMeasured(axis)) {
    return (
      <p key={key} style={LINE_STYLE}>
        <strong style={{ color: 'var(--text-primary)' }}>{heading}:</strong>{' '}
        <NotMeasured
          reason={
            'SecVault could not read how many firewalls this axis reaches. It is '
            + 'not zero and it is not all of them — no figure was measured.'
          }
          text="coverage not measured"
        />
      </p>
    );
  }
  return (
    <p key={key} style={LINE_STYLE}>
      <strong style={{ color: 'var(--text-primary)' }}>{heading}:</strong>{' '}
      reaches <strong style={{ color: 'var(--text-primary)' }}>{axis.n}</strong> of{' '}
      {axis.of} firewalls.
    </p>
  );
}

/**
 * ⛔ THE SUMMARY STATES BOTH CONCLUSIONS THE BLOCK ARGUES. A reader who never
 * opens it has been told that the two figures differ for a reason — so they are
 * not interchangeable — and that a recorded match proves something narrower than
 * it looks.
 */
const MECHANISM_SUMMARY = 'Why the two figures differ, and what a recorded match proves';

// ⛔ MODULE TOP LEVEL, NEVER NESTED — CLAUDE.md's first Critical Rule.
function CoverageMechanism({ measured, claim }) {
  const text = typeof claim === 'string' && claim.trim() !== '' ? claim : null;
  if (!measured && text === null) return null;
  return (
    <Disclosure summary={MECHANISM_SUMMARY}>
      {measured ? (
        <>
          <p style={{ margin: 0 }}>
            <strong style={{ color: 'var(--text-primary)' }}>Hostname indicators:</strong>{' '}
            {HOSTNAME_CAVEAT}
          </p>
          <p style={{ margin: 0 }}>
            <strong style={{ color: 'var(--text-primary)' }}>IP indicators:</strong>{' '}
            {IP_CAVEAT}
          </p>
        </>
      ) : null}
      {text === null ? null : <p style={{ margin: 0 }}>{text}</p>}
    </Disclosure>
  );
}

/**
 * @param {object|null|undefined} coverage  the `coverageNote()` result.
 * @param {string|null} [claim]  the ONE sentence this surface may claim about a
 *   recorded match (`WATCHLIST_CLAIM`). Rendered here because it belongs beside
 *   the coverage it is bounded by — inside the mechanism block since wave 3,
 *   because it explains what a match proves rather than qualifying either figure.
 */
export default function IndicatorCoverageNote({ coverage, claim }) {
  const lines = [];

  if (!coverage || typeof coverage !== 'object') {
    // ⛔ THE CALLER-FORGOT-THE-READ CASE. Rendering nothing here would leave the
    // page asserting matches with no statement of what it can see, which is the
    // widget that awaited a coverage read and never referenced it.
    lines.push(
      <p key="absent" style={LINE_STYLE}>
        <NotMeasured
          reason={
            'The coverage read did not reach this panel, so SecVault cannot say '
            + 'how much of the fleet either matcher can see.'
          }
          text="Coverage could not be measured"
        />{' '}
        — read every figure on this page as covering an unknown share of the fleet.
      </p>
    );
  } else {
    lines.push(axisLine('hostname', 'Hostname indicators', coverage.hostname));
    lines.push(axisLine('ip', 'IP indicators', coverage.ip));
    lines.push(
      <p key="separate" style={LINE_STYLE}>
        {SEPARATE_NOTE}
      </p>
    );
  }

  return (
    <section style={PANEL_STYLE} aria-label="What this watchlist can see">
      <div style={HEAD_STYLE}>
        <span aria-hidden="true" style={SWATCH_STYLE} />
        What this watchlist can see
      </div>
      {lines}
      {/* ⛔ THE MECHANISM, AND THE TWO CAVEATS ONLY RENDER WHEN THERE ARE
          FIGURES FOR THEM TO EXPLAIN. On the caller-forgot-the-read branch there
          is no `7 of 17` on screen, so a paragraph about why the hostname axis is
          the narrower one would be explaining a figure nobody can see — the claim
          still travels, because what a match proves does not depend on them. */}
      <CoverageMechanism measured={!!coverage && typeof coverage === 'object'} claim={claim} />
    </section>
  );
}
