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
  borderRadius: 3,
  border: '1px solid var(--border)',
  background: 'var(--hatch)',
  backgroundColor: 'var(--bg-card)',
};

const LINE_STYLE = { margin: 0, lineHeight: 1.55 };

export const HOSTNAME_CAVEAT =
  'A hostname indicator can only match a firewall that forwards URL logs. Palo '
  + 'Alto writes a URL row only for blocked and alerted requests — there is no '
  + 'plain-allow row — so this axis sees blocked and alerted web requests, not '
  + 'all web traffic.';

export const IP_CAVEAT =
  'An IP indicator reads the source and destination address, which every traffic '
  + 'row carries, so it reaches more of the fleet than the hostname axis does.';

// ⛔ THE TWO FIGURES ARE NEVER ADDED, AVERAGED OR COMBINED INTO A SHARE, AND
// THIS SENTENCE SAYS SO ON SCREEN RATHER THAN ONLY HERE. A reader who sees two
// coverage figures will try to combine them unless told not to.
export const SEPARATE_NOTE =
  'These two figures are reported separately and are never averaged: they '
  + 'measure different log fields and reach different firewalls.';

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
 * One axis's line. A plain function called imperatively, never a component
 * defined inside a component (CLAUDE.md's first Critical Rule).
 */
function axisLine(key, heading, axis, caveat) {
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
        />{' '}
        {caveat}
      </p>
    );
  }
  return (
    <p key={key} style={LINE_STYLE}>
      <strong style={{ color: 'var(--text-primary)' }}>{heading}:</strong>{' '}
      reaches <strong style={{ color: 'var(--text-primary)' }}>{axis.n}</strong> of{' '}
      {axis.of} firewalls. {caveat}
    </p>
  );
}

/**
 * @param {object|null|undefined} coverage  the `coverageNote()` result.
 * @param {string|null} [claim]  the ONE sentence this surface may claim about a
 *   recorded match (`WATCHLIST_CLAIM`). Rendered here because it belongs beside
 *   the coverage it is bounded by.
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
    lines.push(axisLine('hostname', 'Hostname indicators', coverage.hostname, HOSTNAME_CAVEAT));
    lines.push(axisLine('ip', 'IP indicators', coverage.ip, IP_CAVEAT));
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
      {claim && (
        <p style={{ ...LINE_STYLE, color: 'var(--text-muted)' }}>{claim}</p>
      )}
    </section>
  );
}
