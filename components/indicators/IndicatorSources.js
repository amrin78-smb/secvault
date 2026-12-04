// components/indicators/IndicatorSources.js
//
// THE COLLAPSE. 1,267 indicators rendered as three rows, at the grain curation
// actually happens.
//
// ⛔ THIS IS WHY THE PAGE STOPPED BEING "a long never ending list i need to
// scroll". Measured on production 2026-12-02: `threat_indicators` holds 1,267
// rows in THREE sources — 1,265 from the Tor Project bulk exit list, 1 from a
// SecVault verification plant, and 1 a person typed into the form. Nobody
// manages 1,265 Tor exit nodes individually; they manage "the Tor exit list" as
// a set, and that set is one decision: is it on, and has it found anything. A
// per-indicator table can never say that in under 51 pages.
//
// ⛔ EVERY ROW IS A LINK INTO THE TABLE, WHICH IS WHAT MAKES THIS A COLLAPSE
// RATHER THAN ONE MORE THING TO SCROLL PAST. A summary panel that cannot be
// drilled into is a second list above the first. `sourceHref` is pure and
// exported so the sentinel and the encoding are exercised rather than read.
//
// ⛔ HUELESS, THE SAME CALL `IndicatorTable.STATE_META` AND
// `VpnDetections.STATUS_BADGE` WERE BOTH CORRECTED TO MAKE. Whether a feed is
// armed is CONFIGURATION, not severity: a green chip beside a match count reads
// as an all-clear over a fleet where 7 of 17 firewalls send hostname-bearing
// logs at all. The words carry the distinction and the hatch carries the gap.
//
// ⛔ A null COUNT IS AN EM-DASH WITH A REASON, NEVER A 0. `pg` hands BIGINT over
// as a string and a column absent from the projection reads as null; the engine
// re-reads every figure through `countOrNull` for exactly that reason, and a
// fabricated 0 here would say "this feed has found nothing" about a feed whose
// count nobody read.
//
// ⛔ THREE DIFFERENT ABSENCES, THREE DIFFERENT PANELS, AND THEY ARE WORDED APART
// RATHER THAN MERELY GATED APART:
//   the summary never reached this panel  -> a caller forgot the read (a fault
//                                           in SecVault, and the one shape no
//                                           engine can produce, so it is the
//                                           one only a direct render can assert)
//   summary.unreadable                    -> the GROUPING could not be read
//   sources: []                           -> a MEASURED "nothing is on the list"
// An empty table for either of the first two would read as "no indicator has a
// source", which is a lie about curation.
//
// ⛔ AND `partial` MUST NOT BLANK THE PANEL. One unreadable figure in one row is
// disclosed per figure and in a line under the table; hiding two good rows to
// report one bad figure is the opposite trade. That distinction is the engine's
// (`unreadable` vs `partial`) and this component is where it becomes visible.

import Link from 'next/link';
import Table from '../ui/Table';
import Disclosure from '../ui/Disclosure';
import Badge from '../ui/Badge';
import TimeAgo from '../ui/TimeAgo';
import EmptyState from '../ui/EmptyState';
import NotMeasured from '../ui/NotMeasured';
import { WRAP_CELL } from '../ui/tableStyles';
import {
  NO_SOURCE,
  BULK_SOURCE_MIN,
  describeSourceGroup,
} from '../../lib/engines/indicatorWatchlist';

const BASE_PATH = '/indicators';

// ⛔ EVERY LINK OUT OF THIS PANEL CARRIES `?tab=watchlist`, AND THAT IS THE
// WHOLE DIFFERENCE BETWEEN A DRILL-DOWN AND A FILTER APPLIED TO NOTHING.
//
// /indicators became three tabs in v2.244.0 and Overview is the DEFAULT, so a
// bare `/indicators?source=X` lands on a tab that renders no table, no filter
// chip and no "N filter(s) are narrowing this table" note — the filter is
// applied, the page honours it, and NOTHING ON SCREEN SAYS SO. The operator
// clicked a source group and arrived at a chart. That is strictly worse than the
// pre-tab behaviour it was carried over from, and it is this file's own
// `not_addressable` reasoning reached from the other side: a filter that looks
// unapplied and is, rather than one that looks applied and is not.
//
// ⛔ IT IS NOT A PARAMETER AND MUST NOT BECOME ONE. The table this panel links
// into exists on exactly one tab; where the link goes is a fact about the
// product's shape, not a caller's preference, so a caller cannot forget it. An
// argument with a default would be a second place for this to be got wrong, and
// `sourceLink` is exported precisely so the destination is exercised rather
// than read.
//
// ⛔ THE VALUE IS `lib/indicatorTabs.js`'S OWN KEY, and it is a URL contract
// that file freezes ("append and deprecate, never rename in place"). It is
// written as a literal rather than imported because this is a client component
// and that module is CommonJS; `tests/indicatorSurface.test.js` asserts the
// literal against `INDICATOR_TAB_KEYS` so the two cannot drift.
const WATCHLIST_TAB = 'watchlist';
const TABBED_PATH = `${BASE_PATH}?tab=${WATCHLIST_TAB}`;

const NOTE_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  maxWidth: '82ch',
  lineHeight: 1.5,
};

const SENTENCE_STYLE = {
  margin: '4px 0 0',
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  lineHeight: 1.5,
};

const NUM = { fontVariantNumeric: 'tabular-nums' };

// ⛔ THE SAME HATCH CHIP `IndicatorTable` USES, AND IT IS THE ONLY STATE HERE
// THAT LOOKS DIFFERENT FROM THE OTHERS. A gap in our read must not render as a
// measured state; a flat muted chip would.
const HATCH_CHIP = {
  display: 'inline-flex',
  alignItems: 'center',
  gap: 6,
  padding: '2px 8px',
  borderRadius: 'var(--radius-pill)',
  border: '1px solid var(--border)',
  fontSize: 'var(--text-xs)',
  fontWeight: 600,
  color: 'var(--unmeasured)',
  background: 'var(--hatch)',
  backgroundColor: 'var(--surface-subtle)',
};

/**
 * Where a sources row links to — THREE answers, because there are three cases.
 *
 * ⛔ A NULL SOURCE TAKES THE SENTINEL, BECAUSE A QUERY STRING CANNOT CARRY NULL.
 * `?source=` is the ABSENCE of the filter — `mergeFilterQuery` deletes an empty
 * value and "All" in a select is the absence of a filter — so without
 * `__none__` the one group an operator is most likely to be looking for (the
 * indicators they typed in themselves) would be the only one unreachable from
 * this panel.
 *
 * ⛔ A SOURCE WE COULD NOT READ GETS **NO LINK**, NEVER A GUESSED ONE. A row
 * whose `source` was not projected tells us nothing about provenance, and
 * `/indicators?source=undefined` is a filter that matches nothing while
 * appearing to be the group the operator clicked.
 *
 * ⛔ AND A SOURCE RECORDED AS **BLANK TEXT** IS A REAL GROUP THAT CANNOT BE
 * ADDRESSED, which is a third thing and was nearly shipped as a link. `i.source
 * = ''` is a row the data layer can match on perfectly well, but the href for it
 * is `/indicators?source=` — and an empty value is how this product spells the
 * ABSENCE of a filter, at three independent layers: `mergeFilterQuery` deletes
 * it, `buildPageHref` skips it, and the engine's own `firstParam` reads it as
 * null. So the link would have returned the WHOLE 1,267-row list while the chip
 * row and the operator's own click both said one group — a filter that looks
 * applied and is not, which is the exact defect `resolveIndicatorQuery` keeps an
 * unrecognised value for. It is reported as unaddressable instead, with the
 * reason on the row, rather than being given a second sentinel this contract
 * does not define.
 *
 * @param {object} row  one `listIndicatorSources` row
 * @returns {{kind: 'ok'|'unreadable'|'not_addressable', href: string|null,
 *   reason: string|null}}
 */
export function sourceLink(row) {
  const unreadable = {
    kind: 'unreadable',
    href: null,
    reason: 'Where these indicators came from could not be read, so this group '
      + 'cannot be opened in the table below.',
  };
  if (row === null || row === undefined || typeof row !== 'object') return unreadable;
  let carries = false;
  try {
    carries = 'source' in row;
  } catch {
    carries = false;
  }
  if (!carries) return unreadable;
  const raw = row.source;
  if (raw === null) {
    return {
      kind: 'ok',
      href: `${TABBED_PATH}&source=${encodeURIComponent(NO_SOURCE)}`,
      reason: null,
    };
  }
  if (typeof raw !== 'string') return unreadable;
  if (raw === '') {
    return {
      kind: 'not_addressable',
      href: null,
      reason: 'These indicators record their source as empty text. That is a real '
        + 'group, but an empty value in the address bar means no filter at all, so '
        + 'this group cannot be opened on its own — filtering by it would show the '
        + 'whole watchlist while appearing to show only these.',
    };
  }
  return { kind: 'ok', href: `${TABBED_PATH}&source=${encodeURIComponent(raw)}`, reason: null };
}

/**
 * One figure, tri-state.
 *
 * ⛔ Module top level, never nested inside the component — CLAUDE.md's first
 * Critical Rule, and a nested definition here would remount every cell on every
 * render of a panel that exists to be read at a glance.
 */
function figure(value, reason) {
  if (value === null || value === undefined) return <NotMeasured reason={reason} />;
  return <span style={NUM}>{Number(value).toLocaleString()}</span>;
}

const COUNT_REASON = 'This figure was not read for this source. It is not zero — '
  + 'no value was measured, which is a fault to investigate rather than a result.';

/**
 * Is this group a bulk feed or something a person curated?
 *
 * ⛔ `bulk: false` DOES NOT MEAN "ADDED BY HAND", AND THAT IS THE WHOLE REASON
 * `bulkUnknown` EXISTS. A count nobody could read must not name a 1,265-row
 * feed as something an operator typed in; the engine states it (`bulkCount +
 * handCount` deliberately need not equal `sourceCount`) and this is where it
 * would otherwise be quietly flattened back into two buckets.
 */
function sizeChip(row) {
  if (row.bulkUnknown) {
    return (
      <span
        style={HATCH_CHIP}
        title={
          'How many indicators came from this source was not read, so SecVault '
          + 'cannot say whether it is a bulk feed or a hand-curated set.'
        }
      >
        Size not measured
      </span>
    );
  }
  if (row.bulk) {
    return (
      <Badge
        color="muted"
        title={
          `${BULK_SOURCE_MIN} or more indicators came from this source, so it is `
          + 'read as a feed rather than a hand-curated set. That is a stated '
          + 'judgement about wording: it changes no count, no filter and no verdict.'
        }
      >
        Feed
      </Badge>
    );
  }
  return (
    <Badge
      color="muted"
      title={
        `Fewer than ${BULK_SOURCE_MIN} indicators came from this source, so it is `
        + 'read as a hand-curated set rather than a feed.'
      }
    >
      Curated
    </Badge>
  );
}

/**
 * Has anything from this source ever appeared in a log line?
 *
 * ⛔ THE UNKNOWN CASE IS A SEPARATE CHIP, NOT "Nothing matched". "We could not
 * count the matches" and "nothing matched" are opposite facts with opposite
 * first steps, and rendering the first as the second is this codebase's
 * signature bug aimed at the one output this feature has.
 */
function matchChip(row) {
  if (row.matchedUnknown) {
    return (
      <span
        style={HATCH_CHIP}
        title={
          'Whether anything from this source has appeared in a log line was not '
          + 'read. It is not a statement that nothing has.'
        }
      >
        Not measured
      </span>
    );
  }
  if (row.matched) {
    return (
      <Badge color="muted" title="At least one indicator from this source has appeared in a log line a firewall sent to SecVault.">
        Matched
      </Badge>
    );
  }
  return (
    <Badge
      color="muted"
      // ⛔ "ON THIS PAGE", NOT "ABOVE", AND THE WORD WAS A LIVE DEFECT. This
      // panel is on the Watchlist tab and the coverage figures were on Overview
      // only, so "above" pointed at a screen the reader was not on — the same
      // dangling pointer `ABSENCE_CLAIM`'s "beside this" had on the Matches tab.
      // The figures are now rendered on every tab that makes a claim about
      // absence, which is what made the pointer true again; it is worded
      // position-neutrally so a future layout change cannot make it a lie for a
      // third time.
      title={
        'No indicator from this source has appeared in a log line SecVault read. '
        + 'Read that beside the hostname and address coverage figures on this page — '
        + 'only some firewalls forward hostname-bearing logs at all.'
      }
    >
      No match recorded
    </Badge>
  );
}

/**
 * ⛔ WHAT A RECORDED MATCH PROVES, BEHIND A TOGGLE WHOSE SUMMARY STATES THE
 * CONCLUSION.
 *
 * `WATCHLIST_CLAIM` is the engine's one sentence about what a hit means, and it
 * is MECHANISM: that Palo Alto writes a URL row for a blocked or an alerted
 * request means a hit is not evidence a connection succeeded. It is rendered
 * verbatim, never reworded — a second wording would be a second claim.
 *
 * ⛔ IT IS NOT WHAT STOPS A ZERO IN THE MATCHES COLUMN READING AS AN ALL-CLEAR;
 * `describeSourceGroup`'s per-row sentence is, and that stays visible on every
 * row. So a reader who never opens this has still been told, beside the row
 * itself, that no match recorded is a statement about what SecVault observed.
 */
const CLAIM_SUMMARY = 'Why a recorded match is not proof a connection succeeded';

// ⛔ MODULE TOP LEVEL, NEVER NESTED — CLAUDE.md's first React Critical Rule.
function SourcesClaim({ claim }) {
  if (typeof claim !== 'string' || claim.trim() === '') return null;
  return (
    <Disclosure summary={CLAIM_SUMMARY}>
      <p style={{ margin: 0 }}>{claim}</p>
    </Disclosure>
  );
}

/**
 * The sources panel.
 *
 * @param {object|null} summary  `summariseSources()`'s result — the WHOLE result,
 *   not just its `sources`.
 * @param {string|null} [claim]  the engine's `WATCHLIST_CLAIM`, rendered verbatim.
 */
export default function IndicatorSources({ summary, claim }) {
  // ⛔ THE CALLER-FORGOT-THE-READ CASE, AND IT IS NOT THE SAME AS A FAILED READ.
  // `getThreatCoverage()` was awaited into a variable a widget never referenced
  // and `getDeviceThreatSummary()` delegated its no-coverage case to a caller
  // that never implemented it; both rendered a confident sentence from a read
  // nobody consulted. An absent summary is a fault in SecVault's own wiring and
  // says so, rather than borrowing the grouping's sentence.
  if (summary === null || summary === undefined || typeof summary !== 'object') {
    return (
      <EmptyState
        title="The indicator sources did not reach this panel"
        message={
          'SecVault did not hand this panel the grouping it renders, so it cannot '
          + 'say how many sources the watchlist draws on. This is a fault in '
          + 'SecVault rather than a statement about the list — the indicators '
          + 'themselves are listed below.'
        }
      />
    );
  }

  if (summary.unreadable === true) {
    return (
      <EmptyState
        title="The indicator sources could not be read"
        message={
          'SecVault could not group the watchlist by where its indicators came '
          + 'from. This is not a statement that no indicator has a source, and it '
          + 'says nothing about whether the collector is matching — the collector '
          + 'loads its own copy of the list.'
        }
      />
    );
  }

  const sources = Array.isArray(summary.sources) ? summary.sources : [];

  if (sources.length === 0) {
    return (
      <EmptyState
        title="No indicator is on the watchlist"
        message={
          'There is nothing to group by source, because nothing has been added. '
          + 'This is a statement about the list, not about the fleet: with nothing '
          + 'on it, no match can be recorded however much traffic there is.'
        }
      />
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
      {/* ⛔ THE HEADLINE OF THE COLLAPSE, AND EVERY PART OF IT IS TRI-STATE. A
          sum over an unreadable member is an em-dash, never a short total: a
          total that silently omits a source reads as a smaller watchlist than
          exists, and an operator who takes 1,002 for 1,267 never asks where the
          rest went. */}
      <p style={{ ...NOTE_STYLE, color: 'var(--text-secondary)' }}>
        {figure(summary.sourceCount, 'How many sources the watchlist draws on could not be counted.')}
        {' sources · '}
        {figure(summary.indicators, 'The indicators across these sources could not be totalled, '
          + 'because at least one source’s count could not be read. It is not a short total.')}
        {' indicators · '}
        {figure(summary.armed, 'How many of these indicators are being matched could not be '
          + 'totalled, because at least one source’s count could not be read.')}
        {' being matched at ingest.'}
      </p>

      <Table>
        <colgroup>
          <col style={{ width: '34%' }} />
          <col style={{ width: '11%' }} />
          <col style={{ width: '10%' }} />
          <col style={{ width: '11%' }} />
          <col style={{ width: '10%' }} />
          <col style={{ width: '12%' }} />
          <col style={{ width: '12%' }} />
        </colgroup>
        <thead>
          <tr>
            <th scope="col">Source</th>
            <th scope="col">Indicators</th>
            <th scope="col">Armed</th>
            <th scope="col">Size</th>
            <th scope="col">Matched</th>
            <th scope="col">Matches</th>
            <th scope="col">Last match</th>
          </tr>
        </thead>
        <tbody>
          {sources.map((row, i) => {
            // ⛔ ONE DEFINITION OF WHAT A GROUP IS CALLED AND WHAT MAY BE SAID
            // ABOUT IT, in the pure engine. Two readers of "is this source
            // armed" would eventually disagree, and the banned-vocabulary guard
            // on the sentence only protects the engine's copy.
            const described = describeSourceGroup(row);
            const link = sourceLink(row);
            return (
              <tr key={row.source === null ? NO_SOURCE : `${row.source}-${i}`}>
                <td style={WRAP_CELL}>
                  {link.kind === 'unreadable' ? (
                    <NotMeasured reason={link.reason} text={described.label} />
                  ) : link.kind === 'not_addressable' ? (
                    // ⛔ THE LABEL IS KNOWN, SO IT IS NOT AN EM-DASH. What is
                    // missing is a way to ADDRESS the group, not the group
                    // itself, and rendering it as unmeasured would claim we
                    // could not read something we read perfectly well.
                    <span style={{ fontWeight: 600 }} title={link.reason}>
                      {described.label}
                    </span>
                  ) : (
                    // ⛔ A REAL <Link>, not a div with a handler. It brings
                    // keyboard activation, a focus ring, the announced role, the
                    // href in the status bar and open-in-new-tab — the call
                    // `NotificationBell` was corrected to make.
                    <Link href={link.href} style={{ fontWeight: 600 }}>
                      {described.label}
                    </Link>
                  )}
                  {link.kind === 'not_addressable' && (
                    // ⛔ VISIBLE, NOT ONLY A `title`. A group the operator cannot
                    // open is the one row on this panel where the reason decides
                    // what they do next, and a tooltip is unreachable by keyboard
                    // and invisible on touch.
                    <p style={SENTENCE_STYLE}>{link.reason}</p>
                  )}
                  {/* ⛔ VISIBLE, NOT A `title`. The sentence is the panel's whole
                      argument — it is what stops a 0 in the Matches column
                      reading as an all-clear — and a tooltip is unreachable by
                      keyboard and invisible on touch. */}
                  <p style={SENTENCE_STYLE}>{described.sentence}</p>
                </td>
                <td>{figure(row.indicators, COUNT_REASON)}</td>
                <td>{figure(row.armed, COUNT_REASON)}</td>
                <td>{sizeChip(row)}</td>
                <td>{matchChip(row)}</td>
                <td>{figure(row.totalMatches, COUNT_REASON)}</td>
                <td><TimeAgo value={row.lastSeenAt} empty="No match" /></td>
              </tr>
            );
          })}
        </tbody>
      </Table>

      {/* ⛔ `partial` IS DISCLOSED AND DOES NOT BLANK THE TABLE. Without this
          line a reader meeting one em-dash in one cell cannot tell whether the
          rest of the panel was measured — and the totals above it are already
          em-dashes for the same cause, which looks like two faults rather than
          one. */}
      {summary.partial === true && (
        <p style={{ ...NOTE_STYLE, color: 'var(--tint-warn-fg)' }}>
          ⚠ At least one figure in this table could not be read, and every one of
          those is shown as an em-dash rather than a zero. Read the totals above as
          unmeasured rather than as smaller numbers.
        </p>
      )}

      <SourcesClaim claim={claim} />
    </div>
  );
}
