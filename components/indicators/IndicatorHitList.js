// components/indicators/IndicatorHitList.js
//
// The recorded matches: one row per (indicator, firewall, source, matched field,
// day) grain, which is the grain `indicator_hits_grain` actually stores.
//
// ⛔ ZERO ROWS IS NOT AN ALL-CLEAR AND THIS COMPONENT CANNOT BE MADE TO RENDER
// ONE. The engine owns the sentence (`ABSENCE_CLAIM`) and it is rendered
// verbatim; the panel is hueless and the heading says a match has not been
// RECORDED, which is a statement about our evidence rather than about the
// estate. The measured reasons are in IndicatorCoverageNote.js.
//
// ⛔ AND "NO MATCH WAS RECORDED" IS A DIFFERENT FACT FROM "THE MATCHES COULD NOT
// BE READ". The second gets its own sentence, because a failed read rendered as
// an empty list is this codebase's signature bug aimed at the one output the
// feature has. `hits === null` is the failed read; `hits === []` is a measured
// absence.
//
// ⛔ A TRUNCATED LIST IS DISCLOSED. `listRecentHits` carries a LIMIT, and a
// truncated list that looks complete is the more insidious failure — the
// operator reads to the bottom and believes they are finished. Same disclosure
// `PER_SOURCE_CAP` makes on /work.
//
// ⛔ `hit_count` IS NOT PRESENTED AS EXACT. The upsert's counter is not
// idempotent under a spool replay, by exactly as much as the replay duplicates
// rows in `syslog_events` itself — which is already the documented behaviour
// there. The footnote says so rather than the column implying precision.
//
// ⛔ EVERY FIGURE IN THIS PANEL IS ABOUT THE ROWS LISTED, AND SINCE v2.242.0 IT
// SAYS SO IN WORDS. The headline tiles above it now carry EXACT whole-table
// figures from `getHitTotals` — one aggregate over all of `indicator_hits`,
// never a sample — while this panel lists the newest `listRecentHits` page and
// summarises THOSE. Measured on production 2026-12-02: the tiles used to be fed
// `summariseHits` over the newest 200 of 404 hit rows and printed as totals,
// under-reporting 5,511 matches as a sample's worth. With that fixed, the two
// sets of numbers sit on ONE SCREEN over the same subject — and two figures for
// one label is the defect this product spends most of its guards on. So the
// scope line below is not a caption, it is the thing that keeps the panel
// honest: this list and its footnotes describe the rows shown, the tiles
// describe the table.

import Table from '../ui/Table';
import Disclosure from '../ui/Disclosure';
import Badge from '../ui/Badge';
import TimeAgo from '../ui/TimeAgo';
import EmptyState from '../ui/EmptyState';
import NotMeasured from '../ui/NotMeasured';
import { WRAP_CELL } from '../ui/tableStyles';
import { normaliseHitRow, hitAttribution, HITS_UNREADABLE_REASON } from './indicatorRows';

export const HIT_COUNT_CAVEAT =
  'Match counts accumulate at ingest and can over-count if a spool file is '
  + 'replayed after a restart, by as much as the replay duplicates events. Read '
  + 'them as a floor on activity, not as an exact total.';

const FOOTNOTE_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  maxWidth: '82ch',
};

const MONO = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' };

// ⛔ A MATCHED FIELD IS EVIDENCE, NOT A SEVERITY, so it is a muted badge with the
// raw column name on hover. The friendly word must never be the only thing the
// operator can see — the reason Badge forwards `title` at all.
const FIELD_LABEL = {
  url_hostname: 'Hostname',
  dst_ip: 'Destination IP',
  src_ip: 'Source IP',
};

function fieldCell(hit) {
  if (!hit.matchedField) {
    return (
      <NotMeasured reason="The row does not say which field matched." />
    );
  }
  return (
    <Badge color="muted" title={hit.matchedField}>
      {FIELD_LABEL[hit.matchedField] || hit.matchedField}
    </Badge>
  );
}

/**
 * The firewall this match is attributed to.
 *
 * ⛔ AN UNATTRIBUTED HIT IS SHOWN, NOT DROPPED, AND IS NEVER GIVEN AN INVENTED
 * NAME. It is an unmanaged sender logging to us, which the collector stores
 * deliberately; omitting the row would make the fleet look quieter than it is.
 * It is HUELESS rather than amber: the event was read perfectly well, what is
 * missing is an inventory row to attribute it to.
 */
function firewallCell(hit) {
  const attribution = hitAttribution(hit);
  if (attribution.attributed) {
    return <span title={attribution.reason || undefined}>{attribution.text}</span>;
  }
  return <NotMeasured reason={attribution.reason} text={attribution.text} />;
}

function countCell(hit) {
  if (hit.hitCount === null) {
    return <NotMeasured reason="The match count was not read with this row." />;
  }
  return (
    <span style={{ fontVariantNumeric: 'tabular-nums' }} title={HIT_COUNT_CAVEAT}>
      {hit.hitCount}
    </span>
  );
}

/**
 * @param {Array|null} hits        raw `indicator_hits` rows, or null for a failed read.
 * @param {object|null} summary    the `summariseHits()` result, or null.
 * @param {string|null} absenceClaim  the engine's `ABSENCE_CLAIM`.
 */
export default function IndicatorHitList({ hits, summary, absenceClaim }) {
  if (hits === null || hits === undefined) {
    return (
      <EmptyState
        title="The recorded matches could not be read"
        message={HITS_UNREADABLE_REASON}
      />
    );
  }

  const rows = hits.map(normaliseHitRow);

  if (rows.length === 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <EmptyState
          title="No match has been recorded"
          // ⛔ THE ENGINE'S SENTENCE, VERBATIM. It is written so it cannot read
          // as an all-clear, and a second wording here would be a second claim.
          // If it did not reach this component, say THAT rather than substituting
          // a reassuring sentence of our own — an absence with no caveat is
          // exactly what this surface may not render.
          message={
            absenceClaim
            || 'A match has not been recorded, and the sentence that qualifies '
              + 'what that means could not be read. It is not evidence that '
              + 'nothing on this estate contacted these indicators.'
          }
        />
      </div>
    );
  }

  // ⛔ TRUNCATION IS READ OFF THE SUMMARY, and an ABSENT summary is reported as
  // unknown rather than as "complete". A list whose completeness nobody measured
  // must not claim to be complete.
  const truncated = summary && typeof summary === 'object' ? summary.truncated : undefined;
  const unattributed = summary && typeof summary === 'object' ? summary.unattributed : undefined;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
      {/* ⛔ THE SCOPE OF EVERY NUMBER BELOW, STATED BEFORE ANY OF THEM. The
          tiles at the top of the page count the WHOLE of `indicator_hits`; this
          panel counts the rows on screen. Without this line the two disagree in
          plain sight and a reader has no way to tell which is which — and the
          one that reads as the fleet's answer would be the sample. */}
      <p style={FOOTNOTE_STYLE}>
        The {rows.length} most recent recorded matches, newest first. Every figure here
        describes these {rows.length} rows and nothing more; the totals at the top of the
        page are counted over every recorded match.
      </p>
      {truncated === true && (
        <p style={{ ...FOOTNOTE_STYLE, color: 'var(--tint-warn-fg)' }}>
          ⚠ This list is cut short at {rows.length} rows. There are more recorded
          matches than are shown — narrow to one indicator or one firewall to see
          the rest.
        </p>
      )}
      {/* ⛔ ANYTHING THAT IS NOT AN EXPLICIT false IS UNMEASURED, AND THE
          ENGINE RETURNS `null` HERE IN PRACTICE — `summariseHits([])` reports
          `truncated: null`. Testing for `undefined` alone left a non-empty list
          with a null verdict carrying NO disclosure at all, i.e. a list that
          might be cut short and looked complete. */}
      {truncated !== true && truncated !== false && (
        <p style={FOOTNOTE_STYLE}>
          <NotMeasured
            reason={
              'Whether this list is complete was not measured, so it may be cut '
              + 'short without saying so.'
            }
            text="Completeness not measured"
          />{' '}
          — treat this as a sample rather than the whole set.
        </p>
      )}

      <Table>
        <colgroup>
          <col style={{ width: '22%' }} />
          <col style={{ width: '15%' }} />
          <col style={{ width: '12%' }} />
          <col style={{ width: '19%' }} />
          <col style={{ width: '14%' }} />
          <col style={{ width: '8%' }} />
          <col style={{ width: '10%' }} />
        </colgroup>
        <thead>
          <tr>
            <th scope="col">Indicator</th>
            <th scope="col">Firewall</th>
            <th scope="col">Matched field</th>
            <th scope="col">Observed value</th>
            <th scope="col">Source</th>
            <th scope="col">Matches</th>
            <th scope="col">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((hit, i) => (
            <tr key={hit.id || `${hit.indicatorId}-${hit.observedValue}-${i}`}>
              <td style={WRAP_CELL}>
                <div style={MONO}>
                  {hit.indicatorValue || hit.indicatorId || (
                    <NotMeasured reason="The indicator was not named with this row." />
                  )}
                </div>
                {hit.indicatorLabel && (
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                    {hit.indicatorLabel}
                  </div>
                )}
              </td>
              <td style={WRAP_CELL}>{firewallCell(hit)}</td>
              <td>{fieldCell(hit)}</td>
              {/* ⛔ THE OBSERVED VALUE, NEVER THE INDICATOR'S OWN TEXT. For the
                  inexact types they differ — a `domain_suffix` indicator for
                  `google.com` matched four distinct subdomains on production —
                  and showing the indicator here would hide what was actually
                  contacted. */}
              <td style={{ ...WRAP_CELL, ...MONO }}>
                {hit.observedValue || (
                  <NotMeasured reason="The row does not carry what was observed." />
                )}
              </td>
              <td style={WRAP_CELL}>
                <div style={MONO}>
                  {hit.srcIp || (
                    <NotMeasured reason="The event carried no source address." />
                  )}
                </div>
                <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                  {hit.srcUser || (
                    <NotMeasured
                      reason="The vendor reported no user on this event. That is not a statement that nobody was signed in."
                      text="no user reported"
                    />
                  )}
                </div>
              </td>
              <td>{countCell(hit)}</td>
              <td><TimeAgo value={hit.lastSeenAt} /></td>
            </tr>
          ))}
        </tbody>
      </Table>

      {/* ⛔ TWO DIFFERENT ABSENCES, AND THEY MAY NOT RENDER ALIKE. `unattributed`
          counts a REAL grain member — a `device_id IS NULL` row, i.e. an
          unmanaged firewall logging to us — which is a finding and is counted.
          `unattributed === null` means `summariseHits` could not compute the
          figure, which is a gap in OUR read; the engine returns null for every
          figure the moment one row is unreadable. Saying nothing in the second
          case would let an unreadable set read as "none unattributed", which is
          this codebase's signature bug aimed at the one count on this panel that
          names a firewall nobody owns. */}
      {unattributed !== undefined && unattributed !== null && unattributed > 0 && (
        // ⛔ "OF THE ROWS LISTED", NOT "OF THESE MATCHES". `summariseHits` reads
        // the page this panel renders, so this is a count over a SAMPLE while
        // the tiles above carry the whole table's `unattributed` figure. The old
        // wording was ambiguous enough to be read as the fleet's answer, which
        // is the one reading that would be wrong.
        <p style={FOOTNOTE_STYLE}>
          {unattributed} of the rows listed here are not attributed to a managed
          firewall. They are real observations from a sender that is not in the
          inventory, and they are counted rather than dropped. This is a count
          over the rows shown, not over every recorded match.
        </p>
      )}
      {unattributed === null && (
        <p style={FOOTNOTE_STYLE}>
          <NotMeasured
            reason={
              'How many of the rows listed here belong to no managed firewall '
              + 'could not be computed, because at least one of them could not be '
              + 'read. It is not zero.'
            }
            text="Unattributed matches not counted"
          />{' '}
          — this is a gap in SecVault’s read of the rows listed here, not a
          statement that every recorded match belongs to a known firewall.
        </p>
      )}
      {/* ⛔ BEHIND A TOGGLE, AND THE SUMMARY IS THE CONCLUSION ITSELF. The
          paragraph explains WHY a count can over-count (a spool replay after a
          restart); the thing a reader must not miss is that the number is a
          FLOOR rather than an exact total, and that is what the summary says —
          so a reader who never opens it has already been told how to read the
          column. It also remains on every count cell's own `title`.
          ⛔ NOT A `title` ALONE, EVER: a hover is unreachable by touch and
          invisible to a keyboard, which is why this is a <details> a reader can
          actually open rather than a tooltip. */}
      <Disclosure summary="Why a match count is a floor, not an exact total">
        <p style={{ margin: 0 }}>{HIT_COUNT_CAVEAT}</p>
      </Disclosure>
    </div>
  );
}
