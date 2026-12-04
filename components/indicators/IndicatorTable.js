'use client';

// components/indicators/IndicatorTable.js
//
// The watchlist itself: what is on the list, whether it is actually armed, and
// how much each entry has found.
//
// ⛔ DELETE IS REFUSED FOR AN INDICATOR THAT HAS FOUND SOMETHING, AND THE OFFER
// IS **DISABLE**. `indicator_hits.indicator_id` is `ON DELETE RESTRICT`
// deliberately: a CASCADE would destroy the evidence an indicator found the
// moment somebody tidied the list, and the raw logs behind that evidence expire
// — 30 days of `syslog_events`, and `url_hostname` dies with its partition. The
// recorded match is the only durable copy. "Retention deleted the only copy" is
// strictly worse than a long list.
//
// ⛔ A 409 IS A NAMED REFUSAL AND IS NEVER RETRIED AND NEVER SHOWN AS A
// TRANSIENT ERROR. Exercised live on production 2026-11-30: deleting a plant
// while hits existed raised 23503 naming only
// `indicator_hits_indicator_id_fkey`, i.e. an internal table name, which is
// exactly why the app-level sentence is owed. The API's own sentence is rendered
// verbatim, and the Disable button appears beside it.
//
// ⛔ THE PRE-EMPTIVE REFUSAL IS **DISABLED, NEVER HIDDEN**. CLAUDE.md: a UI gate
// must never be stricter than the API it fronts, because a missing button reads
// as a broken product rather than a policy. A disabled control carrying the
// reason on screen says which it is. And when no verdict reached this component
// the button stays ENABLED — a missing engine must not remove a capability; the
// API is still the boundary and still refuses.
//
// ⛔ EVERY FIGURE IS TRI-STATE AND A `null` COUNT IS AN EM-DASH WITH A REASON.
// `hitCount` absent from the projection and `hitCount === 0` are different
// facts: the first is unread, the second means this indicator has been armed and
// has found nothing, which is itself bounded by the coverage caveat above the
// table rather than being an all-clear.
//
// ⛔ IT WAS SILENTLY TRUNCATED AT 500 OF 1,267 (fixed v2.242.0). `listIndicators`
// MEASURED `truncated` and the page never read it, so an operator worked to the
// bottom of a list that was missing 767 of its rows and believed they were
// finished — CLAUDE.md's own words for the shape: "a truncated list looks
// COMPLETE, which is the more insidious failure". The shared <Pagination> now
// states the exact range from a `count(*) OVER ()` on the same statement as the
// rows, so the count and the rows can never disagree.
//
// ⛔ A SECOND PAGER WOULD BE A CONTRACT VIOLATION. `components/ui/Pagination.js`
// is written as a server component, and `buildPageHref` preserves every other
// query param — which is what keeps an active filter alive across a page click.
// Importing it into a CLIENT component pulls it into this bundle, which is fine
// and is already what `DiffViewer.js` and `StandardTabs.js` do: it holds no
// server-only code and no state of its own, only <Link>s built from props. Noted
// so nobody "fixes" the import by hand-rolling a client pager instead.
//
// ⛔ THREE EMPTY STATES, WORDED APART AND NOT MERELY GATED APART. "The watchlist
// could not be read", "No indicator has been added" and "No indicator matches
// these filters" are three different facts, and only the second says anything
// about curation. A filter that matched nothing rendering the empty-watchlist
// sentence would be a filter becoming an all-clear, which is the rule `/work`
// states and the one this page is least able to afford: the figures above this
// table are computed over the UNFILTERED set, so they would be sitting directly
// above a sentence contradicting them.

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import Pagination from '../ui/Pagination';
import Table from '../ui/Table';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import Modal from '../ui/Modal';
import TimeAgo from '../ui/TimeAgo';
import EmptyState from '../ui/EmptyState';
import NotMeasured from '../ui/NotMeasured';
import { WRAP_CELL } from '../ui/tableStyles';
import { SEVERITY_BADGE_COLOR, SEVERITY_LABEL } from '../analysis/severityRamp';
import IndicatorForm from './IndicatorForm';
import {
  normaliseIndicatorRow,
  rowStateOf,
  deleteFailureRefusal,
  togglePatchFor,
  disablePatch,
  COUNT_UNREADABLE_REASON,
} from './indicatorRows';

const MONO = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-xs)' };
// ⛔ A REFUSAL IS TEXT: the contrast-safe counterpart, never the raw ramp.
const REFUSAL_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--tint-danger-fg)',
  lineHeight: 1.5,
};

// ⛔ ALL FOUR ROW STATES ARE HUELESS AND ARE SEPARATED BY THEIR WORDS, which is
// the call `VpnDetections.STATUS_BADGE` was corrected to make: whether an
// indicator is armed is a statement about configuration, not a severity, and a
// green "Armed" chip beside a match count reads as an all-clear. The one state
// that looks different is `unknown`, which wears the hatch — a gap in our read
// must not look like a measured state.
const STATE_META = {
  armed: {
    label: 'Armed',
    reason: 'Enabled and not expired, so the collector loads it and matches against it.',
  },
  disabled: {
    label: 'Disabled',
    reason: 'Switched off. It is kept, and so are the matches it already found, '
      + 'but nothing new is matched against it.',
  },
  expired: {
    label: 'Expired',
    reason: 'Past its expiry date. The matcher drops it when it loads the list, '
      + 'so it is on the list and matching nothing.',
  },
  expiry_unreadable: {
    label: 'Expiry unreadable',
    reason: 'Its expiry date could not be read. The matcher treats an unreadable '
      + 'expiry as expired, so this indicator is matching nothing — that is a '
      + 'fault to fix, not a setting.',
  },
};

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

function stateCell(row) {
  // ⛔ ONE DEFINITION, in the pure module, so the chip and anything else that
  // ever asks "is this armed" cannot answer differently.
  const state = rowStateOf(row);
  if (state === null) {
    return (
      <NotMeasured
        reason={
          'Whether this indicator is switched on was not read with the row. It is '
          + 'not off — no value was measured.'
        }
        text="state not measured"
      />
    );
  }
  const meta = STATE_META[state];
  if (state === 'expiry_unreadable') {
    return <span style={HATCH_CHIP} title={meta.reason}>{meta.label}</span>;
  }
  return <Badge color="muted" title={meta.reason}>{meta.label}</Badge>;
}

/**
 * ⛔ A NULL SEVERITY IS "UNRATED" AND IS HUELESS. Nobody published a rating, so
 * there is nothing to rank; a default colour here would be a rating SecVault
 * invented. An UNRECOGNISED severity is hueless too, with the raw string on
 * hover — a word this product does not know must not be able to borrow a
 * severity's colour.
 */
function severityCell(row) {
  if (row.severity === null) {
    return (
      <span
        style={{ color: 'var(--unmeasured)', fontSize: 'var(--text-xs)' }}
        title="No severity was published for this indicator. SecVault does not infer one."
      >
        Unrated
      </span>
    );
  }
  const color = SEVERITY_BADGE_COLOR[row.severity];
  if (!color) {
    return <span style={HATCH_CHIP} title={`Unrecognised severity: ${row.severity}`}>{row.severity}</span>;
  }
  return (
    <Badge color={color} title={row.severity}>
      {SEVERITY_LABEL[row.severity] || row.severity}
    </Badge>
  );
}

const FOOTNOTE_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  maxWidth: '82ch',
  lineHeight: 1.5,
};

/**
 * @param {Array|null} indicators   the page of rows, or null for a failed read
 * @param {number|null} [total]     the EXACT unfiltered-or-filtered row count for
 *   this query, from `count(*) OVER ()`. `null` means it could not be read —
 *   never 0, which reads as "the list is empty".
 * @param {number} [page]
 * @param {number} [pageSize]
 * @param {number[]} [pageSizes]    the engine's INDICATOR_PAGE_SIZES
 * @param {object} [searchParams]   the page's own searchParams, so every filter
 *   survives a page click
 * @param {boolean} [filtered]      is a filter narrowing this table? It decides
 *   WHICH empty state renders, and nothing else.
 * @param {boolean|null} [truncated] are there more rows beyond this page?
 */
export default function IndicatorTable({
  indicators,
  types,
  severities,
  canWrite = false,
  total,
  page,
  pageSize,
  pageSizes,
  searchParams,
  filtered = false,
  truncated,
}) {
  const router = useRouter();
  const [formOpen, setFormOpen] = useState(false);
  const [busyId, setBusyId] = useState(null);
  // id -> { message, offerDisable } for a refusal that belongs to one row.
  const [refusals, setRefusals] = useState({});

  function setRefusal(id, value) {
    setRefusals((prev) => {
      const next = { ...prev };
      if (value === null) delete next[id];
      else next[id] = value;
      return next;
    });
  }

  async function patch(row, body) {
    if (busyId) return;
    setBusyId(row.id);
    setRefusal(row.id, null);
    try {
      const res = await fetch(`/api/indicators/${encodeURIComponent(row.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setRefusal(row.id, {
          message: (data && (data.error || data.reason))
            || `The change was not applied (HTTP ${res.status}).`,
          offerDisable: false,
        });
        return;
      }
      router.refresh();
    } catch (err) {
      setRefusal(row.id, {
        message: (err && err.message) || 'The change was not applied.',
        offerDisable: false,
      });
    } finally {
      setBusyId(null);
    }
  }

  async function remove(row) {
    if (busyId) return;
    setBusyId(row.id);
    setRefusal(row.id, null);
    try {
      const res = await fetch(`/api/indicators/${encodeURIComponent(row.id)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        // ⛔ 409 IS THE EVIDENCE GUARD, AND THE DECISION LIVES IN THE PURE
        // MODULE SO IT CAN BE EXERCISED. A branch inside a click handler can
        // only ever be asserted against its source text, and this repo has
        // twice watched that shape of assertion pass over an inverted guard.
        // It is final: never retried, and the only thing offered is DISABLE.
        setRefusal(row.id, deleteFailureRefusal(res.status, data));
        return;
      }
      router.refresh();
    } catch (err) {
      setRefusal(row.id, {
        message: (err && err.message) || 'The indicator was not deleted.',
        offerDisable: false,
      });
    } finally {
      setBusyId(null);
    }
  }

  const rows = (Array.isArray(indicators) ? indicators : []).map((raw) => {
    const row = normaliseIndicatorRow(raw);
    return {
      ...row,
      // ⛔ RESOLVED BY THE PAGE AGAINST ONE `now` AND ONE ENGINE, never here.
      // Two readers of "is this expired" would eventually disagree, and the one
      // that matters is the collector's.
      expiry: raw && raw.expiry ? raw.expiry : null,
      deleteVerdict: raw && raw.deleteVerdict ? raw.deleteVerdict : null,
    };
  });

  const addButton = canWrite ? (
    <Button type="button" onClick={() => setFormOpen(true)}>Add indicator</Button>
  ) : null;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
      {addButton && (
        <div style={{ display: 'flex', justifyContent: 'flex-end' }}>{addButton}</div>
      )}

      {indicators === null || indicators === undefined ? (
        // ⛔ A FAILED READ IS NOT AN EMPTY LIST. "Nobody has added an indicator"
        // and "the watchlist could not be read" are opposite facts and the
        // second must never render as the first.
        <EmptyState
          title="The watchlist could not be read"
          message={
            'SecVault could not list the indicators. This is not a statement that '
            + 'there are none, and it says nothing about whether the collector is '
            + 'matching — the collector loads its own copy of the list.'
          }
        />
      ) : rows.length === 0 && filtered === true ? (
        // ⛔ A FILTER MUST NEVER BECOME AN ALL-CLEAR. This sentence says nothing
        // about the watchlist and nothing about the fleet — only that these
        // filters match no row — and it deliberately shares not one phrase with
        // the empty-watchlist panel below it. The figures ABOVE this table are
        // computed over the unfiltered set, so the empty-watchlist wording here
        // would put the page in direct contradiction with its own headline.
        <EmptyState
          title="No indicator matches these filters"
          message={
            'Indicators are on the watchlist; none of them matches the filters '
            + 'applied to this table. Clear the filters to see the whole list. The '
            + 'figures above are computed over the whole watchlist and are not '
            + 'narrowed by anything here.'
          }
        />
      ) : rows.length === 0 ? (
        <EmptyState
          title="No indicator has been added"
          message={
            'The watchlist is empty, so nothing is being matched at ingest. This is '
            + 'a statement about the list, not about the fleet: with nothing on it, '
            + 'no match can be recorded however much traffic there is.'
          }
        />
      ) : (
        <>
          {/* ⛔ AT THE TOP, WHICH IS WHERE THE RANGE EARNS ITS PLACE. "1–25 of
              1,267" read BEFORE the rows is what stops the twenty-five on screen
              being taken for the whole set; read after them it arrives too late.
              `placement="top"` moves the divider to the bottom edge so the
              control reads as this table's header rather than the footer of
              whatever came before it. */}
          <Pagination
            basePath="/indicators"
            searchParams={searchParams}
            page={page}
            pageSize={pageSize}
            total={total === undefined ? null : total}
            pageSizes={pageSizes}
            label="indicators"
            placement="top"
            // ⛔ ALWAYS A BOOLEAN, so an UNREADABLE total still gets working Prev
            // and Next controls. With `hasMore` undefined, Pagination leaves
            // unknown-total mode, clamps a reader on page 3 to "page 1" and
            // hides the controls entirely — a dead end on exactly the render
            // whose count failed. The note below says the completeness was not
            // measured, so a disabled Next is never read as "this is the end".
            hasMore={truncated === true}
          />
          {(total === null || total === undefined) && (
            <p style={{ ...FOOTNOTE_STYLE, color: 'var(--tint-warn-fg)', marginBottom: 8 }}>
              ⚠ How many indicators are on the watchlist could not be counted, so
              this page cannot say what share of the list is shown.
              {truncated === true
                ? ' There are more indicators than are shown here.'
                : ' Whether there are more beyond this page was not measured either —'
                  + ' treat this as a sample rather than the whole set.'}
            </p>
          )}
          <Table>
          <colgroup>
            <col style={{ width: '26%' }} />
            <col style={{ width: '13%' }} />
            <col style={{ width: '10%' }} />
            <col style={{ width: '13%' }} />
            <col style={{ width: '9%' }} />
            <col style={{ width: '11%' }} />
            <col style={{ width: '18%' }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">Indicator</th>
              <th scope="col">Type</th>
              <th scope="col">Severity</th>
              <th scope="col">State</th>
              <th scope="col">Matches</th>
              <th scope="col">Last match</th>
              <th scope="col">{canWrite ? 'Actions' : 'Added'}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const refusal = refusals[row.id] || null;
              const verdict = row.deleteVerdict;
              const deleteBlocked = verdict ? verdict.allowed === false : false;
              const busy = busyId === row.id;
              return (
                <tr key={row.id || row.value}>
                  <td style={WRAP_CELL}>
                    <div style={MONO}>
                      {row.value || (
                        <NotMeasured reason="This row carries no value." />
                      )}
                    </div>
                    {row.label && (
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                        {row.label}
                      </div>
                    )}
                    {row.reference && (
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                        {row.reference}
                      </div>
                    )}
                    {refusal && (
                      <p style={{ ...REFUSAL_STYLE, marginTop: 6 }} role="alert">
                        {refusal.message}
                        {refusal.offerDisable && row.enabled !== false && (
                          <>
                            {' '}
                            <button
                              type="button"
                              className="btn btn-secondary"
                              style={{ marginTop: 6 }}
                              disabled={busy}
                              onClick={() => patch(row, disablePatch())}
                            >
                              Disable instead
                            </button>
                          </>
                        )}
                      </p>
                    )}
                  </td>
                  <td style={WRAP_CELL}>
                    {row.type || <NotMeasured reason="This row carries no type." />}
                  </td>
                  <td>{severityCell(row)}</td>
                  <td>{stateCell(row)}</td>
                  <td>
                    {row.hitCount === null ? (
                      <NotMeasured reason={COUNT_UNREADABLE_REASON} />
                    ) : (
                      <span style={{ fontVariantNumeric: 'tabular-nums' }}>{row.hitCount}</span>
                    )}
                  </td>
                  <td><TimeAgo value={row.lastSeenAt} empty="No match" /></td>
                  <td style={WRAP_CELL}>
                    {canWrite ? (
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={busy || row.enabled === null}
                          title={
                            row.enabled === null
                              ? 'Whether this indicator is switched on was not read, '
                                + 'so it cannot be toggled from here.'
                              : undefined
                          }
                          // ⛔ THE BODY IS BUILT IN THE PURE MODULE, which is
                          // where the one key the route accepts is pinned and
                          // exercised — see togglePatchFor.
                          onClick={() => patch(row, togglePatchFor(row))}
                        >
                          {row.enabled === false ? 'Enable' : 'Disable'}
                        </Button>
                        <Button
                          type="button"
                          variant="danger"
                          disabled={busy || deleteBlocked}
                          title={deleteBlocked ? (verdict.reason || undefined) : undefined}
                          onClick={() => remove(row)}
                        >
                          Delete
                        </Button>
                        {deleteBlocked && (
                          <p style={{ ...REFUSAL_STYLE, flexBasis: '100%' }}>
                            {verdict.reason}
                          </p>
                        )}
                      </div>
                    ) : (
                      <div style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                        {row.createdBy || (
                          <NotMeasured
                            reason="Who added this indicator was not recorded."
                            text="unrecorded"
                          />
                        )}
                        {' · '}
                        <TimeAgo value={row.createdAt} />
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
          </Table>
        </>
      )}

      {canWrite && (
        <Modal
          open={formOpen}
          onClose={() => setFormOpen(false)}
          title="Add an indicator"
          maxWidth={560}
        >
          <IndicatorForm
            types={types}
            severities={severities}
            onCancel={() => setFormOpen(false)}
            onSaved={() => {
              setFormOpen(false);
              router.refresh();
            }}
          />
        </Modal>
      )}
    </div>
  );
}

export { STATE_META };
