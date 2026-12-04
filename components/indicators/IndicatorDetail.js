'use client';

// components/indicators/IndicatorDetail.js
//
// One indicator: what it is, what it has found, where it found it, and the two
// things an operator can do about it. The body of `/indicators/[id]`.
//
// ⛔ 'use client' ONLY FOR THE TWO ACTIONS. Disable/Enable and Delete are
// fetches with a refusal to render, which is why this file is a client
// component; the charts and the breakdowns it mounts are plain render
// functions with no state, no effect and no event handler, and all of the
// judgement they draw comes from the pure engine before anything renders.
// Nothing here recomputes a figure — a view that re-derived one would be a
// second opinion that could disagree with the first, and the one that
// disagreed would be the one on screen.
//
// ⛔ THE REFUSALS ARE NOT RE-DECIDED HERE. `deleteFailureRefusal`,
// `togglePatchFor`, `disablePatch`, `rowStateOf`, `normaliseIndicatorRow` and
// `PATCH_ENABLED_KEY` all live in components/indicators/indicatorRows.js and
// are exercised there, because a branch inside a click handler can only ever
// be asserted against its source text — and this repo has twice watched that
// shape of assertion pass over an inverted guard. This file wires them up and
// words nothing of its own.
//
// ⛔ DELETE IS DISABLED, NEVER HIDDEN, when the pre-emptive verdict refuses it.
// CLAUDE.md: a UI gate must never be stricter than the API it fronts, because a
// missing button reads as a broken product rather than as a policy. With no
// verdict at all the button stays ENABLED — a missing engine must not remove a
// capability, and the API is still the boundary and still refuses with 409.
//
// ⛔ AND A 409 OFFERS **DISABLE**. `indicator_hits.indicator_id` is
// `ON DELETE RESTRICT` deliberately: the recorded matches are evidence the raw
// logs can no longer reproduce — 30 days of `syslog_events`, and
// `url_hostname` dies with its partition — so the only durable copy is the hit
// row. Exercised live on production 2026-11-30, where the raw error named only
// `indicator_hits_indicator_id_fkey`.
//
// ⛔ EVERY FIGURE IS TRI-STATE AND A null IS AN EM-DASH WITH A REASON. An
// absent count and a measured zero are different facts about this indicator,
// and on this page the second one is the interesting one: an armed indicator
// that has found nothing is bounded by the coverage caveat, never an
// all-clear.

import { useState } from 'react';
import { useRouter } from 'next/navigation';
import Badge from '../ui/Badge';
import Button from '../ui/Button';
import Card, { CardTitle } from '../ui/Card';
import EmptyState from '../ui/EmptyState';
import KpiRow from '../ui/KpiRow';
import NotMeasured from '../ui/NotMeasured';
import StatCard from '../ui/StatCard';
import Table from '../ui/Table';
import TimeAgo from '../ui/TimeAgo';
import { WRAP_CELL } from '../ui/tableStyles';
// ⛔ THE ABSOLUTE DATE, BESIDE THE RELATIVE ONE, FOR THE EXPIRY ONLY. TimeAgo
// answers a FRESHNESS question and puts the date in a `title` — which is right
// for "when did this last match" and wrong for "when does this stop matching":
// a future date renders as the bare words "in the future", and the date is the
// whole content of an expiry. TimeAgo's own header already excludes the cases
// where a timestamp IDENTIFIES rather than ages (chart axes, config version
// pickers); this is one of those. The shared formatter is reused rather than a
// second one written here.
import { absoluteUtc } from '../../lib/formatDisplay';
import { CHART_TITLE_STYLE } from '../ui/chartGrammar';
import { SEVERITY_BADGE_COLOR, SEVERITY_LABEL } from '../analysis/severityRamp';
import IndicatorHitList from './IndicatorHitList';
import IndicatorMatchBreakdown from './IndicatorMatchBreakdown';
import IndicatorMatchTrend from './IndicatorMatchTrend';
import { STATE_META } from './IndicatorTable';
import {
  normaliseIndicatorRow,
  rowStateOf,
  deleteFailureRefusal,
  togglePatchFor,
  disablePatch,
  COUNT_UNREADABLE_REASON,
} from './indicatorRows';

const MONO = { fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)', overflowWrap: 'anywhere' };

const REFUSAL_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--tint-danger-fg)',
  lineHeight: 1.5,
  maxWidth: '82ch',
};

const CAPTION_STYLE = {
  margin: 0,
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  maxWidth: '82ch',
  lineHeight: 1.5,
};

const WARN_STYLE = { ...CAPTION_STYLE, color: 'var(--tint-warn-fg)' };

const FACT_LABEL = {
  fontSize: 'var(--text-xs)',
  color: 'var(--text-muted)',
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
};

const FACT_VALUE = { fontSize: 'var(--text-sm)', color: 'var(--text-primary)', overflowWrap: 'anywhere' };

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

const OBSERVED_TRUNCATION_REASON =
  'One indicator can match many distinct values — an inexact type matches every subdomain '
  + 'beneath its apex — so this list is bounded. More values were matched than are shown.';

function num(n) {
  return Number(n).toLocaleString('en-GB');
}

function plural(n, one, many) {
  return `${num(n)} ${n === 1 ? one : many}`;
}

/* ── the marks ──────────────────────────────────────────────────────────── */

// ⛔ MODULE TOP LEVEL, NEVER NESTED — CLAUDE.md's first React Critical Rule.

function Fact({ label, children }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
      <span style={FACT_LABEL}>{label}</span>
      <span style={FACT_VALUE}>{children}</span>
    </div>
  );
}

/**
 * ⛔ ONE DEFINITION OF "IS THIS ARMED", AND IT IS THE TABLE'S. `rowStateOf` and
 * `STATE_META` are imported rather than respelt, so this page and the watchlist
 * cannot show the same indicator in two different states. All four states are
 * HUELESS and are separated by their words: whether an indicator is armed is a
 * statement about configuration, not a severity, and a green "Armed" chip
 * beside a match count reads as an all-clear.
 */
function StateChip({ row }) {
  const state = rowStateOf(row);
  if (state === null) {
    return (
      <NotMeasured
        reason={
          'Whether this indicator is switched on was not read with the row. It is not off — no '
          + 'value was measured.'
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

/** ⛔ A NULL SEVERITY IS "UNRATED" AND IS HUELESS — SecVault does not infer one. */
function SeverityChip({ row }) {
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
  return <Badge color={color} title={row.severity}>{SEVERITY_LABEL[row.severity] || row.severity}</Badge>;
}

function CountValue({ value, reason }) {
  if (value === null || value === undefined) return <NotMeasured reason={reason} />;
  return <span style={{ fontVariantNumeric: 'tabular-nums' }}>{num(value)}</span>;
}

function ObservedTable({ observed }) {
  const rows = observed && Array.isArray(observed.rows) ? observed.rows : [];
  return (
    <Table>
      <colgroup>
        <col style={{ width: '34%' }} />
        <col style={{ width: '16%' }} />
        <col style={{ width: '12%' }} />
        <col style={{ width: '12%' }} />
        <col style={{ width: '26%' }} />
      </colgroup>
      <thead>
        <tr>
          <th scope="col">Observed value</th>
          <th scope="col">Matched field</th>
          <th scope="col">Matches</th>
          <th scope="col">Firewalls</th>
          <th scope="col">Last seen</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={`${r.observedValue}|${r.matchedField}|${i}`}>
            <td style={{ ...WRAP_CELL, ...MONO }}>
              {r.observedValue === null || r.observedValue === undefined
                ? <NotMeasured reason="This row carries no observed value." />
                : r.observedValue}
            </td>
            <td style={WRAP_CELL}>
              {r.matchedField === null || r.matchedField === undefined
                ? (
                  <NotMeasured
                    reason={
                      'Which field this value was matched against was not read. The field is '
                      + 'part of the grain, so this row cannot be merged with another.'
                    }
                  />
                )
                : r.matchedField}
            </td>
            <td><CountValue value={r.matches} reason={COUNT_UNREADABLE_REASON} /></td>
            <td>
              <CountValue
                value={r.distinctFirewalls}
                reason={
                  'How many firewalls saw this value could not be read. It is not zero.'
                }
              />
              {/* ⛔ THE UNATTRIBUTED COUNT RIDES BESIDE THE FIREWALL COUNT AND IS
                  NEVER FOLDED INTO IT. `count(DISTINCT device_id)` skips NULLs,
                  which is correct — an unmanaged sender's firewall cannot be
                  named, so it cannot enter a count OF firewalls — but dropping
                  what those nulls represent would quietly under-report reach. */}
              {r.unattributedRows === null || r.unattributedRows === undefined || r.unattributedRows === 0
                ? null
                : (
                  <span
                    style={{ display: 'block', fontSize: 'var(--text-xs)', color: 'var(--unmeasured)' }}
                    title={
                      'Recorded against a firewall that is not in the inventory, so it cannot be '
                      + 'counted as a firewall. The sender is listed under Firewalls → Discovered.'
                    }
                  >
                    + {plural(r.unattributedRows, 'row', 'rows')} not in the inventory
                  </span>
                )}
            </td>
            <td><TimeAgo value={r.lastSeenAt} empty="No match" /></td>
          </tr>
        ))}
      </tbody>
    </Table>
  );
}

function ObservedValues({ observed }) {
  if (!observed || typeof observed !== 'object') {
    return (
      <EmptyState
        title="The values this indicator matched were not read"
        message={
          'No list of observed values reached this view, so none is shown. This is a fault to '
          + 'investigate rather than a statement that nothing matched.'
        }
      />
    );
  }
  if (observed.ok !== true) {
    // ⛔ A FAILED READ IS NOT AN EMPTY LIST, and the data layer's own sentence
    // is rendered rather than a second one worded here.
    return (
      <EmptyState
        title="The values this indicator matched could not be read"
        message={
          (observed.error ? `${observed.error}. ` : '')
          + 'This is a fault to investigate rather than a statement that nothing matched.'
        }
      />
    );
  }
  const rows = Array.isArray(observed.rows) ? observed.rows : [];
  if (rows.length === 0) {
    return (
      <EmptyState
        title="No value has been recorded against this indicator"
        message={
          'Nothing in the logs SecVault has seen carried a value this indicator matches. That '
          + 'is not a statement about what reached the fleet: hostname matching only sees '
          + 'firewalls whose logs carry a hostname, and a plain-allowed web request produces '
          + 'no URL row at all.'
        }
      />
    );
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
      <ObservedTable observed={observed} />
      {/* ⛔ THE BOUND IS DISCLOSED. A truncated list looks COMPLETE, which is
          the more insidious failure: the operator works to the bottom of it and
          believes they are finished — and on a list of what an indicator
          matched, that belief is "these are all the hosts involved". */}
      {observed.truncated === true ? (
        <p style={WARN_STYLE}>
          ⚠ {OBSERVED_TRUNCATION_REASON}
          {observed.limit === null || observed.limit === undefined
            ? ''
            : ` The newest ${plural(observed.limit, 'value', 'values')} by match count are shown.`}
        </p>
      ) : null}
    </div>
  );
}

/* ── the body ───────────────────────────────────────────────────────────── */

/**
 * @param {object|null} indicator   one shaped `threat_indicators` row, with the
 *   page's resolved `expiry` and `deleteVerdict` beside it — the same shape the
 *   watchlist table takes, so both surfaces answer "is this armed" alike.
 * @param {object|null} series      a `buildMatchSeries()` result for THIS indicator.
 * @param {object|null} byFirewall  a `summariseMatchAxis(rows, {axis:'firewall'})` result.
 * @param {object|null} byField     a `summariseMatchAxis(rows, {axis:'field'})` result.
 * @param {object|null} observed    a `getObservedValues()` result.
 * @param {Array|null} hits         raw `indicator_hits` rows for this indicator.
 * @param {object|null} hitSummary  a `summariseHits()` result, or null.
 * @param {string|null} absenceClaim  the engine's ABSENCE_CLAIM.
 * @param {boolean} canWrite        `manage_devices`. ⛔ Gates the two actions
 *   and nothing else: every figure on this page is readable with
 *   `view_log_search` alone.
 */
export default function IndicatorDetail({
  indicator,
  series,
  byFirewall,
  byField,
  observed,
  hits,
  hitSummary,
  absenceClaim,
  canWrite = false,
}) {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState(null);

  // ⛔ AN ABSENT INDICATOR IS A WIRING FAULT AND SAYS SO. An UNKNOWN id is the
  // page's own EmptyState ("not on the watchlist") — a different fact, worded
  // by the page, because a check can be removed from a curated list while
  // links to it remain.
  if (!indicator || typeof indicator !== 'object') {
    return (
      <EmptyState
        title="This indicator was not read"
        message={
          'No indicator reached this view, so nothing is shown about it. This is a fault to '
          + 'investigate rather than a statement that the indicator is not on the watchlist.'
        }
      />
    );
  }

  const row = {
    ...normaliseIndicatorRow(indicator),
    expiry: indicator.expiry || null,
    deleteVerdict: indicator.deleteVerdict || null,
  };
  const raw = indicator;
  const hitRows = raw.hitRows === undefined ? null : raw.hitRows;
  const distinctFirewalls = raw.distinctFirewalls === undefined ? null : raw.distinctFirewalls;
  const unattributedRows = raw.unattributedRows === undefined ? null : raw.unattributedRows;

  const verdict = row.deleteVerdict;
  const deleteBlocked = verdict ? verdict.allowed === false : false;

  async function patch(body) {
    if (busy) return;
    setBusy(true);
    setRefusal(null);
    try {
      const res = await fetch(`/api/indicators/${encodeURIComponent(row.id)}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        setRefusal({
          message: (data && (data.error || data.reason))
            || `The change was not applied (HTTP ${res.status}).`,
          offerDisable: false,
        });
        return;
      }
      router.refresh();
    } catch (err) {
      setRefusal({
        message: (err && err.message) || 'The change was not applied.',
        offerDisable: false,
      });
    } finally {
      setBusy(false);
    }
  }

  async function remove() {
    if (busy) return;
    setBusy(true);
    setRefusal(null);
    try {
      const res = await fetch(`/api/indicators/${encodeURIComponent(row.id)}`, { method: 'DELETE' });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        // ⛔ THE 409 DECISION LIVES IN THE PURE MODULE. It is FINAL: never
        // retried, never shown as a transient error, and the only thing offered
        // is DISABLE — which stops the matching and keeps what was found.
        setRefusal(deleteFailureRefusal(res.status, data));
        return;
      }
      // ⛔ THE SUBJECT OF THIS PAGE NO LONGER EXISTS, so staying here would
      // leave the operator reading a deleted indicator until they navigated
      // away. The list is where the watchlist is.
      router.push('/indicators');
      router.refresh();
    } catch (err) {
      setRefusal({
        message: (err && err.message) || 'The indicator was not deleted.',
        offerDisable: false,
      });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s5)' }}>
      {/* ── what it is ───────────────────────────────────────────────── */}
      <Card>
        <div style={{ padding: 'var(--s4)', display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s3)', alignItems: 'center' }}>
            <span style={MONO}>
              {row.value || <NotMeasured reason="This indicator carries no value." />}
            </span>
            <StateChip row={row} />
            <SeverityChip row={row} />
          </div>

          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))',
              gap: 'var(--s4)',
            }}
          >
            <Fact label="Type">
              {row.type || <NotMeasured reason="This indicator carries no type." />}
            </Fact>
            <Fact label="Label">
              {row.label || (
                <NotMeasured reason="No label was given for this indicator." text="none" />
              )}
            </Fact>
            <Fact label="Source">
              {row.source || (
                // ⛔ A NULL `source` IS "ADDED BY HAND", which is a real and
                // common state on this table rather than an unread field — the
                // one hand-added indicator on production carries it.
                <span style={{ color: 'var(--text-muted)' }}>Added by hand</span>
              )}
            </Fact>
            <Fact label="Reference">
              {row.reference || (
                <NotMeasured reason="No reference was recorded for this indicator." text="none" />
              )}
            </Fact>
            <Fact label="Added">
              {row.createdBy || (
                <NotMeasured reason="Who added this indicator was not recorded." text="unrecorded" />
              )}
              {' · '}
              <TimeAgo value={row.createdAt} />
            </Fact>
            <Fact label="Expires">
              {/* ⛔ A NULL `expires_at` IS "NO EXPIRY" — a real setting, not an
                  unread field — so it is never rendered as unknown. */}
              {row.expiresAt === null
                ? <span style={{ color: 'var(--text-muted)' }}>No expiry</span>
                : (
                  <>
                    {absoluteUtc(row.expiresAt) || (
                      <NotMeasured
                        reason={
                          'An expiry date is stored for this indicator and could not be read as '
                          + 'a date. The matcher treats an unreadable expiry as expired.'
                        }
                      />
                    )}
                    <span style={{ display: 'block', fontSize: 'var(--text-xs)', color: 'var(--text-muted)' }}>
                      <TimeAgo value={row.expiresAt} />
                    </span>
                  </>
                )}
              {row.expiry && row.expiry.readable === false ? (
                <span style={{ display: 'block', ...WARN_STYLE }}>
                  ⚠ This expiry date could not be read. The matcher treats an unreadable expiry
                  as expired, so this indicator is matching nothing — that is a fault to fix,
                  not a setting.
                </span>
              ) : null}
            </Fact>
          </div>

          {/* ── the two actions ─────────────────────────────────────── */}
          {canWrite ? (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s2)', alignItems: 'center' }}>
              <Button
                type="button"
                variant="secondary"
                disabled={busy || row.enabled === null}
                title={
                  row.enabled === null
                    ? 'Whether this indicator is switched on was not read, so it cannot be '
                      + 'toggled from here.'
                    : undefined
                }
                onClick={() => patch(togglePatchFor(row))}
              >
                {row.enabled === false ? 'Enable' : 'Disable'}
              </Button>
              <Button
                type="button"
                variant="danger"
                disabled={busy || deleteBlocked}
                title={deleteBlocked ? (verdict.reason || undefined) : undefined}
                onClick={remove}
              >
                Delete
              </Button>
              {deleteBlocked ? (
                <p style={{ ...REFUSAL_STYLE, flexBasis: '100%' }}>{verdict.reason}</p>
              ) : null}
              {refusal ? (
                <p style={{ ...REFUSAL_STYLE, flexBasis: '100%' }} role="alert">
                  {refusal.message}
                  {refusal.offerDisable && row.enabled !== false ? (
                    <>
                      {' '}
                      <button
                        type="button"
                        className="btn btn-secondary"
                        style={{ marginTop: 6 }}
                        disabled={busy}
                        onClick={() => patch(disablePatch())}
                      >
                        Disable instead
                      </button>
                    </>
                  ) : null}
                </p>
              ) : null}
            </div>
          ) : null}
        </div>
      </Card>

      {/* ── what it has found ───────────────────────────────────────── */}
      <KpiRow cols={4}>
        <StatCard
          compact
          label="Matches recorded"
          value={<CountValue value={row.hitCount} reason={COUNT_UNREADABLE_REASON} />}
          sub="events that carried this value"
          // ⛔ STATED, NEVER INFERRED FROM A COLOUR. v2.228.12: the dashed
          // "not measured" border was armed only by `color ===
          // 'var(--unmeasured)'`, so a caller that said it any other way got a
          // tile that looked measured while printing an em-dash.
          unmeasured={row.hitCount === null}
        />
        <StatCard
          compact
          label="Recorded rows"
          value={(
            <CountValue
              value={hitRows}
              reason={
                'How many recorded rows this indicator holds was not read. Matches and rows are '
                + 'two different units.'
              }
            />
          )}
          sub="one per firewall, day and field"
          unmeasured={hitRows === null}
        />
        <StatCard
          compact
          label="Firewalls"
          value={(
            <CountValue
              value={distinctFirewalls}
              reason="How many firewalls saw this indicator was not read. It is not zero."
            />
          )}
          sub={
            unattributedRows === null || unattributedRows === undefined
              ? 'in the inventory'
              : `in the inventory · ${plural(unattributedRows, 'row', 'rows')} outside it`
          }
          unmeasured={distinctFirewalls === null}
        />
        <StatCard
          compact
          label="Last match"
          value={<TimeAgo value={row.lastSeenAt} empty="No match" />}
          sub="when this value was last seen"
          unmeasured={row.lastSeenAt === null || row.lastSeenAt === undefined}
        />
      </KpiRow>

      {/* ── when ────────────────────────────────────────────────────── */}
      <Card>
        <div style={{ padding: 'var(--s4)', display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <CardTitle compact>Matches per day</CardTitle>
          <IndicatorMatchTrend series={series} />
        </div>
      </Card>

      {/* ── where, and on which axis ────────────────────────────────── */}
      <Card>
        <div style={{ padding: 'var(--s4)', display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <CardTitle compact>Where these matches were recorded</CardTitle>
          <IndicatorMatchBreakdown byField={byField} byFirewall={byFirewall} />
        </div>
      </Card>

      {/* ── what exactly matched ────────────────────────────────────── */}
      <Card>
        <div style={{ padding: 'var(--s4)', display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <CardTitle compact>Values this indicator matched</CardTitle>
          <div style={CHART_TITLE_STYLE}>
            Grouped by the value observed and the field it was matched against
          </div>
          <ObservedValues observed={observed} />
        </div>
      </Card>

      {/* ── the evidence itself ─────────────────────────────────────── */}
      <Card>
        <div style={{ padding: 'var(--s4)', display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <CardTitle compact>Recorded matches</CardTitle>
          {/* ⛔ THE LIST IS THE EXISTING COMPONENT, not a second table worded
              here. It already states that its figures describe the rows listed
              and already refuses to let an absence read as an all-clear. */}
          <IndicatorHitList
            hits={hits === undefined ? null : hits}
            summary={hitSummary === undefined ? null : hitSummary}
            absenceClaim={absenceClaim === undefined ? null : absenceClaim}
          />
        </div>
      </Card>
    </div>
  );
}
