'use client';

import { useState, useMemo, useCallback } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { IconChevronDown } from '../icons';
import Card, { CardBody } from '../ui/Card';
import Badge from '../ui/Badge';
import { SEVERITY_BADGE_COLOR } from '../analysis/severityRamp';
import { workTypeLabel } from './workItemTypes';
// ⛔ FROM lib/workItemAck.js, WHICH HAS ZERO IMPORTS, not from
// lib/engines/workOwnership.js — that one requires complianceTrend.js for its
// DATE reader and would drag ~600 lines of server-side trend logic into this
// client bundle. Same policy object either way: the engine re-exports this
// file, so the control and the route it calls cannot disagree about what may
// be acknowledged.
import { ackSupport, ACK_REFUSAL, MAX_SNOOZE_DAYS } from '../../lib/workItemAck';

// THE WORK QUEUE'S BANDS, DRAWN — with selection, bulk action and per-item
// ownership (roadmap 89e).
//
// ⛔ ═══ WHY THIS IS A CLIENT COMPONENT AND THE BOARD IS NOT ══════════════
// Multi-select is inherently stateful, so the band list had to cross the
// boundary. Everything that does NOT need state stayed behind on the server in
// WorkQueueBoard.js: the answer sentence, both incompleteness banners and the
// methodology disclosure. That split matters because this page IS its own
// headline — there is nothing else to read while JS loads — and because the
// banners are the page's honesty layer, which must render even if hydration
// never happens.
//
// ⛔ ONLY PLAIN DATA CROSSES. CLAUDE.md records the v2.120.0 outage: a
// `builder` FUNCTION passed from a server component to a client one, which
// React refuses to serialise — 2,399 tests passed, the build was clean, and
// /reports shipped blank. Items are plain objects from the engine and the band
// config below is declared HERE rather than handed in, so there is nothing to
// serialise wrongly.

const BANDS = [
  {
    key: 'act_now',
    title: 'Act now',
    blurb: 'Measured evidence that something is exposed or broken right now.',
    dot: 'var(--sev-crit)',
  },
  {
    key: 'scheduled',
    title: 'Scheduled',
    blurb: 'Confirmed and real, but it does not need to happen today.',
    dot: 'var(--sev-med)',
  },
  {
    key: 'verify',
    title: 'Needs a human',
    blurb:
      'SecVault cannot measure these. They are not lower priority — they are unverifiable, '
      + 'which is a different thing, and they are listed rather than dropped for exactly that reason.',
    // ⛔ Hueless. Never a severity colour — a gap in what SecVault can see is
    // neither good news nor bad news.
    dot: 'var(--unmeasured)',
  },
];

const LABEL = {
  fontSize: 'var(--text-xs)',
  textTransform: 'uppercase',
  letterSpacing: '0.04em',
  color: 'var(--text-muted)',
  fontWeight: 600,
};

function Field({ label, children }) {
  if (!children) return null;
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
      <span style={LABEL}>{label}</span>
      <span style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
        {children}
      </span>
    </div>
  );
}

const dayPlus = (n) => {
  const d = new Date();
  d.setDate(d.getDate() + n);
  // ⛔ LOCAL PARTS. `toISOString()` on this deployment (UTC+7) would hand back
  // the PREVIOUS day — the trap CLAUDE.md records from the compliance trend,
  // where it mislabelled all 100 snapshots. The server reads these back with
  // complianceTrend's isoDay(), which is local for the same reason.
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  return `${y}-${m}-${day}`;
};

/**
 * The ownership marks that ride on the CLOSED row.
 *
 * ⛔ THEY ARE ON THE CLOSED ROW BECAUSE OWNERSHIP IS IDENTITY, NOT DETAIL.
 * WorkQueueBoard's own rule for this disclosure is "could a reader who never
 * expands this draw a WRONG conclusion?" — and a parked item that looks active
 * is exactly that, as is somebody else's item looking unclaimed. "Is this
 * mine?" is the question an operator scans with, the same argument the
 * `affects` list is already on the closed row for.
 */
function OwnershipMarks({ ownership }) {
  if (!ownership) return null;
  const { owner, due, snooze } = ownership;
  const marks = [];

  if (owner) {
    marks.push(
      <span
        key="owner"
        className="badge badge-gray"
        style={{ flex: 'none' }}
        title={`Owned by ${owner}${ownership.assignedBy ? ` · assigned by ${ownership.assignedBy}` : ''}`}
      >
        {owner}
      </span>,
    );
  }

  // ⛔ OVERDUE IS SHOWN, UPCOMING IS NOT. A date three weeks out is not
  // something to notice while scanning, and marking every dated item would
  // make the mark meaningless where it matters. ⛔ It is toned `--tint-warn-fg`
  // rather than the raw ramp: this is TEXT, and the raw ramp measures ~3.3-3.6:1
  // which fails WCAG 1.4.3's 4.5:1 (the v2.228.7 sweep's whole finding).
  if (due && (due.state === 'overdue' || due.state === 'today')) {
    marks.push(
      <span
        key="due"
        className="badge"
        style={{
          flex: 'none',
          background: 'var(--tint-warn)',
          color: 'var(--tint-warn-fg)',
          border: '1px solid var(--border)',
        }}
        title={`Due ${due.on}`}
      >
        {due.state === 'overdue' ? `overdue ${due.on}` : 'due today'}
      </span>,
    );
  }

  // ⛔ HUELESS. A parked item is neither good news nor bad news, and giving it
  // a severity colour would claim one. Same rule as the `not measurable` mark
  // beside it.
  if (snooze && snooze.state === 'active') {
    marks.push(
      <span
        key="snooze"
        className="badge"
        style={{
          flex: 'none',
          background: 'var(--surface-subtle)',
          color: 'var(--unmeasured)',
          border: '1px dashed var(--border)',
        }}
        title={`Parked until ${snooze.until} — ${snooze.reason}. It is still counted in every band total and still alerted on.`}
      >
        parked → {snooze.until}
      </span>,
    );
  }

  // ⛔ AN UNREADABLE DATE IS SAID OUT LOUD rather than rendered as "no date".
  // A stored value SecVault cannot read is a fault in our own store, and
  // showing nothing would be a failed read presented as a fact.
  if ((due && due.state === 'unreadable') || (snooze && snooze.state === 'unreadable')) {
    marks.push(
      <span
        key="bad"
        className="badge"
        style={{
          flex: 'none',
          background: 'var(--surface-subtle)',
          color: 'var(--unmeasured)',
          border: '1px solid var(--border)',
        }}
        title="A date stored against this item could not be read, so it is being ignored. The item is shown exactly as if nothing had been set."
      >
        date unreadable
      </span>,
    );
  }

  return <>{marks}</>;
}

/**
 * The per-item ownership form, inside the expanded area.
 */
function OwnershipForm({ item, onSaved }) {
  const o = item.ownership;
  const [owner, setOwner] = useState((o && o.owner) || '');
  const [dueOn, setDueOn] = useState((o && o.due && o.due.on) || '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const id = `wq-own-${item.key.replace(/[^a-zA-Z0-9]/g, '-')}`;

  // ⛔ THE CARD RENDERS NOTHING WHILE OWNERSHIP IS UNKNOWN. `ownership: null`
  // means the state read FAILED, not that the item is unowned — so a form
  // prefilled as empty would invite somebody to "set" an owner over one they
  // cannot see, and saving would overwrite it. The board states the outage
  // once, above the list.
  if (!o) return null;

  const send = async (patch) => {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/work/ownership', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ keys: [item.key], ...patch }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        // ⛔ The server's own sentence, verbatim. These refusals explain
        // themselves ("A snooze needs a reason…") and paraphrasing them here
        // would be a second copy free to drift from the rule being enforced.
        setError(data.error || `Request failed (${res.status})`);
        return;
      }
      onSaved();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
      <span style={LABEL}>Ownership</span>
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s2)', alignItems: 'flex-end' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          {/* ⛔ htmlFor/id, not an adjacent label. The LdapRolesPanel defect:
              a visible label that is merely next to a field names nothing, and
              the box announces as "edit text, blank". */}
          <label htmlFor={`${id}-owner`} style={{ ...LABEL, textTransform: 'none' }}>Owner</label>
          <input
            id={`${id}-owner`}
            className="input"
            style={{ width: 160 }}
            value={owner}
            disabled={busy}
            placeholder="Nobody"
            onChange={(e) => setOwner(e.target.value)}
          />
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <label htmlFor={`${id}-due`} style={{ ...LABEL, textTransform: 'none' }}>Due</label>
          <input
            id={`${id}-due`}
            type="date"
            className="input"
            style={{ width: 160 }}
            value={dueOn}
            disabled={busy}
            onChange={(e) => setDueOn(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={() => send({ owner: owner.trim() || null, dueOn: dueOn || null })}
        >
          {busy ? 'Saving…' : 'Save'}
        </button>
        {o.snooze && o.snooze.state === 'active' ? (
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busy}
            style={{ fontSize: 'var(--text-sm)' }}
            onClick={() => send({ snoozeUntil: null })}
          >
            Un-park
          </button>
        ) : null}
      </div>
      {o.snooze && o.snooze.state === 'active' ? (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
          Parked until <strong>{o.snooze.until}</strong> — {o.snooze.reason}. It is still counted
          in every band total above and is still alerted on; parking only sorts it down.
        </p>
      ) : null}
      {o.snooze && o.snooze.state === 'elapsed' ? (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
          A park ran out on <strong>{o.snooze.until}</strong> ({o.snooze.reason}), so this is back.
        </p>
      ) : null}
      {error ? (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--tint-danger-fg)' }}>{error}</p>
      ) : null}
    </div>
  );
}

function WorkItem({ item, selected, onToggle, onSaved, selectable }) {
  const unmeasured = item.evidence === 'unmeasured';
  const parked = !!(item.ownership && item.ownership.snooze
    && item.ownership.snooze.state === 'active');
  return (
    <div style={{ display: 'flex', alignItems: 'stretch', gap: 'var(--s2)' }}>
      {/* ⛔ THE CHECKBOX IS OUTSIDE THE <details>, NOT INSIDE ITS <summary>. A
          click on any control inside a summary ALSO toggles the disclosure, so
          selecting a row would open it — and preventing that means fighting the
          browser's own behaviour with stopPropagation on an element whose
          keyboard activation path differs. Putting it alongside removes the
          conflict rather than guarding it.
          ⛔ Its accessible name names the ITEM, not just "Select". The
          UsersPanel lesson: the same two words on every row tell a
          screen-reader user nothing about which thing they are acting on, and a
          bulk action has no undo. */}
      {selectable ? (
        <input
          type="checkbox"
          checked={selected}
          onChange={() => onToggle(item.key)}
          aria-label={`Select for bulk action: ${item.title}`}
          style={{ marginTop: 'var(--s3)', flex: 'none', width: 16, height: 16 }}
        />
      ) : null}
      <details
        className="wq-item"
        style={{
          flex: 1,
          minWidth: 0,
          border: '1px solid var(--border)',
          borderLeft: `3px solid ${unmeasured ? 'var(--unmeasured)' : 'var(--border)'}`,
          borderRadius: 'var(--radius)',
          background: 'var(--bg-card)',
          // ⛔ Parked work is DIMMED, never hidden. The dim is the whole visual
          // cost of a snooze: the row, its count and its alert all remain.
          opacity: parked ? 0.72 : 1,
        }}
      >
        <summary>
          <Badge color={SEVERITY_BADGE_COLOR[item.severity] || 'neutral'}>
            {workTypeLabel(item.type)}
          </Badge>
          {item.count > 1 ? (
            <span style={{ ...LABEL, color: 'var(--text-secondary)', flex: 'none' }}>×{item.count}</span>
          ) : null}

          {/* ⛔ A GROUPED ROW SAYS SO (roadmap 89e). It stands for N per-firewall
              rows, and CLAUDE.md's rule is that an aggregation travels WITH the
              item so it is visible rather than hidden — the same reason `count`
              is on the closed row. Without this a reader cannot tell "20
              licences have expired across 9 firewalls" from an ordinary item,
              and so cannot tell that nine rows were folded into it.
              ⛔ Hueless: an aggregation is not a severity. */}
          {item.groupedFrom > 1 ? (
            <span
              className="badge"
              style={{
                flex: 'none',
                background: 'var(--surface-subtle)',
                color: 'var(--text-secondary)',
                border: '1px solid var(--border)',
              }}
              title={`One item standing for ${item.groupedFrom} per-firewall rows — this is one job, not ${item.groupedFrom}. The per-firewall breakdown is in "Why it is here".`}
            >
              {item.groupedFrom} firewalls grouped
            </span>
          ) : null}

          <span
            style={{
              fontSize: 'var(--text-base)',
              fontWeight: 600,
              color: 'var(--text-primary)',
              minWidth: 0,
              flex: 1,
            }}
          >
            {item.title}
          </span>

          <OwnershipMarks ownership={item.ownership} />

          {unmeasured ? (
            <span
              className="badge"
              style={{
                flex: 'none',
                background: 'var(--surface-subtle)',
                color: 'var(--unmeasured)',
                border: '1px solid var(--border)',
              }}
              title="SecVault could not measure this. It is listed so that the gap is visible, not because it was observed."
            >
              not measurable
            </span>
          ) : null}

          {item.affects && item.affects.length ? (
            <span
              style={{
                fontSize: 'var(--text-xs)',
                color: 'var(--text-muted)',
                textAlign: 'right',
                flex: '0 1 auto',
                minWidth: 0,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {item.affects.join(', ')}
            </span>
          ) : null}

          <IconChevronDown className="wq-chevron" width={16} height={16} aria-hidden="true" />
        </summary>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
            gap: 'var(--s3) var(--s4)',
            padding: 'var(--s3) var(--s4) var(--s4)',
          }}
        >
          <Field label="Why it is here">{item.why}</Field>
          <Field label="What to do">{item.action}</Field>
          <Field label="How you will know it is done">{item.done}</Field>
          {item.affects && item.affects.length ? (
            <Field label="Affects">{item.affects.join(', ')}</Field>
          ) : null}

          {/* ⛔ KEYED ON THE STORED VALUES, so a bulk assign that changes this
              item re-initialises an already-open form. Without the key React
              keeps the useState from the first mount (the row key is stable),
              and the form would go on showing the OLD owner over the new one —
              then overwrite it on the next Save. */}
          <OwnershipForm
            key={`${item.ownership ? item.ownership.owner : 'x'}|${item.ownership && item.ownership.due ? item.ownership.due.on : 'x'}`}
            item={item}
            onSaved={onSaved}
          />

          {item.href ? (
            <div>
              <Link href={item.href} className="btn btn-secondary" style={{ fontSize: 'var(--text-sm)' }}>
                Open
              </Link>
            </div>
          ) : null}
        </div>
      </details>
    </div>
  );
}

/**
 * The bulk action bar. Appears only with a selection.
 */
// ⛔ `onNotice` RATHER THAN LOCAL STATE, AND THE REASON IS THAT THE LOCAL
// VERSION COULD NEVER BE READ. The first draft held `notice` here and called
// `onDone()` on success — which clears the selection, which unmounts this
// component, destroying the message in the same tick. So the operator got NO
// confirmation at all, and worse, the acknowledge path silently discarded
// `notFound` ("3 were no longer pending") — a figure the route returns
// SPECIFICALLY so a partial result cannot be read as a clean success. The
// notice now lives in WorkQueueList, above the boundary that unmounts.
function BulkBar({ selectedItems, onDone, onClear, onNotice }) {
  const [owner, setOwner] = useState('');
  const [dueOn, setDueOn] = useState('');
  const [snoozeDays, setSnoozeDays] = useState('7');
  const [snoozeReason, setSnoozeReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const keys = selectedItems.map((i) => i.key);

  // ⛔ ACKNOWLEDGE IS OFFERED ONLY WHEN EVERY SELECTED ITEM SUPPORTS IT, AND IS
  // SHOWN DISABLED WITH THE REASON OTHERWISE — never hidden. CLAUDE.md's rule
  // is that a UI gate must not be stricter than its API, and the Approve-button
  // precedent is to render the refusal rather than remove the control: an
  // operator who cannot find a button concludes the product is broken, where
  // one who reads why learns the rule.
  const ackable = selectedItems.filter((i) => ackSupport(i.type).supported);
  const unackable = selectedItems.length - ackable.length;

  const call = async (url, body, describe) => {
    setBusy(true);
    setError(null);
    onNotice(null);
    try {
      const res = await fetch(url, {
        method: url.endsWith('/acknowledge') ? 'POST' : 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data.error || `Request failed (${res.status})`);
        return;
      }
      // ⛔ The notice is handed UP before onDone() unmounts this component.
      onNotice(describe(data));
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      // ⛔ `sticky`, not `fixed`. `.sv-shell` is `overflow: hidden` and
      // v2.223.1 records what a fixed-position element that outgrows it costs
      // — the header clipped its own sign-out button below ~950px with no
      // scrollbar. A sticky element stays inside this column's flow.
      style={{
        position: 'sticky',
        bottom: 0,
        zIndex: 2,
        background: 'var(--bg-card)',
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius)',
        boxShadow: 'var(--shadow-md)',
        padding: 'var(--s3)',
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--s2)',
      }}
      role="group"
      aria-label="Bulk action on selected work items"
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s2)', alignItems: 'flex-end' }}>
        <strong style={{ fontSize: 'var(--text-sm)', marginRight: 'var(--s2)' }}>
          {selectedItems.length} selected
        </strong>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <label htmlFor="wq-bulk-owner" style={{ ...LABEL, textTransform: 'none' }}>Assign to</label>
          <input
            id="wq-bulk-owner"
            className="input"
            style={{ width: 150 }}
            value={owner}
            disabled={busy}
            placeholder="Name"
            onChange={(e) => setOwner(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy || !owner.trim()}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={() => call('/api/work/ownership', { keys, owner: owner.trim() },
            (d) => `Assigned ${d.changed} item(s) to ${owner.trim()}.`)}
        >
          Assign
        </button>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <label htmlFor="wq-bulk-due" style={{ ...LABEL, textTransform: 'none' }}>Due</label>
          <input
            id="wq-bulk-due"
            type="date"
            className="input"
            style={{ width: 150 }}
            value={dueOn}
            disabled={busy}
            onChange={(e) => setDueOn(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy || !dueOn}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={() => call('/api/work/ownership', { keys, dueOn },
            (d) => `Set a due date on ${d.changed} item(s).`)}
        >
          Set due date
        </button>
      </div>

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--s2)', alignItems: 'flex-end' }}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <label htmlFor="wq-bulk-snooze" style={{ ...LABEL, textTransform: 'none' }}>Park for</label>
          <select
            id="wq-bulk-snooze"
            className="select"
            style={{ width: 110 }}
            value={snoozeDays}
            disabled={busy}
            onChange={(e) => setSnoozeDays(e.target.value)}
          >
            <option value="7">7 days</option>
            <option value="14">14 days</option>
            <option value="30">30 days</option>
            <option value="90">{MAX_SNOOZE_DAYS} days</option>
          </select>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 2, flex: '1 1 220px' }}>
          {/* ⛔ REQUIRED, and the button stays disabled without it. A park with
              no recorded reason is one nobody later dares undo, so the queue
              rots quietly. Refused server-side too, and by a CHECK on the
              table — the control is the courtesy, not the boundary. */}
          <label htmlFor="wq-bulk-reason" style={{ ...LABEL, textTransform: 'none' }}>
            Why (required)
          </label>
          <input
            id="wq-bulk-reason"
            className="input"
            value={snoozeReason}
            disabled={busy}
            placeholder="Waiting on the change window"
            onChange={(e) => setSnoozeReason(e.target.value)}
          />
        </div>
        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy || !snoozeReason.trim()}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={() => call('/api/work/ownership', {
            keys,
            snoozeUntil: dayPlus(Number(snoozeDays) || 7),
            snoozeReason: snoozeReason.trim(),
          }, (d) => `Parked ${d.changed} item(s). They are still listed and still alerted on.`)}
        >
          Park
        </button>

        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy || ackable.length === 0 || unackable > 0}
          title={unackable > 0 ? ACK_REFUSAL : undefined}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={() => call('/api/work/acknowledge', {
            items: ackable.map((i) => ({
              key: i.key,
              type: i.type,
              deviceId: (i.deviceIds || [])[0] || null,
            })),
          }, (d) => `Acknowledged ${d.acknowledged} config change(s)`
            // ⛔ Wording matches what the SQL actually promises — see
            // lib/engines/configDiffAck.js: a miss is a pair that matched no
            // row, not one that was already acknowledged.
            + (d.notFound ? `; ${d.notFound} could not be matched.` : '.'))}
        >
          Acknowledge
        </button>

        <button
          type="button"
          className="btn btn-secondary"
          disabled={busy}
          style={{ fontSize: 'var(--text-sm)' }}
          onClick={onClear}
        >
          Clear selection
        </button>
      </div>

      {/* ⛔ THE REFUSAL IS STATED ON SCREEN, not only in a `title`. Touch never
          reaches a hover, and v2.244.0's rule is that a qualification goes one
          click away rather than into one. */}
      {unackable > 0 ? (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
          {unackable} of the selected item{unackable === 1 ? '' : 's'} cannot be acknowledged.
          {' '}{ACK_REFUSAL}
        </p>
      ) : null}
      {/* ⛔ The ERROR stays local: a failed call does NOT clear the selection,
          so this component is still mounted to show it, and keeping it beside
          the controls that produced it is where it reads best. */}
      {error ? (
        <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--tint-danger-fg)' }}>{error}</p>
      ) : null}
    </div>
  );
}

export default function WorkQueueList({ items, ownershipUnavailable }) {
  const router = useRouter();
  const [selected, setSelected] = useState(() => new Set());
  // ⛔ HELD HERE, NOT IN BulkBar, BECAUSE A SUCCESSFUL BULK ACTION UNMOUNTS
  // BulkBar — see its header. This is also where the acknowledge route's
  // `notFound` count surfaces, which is the one figure that must not be lost.
  const [notice, setNotice] = useState(null);

  const onToggle = useCallback((key) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key); else next.add(key);
      return next;
    });
  }, []);

  const clear = useCallback(() => setSelected(new Set()), []);

  // ⛔ THE SELECTION IS INTERSECTED WITH WHAT IS ON SCREEN. A key selected
  // before a filter changed is no longer visible, and acting on it would apply
  // a bulk change to rows the operator cannot see — which on a destructive-ish
  // action with no undo is the worst available behaviour.
  const selectedItems = useMemo(
    () => items.filter((i) => selected.has(i.key)),
    [items, selected],
  );

  const refresh = useCallback(() => {
    clear();
    // Re-render the server component so every figure on the page — including
    // the ownership strip and the band counts — comes from one read rather
    // than from this component's idea of what it just changed.
    router.refresh();
  }, [clear, router]);

  const byBand = (key) => items.filter((i) => i.band === key);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
      {BANDS.map((band) => {
        const inBand = byBand(band.key);
        // ⛔ AN EMPTY BAND RENDERS NOTHING, WHICH IS THE PRE-EXISTING BEHAVIOUR
        // AND IS **NOT** WHAT THE OLD COMMENT HERE CLAIMED. WorkQueueBoard's
        // version said "with NO filter applied all three always render", while
        // the `Band` component it called opened with `if (items.length === 0)
        // return null` — so an empty band has never rendered, filtered or not.
        // Behaviour is carried over UNCHANGED rather than silently corrected to
        // match the comment: drawing an empty `verify` band with its blurb is
        // arguably better (it shows SecVault looked and found no gap) but it is
        // a visible change to every install for a claim 89e was not asked to
        // settle. Filed in .ai-codex/roadmap.md instead.
        if (inBand.length === 0) return null;
        const allSelected = inBand.length > 0 && inBand.every((i) => selected.has(i.key));
        return (
          <Card key={band.key}>
            <CardBody>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
                <div>
                  <h2
                    style={{
                      margin: 0,
                      fontSize: 'var(--text-lg)',
                      fontWeight: 600,
                      display: 'flex',
                      alignItems: 'center',
                      gap: 'var(--s2)',
                    }}
                  >
                    <span
                      aria-hidden="true"
                      style={{ width: 8, height: 8, borderRadius: '50%', background: band.dot, flex: 'none' }}
                    />
                    {band.title}
                    <span style={{ color: 'var(--text-muted)', fontWeight: 400 }}>({inBand.length})</span>
                  </h2>
                  <p
                    style={{
                      margin: 'var(--s1) 0 0',
                      fontSize: 'var(--text-sm)',
                      color: 'var(--text-secondary)',
                      maxWidth: '95ch',
                    }}
                  >
                    {band.blurb}
                  </p>
                </div>

                {ownershipUnavailable ? null : (
                  <label style={{ display: 'flex', alignItems: 'center', gap: 'var(--s2)', fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}>
                    <input
                      type="checkbox"
                      checked={allSelected}
                      onChange={() => setSelected((prev) => {
                        const next = new Set(prev);
                        if (allSelected) inBand.forEach((i) => next.delete(i.key));
                        else inBand.forEach((i) => next.add(i.key));
                        return next;
                      })}
                      style={{ width: 16, height: 16 }}
                    />
                    Select all {inBand.length} in {band.title}
                  </label>
                )}

                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
                  {inBand.map((it) => (
                    <WorkItem
                      key={it.key}
                      item={it}
                      selected={selected.has(it.key)}
                      onToggle={onToggle}
                      onSaved={refresh}
                      selectable={!ownershipUnavailable}
                    />
                  ))}
                </div>
              </div>
            </CardBody>
          </Card>
        );
      })}

      {/* ⛔ OUTSIDE the BulkBar conditional, so it survives the selection being
          cleared. `role="status"` so a screen reader is told the outcome of an
          action that has no undo. */}
      {notice ? (
        <Card>
          <CardBody>
            <p
              role="status"
              style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--text-secondary)' }}
            >
              {notice}
            </p>
          </CardBody>
        </Card>
      ) : null}

      {selectedItems.length > 0 ? (
        <BulkBar
          selectedItems={selectedItems}
          onDone={refresh}
          onClear={clear}
          onNotice={setNotice}
        />
      ) : null}
    </div>
  );
}
