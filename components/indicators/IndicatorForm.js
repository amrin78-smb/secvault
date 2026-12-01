'use client';

// components/indicators/IndicatorForm.js
//
// The minimum entry path. Until this existed an indicator could only be added
// by hand-written SQL, so the shipped matcher could not be exercised from the
// console at all.
//
// ⛔ IT DOES NOT VALIDATE THE VALUE, AND THAT IS THE WHOLE POINT. The matcher's
// own `normaliseIndicatorValue` is the only thing allowed to decide whether a
// value can be matched, and `validateIndicatorInput` on the server reuses it. A
// second, friendlier check here would be a second normaliser: the two would
// diverge, and the form would accept something that is stored, counted as armed,
// and never matches. So the server is the authority and this form RENDERS its
// refusals, field by field.
//
// ⛔ THE ONLY CLIENT-SIDE GUARD IS `required` ON THE TWO FIELDS WITH NO SENSIBLE
// EMPTY MEANING, which is a convenience and not the boundary — the server still
// refuses an empty value, and a refusal that only the browser enforces is not a
// refusal.
//
// ⛔ THE TYPE LIST IS THE ENGINE'S, NEVER A LITERAL HERE. `INDICATOR_TYPE_META`
// is derived by iterating the matcher's own `INDICATOR_TYPES`, which is what
// stops this selector offering a type the matcher cannot file (bug B1: a
// mis-filed type landed in the exact-IP map, could never match, and still
// incremented the armed count). A hand-typed list here would be a subset of the
// same kind.
//
// ⛔ SEVERITY HAS AN EXPLICIT "UNRATED" AND IT IS THE DEFAULT. The column is
// nullable because nobody published a rating; pre-selecting `medium` would
// invent one. `SEVERITIES` carries `null` for exactly this, and the option's
// value is the empty string because an HTML option value cannot be null — it is
// converted back to `null` on submit, never to the string "null".

import { useState } from 'react';
import Button from '../ui/Button';
import {
  formErrorFor,
  unclaimedFormErrors,
  createBodyFrom,
  SEVERITY_UNRATED_OPTION,
} from './indicatorRows';

const FIELD_STYLE = { display: 'flex', flexDirection: 'column', gap: 5, marginBottom: 14 };
const LABEL_STYLE = {
  fontSize: 'var(--text-sm)',
  fontWeight: 500,
  color: 'var(--text-secondary)',
};
const HINT_STYLE = { fontSize: 'var(--text-xs)', color: 'var(--text-muted)', lineHeight: 1.5 };
// ⛔ A refusal is TEXT, so it takes the contrast-safe counterpart of the ramp
// rather than the raw hue — the raw tokens measure 3.3-3.6:1 in the default
// light theme and fail WCAG 1.4.3.
const ERROR_STYLE = { fontSize: 'var(--text-xs)', color: 'var(--tint-danger-fg)' };


const EMPTY = {
  type: '',
  value: '',
  label: '',
  severity: SEVERITY_UNRATED_OPTION,
  reference: '',
  expiresAt: '',
};

export default function IndicatorForm({ types, severities, onSaved, onCancel }) {
  const typeList = Array.isArray(types) ? types.filter((t) => t && t.type) : [];
  const severityList = Array.isArray(severities) ? severities : [];

  const [form, setForm] = useState({ ...EMPTY, type: typeList.length ? typeList[0].type : '' });
  const [errors, setErrors] = useState(null);
  const [message, setMessage] = useState(null);
  const [saving, setSaving] = useState(false);

  const selected = typeList.find((t) => t.type === form.type) || null;

  function set(field, v) {
    setForm((prev) => ({ ...prev, [field]: v }));
  }

  async function submit(e) {
    e.preventDefault();
    if (saving) return;
    setErrors(null);
    setMessage(null);
    setSaving(true);
    try {
      const res = await fetch('/api/indicators', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        // ⛔ BUILT BY THE PURE MODULE so the real validator can be run
        // against it in a test. An empty optional field becomes `null`, never
        // `''` — an unrated severity above all, because a sentinel string
        // would look like a rating the matcher cannot rank.
        body: JSON.stringify(createBodyFrom(form)),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        // ⛔ A 409 IS A NAMED CONFLICT, NOT A TRANSIENT ERROR, AND IS NEVER
        // RETRIED. The duplicate-value refusal names the indicator that already
        // holds the value, which is the information the operator needs; a
        // generic "failed to save" would send them to add it again.
        setErrors(data && data.errors ? data.errors : null);
        setMessage(
          (data && (data.error || data.reason))
          || `The indicator was not created (HTTP ${res.status}).`
        );
        return;
      }
      if (typeof onSaved === 'function') onSaved();
    } catch (err) {
      setMessage(
        (err && err.message)
        || 'The indicator was not created and the reason could not be read.'
      );
    } finally {
      setSaving(false);
    }
  }

  if (typeList.length === 0) {
    // ⛔ NO SELECTOR RATHER THAN A FREE-TEXT TYPE BOX. A typed type would be
    // stored, counted as armed and never matched — the exact shape of bug B1.
    return (
      <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: 'var(--unmeasured)' }}>
        The list of indicator types could not be read, so nothing can be added
        safely. An indicator of a type the matcher cannot file would be stored,
        counted as armed, and never match.
      </p>
    );
  }

  const claimed = new Set([
    'type', 'indicator_type', 'indicatorType',
    'value',
    'label',
    'severity',
    'reference',
    'expiresAt', 'expires_at',
  ]);
  const leftover = unclaimedFormErrors(errors, claimed);

  const typeError = formErrorFor(errors, 'type', ['indicator_type', 'indicatorType']);
  const valueError = formErrorFor(errors, 'value');
  const severityError = formErrorFor(errors, 'severity');
  const expiryError = formErrorFor(errors, 'expiresAt', ['expires_at']);
  const labelError = formErrorFor(errors, 'label');
  const referenceError = formErrorFor(errors, 'reference');

  return (
    <form onSubmit={submit}>
      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-type">Type</label>
        <select
          id="indicator-type"
          className="select"
          value={form.type}
          onChange={(e) => set('type', e.target.value)}
        >
          {typeList.map((t) => (
            <option key={t.type} value={t.type}>{t.label || t.type}</option>
          ))}
        </select>
        {/* ⛔ THE HELP AND THE EXAMPLE COME FROM THE ENGINE'S OWN META, so what
            the form promises about a type cannot drift from what the matcher
            does with it. */}
        {selected && selected.help && <span style={HINT_STYLE}>{selected.help}</span>}
        {selected && selected.example && (
          <span style={HINT_STYLE}>
            Example: <code style={{ fontFamily: 'var(--font-mono)' }}>{selected.example}</code>
          </span>
        )}
        {selected && Array.isArray(selected.matchedFields) && selected.matchedFields.length > 0 && (
          <span style={HINT_STYLE}>
            Matched against: {selected.matchedFields.join(', ')}.
          </span>
        )}
        {typeError && <span style={ERROR_STYLE}>{typeError}</span>}
      </div>

      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-value">Value</label>
        <input
          id="indicator-value"
          className="input"
          value={form.value}
          required
          autoComplete="off"
          spellCheck="false"
          onChange={(e) => set('value', e.target.value)}
        />
        <span style={HINT_STYLE}>
          Stored as you type it and matched on a normalised copy. A value the
          matcher cannot normalise is refused here rather than stored, because a
          stored one would be counted as armed and would never match.
        </span>
        {valueError && <span style={ERROR_STYLE}>{valueError}</span>}
      </div>

      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-label">Label</label>
        <input
          id="indicator-label"
          className="input"
          value={form.label}
          autoComplete="off"
          onChange={(e) => set('label', e.target.value)}
        />
        <span style={HINT_STYLE}>Optional. What this indicator is, in your own words.</span>
        {labelError && <span style={ERROR_STYLE}>{labelError}</span>}
      </div>

      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-severity">Severity</label>
        <select
          id="indicator-severity"
          className="select"
          value={form.severity}
          onChange={(e) => set('severity', e.target.value)}
        >
          <option value={SEVERITY_UNRATED_OPTION}>Unrated — nobody published one</option>
          {severityList
            .filter((s) => s !== null && s !== undefined && s !== '')
            .map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
        </select>
        <span style={HINT_STYLE}>
          Left unrated unless you set one. SecVault does not infer a severity for
          an indicator.
        </span>
        {severityError && <span style={ERROR_STYLE}>{severityError}</span>}
      </div>

      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-reference">Reference</label>
        <input
          id="indicator-reference"
          className="input"
          value={form.reference}
          autoComplete="off"
          onChange={(e) => set('reference', e.target.value)}
        />
        <span style={HINT_STYLE}>Optional. The advisory or report this came from.</span>
        {referenceError && <span style={ERROR_STYLE}>{referenceError}</span>}
      </div>

      <div style={FIELD_STYLE}>
        <label style={LABEL_STYLE} htmlFor="indicator-expires">Expires</label>
        <input
          id="indicator-expires"
          className="input"
          type="date"
          value={form.expiresAt}
          onChange={(e) => set('expiresAt', e.target.value)}
        />
        <span style={HINT_STYLE}>
          Optional. Left empty the indicator never expires. Expiry is evaluated
          when the matcher loads the list, so there is no job that can forget to
          run it.
        </span>
        {expiryError && <span style={ERROR_STYLE}>{expiryError}</span>}
      </div>

      {message && (
        <p style={{ ...ERROR_STYLE, marginTop: 0, marginBottom: 12 }} role="alert">
          {message}
        </p>
      )}
      {leftover.length > 0 && (
        <ul style={{ ...ERROR_STYLE, margin: '0 0 12px', paddingLeft: 18 }}>
          {leftover.map((t) => <li key={t}>{t}</li>)}
        </ul>
      )}

      <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
        <Button type="button" variant="secondary" onClick={onCancel} disabled={saving}>
          Cancel
        </Button>
        <Button type="submit" disabled={saving}>
          {saving ? 'Adding…' : 'Add indicator'}
        </Button>
      </div>
    </form>
  );
}
