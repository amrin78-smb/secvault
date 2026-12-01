// components/indicators/indicatorRows.js
//
// The reading half of the indicator watchlist surface: one place that turns a
// database row into the shape the table and the hit list render, and one place
// that decides what an ABSENT field means.
//
// ⛔ WHY THIS IS A MODULE AND NOT INLINE IN THE TABLE. Every field below is
// tri-state, and the dangerous answer is always the same one: a count that was
// never read rendering as `0`. `indicator_hits.hit_count` is a real count, a
// real zero is a real zero, and a MISSING `hitCount` means the projection did
// not carry it — those are three facts and two of them look identical once a
// cell has printed `0`. Deciding that in one place is the only way a test can
// pin it.
//
// ⛔ IT READS BOTH SPELLINGS OF EVERY FIELD, DELIBERATELY. The data layer
// projects `threat_indicators` and `indicator_hits`, whose columns are
// snake_case (`indicator_type`, `is_enabled`, `last_seen_at`), while the two
// derived figures are specified camelCase (`hitCount`, `lastSeenAt`). A reader
// that accepted only one spelling would render an em-dash over a value that was
// present under the other name — a fabricated gap, which is the same class of
// defect as a fabricated zero pointing the other way. `firstDefined` is
// therefore the only accessor used below, and it stops at the first key that is
// actually present rather than at the first truthy one, so a real `false` or a
// real `0` wins over a later alias.

/**
 * The first key that is PRESENT on the row, not the first that is truthy.
 *
 * ⛔ `undefined` means "this row does not carry the field at all"; `null` means
 * "the field is there and the database says unknown". Both reach the caller as
 * `undefined`/`null` respectively, because the two have different sentences.
 */
function firstDefined(row, keys) {
  if (!row || typeof row !== 'object') return undefined;
  for (const k of keys) {
    if (Object.prototype.hasOwnProperty.call(row, k)) return row[k];
  }
  return undefined;
}

/**
 * A count, or `null` for NOT MEASURED. Never `0` for an absent field.
 *
 * ⛔ A real, earned zero survives: `0` is finite, so it is returned as `0`. It
 * is `undefined`, `null`, a non-finite number and an unparseable string that
 * collapse to `null`. `Number(null)` is 0 and 0 is finite, which is the exact
 * trap `maxDevices` and `ensureSpace` already record in this repo, so the
 * null/undefined test runs BEFORE the numeric one rather than after it.
 */
function countOrNull(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'boolean') return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

/** A timestamp-ish value, or null. Never coerced to a Date here: TimeAgo owns that. */
function stampOrNull(raw) {
  if (raw === undefined || raw === null || raw === '') return null;
  return raw;
}

/** A string, trimmed, or null. An empty string is an absence, not a value. */
function textOrNull(raw) {
  if (raw === undefined || raw === null) return null;
  const s = String(raw).trim();
  return s === '' ? null : s;
}

/**
 * ⛔ `is_enabled` IS `NOT NULL DEFAULT TRUE` IN THE SCHEMA, SO A MISSING ONE IS
 * A PROJECTION GAP AND NOT A DISABLED INDICATOR. Reading an absent column as
 * `false` would report every indicator on the list as switched off — a whole
 * watchlist rendered inert by a missing `SELECT` column, with nothing on screen
 * saying the field was never read. `null` is the third answer and the table
 * renders it as unknown.
 */
function boolOrNull(raw) {
  if (raw === undefined || raw === null) return null;
  if (typeof raw === 'boolean') return raw;
  if (raw === 't' || raw === 'true' || raw === 1 || raw === '1') return true;
  if (raw === 'f' || raw === 'false' || raw === 0 || raw === '0') return false;
  return null;
}

/**
 * One row of `threat_indicators` plus its two derived figures.
 *
 * @param {object} row
 * @returns {object} the fields this surface renders, every one tri-state.
 */
export function normaliseIndicatorRow(row) {
  return {
    id: textOrNull(firstDefined(row, ['id'])),
    type: textOrNull(firstDefined(row, ['type', 'indicator_type', 'indicatorType'])),
    value: textOrNull(firstDefined(row, ['value'])),
    valueNormalised: textOrNull(
      firstDefined(row, ['valueNormalised', 'value_normalised'])
    ),
    label: textOrNull(firstDefined(row, ['label'])),
    source: textOrNull(firstDefined(row, ['source'])),
    reference: textOrNull(firstDefined(row, ['reference'])),
    // ⛔ NULL SEVERITY IS "UNRATED" AND MUST NEVER BE DEFAULTED. The schema
    // comment says so in terms: nobody published one. Filling in `medium` here
    // would invent a rating on an operator's behalf.
    severity: textOrNull(firstDefined(row, ['severity'])),
    enabled: boolOrNull(firstDefined(row, ['enabled', 'is_enabled', 'isEnabled'])),
    // ⛔ NULL `expires_at` IS "NO EXPIRY", which is a real and common setting —
    // not an unread field. The two are indistinguishable from a row alone, so
    // the table says "no expiry" and never "unknown"; a row that could not be
    // read at all does not reach here, because the whole read fails loudly.
    expiresAt: stampOrNull(firstDefined(row, ['expiresAt', 'expires_at'])),
    createdBy: textOrNull(firstDefined(row, ['createdBy', 'created_by'])),
    createdAt: stampOrNull(firstDefined(row, ['createdAt', 'created_at'])),
    hitCount: countOrNull(firstDefined(row, ['hitCount', 'hit_count'])),
    lastSeenAt: stampOrNull(firstDefined(row, ['lastSeenAt', 'last_seen_at'])),
  };
}

/** One row of `indicator_hits`, with whatever device name the join carried. */
export function normaliseHitRow(row) {
  const deviceId = textOrNull(firstDefined(row, ['deviceId', 'device_id']));
  return {
    id: textOrNull(firstDefined(row, ['id'])),
    indicatorId: textOrNull(firstDefined(row, ['indicatorId', 'indicator_id'])),
    deviceId,
    deviceName: textOrNull(firstDefined(row, ['deviceName', 'device_name'])),
    indicatorValue: textOrNull(
      firstDefined(row, ['indicatorValue', 'indicator_value'])
    ),
    indicatorType: textOrNull(
      firstDefined(row, ['indicatorType', 'indicator_type'])
    ),
    indicatorLabel: textOrNull(
      firstDefined(row, ['indicatorLabel', 'indicator_label'])
    ),
    matchedField: textOrNull(firstDefined(row, ['matchedField', 'matched_field'])),
    observedValue: textOrNull(firstDefined(row, ['observedValue', 'observed_value'])),
    srcIp: textOrNull(firstDefined(row, ['srcIp', 'src_ip'])),
    // ⛔ NULL `src_user` MEANS THE VENDOR REPORTED NONE, NOT "no user". The
    // column comment in the schema says exactly that, so the cell is an
    // em-dash with that reason and never a blank that reads as nobody.
    srcUser: textOrNull(firstDefined(row, ['srcUser', 'src_user'])),
    dstIp: textOrNull(firstDefined(row, ['dstIp', 'dst_ip'])),
    action: textOrNull(firstDefined(row, ['action'])),
    logClass: textOrNull(firstDefined(row, ['logClass', 'log_class'])),
    hitDate: stampOrNull(firstDefined(row, ['hitDate', 'hit_date'])),
    hitCount: countOrNull(firstDefined(row, ['hitCount', 'hit_count'])),
    firstSeenAt: stampOrNull(firstDefined(row, ['firstSeenAt', 'first_seen_at'])),
    lastSeenAt: stampOrNull(firstDefined(row, ['lastSeenAt', 'last_seen_at'])),
  };
}

/**
 * ⛔ A HIT WITH NO `device_id` IS A REAL GRAIN MEMBER, NOT A BUG. It is an
 * unmanaged firewall logging to us: the collector stores such an event rather
 * than dropping it, because "dropping it would make the fleet look quieter than
 * it is". So the row is shown, it is counted, and it is NEVER given an invented
 * device name — the same refusal `fetchOpenIngestDrop` makes about naming one
 * device for an item that spans three.
 *
 * ⛔ IT IS ALSO NOT A GAP IN OUR COLLECTION. We read the event perfectly well;
 * what is missing is an inventory row to attribute it to. It is therefore
 * hueless rather than amber, and the sentence names the next step.
 */
export const UNATTRIBUTED_TEXT = 'Not attributed to a managed firewall';
export const UNATTRIBUTED_REASON =
  'This firewall sends syslog to SecVault but is not in the inventory, so the '
  + 'match is recorded against no device. The sender is listed under '
  + 'Firewalls → Discovered.';

export function hitAttribution(hit) {
  if (!hit || hit.deviceId === null || hit.deviceId === undefined) {
    return { attributed: false, text: UNATTRIBUTED_TEXT, reason: UNATTRIBUTED_REASON };
  }
  if (hit.deviceName) return { attributed: true, text: hit.deviceName, reason: null };
  // Attributed to a device whose NAME the join did not carry. The id is the
  // evidence; printing nothing would read as unattributed, which is a
  // different fact.
  return {
    attributed: true,
    text: hit.deviceId,
    reason: 'This match is attributed to a firewall in the inventory, but its '
      + 'name was not read with the row.',
  };
}

/**
 * The armed-state sentence's appearance, keyed on the ENGINE'S STATE.
 *
 * ⛔ THE STATE DECIDES THE COLOUR, NOT THE TONE, AND THAT IS ONE SOURCE RATHER
 * THAN TWO. `describeArmedState` returns a `tone` as well, but two independent
 * inputs to one appearance is how a gap ends up wearing a severity: a future
 * tone this table does not know would fall through to a default, and the
 * default that matters most — `unknown`, which means a count could not be read
 * — must be HUELESS whatever accompanies it. The four states are frozen in the
 * contract, so keying on them cannot drift, and an UNRECOGNISED state is
 * hueless too rather than being given the benefit of the doubt.
 *
 * ⛔ NOTHING HERE IS GREEN. An armed watchlist is not good news and an empty one
 * is not bad news; both are statements about configuration. Green on `armed`
 * would read as "the fleet is clean", which is the one thing this surface may
 * never say.
 */
const ARMED_STATE_COLOR = {
  // Rows exist and at least one is live. Ordinary body text: a fact, not a verdict.
  armed: 'var(--text-secondary)',
  // Nobody has added an indicator. Informational — the feature is unused, and
  // that is a choice somebody has not yet made rather than a fault.
  empty: 'var(--text-secondary)',
  // ⛔ THE ONE STATE WORTH FLAGGING. Indicators were added and every one of them
  // is switched off or expired, so the list LOOKS populated and matches nothing.
  // Amber as TEXT takes the contrast-safe counterpart, never the raw ramp.
  none_armed: 'var(--tint-warn-fg)',
  // A count could not be read. Hueless by construction.
  unknown: 'var(--unmeasured)',
};

export function armedStateColor(state) {
  return ARMED_STATE_COLOR[state] || 'var(--unmeasured)';
}

/**
 * Has this indicator's expiry passed?
 *
 * ⛔ AN UNREADABLE `expires_at` FALLS CLOSED TO EXPIRED, AND SAYS SO. That is
 * the matcher's own rule — it drops an expired indicator at LOAD time and an
 * unreadable expiry is treated as expired there — so the surface must agree with
 * it or the table would show an indicator as armed that the collector has
 * already dropped. `readable: false` is what carries the difference: the row is
 * expired AND the date could not be read, which are two facts and the second is
 * a fault worth seeing.
 *
 * ⛔ IT TAKES `now` RATHER THAN CALLING THE CLOCK. The page resolves one `now`
 * for the whole render, so every row and the armed-state sentence agree; and a
 * component that read the clock itself would disagree between the server render
 * and the browser's hydration of it.
 *
 * @param {*} expiresAt  the stored value. `null` means NO EXPIRY, which is a
 *   real setting and not an absence.
 * @param {number|Date} now
 * @returns {{expires: boolean, expired: boolean, readable: boolean}}
 */
export function indicatorExpiry(expiresAt, now) {
  if (expiresAt === null || expiresAt === undefined || expiresAt === '') {
    return { expires: false, expired: false, readable: true };
  }
  const at = expiresAt instanceof Date ? expiresAt.getTime() : Date.parse(String(expiresAt));
  if (!Number.isFinite(at)) {
    return { expires: true, expired: true, readable: false };
  }
  const t = now instanceof Date ? now.getTime() : Number(now);
  if (!Number.isFinite(t)) {
    // ⛔ No usable clock is not "not expired". The same direction as above: the
    // safe answer on a matching question is the one that claims LESS reach.
    return { expires: true, expired: true, readable: false };
  }
  return { expires: true, expired: at <= t, readable: true };
}

/**
 * ⛔ "Not armed" and "we could not read the list" are opposite facts, so the
 * em-dash reason differs. Exported so the table and the tiles cannot word the
 * same gap two ways.
 */
export const COUNT_UNREADABLE_REASON =
  'SecVault could not read this count. It is not zero — no figure was measured.';
export const HITS_UNREADABLE_REASON =
  'SecVault could not read the recorded matches. This is not a statement that '
  + 'there are none.';

/**
 * Which of the four row states an indicator is in.
 *
 * ⛔ `enabled === null` IS A PROJECTION GAP, NOT A DISABLED INDICATOR. The
 * column is `NOT NULL DEFAULT TRUE`, so an absent one means nobody read it —
 * and reporting that as "Disabled" would show a whole armed watchlist as
 * switched off with nothing on screen saying the field was never read. `null`
 * here is the fourth answer the table renders with the hatch.
 *
 * ⛔ DISABLED OUTRANKS EXPIRED, deliberately: a switched-off indicator is off
 * whatever its date says, and showing the date's verdict instead would hide the
 * only state an operator can change from this page.
 *
 * @returns {'armed'|'disabled'|'expired'|'expiry_unreadable'|null}
 */
export function rowStateOf(row) {
  if (!row || row.enabled === null || row.enabled === undefined) return null;
  if (row.enabled === false) return 'disabled';
  if (row.expiry && row.expiry.readable === false) return 'expiry_unreadable';
  if (row.expiry && row.expiry.expired) return 'expired';
  return 'armed';
}

/**
 * ⛔ THE 23503 EVIDENCE GUARD, AS A DECISION RATHER THAN A BRANCH BURIED IN A
 * CLICK HANDLER. `indicator_hits.indicator_id` is `ON DELETE RESTRICT`, so
 * deleting an indicator that has found something is refused by the database —
 * exercised live on production 2026-11-30, where the raw error named only
 * `indicator_hits_indicator_id_fkey`, an internal table nobody outside this repo
 * has heard of. That is why an app-level sentence is owed.
 *
 * ⛔ A 409 IS FINAL, NOT TRANSIENT: never retried, and never presented as a
 * temporary failure. The only thing offered is the other action — DISABLE —
 * which keeps both the indicator and the evidence it found.
 *
 * ⛔ THE API'S OWN SENTENCE WINS. A refusal this product worded twice would
 * eventually word it two ways, and only one of the two would be the one the
 * route can actually justify. The fallback below is used ONLY when the response
 * carried no sentence at all, and it still states the trade rather than saying
 * "failed".
 *
 * ⛔ A NON-409 IS NOT THIS CASE AND MUST NOT OFFER DISABLE. The proposal is
 * explicit that a different 23503 is a different fault; offering "disable
 * instead" for, say, a 403 would tell the operator a story about evidence when
 * the real answer is that they lack the capability.
 *
 * @param {number} status  the HTTP status.
 * @param {object|null} data  the parsed body, which may be empty.
 * @returns {{message: string, offerDisable: boolean}}
 */
export function deleteFailureRefusal(status, data) {
  const body = data && typeof data === 'object' ? data : {};
  const offerDisable = status === 409
    || body.offer === 'disable'
    || body.offerDisable === true;
  const sentence = typeof body.error === 'string' && body.error.trim() !== ''
    ? body.error
    : (typeof body.reason === 'string' && body.reason.trim() !== '' ? body.reason : null);
  if (sentence) return { message: sentence, offerDisable };
  if (status === 409) {
    return {
      message:
        'This indicator has recorded matches. They are evidence the raw logs can '
        + 'no longer reproduce, so it was not deleted — disable it instead to '
        + 'stop matching while keeping what it found.',
      offerDisable: true,
    };
  }
  return {
    message: `The indicator was not deleted (HTTP ${status}).`,
    offerDisable,
  };
}

/**
 * The server's refusal for one form field, whichever spelling it arrived under.
 *
 * ⛔ A REFUSAL THAT REACHES THE RESPONSE AND IS NOT RENDERED IS WORSE THAN NO
 * VALIDATION: the operator presses Create, nothing happens, and nothing says
 * why. The data layer's field names are not frozen in the same shape as the
 * database's columns, so the lookup is tolerant across the obvious aliases
 * rather than silently dropping a message whose key does not match.
 */
export function formErrorFor(errors, field, aliases = []) {
  if (!errors || typeof errors !== 'object') return null;
  for (const k of [field, ...aliases]) {
    const v = errors[k];
    if (v !== undefined && v !== null && String(v).trim() !== '') return String(v);
  }
  return null;
}

/**
 * Every refusal the server sent that no rendered field claimed.
 *
 * ⛔ IT IS SHOWN RATHER THAN DISCARDED. A message keyed on a field this form
 * does not render would otherwise vanish and the form would look as though it
 * had simply failed for no reason.
 */
export function unclaimedFormErrors(errors, claimed) {
  if (!errors || typeof errors !== 'object') return [];
  const owned = claimed instanceof Set ? claimed : new Set(claimed || []);
  return Object.keys(errors)
    .filter((k) => !owned.has(k))
    .filter((k) => errors[k] !== undefined && errors[k] !== null && String(errors[k]).trim() !== '')
    .map((k) => `${k}: ${errors[k]}`);
}

/**
 * The PATCH body that enables or disables one indicator.
 *
 * ⛔ `isEnabled` IS THE ONLY KEY THE ROUTE ACCEPTS, and a body carrying a second
 * spelling "to be safe" is refused OUTRIGHT: `updateIndicator`'s `PATCHABLE` map
 * rejects any field it does not name and the route answers 400 listing the
 * patchable set, so `{ enabled, is_enabled }` would break every enable and
 * disable on the page while looking more tolerant. The body is built here, and
 * exercised here, because a literal inside a click handler can only ever be
 * asserted against its source text.
 */
export const PATCH_ENABLED_KEY = 'isEnabled';

export function togglePatchFor(row) {
  return { [PATCH_ENABLED_KEY]: !(row && row.enabled === true) };
}

export function disablePatch() {
  return { [PATCH_ENABLED_KEY]: false };
}

/**
 * The POST body for a new indicator, built from the form's own fields.
 *
 * ⛔ IT IS BUILT HERE SO THE REAL VALIDATOR CAN BE RUN AGAINST IT. The engine's
 * `validateIndicatorInput` is the authority on what this surface may send, and a
 * body assembled inline in a submit handler can only be checked by reading the
 * source — which is how a field spelling drifts from the thing that validates it
 * and nobody notices until an operator presses the button.
 *
 * ⛔ AN EMPTY OPTIONAL FIELD BECOMES `null`, NEVER `''`. The columns are
 * nullable because the fact is absent; storing an empty string would make "no
 * label" and "a label somebody cleared" indistinguishable, and `severity` above
 * all must be `null` for UNRATED rather than a sentinel the matcher cannot rank.
 *
 * ⛔ ONE SPELLING PER FIELD. `validateIndicatorInput` REFUSES a body that names
 * two different indicator types under `type` and `indicatorType`, so sending
 * both aliases is not a hedge — it is a refusal waiting for the two to differ.
 */
export const SEVERITY_UNRATED_OPTION = '';

export function createBodyFrom(form) {
  const f = form && typeof form === 'object' ? form : {};
  const trimmedOrNull = (v) => {
    if (v === undefined || v === null) return null;
    const s = String(v).trim();
    return s === '' ? null : s;
  };
  return {
    type: f.type === undefined || f.type === null ? '' : String(f.type),
    value: f.value === undefined || f.value === null ? '' : String(f.value),
    label: trimmedOrNull(f.label),
    severity: f.severity === SEVERITY_UNRATED_OPTION || f.severity === undefined
      || f.severity === null
      ? null
      : f.severity,
    reference: trimmedOrNull(f.reference),
    expiresAt: trimmedOrNull(f.expiresAt),
  };
}
