// lib/smcTestResult.js
//
// The verdict for an SMC "Test Connectivity" response: what tone to render, what
// sentence to show, and which engine names the operator may name a device after.
//
// ── WHY THIS IS NOT INLINE IN DeviceForm.js ──────────────────────────────
// That is a client component, and this repository has no React test harness
// (package.json carries NO devDependencies, deliberately — `npm ci` runs on a
// firewall-management server). So a decision left inside it is assertable only
// as SOURCE TEXT, and CLAUDE.md records that shape of assertion passing over an
// inverted guard more than once. The decision here is the one this codebase gets
// wrong most often — a failed read rendered as an affirmative value — so it is
// extracted to where a test can exercise it.
//
// ⛔ THREE OUTCOMES, NOT TWO. The route returns `engineCount: null` when the SMC
// answered but its engine list could not be read, and the form previously
// rendered that as GREEN "Connected — 0 engines found" (`engineCount ?? 0`).
// That is a measured zero invented from a failed read, on the screen an operator
// uses to decide whether their SMC credentials work: "this SMC manages no
// engines" and "we could not ask this SMC what it manages" send a person to
// completely different places. `unmeasured` is hueless, as every other
// not-measured state in this product is.
//
// ⛔ ZERO IMPORTS, so a client bundle loads exactly the policy the server sent —
// the same contract lib/workItemAck.js and lib/licenceBanner.js hold.
//
// Pure: no DB, no clock, no I/O. Never throws.

'use strict';

const FALLBACK_OK = 'Connected';
const FALLBACK_BAD = 'Connection test failed';

/**
 * @param {object|null} data  the parsed POST /api/devices/test-smc body
 * @returns {{
 *   ok: boolean,
 *   tone: 'ok'|'bad'|'unmeasured',
 *   message: string,
 *   names: string[]|null,
 *   unnamedCount: number|null,
 *   allUnnamed: boolean
 * }}
 *   `names` is null when the engine list could not be read — NEVER [], which
 *   would read as "this SMC manages no engines".
 */
function describeSmcTest(data) {
  const d = data && typeof data === 'object' ? data : {};

  // ⛔ `=== true`, NEVER TRUTHY. The route only ever sends a real boolean, so
  // anything else is a malformed or truncated response — and a malformed response
  // must not read as "connected". `Boolean('yes-ish')` is true, which would
  // render a green success over a body nobody could parse. Fails closed.
  const ok = d.ok === true;

  if (!ok) {
    return {
      ok: false,
      tone: 'bad',
      message: typeof d.message === 'string' && d.message.trim() !== '' ? d.message : FALLBACK_BAD,
      names: null,
      unnamedCount: null,
      allUnnamed: false,
    };
  }

  // A count is only a count when it is a real finite number. `Number(null)` is 0
  // and 0 is finite, so a bare Number()/isFinite guard would convert "not
  // measured" into "no engines" — the exact trap CLAUDE.md records for
  // `maxDevices`.
  const counted = typeof d.engineCount === 'number' && Number.isFinite(d.engineCount);

  // Only an actual array is a measurement. `undefined` (an older server build
  // that does not send the field) must not become an empty list.
  const names = Array.isArray(d.engineNames)
    ? d.engineNames
        .filter((n) => typeof n === 'string' && n.trim() !== '')
        .map((n) => n.trim())
    : null;

  const message =
    typeof d.message === 'string' && d.message.trim() !== '' ? d.message : FALLBACK_OK;

  // Reachable, but we could not learn what it manages. Hueless.
  if (!counted) {
    return { ok: true, tone: 'unmeasured', message, names, unnamedCount: null, allUnnamed: false };
  }

  // Engines exist and NONE of them reported a name, so none can be matched to a
  // device by name. Distinct from an unreadable list and from an empty SMC.
  const allUnnamed = names !== null && names.length === 0 && d.engineCount > 0;

  // Counted but unlistable elements are reported rather than silently dropped —
  // a short list that looks complete is the more insidious failure.
  const unnamedCount =
    names !== null && d.engineCount > names.length ? d.engineCount - names.length : null;

  return { ok: true, tone: 'ok', message, names, unnamedCount, allUnnamed };
}

module.exports = { describeSmcTest };
