import { NextResponse } from 'next/server';
import { loadScopeForSession, canSeeDevice, refusalMessage, scopesEmptiedByDeviceDeletion } from '../../../../lib/deviceScope';
import { pool } from '../../../../lib/db';
import { setCredential } from '../../../../lib/credStore';
import {
  MONITORING_ONLY_METHOD, refuseMonitoringOnlyConversion,
} from '../../../../lib/monitoringOnly';
import { getProfilePlaintext, createProfile } from '../../../../lib/credentialProfiles';
import { isValidUuid } from '../../../../lib/apiUtils';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import {
  isAdmin, can, forbiddenResponse, MANAGE_CREDENTIAL_PROFILES,
} from '../../../../lib/rbac';
import { enqueueJob } from '../../../../lib/engines/backgroundJobs';
import {
  VENDOR_META,
  VENDOR_SLUGS,
  CREDENTIAL_TYPES,
  resolveAccessMethod,
} from '../../../../components/devices/vendorMeta';

export const dynamic = 'force-dynamic';

// Whitelist of devices-table columns that PUT is allowed to update — keeps the
// dynamically-built SET clause safe even though column names are interpolated
// (values themselves are always parameterized).
// mgmt_method is in this list, but it is NEVER copied straight from the request
// body: it is destructured out of the body below and only ever re-assigned onto
// `rest` after being validated against VENDOR_META[vendor].accessMethods.
const UPDATABLE_FIELDS = [
  'name',
  'vendor',
  'mgmt_method',
  'mgmt_ip',
  'mgmt_port',
  'smc_host',
  'smc_port',
  'smc_domain',
  'allow_self_signed_ssl',
  'site',
  'asset_criticality',
  'active',
];

// Coerces a client-supplied port to a valid integer, or null. Never throws —
// mgmt_port / smc_port are nullable and old rows may not have them at all.
function coercePort(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

export async function GET(request, { params }) {
  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid device id' }, { status: 400 });
  }
  try {
    // ⛔ SCOPE-AWARE. The check happens BEFORE the row is returned, and a
    // device outside the scope answers 404 rather than 403.
    //
    // ⛔ 404, NOT 403, AND THAT IS DELIBERATE. A 403 on a specific id
    // confirms that id exists -- so an account restricted to two firewalls
    // could enumerate the rest of the estate by the difference between 403 and
    // 404. The refusal reason is still returned in the body for a legitimate
    // user's benefit; what is withheld is the EXISTENCE signal.
    const session = await getServerSession(authOptions);
    const scope = await loadScopeForSession(session, pool);
    if (!canSeeDevice(scope, params.id)) {
      return NextResponse.json(
        { error: 'Device not found', reason: refusalMessage(scope) },
        { status: 404 }
      );
    }
    const result = await pool.query('SELECT * FROM devices WHERE id = $1', [params.id]);
    if (result.rows.length === 0) {
      return NextResponse.json({ error: 'Device not found' }, { status: 404 });
    }
    return NextResponse.json(result.rows[0]);
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to load device' }, { status: 500 });
  }
}

// PUT /api/devices/[id] — updates device fields. Credentials are routed through
// credStore.setCredential rather than written to the devices table — the devices
// table must never hold plaintext credentials, and plaintext is never echoed back
// in the response or logged.
//
// Credential inputs:
//   { credential, credential_type }  — generic path (credential_type validated
//                                      against CREDENTIAL_TYPES, but the value
//                                      STORED is derived from vendor + method)
//   { smc_api_key }                  — legacy Forcepoint-only field, kept for
//                                      backward compatibility (maps to 'smc_api')
//
// mgmt_method is accepted but validated against VENDOR_META[vendor].accessMethods
// (400 if the vendor doesn't support it). The vendor used for that check is the
// one in the body when it is being changed, otherwise the device's stored vendor.
export async function PUT(request, { params }) {
  const session = await getServerSession(authOptions);
  if (!isAdmin(session)) {
    return forbiddenResponse();
  }

  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid device id' }, { status: 400 });
  }

  // ⛔ THE SCOPE CHECK BELONGS ON EVERY VERB, NOT JUST GET. v2.168.0 added it
  // to GET only, so a scoped account could read a firewall it was never
  // granted by sending PUT with an empty body — no field to update means no
  // UPDATE runs and the handler returns the full devices row, including
  // mgmt_ip and smc_host. The 404 GET goes to such lengths to produce was
  // defeated by the sibling verb in the same file. It could also MODIFY or
  // DELETE that firewall.
  //
  // ⛔ 404, not 403, for the same anti-enumeration reason as GET.
  const deviceScope = await loadScopeForSession(session, pool);
  if (!canSeeDevice(deviceScope, params.id)) {
    return NextResponse.json(
      { error: 'Device not found', reason: refusalMessage(deviceScope) },
      { status: 404 }
    );
  }
  const body = await request.json().catch(() => ({}));
  const {
    smc_api_key,
    credential,
    credential_type,
    credential_profile_id,
    save_as_profile_name,
    mgmt_method,
    ...rest
  } = body || {};

  let existing;
  try {
    // Load the row up front: the stored vendor/mgmt_method are needed to validate
    // a partial update, and this also 404s BEFORE any credential is written
    // (setCredential on a nonexistent device would otherwise write first and
    // fail the FK afterwards).
    const found = await pool.query('SELECT * FROM devices WHERE id = $1', [params.id]);
    if (found.rows.length === 0) {
      return NextResponse.json({ error: 'Device not found' }, { status: 404 });
    }
    existing = found.rows[0];
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to load device' }, { status: 500 });
  }

  // Validate vendor (if being updated); otherwise fall back to the stored vendor.
  if (rest.vendor !== undefined && !VENDOR_META[rest.vendor]) {
    return NextResponse.json(
      { error: `vendor must be one of: ${VENDOR_SLUGS.join(', ')}` },
      { status: 400 }
    );
  }
  const effectiveVendor = rest.vendor !== undefined ? rest.vendor : existing.vendor;
  const meta = VENDOR_META[effectiveVendor];
  if (!meta) {
    return NextResponse.json(
      { error: `stored vendor '${existing.vendor}' is not a supported vendor` },
      { status: 400 }
    );
  }

  if (mgmt_method !== undefined && mgmt_method !== null && !meta.accessMethods[mgmt_method]) {
    return NextResponse.json(
      {
        error: `mgmt_method '${mgmt_method}' is not supported by vendor '${effectiveVendor}' — supported: ${Object.keys(
          meta.accessMethods
        ).join(', ')}`,
      },
      { status: 400 }
    );
  }

  // ⛔ CONVERTING AN ALREADY-COLLECTED FIREWALL TO LOGS-ONLY IS REFUSED, AND
  // THE REFUSAL IS THE WHOLE REASON v2.237.0 IS SAFE.
  //
  // v2.237.0 added `syslog` to every managed vendor's accessMethods, which made
  // this PUT reachable for the first time: before it, `mgmt_method: 'syslog'`
  // was a 400 for all seven managed vendors because the key did not exist.
  //
  // ⛔ THIS ROUTE DELETES CREDENTIALS AND NOTHING ELSE. `device_versions`,
  // `device_configs`, `firewall_rules`, `device_cve_assessments`,
  // `audit_findings`, `rule_analysis_results`, `device_risk_history` and the
  // four `last_*` stamps on `devices` all survive — and `collectAndStore` then
  // skips the device FOR EVER, so none of it is ever refreshed. It is not
  // stale, it is FROZEN, and every engine keeps asserting it:
  //   • `versionMatcher.js` re-matches the frozen `device_versions` row on
  //     every 6-hour feed sync and re-stamps `last_cve_assessed_at = now()`,
  //     so the firewall reads "assessed 4 minutes ago" for ever;
  //   • `gatherPatchNow` raises "Patch CVE-… on FW" at `urgency: 'now'` and
  //     `work_act_now` MAILS it every 15 minutes, on the same page where
  //     MONITORING_ONLY_CLAIM says the firewall was never assessed;
  //   • `gatherComplianceFails` asserts `evidence: 'measured'` — the strongest
  //     grade — about a config nobody will collect again.
  // The firewall is upgraded six months later and SecVault still reports the
  // old version's CVEs with full confidence. That is this codebase's signature
  // bug with an alerting engine attached.
  //
  // ⛔ REFUSED RATHER THAN PURGED, for two reasons. A multi-table cascade
  // delete does not belong in a metadata PUT, and the collected history is
  // REAL — it was true when it was collected, and throwing it away to permit a
  // one-field edit is destructive in the other direction. Deleting the device
  // and re-adding it log-only is the honest path and already cascades.
  //
  // ⛔ IT IS THE PRECEDENT THIS FORM ALREADY SETS. The vendor dropdown is
  // LOCKED in edit mode for the same class of reason ("forces a vendor change
  // through device recreation instead"), and the asymmetry is the argument: a
  // refusal is recoverable in one more step, while a fabricated `act_now` CVE
  // alert about a frozen version cannot be unsent.
  //
  // ⛔ THE REVERSE IS ALLOWED AND MUST STAY ALLOWED. syslog -> a real transport
  // is MONITORING_ONLY_REMEDY itself ("Add a management connection to assess
  // this firewall"), and it strands nothing: a log-only device has no
  // collected evidence to freeze.
  const conversionRefusal = refuseMonitoringOnlyConversion(existing.mgmt_method, mgmt_method);
  if (conversionRefusal) {
    return NextResponse.json(conversionRefusal, { status: 409 });
  }

  // Which method this device will be on after the update:
  //  - explicit mgmt_method wins (already validated above)
  //  - a vendor change re-resolves the stored method against the NEW vendor
  //    (keeps it if supported, else the new vendor's default) — the old method
  //    may simply not exist on the new vendor
  //  - otherwise it is untouched
  let effectiveMethod;
  if (mgmt_method !== undefined && mgmt_method !== null) {
    effectiveMethod = mgmt_method;
    rest.mgmt_method = mgmt_method;
  } else if (rest.vendor !== undefined) {
    effectiveMethod = resolveAccessMethod(effectiveVendor, existing.mgmt_method).method;
    rest.mgmt_method = effectiveMethod;
  } else {
    effectiveMethod = resolveAccessMethod(effectiveVendor, existing.mgmt_method).method;
  }
  const { config } = resolveAccessMethod(effectiveVendor, effectiveMethod);

  if (rest.mgmt_port !== undefined) rest.mgmt_port = coercePort(rest.mgmt_port);
  if (rest.smc_port !== undefined) rest.smc_port = coercePort(rest.smc_port);

  // If the access method actually changed and the caller did not state a port,
  // move the port to the new method's default. Leaving the old one behind is the
  // exact trap this feature exists to close (an api→ssh switch keeping 443).
  // A port the caller DID supply is always respected.
  const methodChanged = rest.mgmt_method !== undefined && rest.mgmt_method !== existing.mgmt_method;
  if (methodChanged) {
    if (meta.connection === 'mgmt' && rest.mgmt_port === undefined) {
      rest.mgmt_port = config.defaultPort;
    }
    if (meta.connection === 'smc' && rest.smc_port === undefined) {
      rest.smc_port = config.defaultPort;
    }
  }

  // Resolve credential to store — validated before any write happens,
  // and (see the ⛔ note below) BEFORE the stale-credential cleanup DELETE
  // too, not just before setCredential's own write.
  // credential_profile_id applies a saved lib/credentialProfiles.js profile
  // (checked first); credential + credential_type is the generic manual-entry
  // path; smc_api_key is the original Forcepoint-only field.
  // ⛔ THE SAME REFUSAL AS POST, FOR THE SAME TWO REASONS. `smc_api_key`
  // hardcodes its credential type instead of deriving it from `config`, and
  // the generic `credential` path derives a NULL one — so without this an
  // operator could convert a device to monitoring-only and attach a credential
  // to it in the same call, or hit a NOT NULL violation after the row had
  // already been updated.
  if (config.credentialShape === 'none'
      && (credential || smc_api_key || credential_profile_id)) {
    return NextResponse.json(
      {
        // ⛔ `effectiveMethod`, NOT `method`. This read `${method}`, which is
        // declared NOWHERE in this handler — the PUT's binding is
        // `effectiveMethod` — so the refusal threw `ReferenceError: method is
        // not defined` from OUTSIDE any try block and became a 500. The
        // operator got an unexplained Internal Server Error instead of the
        // carefully-worded 400 beside it, on the branch whose entire job is to
        // explain a refusal. Nothing was written either way (the throw precedes
        // the cleanup DELETE and setCredential), so the invariant held and only
        // the explanation was lost.
        //
        // ⛔ SAME SHAPE AS THE v2.236.0 `NextResponse` BUG ONE ROUTE OVER,
        // which this file's sibling records: a monitoring-only guard that
        // crashes on exactly the branch it exists to serve. It was latent
        // because no UI sends a credential with this method, and v2.237.0 is
        // what made it plausible — `fortinet api -> syslog` became a one-field
        // edit. Found by review, reproduced by execution.
        error: `vendor '${effectiveVendor}' over '${effectiveMethod}' is monitoring-only: `
          + 'SecVault reads its logs and never connects to it, so it takes no credential.',
      },
      { status: 400 }
    );
  }

  let credPlaintext = null;
  let credType = null;
  let usedExistingProfile = false;
  if (credential_profile_id) {
    if (!isValidUuid(credential_profile_id)) {
      return NextResponse.json({ error: 'Invalid credential_profile_id' }, { status: 400 });
    }
    const profile = await getProfilePlaintext(credential_profile_id, pool);
    if (!profile) {
      return NextResponse.json({ error: 'Credential profile not found' }, { status: 400 });
    }
    if (profile.credentialType !== config.credentialType) {
      return NextResponse.json(
        {
          error: `Selected profile is a '${profile.credentialType}' credential, but ${effectiveVendor}/${effectiveMethod} needs '${config.credentialType}'`,
        },
        { status: 400 }
      );
    }
    credPlaintext = profile.plaintext;
    credType = config.credentialType;
    usedExistingProfile = true;
  } else if (credential) {
    if (!CREDENTIAL_TYPES.includes(credential_type)) {
      return NextResponse.json(
        { error: `credential_type must be one of: ${CREDENTIAL_TYPES.join(', ')}` },
        { status: 400 }
      );
    }
    credPlaintext = credential;
    // Derived server-side from (vendor, method) — the client's credential_type
    // is checked but never stored, so a rotate can't desync the credStore row
    // from the adapter that reads it.
    credType = config.credentialType;
  } else if (smc_api_key) {
    // Legacy Forcepoint-only field — unchanged behaviour for the live SMC device.
    credPlaintext = smc_api_key;
    credType = 'smc_api';
  }

  // ⛔ Bug fixed 2026-07-19, found in a follow-up bug sweep: a vendor and/or
  // mgmt_method change was accepted with no credential-cleanup step at all
  // when the caller didn't ALSO supply a fresh credential in the same
  // request (a legitimate call shape — the existing credential-rotation UI
  // never sends vendor/mgmt_method, but nothing stops a direct API call
  // from changing method without rotating credentials). credStore.
  // setCredential() only ever cleans up rows for the credential_type it is
  // actively writing — it never touches a device's OTHER credential_type
  // rows. Concrete failure: change a device from vendor=fortinet/
  // mgmt_method=ssh to vendor=paloalto/mgmt_method=ssh (both resolve to
  // credential_type 'ssh') with no new credential supplied — the adapter
  // dispatch changes to PaloaltoSshAdapter, but getCredential(deviceId,
  // 'ssh', pool) silently returns the STALE Fortinet SSH username/password,
  // which the new adapter would then try to use against a Palo Alto device.
  // Fixed: whenever the vendor or method actually changes, delete every
  // credential_type row for this device OTHER than the type the device will
  // need going forward (`config.credentialType`, already resolved above) —
  // this device can only ever need exactly one credential_type at a time,
  // so anything else is now-stale by definition. A credential supplied in
  // THIS same request for the new type is written afterwards by the
  // existing setCredential() call below, unaffected by this cleanup.
  //
  // ⛔ Bug fixed 2026-07-21, found in a bug-sweep pass: this cleanup DELETE
  // used to run BEFORE the credential_profile_id / credential resolution
  // block above was reached — so a request that changed vendor/mgmt_method
  // AND supplied a stale/invalid credential_profile_id would delete the
  // device's still-working old credential row, then 400 out of the
  // credential-validation block above, never reaching setCredential() to
  // write the new one. There is no transaction wrapping this handler (every
  // pool.query() call commits independently), so that DELETE was permanent
  // with no rollback — a device left with zero device_credentials rows,
  // discoverable only on the next Collect/Test failure. Fixed by moving the
  // credential-resolution block (which is the thing that can still 400)
  // above this DELETE, so every validation that can reject the request has
  // already run before anything destructive executes.
  // Tracks whether this request cleared out the device's stale credential
  // rows (vendor/method change) WITHOUT a replacement credential being
  // supplied in the same request — the caller-facing modal that only edits
  // vendor/mgmt_method (no credential fields) hits exactly this path, and
  // without a signal here the device silently ends up with zero usable
  // device_credentials rows until someone separately visits Rotate
  // Credentials. Surfaced via the `warning` field on the response below.
  let credentialCleared = false;
  if (methodChanged || (rest.vendor !== undefined && rest.vendor !== existing.vendor)) {
    try {
      // ⛔ `credential_type <> NULL` IS NULL, NOT TRUE, SO THIS DELETED NOTHING
      // FOR A MONITORING-ONLY TARGET — measured against a real database:
      // `DELETE 0`, with the previous vendor's encrypted SSH credential left
      // intact on a device now defined as having none. That is the SAME
      // staleness class the 2026-07-18 comment above this block records as
      // fixed, re-opened by `credentialType: null`.
      //
      // ⛔ For a monitoring-only target EVERY credential is stale, because the
      // new state has no credential type at all — so the predicate is dropped
      // rather than compared against NULL.
      const del = config.credentialType === null
        ? await pool.query(
          'DELETE FROM device_credentials WHERE device_id = $1', [params.id])
        : await pool.query(
          'DELETE FROM device_credentials WHERE device_id = $1 AND credential_type <> $2',
          [params.id, config.credentialType]);
      // ⛔ FROM THE ROWCOUNT, NOT FROM "we did not supply a replacement". This
      // flag drives a response warning that says the stored credential "was
      // removed"; asserting that after a DELETE 0 told the operator a thing
      // that had not happened, on the same call where the credential in fact
      // survived — both halves false at once.
      if (!credPlaintext) {
        credentialCleared = del.rowCount > 0;
      }
    } catch (err) {
      return NextResponse.json(
        { error: `Failed to clean up stale credentials for the new vendor/method: ${err.message}` },
        { status: 500 }
      );
    }
  }

  // ⛔ Bug fixed 2026-07-18, found in a bug-sweep pass: a VENDOR change (not
  // just a method change within the same vendor) left the previous vendor's
  // network_objects/object_analysis_results rows behind indefinitely — the
  // same staleness class as the device_credentials gap fixed above, just
  // never given the same treatment for this newer feature. Gated on vendor
  // specifically, not methodChanged: switching transport within the SAME
  // vendor (e.g. fortinet api -> fortinet ssh) doesn't invalidate what an
  // object catalog fundamentally IS, only a genuine vendor change does
  // (Fortinet's addrgrp concept has no meaningful relationship to Palo
  // Alto's address-group). object_analysis_results cascades automatically
  // via its ON DELETE CASCADE FK on network_objects.id — no separate
  // DELETE needed for that table. Best-effort: unlike the credential
  // cleanup above, a failure here must not block the update (a device
  // record change is not itself invalid just because a lower-stakes,
  // non-secret, next-pull-self-correcting table failed to clear).
  if (rest.vendor !== undefined && rest.vendor !== existing.vendor) {
    try {
      await pool.query('DELETE FROM network_objects WHERE device_id = $1', [params.id]);
    } catch (err) {
      console.warn(`[devices/${params.id}] failed to clear stale network_objects after vendor change: ${err.message}`);
    }
  }

  try {
    if (credPlaintext) {
      await setCredential(params.id, credType, credPlaintext, pool);
    }

    const updates = Object.keys(rest).filter((key) => UPDATABLE_FIELDS.includes(key));

    if (updates.length > 0) {
      const setClauses = updates.map((key, i) => `${key} = $${i + 2}`);
      const values = updates.map((key) => rest[key]);
      await pool.query(
        `UPDATE devices SET ${setClauses.join(', ')}, updated_at = now() WHERE id = $1`,
        [params.id, ...values]
      );
    } else if (credPlaintext) {
      await pool.query('UPDATE devices SET updated_at = now() WHERE id = $1', [params.id]);
    }

    // Optional "save these as a new profile for next time" — only meaningful
    // for freshly-typed credentials (usedExistingProfile means there was
    // nothing new to save). Best-effort: a failure here (most commonly a
    // duplicate name) must never fail the rotation that already succeeded —
    // surfaced as a `warning` field instead.
    let warning;
    if (credentialCleared) {
      warning = `Vendor/access method changed — the device's stored credential (for the previous method) was removed and no replacement was supplied. This device will fail Test Connectivity/Collect Now until a new credential is set via Rotate Credentials.`;
    }
    const trimmedProfileName = typeof save_as_profile_name === 'string' ? save_as_profile_name.trim() : '';
    if (trimmedProfileName && credPlaintext && !usedExistingProfile) {
      // ⛔ `manage_credential_profiles` IS CHECKED HERE, NOT AT THE TOP OF THE
      // HANDLER, BECAUSE THIS BRANCH EXERCISES A DIFFERENT AUTHORITY FROM THE
      // REST OF THE ROUTE. The handler is gated on MANAGE_DEVICES, which
      // `admin` holds — correct for adding or editing a firewall. But
      // `save_as_profile_name` writes a row into `credential_profiles`, the
      // SHARED library whose four direct surfaces are ALL gated on
      // MANAGE_CREDENTIAL_PROFILES (super_admin only), and lib/rbac.js states
      // that capability deliberately covers CREATE as well as update and
      // delete — "editing a credential profile lets you replace and therefore
      // control its stored secret". So this was a side door: an `admin` could
      // create a library profile it is denied any direct route to, selectable
      // by `credential_profile_id` on every later device call, listed in the
      // Super Admin's own panel as if curated there, and surviving the
      // device's deletion. Found by the 2026-11-13 authorisation sweep.
      //
      // ⛔ IT REFUSES THE PROFILE, NOT THE DEVICE. The device write has already
      // succeeded and `admin` was fully entitled to it; failing the whole
      // request would deny a capability they hold in order to protect one they
      // do not. That is the same call the duplicate-name and error paths below
      // already make — surface a `warning`, never throw.
      if (!can(session, MANAGE_CREDENTIAL_PROFILES)) {
        warning = 'Credential saved, but the profile was NOT created: writing to the shared '
          + 'credential library needs the Manage Credential Profiles capability, which only a '
          + 'Super Admin holds. The credential is stored on this device either way.';
      } else {
        try {
          const dupe = await pool.query('SELECT id FROM credential_profiles WHERE name = $1', [
            trimmedProfileName,
          ]);
          if (dupe.rows.length > 0) {
            warning = `Credential saved, but a profile named "${trimmedProfileName}" already exists — not overwritten.`;
          } else {
            await createProfile({ name: trimmedProfileName, credentialType: credType, plaintext: credPlaintext }, pool);
          }
        } catch (err) {
          warning = `Credential saved, but the profile could not be saved: ${err.message}`;
        }
      }
    }

    const result = await pool.query('SELECT * FROM devices WHERE id = $1', [params.id]);
    if (result.rows.length === 0) {
      return NextResponse.json({ error: 'Device not found' }, { status: 404 });
    }
    return NextResponse.json(
      warning ? { ...result.rows[0], warning, credentialCleared } : result.rows[0]
    );
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to update device' }, { status: 500 });
  }
}

// DELETE /api/devices/[id] — ENQUEUES a delete, it does not perform one.
//
// ⛔ It used to run `DELETE FROM devices WHERE id = $1` inline, and for any
// device with syslog history that statement could NEVER SUCCEED. It fired the
// ON DELETE SET NULL FK on `syslog_rollup_hourly`, whose unique key is UNIQUE
// NULLS NOT DISTINCT, so NULLing collided with the already-present unmatched-
// sender row for the same bucket: 23505, four minutes in, whole transaction
// rolled back. Meanwhile it rewrote 3.35M `syslog_events` rows while holding an
// exclusive lock on the `devices` row, which is the lock the collector needs to
// insert ANY event for that device — so log ingestion stalled behind a delete
// that was never going to finish. Full analysis and the staged fix:
// lib/engines/deviceDeletion.js.
//
// So: 202 + a job id, immediately. The engine worker runs the stages, the UI
// polls the job. Related rows still cascade — but at stage 3, by which time
// every large child population has already been cleared in bounded batches.
export async function DELETE(request, { params }) {
  const session = await getServerSession(authOptions);
  if (!isAdmin(session)) {
    return forbiddenResponse();
  }

  if (!isValidUuid(params.id)) {
    return NextResponse.json({ error: 'Invalid device id' }, { status: 400 });
  }

  // ⛔ THE SCOPE CHECK BELONGS ON EVERY VERB, NOT JUST GET. v2.168.0 added it
  // to GET only, so a scoped account could read a firewall it was never
  // granted by sending PUT with an empty body — no field to update means no
  // UPDATE runs and the handler returns the full devices row, including
  // mgmt_ip and smc_host. The 404 GET goes to such lengths to produce was
  // defeated by the sibling verb in the same file. It could also MODIFY or
  // DELETE that firewall.
  //
  // ⛔ 404, not 403, for the same anti-enumeration reason as GET.
  const deviceScope = await loadScopeForSession(session, pool);
  if (!canSeeDevice(deviceScope, params.id)) {
    return NextResponse.json(
      { error: 'Device not found', reason: refusalMessage(deviceScope) },
      { status: 404 }
    );
  }

  let device;
  try {
    // 404 before enqueuing: a job for a device that does not exist would be
    // claimed, run, find nothing, and report a success nobody asked for.
    const found = await pool.query('SELECT id, name FROM devices WHERE id = $1', [params.id]);
    if (found.rows.length === 0) {
      return NextResponse.json({ error: 'Device not found' }, { status: 404 });
    }
    device = found.rows[0];
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to load device' }, { status: 500 });
  }

  // ⛔ DELETING A FIREWALL CAN SILENTLY WIDEN SOMEBODY ELSE'S ACCESS.
  // `user_device_scopes.device_id` is ON DELETE CASCADE, and zero rows for a
  // user means UNSCOPED — sees the whole fleet. So removing the LAST firewall
  // in an account's scope does not narrow that account to nothing, it hands it
  // every remaining firewall, with no error and nothing on screen. An
  // administrator retiring one device would have granted an outside contractor
  // the rest of the estate.
  //
  // ⛔ REFUSED RATHER THAN REPAIRED. Rewriting the scope on their behalf means
  // guessing which firewalls that account should have had, and this route
  // cannot know. Naming the accounts and stopping is the only honest move; the
  // administrator fixes the scope, then deletes.
  //
  // ⛔ ONLY THE EMPTYING CASE IS REFUSED. Shrinking a scope from three
  // firewalls to two is exactly right — the device is gone and so is the grant.
  try {
    const emptied = await scopesEmptiedByDeviceDeletion(pool, params.id);
    if (emptied.length > 0) {
      const names = emptied.join(', ');
      return NextResponse.json(
        {
          error: `${device.name} is the only firewall granted to ${names}. Deleting it would `
            + 'leave those accounts with no device scope at all, which in SecVault means they '
            + 'would see EVERY firewall. Grant them a different firewall (or change their '
            + 'access) first, then delete this one.',
          blockedBy: 'device_scope',
          accounts: emptied,
        },
        { status: 409 }
      );
    }
  } catch (err) {
    // ⛔ A FAILED READ REFUSES THE DELETE. We cannot tell whether this deletion
    // would widen someone's access, and a delete is irreversible — so the one
    // safe answer is to not do it yet. This is the opposite call from the
    // licence guard, and for the opposite reason: that one is billing, this one
    // is authorisation.
    return NextResponse.json(
      {
        error: 'Could not check whether any account is restricted to this firewall, so the '
          + 'deletion was not attempted. Try again; if it persists, this is a fault to report.',
        blockedBy: 'device_scope_unreadable',
      },
      { status: 503 }
    );
  }

  try {
    const { job, created } = await enqueueJob(pool, {
      jobType: 'device_delete',
      deviceId: params.id,
      requestedBy: (session && session.user && (session.user.name || session.user.email)) || null,
      detail: `Queued: delete ${device.name}`,
    });
    if (!job) {
      // enqueueJob returns a null job only if the row vanished between the
      // conflicting insert and the read-back. Not an outcome to paper over.
      return NextResponse.json(
        { error: 'Could not queue the delete, and could not find an existing one. Nothing was deleted.' },
        { status: 500 }
      );
    }
    return NextResponse.json(
      {
        ok: true,
        queued: true,
        created,
        job,
        // ⛔ `created:false` is not an error — it means a delete for this device
        // was ALREADY queued or running and the caller is being handed that one
        // to poll, rather than a second doomed job. See the partial unique index
        // uq_background_jobs_live.
        message: created
          ? 'Delete queued. The engine worker will run it; poll the job for progress.'
          : 'A delete for this device is already in progress — returning that job.',
      },
      { status: 202 }
    );
  } catch (err) {
    // 42P01 = the background_jobs table has not been migrated onto this server
    // yet. Say that, rather than a generic 500 — and above all do not fall back
    // to the old inline DELETE, which is the bug this route exists to fix.
    if (err && err.code === '42P01') {
      return NextResponse.json(
        {
          error:
            'The background job queue (background_jobs) does not exist on this server yet. Run lib/migrate.js — Update-SecVault.ps1 does this at step 5. Nothing was deleted.',
        },
        { status: 503 }
      );
    }
    return NextResponse.json({ error: err.message || 'Failed to queue device delete' }, { status: 500 });
  }
}
