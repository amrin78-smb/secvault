import { NextResponse } from 'next/server';
import { loadScopeForSession, scopeSqlClause } from '../../../lib/deviceScope';
import { pool } from '../../../lib/db';
import { setCredential } from '../../../lib/credStore';
import { getProfilePlaintext, createProfile } from '../../../lib/credentialProfiles';
import { isValidUuid } from '../../../lib/apiUtils';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../auth/[...nextauth]/route';
import {
  isAdmin, can, forbiddenResponse, MANAGE_CREDENTIAL_PROFILES,
} from '../../../lib/rbac';
import { licenceBlockForNewDevice } from '../../../lib/productLicenseData';
import {
  VENDOR_META,
  VENDOR_SLUGS,
  CREDENTIAL_TYPES,
  resolveAccessMethod,
} from '../../../components/devices/vendorMeta';

export const dynamic = 'force-dynamic';

// Coerces a client-supplied port to a valid integer, or null. Never throws —
// mgmt_port / smc_port are nullable and old rows may not have them at all.
function coercePort(value) {
  if (value === undefined || value === null || value === '') return null;
  const n = Number(value);
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? n : null;
}

// GET /api/devices — list all devices with their latest known version attached.
// ⛔ SCOPE-AWARE (see lib/deviceScopeCoverage.js). An account restricted to a
// subset of the fleet gets exactly that subset here, narrowed in SQL rather
// than after the fact -- a JS filter over a full read would still have put
// every firewall's management address through the process that serves it.
export async function GET() {
  try {
    const session = await getServerSession(authOptions);
    const scope = await loadScopeForSession(session, pool);
    // ⛔ $1 is the FIRST free parameter here, and the clause is empty for an
    // unscoped account, so the unscoped query is byte-identical to the one
    // this route has always run.
    const { sql: scopeSql, params: scopeParams } = scopeSqlClause(scope, 'd.id', 1);
    const result = await pool.query(
      `SELECT d.*, dv.version_string, dv.model, dv.collected_at AS version_collected_at
       FROM devices d
       LEFT JOIN LATERAL (
         SELECT version_string, model, collected_at
         FROM device_versions
         WHERE device_versions.device_id = d.id
         ORDER BY collected_at DESC
         LIMIT 1
       ) dv ON true
       WHERE TRUE${scopeSql}
       ORDER BY d.name ASC`,
      scopeParams
    );
    return NextResponse.json(result.rows);
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to list devices' }, { status: 500 });
  }
}

// POST /api/devices — create a device. Credentials (if provided) are NEVER written
// to the devices table — they are routed through credStore.setCredential into the
// separately-encrypted device_credentials table, and never echoed back or logged.
//
// mgmt_method IS accepted from the client (fortinet/paloalto are user-selectable
// between api and ssh) but is never trusted: it must be a key of
// VENDOR_META[vendor].accessMethods or the request is rejected. An unsupported
// value would break adapter dispatch in lib/adapters/index.js. Absent → the
// vendor's defaultAccessMethod.
export async function POST(request) {
  const session = await getServerSession(authOptions);
  if (!isAdmin(session)) {
    return forbiddenResponse();
  }

  // ⛔ THE LICENSED UNIT IS A MONITORED FIREWALL, AND THIS IS THE ONLY PLACE
  // THE COUNT IS ENFORCED. Adding one more is refused when the subscription
  // does not cover it; nothing anywhere stops collecting from, assessing,
  // scoring or alerting on a firewall already in the inventory, in any licence
  // state. See monitoringAllowed() in lib/productLicense.js — a firewall that
  // silently stopped being assessed renders as the healthiest device on the
  // fleet, and billing must never be able to manufacture that.
  //
  // ⛔ AFTER the RBAC check, deliberately. "You may not do this" outranks
  // "this costs more": telling an operator to buy a bigger subscription for an
  // action their role was never going to permit is both wrong and a disclosure
  // of the commercial state to someone who cannot act on it.
  const licenceBlock = await licenceBlockForNewDevice(pool);
  if (licenceBlock) return NextResponse.json(licenceBlock.body, { status: licenceBlock.status });

  const body = await request.json().catch(() => ({}));
  const {
    name,
    vendor,
    mgmt_method,
    smc_host,
    smc_port,
    smc_domain,
    mgmt_ip,
    mgmt_port,
    allow_self_signed_ssl,
    site,
    asset_criticality,
    smc_api_key,
    credential,
    credential_type,
    credential_profile_id,
    save_as_profile_name,
  } = body || {};

  const vendorSlug = vendor || 'forcepoint';
  const meta = VENDOR_META[vendorSlug];
  if (!meta) {
    return NextResponse.json(
      { error: `vendor must be one of: ${VENDOR_SLUGS.join(', ')}` },
      { status: 400 }
    );
  }

  // Validate the requested access method against THIS vendor's accessMethods.
  // Reject rather than silently falling back: a client asking for ssh on a
  // vendor that has no ssh adapter should learn that now, not by way of a
  // connection attempt over the wrong transport later.
  if (mgmt_method !== undefined && mgmt_method !== null && !meta.accessMethods[mgmt_method]) {
    return NextResponse.json(
      {
        error: `mgmt_method '${mgmt_method}' is not supported by vendor '${vendorSlug}' — supported: ${Object.keys(
          meta.accessMethods
        ).join(', ')}`,
      },
      { status: 400 }
    );
  }
  const { method, config } = resolveAccessMethod(vendorSlug, mgmt_method);

  if (!name) {
    return NextResponse.json({ error: 'name is required' }, { status: 400 });
  }
  if (meta.connection === 'smc' && !smc_host) {
    return NextResponse.json({ error: 'name and smc_host are required' }, { status: 400 });
  }
  if (meta.connection === 'mgmt' && !mgmt_ip) {
    return NextResponse.json({ error: `mgmt_ip is required for vendor '${vendorSlug}'` }, { status: 400 });
  }

  // Resolve the credential to store (validated BEFORE the insert so a bad
  // credential_type / profile mismatch can never leave a half-created device
  // behind). Three input shapes, checked in order:
  //   credential_profile_id → apply a saved lib/credentialProfiles.js profile
  //   credential + credential_type → the generic manual-entry path
  //   smc_api_key → the original Forcepoint-only field, kept for backward compat
  // ⛔ A MONITORING-ONLY DEVICE TAKES NO CREDENTIAL, AND THE REFUSAL IS HERE —
  // BEFORE THE INSERT — FOR TWO MEASURED REASONS (found in the v2.236.0 bug
  // sweep, both CONFIRMED by execution against a real database):
  //
  //   1. `smc_api_key` HARDCODES `credType = 'smc_api'` rather than deriving it
  //      from `config`, so `POST {vendor:'juniper', smc_api_key:'…'}` returned
  //      201 and wrote a real encrypted credential onto a device defined as
  //      having none.
  //   2. `credential` + `credential_type` set `credType = config.credentialType`,
  //      which is NULL here, so `setCredential` hit `credential_type TEXT NOT
  //      NULL` and threw 23502 — AFTER the device INSERT had already committed,
  //      because there is no transaction. The operator saw "Failed to create
  //      device", retried, and got a DUPLICATE (there is no unique index on
  //      `devices.name`), having also consumed a licence slot.
  //
  // ⛔ IT REFUSES RATHER THAN IGNORING. Silently dropping a supplied credential
  // would leave the operator believing a management connection exists — the
  // exact belief `credentialShape: 'none'` was introduced to prevent.
  if (config.credentialShape === 'none'
      && (credential || smc_api_key || credential_profile_id)) {
    return NextResponse.json(
      {
        error: `vendor '${vendorSlug}' over '${method}' is monitoring-only: SecVault reads its `
          + 'logs and never connects to it, so it takes no credential. Remove the credential '
          + 'from this request, or choose a vendor and access method SecVault can collect from.',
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
          error: `Selected profile is a '${profile.credentialType}' credential, but ${vendorSlug}/${method} needs '${config.credentialType}'`,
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
    // The client's credential_type passes the CREDENTIAL_TYPES check above, but
    // the value actually STORED is derived server-side from (vendor, method).
    // A client claiming credential_type 'ssh' on an api device cannot make the
    // credStore row disagree with the adapter that will read it back.
    credType = config.credentialType;
  } else if (smc_api_key) {
    // Legacy Forcepoint-only field. Left hardcoded to 'smc_api' — identical to
    // the derived value for forcepoint, and unchanged for the live SMC device.
    credPlaintext = smc_api_key;
    credType = 'smc_api';
  }

  // The per-method defaultPort applies when the client omits the port. Only the
  // port field matching the VENDOR's connection type gets a default; the other
  // stays null (a forcepoint row has no mgmt_port, an mgmt row has no smc_port).
  //
  // ⛔ AND A MONITORING-ONLY METHOD STORES NO PORT AT ALL, WHICH THE ABSENT
  // `defaultPort` ALONE DID NOT ACHIEVE. `SYSLOG_ONLY_METHOD` declares
  // `defaultPort: null` and says why — "A port here would be written to
  // `mgmt_port` and would claim SecVault talks to something on it" — but that
  // only governs the DEFAULT. A client-supplied `mgmt_port: 443` was coerced
  // and stored verbatim on a firewall SecVault will never dial. Found in
  // review (v2.237.0); the form never sent one, so this is the API half.
  const noPort = config.credentialShape === 'none';
  const smcPortValue = noPort ? null : (
    meta.connection === 'smc' ? coercePort(smc_port) ?? config.defaultPort : coercePort(smc_port));
  const mgmtPortValue = noPort ? null : (
    meta.connection === 'mgmt' ? coercePort(mgmt_port) ?? config.defaultPort : coercePort(mgmt_port));

  try {
    const result = await pool.query(
      `INSERT INTO devices
        (name, vendor, mgmt_method, smc_host, smc_port, smc_domain, mgmt_ip, mgmt_port, allow_self_signed_ssl, site, asset_criticality)
       VALUES
        ($1, $2, $3, $4, $5, $6, $7, $8, COALESCE($9, true), $10, COALESCE($11, 'medium'))
       RETURNING *`,
      [
        name,
        vendorSlug,
        method,
        smc_host || null,
        smcPortValue,
        // Blank stays NULL. The adapter reports the "Shared Domain" fallback on
        // screen rather than storing it as though the operator had chosen it.
        (typeof smc_domain === 'string' && smc_domain.trim()) ? smc_domain.trim() : null,
        mgmt_ip || null,
        mgmtPortValue,
        allow_self_signed_ssl ?? null,
        site || null,
        asset_criticality || null,
      ]
    );
    const device = result.rows[0];

    if (credPlaintext) {
      await setCredential(device.id, credType, credPlaintext, pool);
    }

    // Optional "save these as a new profile for next time" — only meaningful
    // for freshly-typed credentials (usedExistingProfile means there was
    // nothing new to save). Best-effort: a failure here (most commonly a
    // duplicate name) must never fail the device creation that already
    // succeeded — surfaced as a `warning` field instead.
    let warning;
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
        warning = 'Device saved, but the credential profile was NOT created: writing to the '
          + 'shared credential library needs the Manage Credential Profiles capability, which '
          + 'only a Super Admin holds. The credential is stored on this device either way.';
      } else {
        try {
          const dupe = await pool.query('SELECT id FROM credential_profiles WHERE name = $1', [
            trimmedProfileName,
          ]);
          if (dupe.rows.length > 0) {
            warning = `Device saved, but a credential profile named "${trimmedProfileName}" already exists — not overwritten.`;
          } else {
            await createProfile({ name: trimmedProfileName, credentialType: credType, plaintext: credPlaintext }, pool);
          }
        } catch (err) {
          warning = `Device saved, but the credential profile could not be saved: ${err.message}`;
        }
      }
    }

    return NextResponse.json(warning ? { ...device, warning } : device, { status: 201 });
  } catch (err) {
    return NextResponse.json({ error: err.message || 'Failed to create device' }, { status: 500 });
  }
}
