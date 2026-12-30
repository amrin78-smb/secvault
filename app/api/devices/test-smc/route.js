// Named imports, matching the prior art in this route and every other API route
// that reaches a CommonJS lib module — Next's interop resolves these from
// `module.exports`'s literal keys.
import { login, logout, getEngines, probeAuthorizedRead } from '../../../../lib/adapters/forcepoint/smc';
import { describeDomain, scrubSecret } from '../../../../lib/adapters/forcepoint/smcProtocol';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import { isAdmin, forbiddenResponse } from '../../../../lib/rbac';

export const dynamic = 'force-dynamic';

// POST /api/devices/test-smc — test SMC connectivity BEFORE a device is saved (used by
// the "Add Device" form, which has no device id / stored credential yet). The API key
// is passed raw in the request body since there's no device row or credStore entry to
// look it up from. This route must NOT write anything to the database.
//
// ⛔ IT NOW LOGS IN, READS AND LOGS OUT (F5). It used to call GET /api and report
// `ok: true` on success — but the guide's own logon sequence reads that endpoint
// BEFORE authenticating, so it proved only that something was listening on the
// port. A wrong API key, a revoked API client or a client with no permissions all
// reported "Connected". Combined with the engine listing being requested at a path
// the SMC does not serve, a wrong key rendered as a green
// "Connected — SMC reachable, engine list could not be read".
export async function POST(request) {
  const session = await getServerSession(authOptions);
  if (!isAdmin(session)) {
    return forbiddenResponse();
  }

  const body = await request.json().catch(() => ({}));
  const { smc_host, smc_port, api_key, smc_domain, allow_self_signed_ssl } = body || {};

  if (!smc_host || !api_key) {
    return Response.json(
      { ok: false, message: 'smc_host and api_key are required' },
      { status: 400 }
    );
  }

  const conn = {
    smcHost: smc_host,
    smcPort: smc_port || 8082,
    apiKey: api_key,
    // ⛔ Never defaulted silently (F6) — a blank domain is carried through as
    // null so the answer can SAY that the Shared Domain fallback was used.
    domain: typeof smc_domain === 'string' && smc_domain.trim() ? smc_domain.trim() : null,
    allowSelfSignedSsl: allow_self_signed_ssl !== false,
  };

  let live = null;
  try {
    live = await login(conn);

    // Prove the credential is not merely accepted but authorised to read.
    const probe = await probeAuthorizedRead(live);
    if (!probe.ok) {
      return Response.json({
        ok: false,
        category: probe.reason,
        message: `${probe.message} ${describeDomain(live)}`,
        apiVersion: live.version,
        domainUsed: live.domainUsed,
        domainConfigured: live.domainConfigured,
        engineCount: null,
        engineNames: null,
      });
    }

    // ⛔ THE NAMES ARE THE POINT, NOT THE COUNT. `devices.name` must match an SMC
    // engine element's `name` EXACTLY (trim + lowercase, nothing else — see
    // forcepoint/parser.js findEngineByIdentity), and before this returned them the
    // operator had no way to learn those names except by saving a device, letting
    // the first collection FAIL, and reading the candidate list out of the error.
    // One SMC routinely fronts many engines, so that was once per firewall.
    let engineCount = null;
    let engineNames = null;
    let enginePartial = null;
    try {
      const listing = await getEngines(live);
      engineCount = listing.engines.length;
      // An element with no `name` cannot be matched by name at all, so it is
      // EXCLUDED from the list rather than rendered as a blank row — but it is
      // still in `engineCount`, and the caller is told the two disagree rather
      // than being handed a short list that looks complete.
      engineNames = listing.engines
        .filter((e) => e && typeof e.name === 'string' && e.name.trim() !== '')
        .map((e) => e.name.trim());
      // A capped or partly-refused listing is NOT a complete answer, and the
      // form must not present it as one.
      enginePartial = listing.partial ? listing.partialReasons : null;
    } catch (_err) {
      // Logon succeeded but engine listing failed. ⛔ BOTH STAY NULL, never
      // 0 and never []: "we could not read the engine list" is not "this SMC
      // manages no engines", and the second reads as a measured fact.
      engineCount = null;
      engineNames = null;
    }

    const parts = [
      `Connected — logged in to the SMC API (version ${live.version})`,
      engineCount !== null ? `${engineCount} engine(s) found` : 'engine list could not be read',
    ];
    if (enginePartial) parts.push(`⚠ the engine list is INCOMPLETE (${enginePartial.join(', ')})`);

    return Response.json({
      ok: true,
      message: `${parts.join(' — ')}. ${describeDomain(live)}`,
      apiVersion: live.version,
      offeredVersions: live.offeredVersions,
      domainUsed: live.domainUsed,
      domainConfigured: live.domainConfigured,
      engineCount,
      engineNames,
      enginePartial,
    });
  } catch (err) {
    return Response.json({
      ok: false,
      category: err.category || 'other',
      // smc.js has already classified this into one of the five operator-facing
      // messages and scrubbed the key out of it; scrubbed again here because this
      // string crosses into an HTTP response.
      message: scrubSecret(err.message, api_key),
      engineCount: null,
      engineNames: null,
    });
  } finally {
    // ⛔ ALWAYS, including after a failure (F7). The documented SMC inactivity
    // timeout is 30 minutes, so a connectivity test that leaves its session open
    // holds a server resource for half an hour — and an operator testing a form
    // presses this button repeatedly. logout() never throws.
    if (live) await logout(live);
  }
}
