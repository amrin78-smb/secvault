import { getApiInfo, getEngines } from '../../../../lib/adapters/forcepoint/smc';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import { isAdmin, forbiddenResponse } from '../../../../lib/rbac';

export const dynamic = 'force-dynamic';

// POST /api/devices/test-smc — test SMC connectivity BEFORE a device is saved (used by
// the "Add Device" form, which has no device id / stored credential yet). The API key
// is passed raw in the request body since there's no device row or credStore entry to
// look it up from. This route must NOT write anything to the database.
export async function POST(request) {
  const session = await getServerSession(authOptions);
  if (!isAdmin(session)) {
    return forbiddenResponse();
  }

  const body = await request.json().catch(() => ({}));
  const { smc_host, smc_port, api_key, allow_self_signed_ssl } = body || {};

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
    allowSelfSignedSsl: allow_self_signed_ssl !== false,
  };

  try {
    await getApiInfo(conn);

    // ⛔ THE NAMES ARE THE POINT, NOT THE COUNT. `devices.name` must match an SMC
    // engine element's `name` EXACTLY (trim + lowercase, nothing else — see
    // forcepoint/parser.js findEngineByIdentity), and before this returned them the
    // operator had no way to learn those names except by saving a device, letting
    // the first collection FAIL, and reading the candidate list out of the error.
    // One SMC routinely fronts many engines, so that was once per firewall.
    let engineCount = null;
    let engineNames = null;
    try {
      const engines = await getEngines(conn);
      engineCount = engines.length;
      // An element with no `name` cannot be matched by name at all, so it is
      // EXCLUDED from the list rather than rendered as a blank row — but it is
      // still in `engineCount`, and the caller is told the two disagree rather
      // than being handed a short list that looks complete.
      engineNames = engines
        .filter((e) => e && typeof e.name === 'string' && e.name.trim() !== '')
        .map((e) => e.name.trim());
    } catch (_err) {
      // Connectivity succeeded but engine listing failed. ⛔ BOTH STAY NULL, never
      // 0 and never []: "we could not read the engine list" is not "this SMC
      // manages no engines", and the second reads as a measured fact.
      engineCount = null;
      engineNames = null;
    }

    return Response.json({
      ok: true,
      message:
        engineCount !== null
          ? `Connected — SMC reachable, ${engineCount} engines found`
          : 'Connected — SMC reachable, engine list could not be read',
      engineCount,
      engineNames,
    });
  } catch (err) {
    return Response.json({ ok: false, message: err.message });
  }
}
