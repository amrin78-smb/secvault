// lib/adapters/forcepoint/smc.js
// CommonJS ONLY — required by lib/adapters/forcepoint/index.js, which in turn is
// required by services/engine-worker.js (plain node, CommonJS).
//
// Low-level SMC REST API client. Pure HTTP — no DB access, no credStore access.
// Every protocol DECISION lives in ./smcProtocol.js (pure, separately tested);
// this file is the I/O around those decisions.
//
// ⛔ REWRITTEN 2026-12-30. The previous implementation sent a static
// `SMC-API-KEY: <key>` header and addressed elements at `/api/elements/<type>`.
// Neither exists: a full-text search of the official 7.4 API User Guide finds no
// such header, and every documented element path is `/<version>/elements/<type>`.
// The documented protocol is a session — POST /<ver>/login with
// {"authenticationkey": ...} -> JSESSIONID cookie -> requests -> PUT /<ver>/logout —
// and none of it existed here. Nothing past the unauthenticated version list
// could ever have worked against a real SMC. See smcProtocol.js's header for the
// quoted sources.
//
// Standing rules for this file:
//   - NEVER SSH to a Forcepoint engine. SMC REST API only, :8082 by default.
//   - NEVER build a URL from an element id, and never follow a returned href
//     verbatim either — rebuild it (see smcProtocol.rebuildUrl and AMENDMENT 1).
//   - NEVER log an element's VALUES. Type and field NAMES only.
//   - Most SMC instances use a self-signed cert — accepted per device, never
//     process-wide.

'use strict';

const https = require('https');
// node-fetch@2's package.json declares BOTH "main" (CJS) and "module" (ESM).
// Next.js's webpack bundler resolves "module" even for this plain require(), so
// the raw result is the ESM namespace object and the callable lives on
// `.default`. Confirmed live: every SMC request failed instantly with a
// minified "X is not a function" before any network attempt. A plain
// `node script.js` run does NOT reproduce it (require resolves "main" there),
// which is why it escaped testing outside the Next.js runtime.
const fetchModule = require('node-fetch');
const fetch = fetchModule.default || fetchModule;
const proto = require('./smcProtocol');
const ruleModel = require('./smcRuleModel');

// Per-request timeout. node-fetch's `timeout` covers connect AND body read, so
// this bounds a slow or oversized element list as well as a dead handshake.
// Without it a black-holed connection falls back on the OS TCP timeout, which
// can run for minutes while the UI shows nothing.
//
// Overridable because an SMC fronting a large estate can legitimately take
// longer than 15s to serve one element listing, and because the timeout PATH
// itself has to be exercisable in a test without a fifteen-second test.
// Clamped at both ends: too small makes every collection fail, and an unbounded
// value reinstates the hang this constant exists to prevent.
const DEFAULT_REQUEST_TIMEOUT_MS = 15000;
function resolveTimeoutMs() {
  const raw = parseInt(process.env.SMC_REQUEST_TIMEOUT_MS || '', 10);
  if (!Number.isFinite(raw) || raw < 100) return DEFAULT_REQUEST_TIMEOUT_MS;
  return Math.min(raw, 120000);
}

// ⛔ AMENDMENT 4: at most 4 concurrent requests to one SMC, configurable.
// The SMC Management Server is a single JVM that also serves the Management
// Client; it is not a load-balanced API tier. Fanning out hundreds of rule-body
// fetches at it is a self-inflicted denial of service on the console an operator
// may be using at the time.
const DEFAULT_MAX_CONCURRENCY = 4;
function resolveConcurrency() {
  const raw = parseInt(process.env.SMC_MAX_CONCURRENCY || '', 10);
  if (!Number.isFinite(raw) || raw < 1) return DEFAULT_MAX_CONCURRENCY;
  return Math.min(raw, 16); // a ceiling, so a typo cannot become a flood
}

// Bounded retry (AMENDMENT 4). GET only, 429/503 only — see
// smcProtocol.isRetryableStatus for why login and logout are excluded.
const MAX_ATTEMPTS = 3;

// ⛔ A SESSION MAY RE-LOGIN, BUT A BOUNDED NUMBER OF TIMES. The documented SMC
// inactivity timeout is 30 minutes, and a full fleet collection can legitimately
// outlive that, so one re-login for the whole session is too few. What must not
// happen is a loop: each REQUEST retries at most once after a re-login (never
// recursively), and a session gives up after this many re-logins in total.
// Forcepoint's own client recurses on 401 with no bound at all — deliberately
// not copied.
const MAX_RELOGINS_PER_SESSION = 3;

// Engine element types. ⛔ THERE IS NO `engines` ELEMENT TYPE — the previous code
// fetched `/api/elements/engines`, which is not a path this API serves. The guide
// documents `single_fw` and `fw_cluster` as element types, and names
// `engine_clusters` / `fw_clusters` / `ips_clusters` / `layer2_clusters` as
// filter CONTEXTS (a different thing). It is also internally inconsistent about
// one name: `single_fw` throughout the element examples, but `fw_single` in one
// WebSocket passage.
//
// ⛔ So the candidate list below is INTERSECTED WITH THE SERVER'S OWN PUBLISHED
// ENTRY POINTS rather than requested blind. A candidate the SMC does not publish
// is skipped and counted — never requested and never guessed at. That makes the
// doc's own naming inconsistency harmless instead of fatal.
const ENGINE_RELS = Object.freeze([
  'single_fw',
  'fw_cluster',
  'virtual_fw',
  'master_engine',
]);

// Caps. An SMC in a large environment can hold tens of thousands of elements,
// and the previous code fetched network_elements, service_elements, fw_policy
// and admin_user with NO cap at all.
const MAX_ENGINES = 200;

// One-shot debug logging, per process.
const loggedShapes = new Set();

// ── shape logging (AMENDMENT 7 / F11) ───────────────────────────────────────

// ⛔ VALUES ARE NEVER LOGGED. The previous implementation did
// `console.log('[SMC Debug] Engine element:', JSON.stringify(engineElement, null, 2))`
// — the complete, UNREDACTED element, written to engine.log. Engine elements are
// exactly the objects parser.redactEngineElement() exists for (its keyword
// pattern covers `phash`, `pre-shared`, `keytab`, `password`, `secret`), and
// getConfig() does redact them — but only later, before persistence, long after
// this log had already put the cleartext on disk. admin_user WAS redacted here,
// which shows the risk was understood for one element type and missed for the
// rest.
//
// Field NAMES are what the first live connection actually needs (the engine
// version field alone has three known spellings across SMC releases), and names
// carry no secrets. So this logs the type and the key names, never a value.
function logElementShape(label, element) {
  if (loggedShapes.has(label)) return;
  loggedShapes.add(label);

  const describe = (value, depth = 0) => {
    if (depth > 2) return '…';
    if (Array.isArray(value)) return value.length ? `[${describe(value[0], depth + 1)}]` : '[]';
    if (value && typeof value === 'object') {
      return `{${Object.keys(value).slice(0, 60).join(',')}}`;
    }
    return typeof value;
  };

  const sample = Array.isArray(element) ? element[0] : element;
  console.log(
    `[SMC shape] ${label}: ${describe(sample)}` +
      (Array.isArray(element) ? ` (list of ${element.length})` : '')
  );
}

function resetShapeLogForTests() {
  loggedShapes.clear();
}

// ── concurrency ─────────────────────────────────────────────────────────────

// Runs `fn` over `items` with at most `limit` in flight, preserving input order
// in the output. Used for the per-rule and per-engine fetches that would
// otherwise be either sequential (slow) or unbounded (hostile).
async function mapWithConcurrency(items, fn, limit = resolveConcurrency()) {
  const list = Array.isArray(items) ? items : [];
  const out = new Array(list.length);
  let cursor = 0;

  const worker = async () => {
    for (;;) {
      const index = cursor++;
      if (index >= list.length) return;
      out[index] = await fn(list[index], index);
    }
  };

  const width = Math.max(1, Math.min(limit, list.length));
  await Promise.all(Array.from({ length: width }, worker));
  return out;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ── the request primitive ───────────────────────────────────────────────────

// An error carrying the classified category, so callers branch on a key instead
// of string-matching a sentence.
class SmcError extends Error {
  constructor(message, { category, status = null, rel = null, missing = false } = {}) {
    super(message);
    this.name = 'SmcError';
    this.category = category;
    this.status = status;
    this.rel = rel;
    this.missing = missing;
  }
}

// Issues ONE HTTP request. No retry, no re-login — those live in smcGet() above
// it, so this stays a single, auditable place where a request is actually made.
//
// ⛔ THE URL IS ALWAYS REBUILT (AMENDMENT 1) and redirects are NEVER followed.
async function rawRequest({
  conn,
  hrefOrPath,
  method = 'GET',
  json = null,
  cookies = null,
  rel = null,
}) {
  const built = proto.rebuildUrl(hrefOrPath, conn);
  if (!built.ok) {
    throw new SmcError(built.message, { category: proto.FAILURE.OTHER, rel });
  }
  if (built.rewritten) {
    // Useful on a first connect behind NAT, and it names no secret. Logged once
    // per distinct original host, not per request.
    logElementShape(
      `href-rewrite:${built.originalHost}`,
      { note: 'SMC href host differed from the configured host and was rebuilt' }
    );
  }

  // Per-device, never process-wide. `rejectUnauthorized: allowSelfSignedSsl === false`
  // is the same polarity every other adapter in this codebase uses — inverting it
  // makes every self-signed endpoint fail, or every certificate unchecked.
  const agent = new https.Agent({ rejectUnauthorized: conn.allowSelfSignedSsl === false });

  const headers = { Accept: 'application/json' };
  if (cookies) headers.Cookie = cookies;
  if (json) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(built.url, {
      method,
      agent,
      timeout: resolveTimeoutMs(),
      headers,
      body: json ? JSON.stringify(json) : undefined,
      // ⛔ A 3xx IS NEVER FOLLOWED. node-fetch would otherwise re-send our Cookie
      // header to whatever Location names — including another host. We rebuild
      // every URL from the configured host precisely so credentials cannot leave
      // it, and auto-following would defeat that in one hop.
      redirect: 'manual',
    });
  } catch (err) {
    const phase = method === 'POST' ? 'login' : 'request';
    const { category, message } = proto.classifyFailure({ err, phase });
    throw new SmcError(proto.scrubSecret(message, conn.apiKey), { category, rel });
  }

  // A redirect is a configuration answer, not a result.
  if (response.status >= 300 && response.status < 400) {
    throw new SmcError(
      `The SMC answered with an HTTP ${response.status} redirect. SecVault does not follow ` +
        'redirects from the SMC, because doing so could send the session cookie to another ' +
        'host. Check the configured host, port and scheme.',
      { category: proto.FAILURE.OTHER, status: response.status, rel }
    );
  }

  const bodyText = await response.text();
  let body = null;
  let parseFailed = false;
  if (bodyText) {
    try {
      body = JSON.parse(bodyText);
    } catch (_err) {
      parseFailed = true;
      body = null;
    }
  }

  return { response, status: response.status, body, bodyText, parseFailed };
}

// ── session ─────────────────────────────────────────────────────────────────

// Discovers the API version and the entry-point map. Both reads are
// UNAUTHENTICATED by design — the guide's own logon sequence fetches
// `GET /api` and then `GET /<version>/api` to find the login URI, i.e. before a
// session exists. That is exactly why a successful call here proves nothing
// about the API key, which was finding F5.
async function discoverApi(conn) {
  const root = await rawRequest({ conn, hrefOrPath: '/api' });
  if (root.status !== 200) {
    const { category, message } = proto.classifyFailure({ status: root.status, phase: 'discover' });
    throw new SmcError(message, { category, status: root.status });
  }
  if (root.parseFailed || root.body === null) {
    throw new SmcError(proto.FAILURE_MESSAGE[proto.FAILURE.MALFORMED], {
      category: proto.FAILURE.MALFORMED,
      status: root.status,
    });
  }

  const picked = proto.pickApiVersion(root.body);
  if (!picked.ok) {
    throw new SmcError(picked.message, {
      category:
        picked.reason === 'unsupported_newer' || picked.reason === 'unsupported_older'
          ? proto.FAILURE.UNSUPPORTED_VERSION
          : proto.FAILURE.MALFORMED,
      status: root.status,
    });
  }

  // The version root publishes every element URI, including login's.
  const versionRoot = await rawRequest({ conn, hrefOrPath: `/${picked.version}/api` });
  if (versionRoot.status !== 200 || versionRoot.parseFailed || versionRoot.body === null) {
    throw new SmcError(
      `The SMC accepted API version ${picked.version} but its entry-point list could not be read.`,
      { category: proto.FAILURE.MALFORMED, status: versionRoot.status }
    );
  }

  const entry = proto.parseEntryPoints(versionRoot.body);
  if (!entry.ok) {
    throw new SmcError(entry.message, {
      category: proto.FAILURE.MALFORMED,
      status: versionRoot.status,
    });
  }

  logElementShape('api-entry-points', { rels: Array.from(entry.entryPoints.keys()).length });

  return {
    version: picked.version,
    offeredVersions: picked.offered,
    entryPoints: entry.entryPoints,
  };
}

// Performs the documented logon and returns a live session.
//
// ⛔ NOT RETRIED. A rejected key cannot become accepted by asking again, and
// repeating a bad credential is how an API client gets locked out.
async function login(conn) {
  const api = await discoverApi(conn);

  const loginRel = proto.resolveEntryPoint(api.entryPoints, 'login');
  // The guide documents /<version>/login explicitly, so an SMC that omits the
  // rel still has a known path. This is the ONE place a path is used without an
  // entry point, and it is quoted rather than inferred.
  const loginHref = loginRel.ok ? loginRel.href : `/${api.version}/login`;

  const { body, domainUsed, domainConfigured } = proto.buildLoginBody({
    apiKey: conn.apiKey,
    domain: conn.domain,
  });

  const res = await rawRequest({
    conn,
    hrefOrPath: loginHref,
    method: 'POST',
    json: body,
    rel: 'login',
  });

  if (res.status !== 200) {
    const { category, message } = proto.classifyFailure({ status: res.status, phase: 'login' });
    throw new SmcError(proto.scrubSecret(message, conn.apiKey), {
      category,
      status: res.status,
      rel: 'login',
    });
  }

  const cookies = proto.extractSessionCookies(
    typeof res.response.headers.raw === 'function'
      ? res.response.headers.raw()['set-cookie']
      : res.response.headers.get('set-cookie')
  );

  if (!cookies) {
    // ⛔ A 200 WITH NO COOKIE IS NOT A SESSION. Fortinet's adapter learned the
    // same lesson: /logincheck returns 200 even on a rejected login, so success
    // is judged by the presence of a real session cookie, not by the status.
    throw new SmcError(
      'The SMC accepted the logon request but set no session cookie, so there is no session to ' +
        'use. If the SMC API is configured for SSL-session tracking rather than cookies, ' +
        'SecVault cannot currently use it.',
      { category: proto.FAILURE.OTHER, status: res.status, rel: 'login' }
    );
  }

  return {
    conn,
    version: api.version,
    offeredVersions: api.offeredVersions,
    entryPoints: api.entryPoints,
    cookies,
    domainUsed,
    domainConfigured,
    reloginCount: 0,
    closed: false,
    // F12 / AMENDMENT 6: a 403 on one element is recorded here and skipped,
    // never thrown. The count and the reasons travel with the collection so a
    // partial read can never render as a complete one.
    skipped: [],
  };
}

// ⛔ ALWAYS RUNS, AND NEVER THROWS. The guide: "To save server resources, clients
// should log off at the end of the session", and the documented inactivity
// timeout is 30 minutes — so an abandoned session holds server resources for
// half an hour. The previous implementation never logged out because it never
// logged in.
//
// A logout failure is swallowed deliberately: it must never mask the real result
// of the collection that preceded it, and the session expires on its own anyway.
async function logout(session) {
  if (!session || session.closed) return { ok: true, alreadyClosed: true };
  session.closed = true;

  const rel = proto.resolveEntryPoint(session.entryPoints, 'logout');
  const href = rel.ok ? rel.href : `/${session.version}/logout`;

  try {
    const res = await rawRequest({
      conn: session.conn,
      hrefOrPath: href,
      method: 'PUT', // [G]: "To use the logout rel, use a PUT method."
      cookies: session.cookies,
      rel: 'logout',
    });
    // 204 is the documented success. 401/404 mean the session had already gone,
    // which is the outcome we wanted anyway.
    const ok = res.status === 204 || res.status === 200 || res.status === 401 || res.status === 404;
    if (!ok) {
      console.warn(`[SMC] Logout returned HTTP ${res.status}; the session will expire on its own.`);
    }
    return { ok, status: res.status };
  } catch (err) {
    console.warn(`[SMC] Logout failed (${err.category || 'error'}); the session will expire on its own.`);
    return { ok: false, error: err.category || 'error' };
  }
}

// ── authenticated GET ───────────────────────────────────────────────────────

// The only verb this adapter uses after logon.
//
// Handles, in order: bounded retry on 429/503 (GET only), one re-login on a 401,
// and a named 403 that the caller may choose to skip.
async function smcGet(session, hrefOrPath, { rel = null, allow403 = false } = {}) {
  if (!session || session.closed) {
    throw new SmcError('The SMC session is closed.', { category: proto.FAILURE.OTHER, rel });
  }

  let reloginAttempted = false;

  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const res = await rawRequest({
      conn: session.conn,
      hrefOrPath,
      method: 'GET',
      cookies: session.cookies,
      rel,
    });

    if (res.status === 200) {
      if (res.parseFailed) {
        throw new SmcError(proto.FAILURE_MESSAGE[proto.FAILURE.MALFORMED], {
          category: proto.FAILURE.MALFORMED,
          status: 200,
          rel,
        });
      }
      return res.body;
    }

    // ── session expiry: ONE re-login, never a loop ──
    if (res.status === 401 && !reloginAttempted) {
      reloginAttempted = true;
      if (session.reloginCount >= MAX_RELOGINS_PER_SESSION) {
        throw new SmcError(
          `The SMC session expired and has already been renewed ${session.reloginCount} times. ` +
            'Refusing to keep re-authenticating — check the SMC session timeout and the API ' +
            'client configuration.',
          { category: proto.FAILURE.LOGIN_REJECTED, status: 401, rel }
        );
      }
      const renewed = await login(session.conn);
      session.cookies = renewed.cookies;
      session.reloginCount += 1;
      // Do NOT count this as one of the retry attempts: the retry budget exists
      // for server-busy answers, and spending it here could leave a legitimately
      // renewed session with nothing left to make its request with.
      attempt -= 1;
      continue;
    }

    if (res.status === 403) {
      const { message } = proto.classifyFailure({ status: 403 });
      if (allow403) {
        return { __smcForbidden: true, rel, message };
      }
      throw new SmcError(message, { category: proto.FAILURE.PERMISSION_DENIED, status: 403, rel });
    }

    // ── bounded retry, GET only, 429/503 only ──
    if (proto.isRetryableStatus(res.status, 'GET') && attempt < MAX_ATTEMPTS) {
      const retryAfter = proto.parseRetryAfter(res.response.headers.get('retry-after'));
      await sleep(proto.backoffDelayMs(attempt, { retryAfterSeconds: retryAfter }));
      continue;
    }

    const { category, message } = proto.classifyFailure({ status: res.status, phase: 'request' });
    throw new SmcError(message, { category, status: res.status, rel });
  }

  throw new SmcError(
    `The SMC was busy and did not answer after ${MAX_ATTEMPTS} attempts.`,
    { category: proto.FAILURE.OTHER, rel }
  );
}

// Fetches a listing and returns its `result` array.
//
// ⛔ AMENDMENT 8: PAGING IS DETECTED, NEVER INVENTED. The word "paging" appears
// nowhere in the 7.4 guide, and every documented collection returns a complete
// `result` array; Forcepoint's own client showed no paging handling either. The
// previous code followed `page.paging.next`, a field nothing could confirm
// exists. Rather than guess in either direction, an unrecognised paging or
// truncation field is REPORTED: the collection is flagged partial and the field
// NAME is logged, so the first real response tells us what the shape is instead
// of us assuming it. A truncated list that looks complete is the more insidious
// failure.
const PAGING_FIELD_HINTS = Object.freeze([
  'paging', 'page', 'next', 'offset', 'limit', 'total', 'truncated', 'more', 'cursor',
]);

async function fetchList(session, hrefOrPath, { rel = null, cap = 0, allow403 = false } = {}) {
  const page = await smcGet(session, hrefOrPath, { rel, allow403 });

  if (page && page.__smcForbidden) {
    session.skipped.push({ rel, reason: 'permission_denied', message: page.message });
    return { items: [], forbidden: true, partial: true, partialReasons: ['permission_denied'] };
  }

  if (!page || typeof page !== 'object' || Array.isArray(page)) {
    throw new SmcError(
      `The SMC returned no usable listing for ${rel || hrefOrPath}.`,
      { category: proto.FAILURE.MALFORMED, rel }
    );
  }

  if (!Array.isArray(page.result)) {
    throw new SmcError(
      `The SMC listing for ${rel || hrefOrPath} has no \`result\` array. The documented shape is ` +
        '{"result":[{"href","name","type"}]}.',
      { category: proto.FAILURE.MALFORMED, rel }
    );
  }

  const partialReasons = [];

  // Any top-level key that is not `result` and looks like paging or truncation.
  const unknownFields = Object.keys(page).filter(
    (k) => k !== 'result' && PAGING_FIELD_HINTS.some((hint) => k.toLowerCase().includes(hint))
  );
  if (unknownFields.length > 0) {
    console.warn(
      `[SMC] The listing for ${rel || hrefOrPath} carries unrecognised field(s) ` +
        `${unknownFields.join(', ')} alongside \`result\`. SecVault does not know whether this ` +
        'response is complete, so the collection is marked partial. Report these field names so ' +
        'paging can be implemented against the real shape rather than a guess.'
    );
    partialReasons.push(`unknown_paging_field:${unknownFields.join('+')}`);
    session.skipped.push({ rel, reason: 'unknown_paging_field', fields: unknownFields });
  }

  let items = page.result;
  let capped = false;
  if (cap && items.length > cap) {
    items = items.slice(0, cap);
    capped = true;
    partialReasons.push('result_cap_reached');
    session.skipped.push({
      rel,
      reason: 'result_cap_reached',
      message: `More than ${cap} ${rel || 'elements'} exist on this SMC; only the first ${cap} were read.`,
    });
  }

  return { items, forbidden: false, capped, partial: partialReasons.length > 0, partialReasons };
}

// ── element reads ───────────────────────────────────────────────────────────

// Follows one element href and returns the full element.
async function getElement(session, href, { rel = null, allow403 = false } = {}) {
  const element = await smcGet(session, href, { rel, allow403 });
  if (element && element.__smcForbidden) {
    session.skipped.push({ rel, reason: 'permission_denied', href, message: element.message });
    return null;
  }
  return element;
}

// Enumerates every firewall engine on this SMC, across every engine element type
// the server actually publishes.
//
// ⛔ A 403 ON ONE TYPE IS RECORDED AND SKIPPED (F12). A Viewer scoped to one
// administrative domain is expected to be refused some element types, and that
// must not fail the whole enumeration — nor may it be reported as "no engines",
// which is the failed-read-as-a-fact bug this codebase names most often.
async function getEngines(session, { cap = MAX_ENGINES } = {}) {
  const available = ENGINE_RELS.map((rel) => ({ rel, resolved: proto.resolveEntryPoint(session.entryPoints, rel) }));
  const present = available.filter((a) => a.resolved.ok);
  const absent = available.filter((a) => !a.resolved.ok).map((a) => a.rel);

  if (present.length === 0) {
    throw new SmcError(
      'This SMC published none of the engine element types SecVault knows ' +
        `(${ENGINE_RELS.join(', ')}). Available entry points are listed in the [SMC shape] log.`,
      { category: proto.FAILURE.MALFORMED }
    );
  }

  const summaries = [];
  const partialReasons = [];
  let forbiddenTypes = 0;

  for (const { rel, resolved } of present) {
    const list = await fetchList(session, resolved.href, {
      rel,
      cap,
      allow403: true, // a refused type is skipped, not fatal
    });
    if (list.forbidden) {
      forbiddenTypes += 1;
      partialReasons.push(`permission_denied:${rel}`);
      continue;
    }
    if (list.partial) partialReasons.push(...list.partialReasons);
    for (const item of list.items) {
      if (item && typeof item === 'object') summaries.push({ ...item, __rel: rel });
    }
  }

  if (forbiddenTypes === present.length) {
    // Every engine type was refused. That is a permissions answer, not an empty
    // fleet, and it must be thrown rather than returned as [].
    throw new SmcError(proto.FAILURE_MESSAGE[proto.FAILURE.PERMISSION_DENIED], {
      category: proto.FAILURE.PERMISSION_DENIED,
      status: 403,
    });
  }

  logElementShape('engine-summary', summaries[0] || null);

  // A listing carries only href/name/type; the full element has the fields we
  // need. Fetched with bounded concurrency rather than one at a time.
  const engines = await mapWithConcurrency(summaries, async (summary) => {
    if (!summary.href) return summary;
    try {
      const full = await getElement(session, summary.href, { rel: summary.__rel, allow403: true });
      if (!full) {
        partialReasons.push(`permission_denied:${summary.__rel}`);
        return null;
      }
      return { ...full, __rel: summary.__rel };
    } catch (err) {
      // One unreadable engine must not lose the other ninety-nine, but it IS
      // recorded — the collection is partial, not complete.
      session.skipped.push({
        rel: summary.__rel,
        reason: 'element_unreadable',
        message: err.message,
      });
      partialReasons.push('element_unreadable');
      return null;
    }
  });

  const resolvedEngines = engines.filter(Boolean);
  logElementShape('engine-element', resolvedEngines[0] || null);

  return {
    engines: resolvedEngines,
    absentTypes: absent,
    partial: partialReasons.length > 0,
    partialReasons: Array.from(new Set(partialReasons)),
    skipped: session.skipped.slice(),
  };
}

// ── rules ───────────────────────────────────────────────────────────────────

// A policy's rule collections hang off the policy ELEMENT's own `link` array,
// not off the server-wide entry-point list — so they are resolved from the
// element in hand rather than by name.
//
// [G]'s element format section: every element carries
// `"link":[{"href":...,"rel":"self","type":...}]`, and the policy element adds a
// rel per rule family.
function linkRel(element, rel) {
  if (!element || typeof element !== 'object') return null;
  const links = Array.isArray(element.link) ? element.link : [];
  for (const link of links) {
    if (link && typeof link === 'object' && link.rel === rel && typeof link.href === 'string') {
      return link.href;
    }
  }
  // Some SMC versions also expose the collection as a bare top-level href.
  const direct = element[rel];
  if (typeof direct === 'string') return direct;
  if (direct && typeof direct === 'object' && typeof direct.href === 'string') return direct.href;
  return null;
}

// ⛔ A CAP ON RULE BODIES, BECAUSE THIS IS THE ONE PLACE THE REQUEST COUNT IS
// UNBOUNDED BY THE DATA. Every rule needs its own GET: production's largest
// ruleset on another vendor is 743 rules, and a policy with a few thousand would
// otherwise issue a few thousand requests at one Management Server. Exceeded, the
// collection is MISSING rules and says so rather than silently returning a short
// list.
const MAX_RULES_PER_FAMILY = 2000;

// Fetches one rule family off one policy element: the stub list, then every
// rule's body with bounded concurrency.
async function getRuleCollection(session, policyElement, familyDef, { cap = MAX_RULES_PER_FAMILY } = {}) {
  const href = linkRel(policyElement, familyDef.rel);
  if (!href) {
    // ⛔ ABSENT IS NOT EMPTY AND IS NOT A FAULT. A policy that publishes no
    // `fw_ipv6_access_rules` link has no IPv6 rule collection to read — that is a
    // measurement ("this policy has none"), not a gap in ours. Reporting it as
    // partial would mark almost every IPv4-only policy incomplete and make the
    // flag meaningless.
    return { entries: [], partialReasons: [], absent: true, ...familyDef };
  }

  const partialReasons = [];
  const list = await fetchList(session, href, { rel: familyDef.rel, cap, allow403: true });

  if (list.forbidden) {
    // A rule family we are refused is a family we KNOW exists and cannot see.
    partialReasons.push(`${ruleModel.INCOMPLETENESS.MISSING}:permission_denied:${familyDef.rel}`);
    return { entries: [], partialReasons, absent: false, ...familyDef };
  }
  for (const reason of list.partialReasons || []) {
    partialReasons.push(`${ruleModel.INCOMPLETENESS.MISSING}:${reason}:${familyDef.rel}`);
  }

  logElementShape(`rule-stub:${familyDef.rel}`, list.items[0] || null);

  const entries = await mapWithConcurrency(list.items, async (stub) => {
    if (!stub || typeof stub !== 'object' || typeof stub.href !== 'string') {
      partialReasons.push(`${ruleModel.INCOMPLETENESS.MISSING}:unreadable_stub:${familyDef.rel}`);
      return null;
    }
    try {
      const body = await getElement(session, stub.href, { rel: familyDef.elementType, allow403: true });
      if (!body) {
        partialReasons.push(
          `${ruleModel.INCOMPLETENESS.MISSING}:permission_denied:${familyDef.elementType}`
        );
        return null;
      }
      return { href: stub.href, body };
    } catch (err) {
      // ⛔ ONE UNREADABLE RULE DOES NOT LOSE THE OTHER SEVEN HUNDRED, BUT IT IS
      // RECORDED AS MISSING. Swallowing it would hand back a ruleset that is
      // short by one rule and claims to be whole.
      session.skipped.push({
        rel: familyDef.elementType,
        reason: 'unreadable_rule_body',
        href: stub.href,
        message: err.message,
      });
      partialReasons.push(`${ruleModel.INCOMPLETENESS.MISSING}:unreadable_rule_body:${familyDef.rel}`);
      return null;
    }
  });

  const resolved = entries.filter(Boolean);
  logElementShape(`rule-body:${familyDef.rel}`, resolved[0] ? resolved[0].body : null);

  return {
    entries: resolved,
    partialReasons: Array.from(new Set(partialReasons)),
    absent: false,
    ...familyDef,
  };
}

// Collects every rule family off a policy, and off its template policy when it
// has one.
//
// ⛔ THE TEMPLATE IS A SEPARATE FETCH. [P] does no merging — a policy carries a
// `template` href and the library reaches inherited rules through
// `policy.template.fw_ipv4_access_rules`. Whether the SERVER's own listing
// ALSO returns them is documented nowhere, so both are read and
// smcRuleModel.assembleRuleset() deduplicates on (parent_policy, tag): if the
// server already included them the duplicate collapses, and if it did not the
// template's rules are still collected.
async function getPolicyRuleCollections(session, policyElement, { cap = MAX_RULES_PER_FAMILY } = {}) {
  const policyHref = linkRel(policyElement, 'self') || null;
  const collections = [];

  const own = await mapWithConcurrency(
    ruleModel.RULE_FAMILIES,
    (familyDef) => getRuleCollection(session, policyElement, familyDef, { cap }),
    2 // families in parallel; each family already fans out internally
  );
  for (const c of own) {
    collections.push({
      ...c,
      policyHref,
      policyName: policyElement.name || null,
      isTemplate: false,
    });
  }

  // The template reference. [P] policy.py: `template = ElementRef("template")`,
  // i.e. the policy's JSON carries a `template` key holding an href.
  let templateHref = null;
  if (typeof policyElement.template === 'string') templateHref = policyElement.template;
  else if (policyElement.template && typeof policyElement.template.href === 'string') {
    templateHref = policyElement.template.href;
  }

  let hasTemplate = false;
  if (templateHref) {
    hasTemplate = true;
    try {
      const templateElement = await getElement(session, templateHref, {
        rel: 'fw_template_policy',
        allow403: true,
      });
      if (!templateElement) {
        session.skipped.push({ rel: 'fw_template_policy', reason: 'permission_denied', href: templateHref });
        collections.push({
          entries: [],
          partialReasons: [`${ruleModel.INCOMPLETENESS.MISSING}:permission_denied:fw_template_policy`],
          policyHref: templateHref,
          policyName: null,
          isTemplate: true,
          rel: 'fw_template_policy',
          kind: 'access',
          family: 'ipv4',
        });
      } else {
        const inherited = await mapWithConcurrency(
          ruleModel.RULE_FAMILIES,
          (familyDef) => getRuleCollection(session, templateElement, familyDef, { cap }),
          2
        );
        for (const c of inherited) {
          collections.push({
            ...c,
            policyHref: linkRel(templateElement, 'self') || templateHref,
            policyName: templateElement.name || null,
            isTemplate: true,
          });
        }
      }
    } catch (err) {
      session.skipped.push({ rel: 'fw_template_policy', reason: 'unreadable', message: err.message });
      collections.push({
        entries: [],
        partialReasons: [`${ruleModel.INCOMPLETENESS.MISSING}:unreadable:fw_template_policy`],
        policyHref: templateHref,
        policyName: null,
        isTemplate: true,
        rel: 'fw_template_policy',
        kind: 'access',
        family: 'ipv4',
      });
    }
  }

  return { collections, policyHref, hasTemplate };
}

// ── the authorized read that Test Connectivity depends on ───────────────────

// ⛔ PROVES AUTHORISATION, NOT JUST REACHABILITY (F5). `GET /api` is
// unauthenticated — the guide's own logon sequence reads it BEFORE logging in —
// so the previous Test Connectivity could not tell a valid key from an invalid
// one. This read happens inside a real session.
//
// `host` is the element type the guide itself uses for every example, and its
// own Viewer instructions say to grant "Viewer permission to All Simple
// Elements", of which a Host is one — so this is the read least likely to be
// refused for a legitimate reason. The filter keeps it cheap: `filter` and
// `exact_match` are both documented query parameters, and a deliberately
// improbable term means the SMC answers with an empty `result` rather than
// serialising every host in the estate. An empty result is a complete answer —
// a 200 here proves the session is authenticated AND authorised to read.
const PROBE_FILTER = '__secvault_connectivity_probe__';

async function probeAuthorizedRead(session) {
  const rel = proto.resolveEntryPoint(session.entryPoints, 'host');
  if (!rel.ok) {
    // Fall back to the generic element search, which the guide documents too.
    const generic = proto.resolveEntryPoint(session.entryPoints, 'elements');
    if (!generic.ok) {
      return { ok: false, reason: 'no_probe_endpoint', message:
        'This SMC published neither a `host` nor an `elements` entry point, so SecVault could ' +
        'not perform an authorised read to verify the API client\'s permissions.' };
    }
    const path = `${generic.href}?filter=${encodeURIComponent(PROBE_FILTER)}&exact_match=true`;
    const list = await fetchList(session, path, { rel: 'elements', allow403: true });
    if (list.forbidden) {
      return { ok: false, reason: 'permission_denied', message: proto.FAILURE_MESSAGE[proto.FAILURE.PERMISSION_DENIED] };
    }
    return { ok: true, via: 'elements', matched: list.items.length };
  }

  const path = `${rel.href}?filter=${encodeURIComponent(PROBE_FILTER)}&exact_match=true`;
  const list = await fetchList(session, path, { rel: 'host', allow403: true });
  if (list.forbidden) {
    return { ok: false, reason: 'permission_denied', message: proto.FAILURE_MESSAGE[proto.FAILURE.PERMISSION_DENIED] };
  }
  return { ok: true, via: 'host', matched: list.items.length };
}

module.exports = {
  SmcError,
  MAX_RULES_PER_FAMILY,
  linkRel,
  getRuleCollection,
  getPolicyRuleCollections,
  DEFAULT_REQUEST_TIMEOUT_MS,
  resolveTimeoutMs,
  ENGINE_RELS,
  MAX_ENGINES,
  MAX_ATTEMPTS,
  MAX_RELOGINS_PER_SESSION,
  DEFAULT_MAX_CONCURRENCY,
  PROBE_FILTER,
  resolveConcurrency,
  mapWithConcurrency,
  discoverApi,
  login,
  logout,
  smcGet,
  fetchList,
  getElement,
  getEngines,
  probeAuthorizedRead,
  logElementShape,
  resetShapeLogForTests,
};
