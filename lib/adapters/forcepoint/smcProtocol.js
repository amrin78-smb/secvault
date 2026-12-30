// lib/adapters/forcepoint/smcProtocol.js
// CommonJS ONLY — required by lib/adapters/forcepoint/smc.js, which is required
// (via lib/adapters/index.js) by services/engine-worker.js under plain node.
//
// PURE protocol decisions for the Forcepoint SMC REST API. No network, no DB, no
// pool, no `require` beyond node builtins — every function here takes data and
// returns data, so each decision below is testable without a server.
//
// ⛔ EVERY ENDPOINT FACT IN THIS FILE IS QUOTED FROM THE OFFICIAL GUIDE OR FROM
// FORCEPOINT'S OWN PYTHON CLIENT, NOT INFERRED. Sources, both read 2026-12-30:
//   [G] Forcepoint Network Security Platform SMC 7.4.0 API User Guide (Revision A).
//       Note its cover says 7.4.0 while every page footer says "SMC 7.3.0 API |
//       User Guide", and its own version-list example returns BOTH 7.3 and 7.4 —
//       so the document covers both and calls out no 7.3-specific difference.
//   [P] github.com/Forcepoint/fp-NGFW-SMC-python, master, smc/api/session.py.
//
//   - Version list:  GET  http://host:8082/api
//                    -> {"version":[{"href":".../7.3/api","rel":"7.3"}, ...]}   [G]
//   - Entry points:  GET  http://host:8082/7.4/api
//                    -> {"entry_point":[{"href":"...","rel":"login"}, ...]}     [G]
//   - Login:         POST http://host:8082/7.4/login
//                    Content-type: application/json
//                    {"authenticationkey":"XXXXX"}                              [G]
//                    ...plus {"domain":"..."}, which [P] always sends, defaulting
//                    to "Shared Domain".                                        [P]
//   - Logout:        PUT  http://host:8082/7.4/logout  (rel `logout`,
//                    OPTIONS and PUT are the only supported methods)            [G]
//   - Elements:      GET  http://host:8082/7.4/elements/<type>
//                    -> {"result":[{"href","name","type"}, ...]}                [G]
//
// ⛔ THERE IS NO `SMC-API-KEY` HEADER. A full-text search of [G] finds no such
// header, and [P] authenticates only by session. SecVault sent that header on
// every request for this adapter's whole life and never logged in at all, which
// is why nothing past the unauthenticated version list could ever have worked.

'use strict';

// ⛔ THE VERSIONS THIS ADAPTER HAS BEEN WRITTEN AGAINST, not the versions SMC
// has. Element field names differ between SMC releases (the engine-version
// field alone has three known spellings — see parser.js:parseEngineVersion), so
// speaking an unverified dialect means guessing field names and silently
// mis-reporting a firewall's data. An unrecognised version is therefore REFUSED
// BY NAME rather than attempted.
//
// ⛔ The cost is stated rather than hidden: when Forcepoint ships 7.5, this
// adapter refuses it until somebody adds the string below and re-checks the
// field names against that release's guide. That is a deliberate trade — a
// clear refusal naming the one-line fix beats a confident wrong ruleset — and
// it is the same call CLAUDE.md records for `isInRange`'s unreadable bounds.
const VERIFIED_API_VERSIONS = ['7.3', '7.4'];

// Only login and logout are non-GET. Exported so a test can assert the whole
// surface rather than trusting a comment.
const WRITE_METHODS = Object.freeze({ login: 'POST', logout: 'PUT' });

// [P] session.py: `"Shared Domain" if not self._params.get("domain") else ...`
const DEFAULT_DOMAIN = 'Shared Domain';

// ── version selection ───────────────────────────────────────────────────────

// Compares two dotted version strings numerically, segment by segment. '7.10'
// is NEWER than '7.9' — a lexical compare gets that backwards, and SMC minor
// numbers have already passed 9 once (6.10 exists).
function compareVersions(a, b) {
  const pa = String(a).split('.').map((n) => parseInt(n, 10));
  const pb = String(b).split('.').map((n) => parseInt(n, 10));
  const width = Math.max(pa.length, pb.length);
  for (let i = 0; i < width; i++) {
    const x = Number.isFinite(pa[i]) ? pa[i] : 0;
    const y = Number.isFinite(pb[i]) ? pb[i] : 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// Reads the `version` array from GET /api and picks the highest version this
// adapter has actually been verified against.
//
// ⛔ FIVE OUTCOMES, NOT TWO. "The server offered nothing we speak" and "the
// server's answer could not be read at all" are different faults with different
// first steps, and neither may present as the other.
function pickApiVersion(apiRoot, { verified = VERIFIED_API_VERSIONS } = {}) {
  if (!apiRoot || typeof apiRoot !== 'object' || Array.isArray(apiRoot)) {
    return { ok: false, reason: 'unreadable', offered: null, message:
      'The SMC API root (GET /api) did not return a JSON object. This is the one endpoint ' +
      'that needs no authentication, so an unreadable answer here usually means something ' +
      'other than the SMC API is listening on this port.' };
  }

  if (!Object.prototype.hasOwnProperty.call(apiRoot, 'version')) {
    return { ok: false, reason: 'unreadable', offered: null, message:
      'The SMC API root (GET /api) returned JSON with no `version` array. Expected ' +
      '{"version":[{"href":"...","rel":"7.4"}]} as documented in the SMC API User Guide.' };
  }

  const raw = Array.isArray(apiRoot.version) ? apiRoot.version : [];
  const offered = raw
    .filter((v) => v && typeof v === 'object' && typeof v.rel === 'string' && v.rel.trim())
    .map((v) => ({ rel: v.rel.trim(), href: typeof v.href === 'string' ? v.href : null }));

  if (offered.length === 0) {
    return { ok: false, reason: 'none_offered', offered: [], message:
      'The SMC reported an empty list of API versions. Check that the SMC API is enabled ' +
      'in the Management Client.' };
  }

  const usable = offered
    .filter((v) => verified.includes(v.rel))
    .sort((a, b) => compareVersions(b.rel, a.rel));

  if (usable.length > 0) {
    const chosen = usable[0];
    return { ok: true, version: chosen.rel, href: chosen.href, offered: offered.map((v) => v.rel) };
  }

  // Nothing usable. Say WHICH DIRECTION, because the remedies differ: a newer
  // SMC needs a (small) change here, an older one needs an SMC upgrade.
  const offeredRels = offered.map((v) => v.rel);
  const newestOffered = offeredRels.slice().sort((a, b) => compareVersions(b, a))[0];
  const newestVerified = verified.slice().sort((a, b) => compareVersions(b, a))[0];
  const direction = compareVersions(newestOffered, newestVerified) > 0 ? 'newer' : 'older';

  return {
    ok: false,
    reason: direction === 'newer' ? 'unsupported_newer' : 'unsupported_older',
    offered: offeredRels,
    message:
      `This SMC offers API version(s) ${offeredRels.join(', ')}, and SecVault has only been ` +
      `verified against ${verified.join(', ')}. ` +
      (direction === 'newer'
        ? 'SecVault refuses to speak an unverified API version rather than guess at element ' +
          'field names that change between SMC releases. Fix: confirm this version\'s element ' +
          'fields against its own API guide, then add it to VERIFIED_API_VERSIONS in ' +
          'lib/adapters/forcepoint/smcProtocol.js.'
        : 'Upgrade the SMC, or connect SecVault to an SMC running a supported version.'),
  };
}

// ── entry points ────────────────────────────────────────────────────────────

// Reads the `entry_point` array from GET /<version>/api into a rel -> href map.
//
// ⛔ THIS IS WHY NO URL IN THIS ADAPTER IS STRING-BUILT ANY MORE. The previous
// implementation hardcoded `/api/elements/<type>`, which is not a path the SMC
// serves at all — the real form is `/<version>/elements/<type>`. Resolving every
// destination from the server's own entry-point list makes that class of
// mistake impossible rather than merely fixed.
function parseEntryPoints(versionRoot) {
  if (!versionRoot || typeof versionRoot !== 'object' || Array.isArray(versionRoot)) {
    return { ok: false, message:
      'The SMC version entry point (GET /<version>/api) did not return a JSON object.' };
  }
  if (!Array.isArray(versionRoot.entry_point)) {
    return { ok: false, message:
      'The SMC version entry point (GET /<version>/api) returned no `entry_point` array. ' +
      'Expected {"entry_point":[{"href":"...","rel":"login"}]} per the SMC API User Guide.' };
  }

  const map = new Map();
  for (const entry of versionRoot.entry_point) {
    if (!entry || typeof entry !== 'object') continue;
    if (typeof entry.rel !== 'string' || typeof entry.href !== 'string') continue;
    const rel = entry.rel.trim();
    const href = entry.href.trim();
    if (!rel || !href) continue;
    // First one wins: a duplicate rel is the server's problem, and picking the
    // later copy would make our destination depend on array order.
    if (!map.has(rel)) map.set(rel, href);
  }

  if (map.size === 0) {
    return { ok: false, message:
      'The SMC version entry point returned an `entry_point` array with no usable rel/href pairs.' };
  }
  return { ok: true, entryPoints: map };
}

// Looks up one rel, with a named refusal rather than `undefined`. A missing rel
// is a real, expected state: a Viewer in a restricted domain, or an SMC version
// that does not publish that element type at all.
function resolveEntryPoint(entryPoints, rel) {
  if (!(entryPoints instanceof Map)) {
    return { ok: false, message: `No SMC entry points were loaded, so "${rel}" cannot be resolved.` };
  }
  const href = entryPoints.get(rel);
  if (!href) {
    return { ok: false, missing: true, message:
      `This SMC published no "${rel}" entry point. Available: ${
        Array.from(entryPoints.keys()).slice(0, 40).join(', ') || '(none)'
      }.` };
  }
  return { ok: true, href };
}

// ── href rebuilding (the SMC is behind NAT) ─────────────────────────────────

// ⛔ EVERY href THE SMC RETURNS IS REDUCED TO ITS PATH AND QUERY, AND THE URL IS
// REBUILT FROM THE CONFIGURED SCHEME, HOST AND PORT. Never followed as given.
//
// Two independent reasons, and the second is a security boundary rather than a
// convenience:
//
//  1. CORRECTNESS. This SMC sits behind NAT. Every href in [G]'s own examples is
//     `http://localhost:8082/...` — the server's view of itself, not the
//     client's. A real deployment returns the Management Server's internal
//     address, an internal host name, or `http://` while we connect over
//     `https://`. Following those verbatim reaches nothing, or the wrong thing.
//
//  2. CREDENTIAL CONTAINMENT. The session cookie and the API key are scoped to
//     ONE host. An href pointing at another host, or a redirect to one, must
//     never receive them. Because the URL is always rebuilt from the configured
//     connection, a hostile or merely misconfigured href cannot redirect our
//     credentials anywhere: the host is not taken from the response at all.
//     smc.js additionally sets `redirect: 'manual'` so no 3xx is auto-followed.
//
// Returns { ok, url, rewritten, originalHost } so a caller can log THAT a
// rewrite happened (useful on first connect behind NAT) without following it.
function rebuildUrl(hrefOrPath, { smcHost, smcPort, scheme = 'https' } = {}) {
  if (typeof hrefOrPath !== 'string' || hrefOrPath.trim() === '') {
    return { ok: false, message: 'SMC href is empty.' };
  }
  if (!smcHost) {
    return { ok: false, message: 'SMC host is not configured.' };
  }

  const raw = hrefOrPath.trim();
  const base = `${scheme}://${smcHost}${smcPort ? `:${smcPort}` : ''}`;

  let pathAndQuery = null;
  let originalHost = null;

  // An absolute URL: take ONLY pathname + search.
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw)) {
    let parsed;
    try {
      parsed = new URL(raw);
    } catch (_err) {
      return { ok: false, message: 'SMC returned an href that is not a valid URL.' };
    }
    originalHost = parsed.host;
    pathAndQuery = `${parsed.pathname}${parsed.search}`;
  } else {
    // A bare path. Normalise a missing leading slash rather than producing
    // `https://host:8082elements/...`.
    pathAndQuery = raw.startsWith('/') ? raw : `/${raw}`;
  }

  // Defensive: a protocol-relative href (`//other.host/x`) is NOT a path. Left
  // unguarded, `https://host:8082` + `//other.host/x` resolves to other.host —
  // the same `//`-is-absolute trap lib/sessionPolicy.js's safeReturnPath()
  // already documents for the login redirect.
  if (pathAndQuery.startsWith('//')) {
    let parsed;
    try {
      parsed = new URL(`${scheme}:${pathAndQuery}`);
    } catch (_err) {
      return { ok: false, message: 'SMC returned an href that is not a valid URL.' };
    }
    originalHost = parsed.host;
    pathAndQuery = `${parsed.pathname}${parsed.search}`;
  }

  const url = `${base}${pathAndQuery}`;
  const expectedHost = `${smcHost}${smcPort ? `:${smcPort}` : ''}`;
  return {
    ok: true,
    url,
    originalHost,
    rewritten: originalHost !== null && originalHost !== expectedHost,
  };
}

// ── retry policy ────────────────────────────────────────────────────────────

// ⛔ GET ONLY, AND ONLY ON 429/503. A retry is safe only where the request is
// idempotent and the status says "come back later".
//
//  - POST /login is NEVER retried automatically. A rejected key retried in a
//    loop is how an API client gets locked out, and repeating it cannot change
//    the answer. (Forcepoint's own client retries `[503, 409, 429, 413]` with no
//    method restriction and recurses on 401 with no bound — deliberately not
//    copied; see smc.js's re-login guard.)
//  - PUT /logout is not retried: a failed logout is already swallowed, and the
//    session expires on its own within the SMC's inactivity timeout.
//  - 409 and 413 are not retried either: 409 is a concurrent-modification
//    answer that only applies to writes we never make, and 413 will not get
//    smaller on a second attempt.
const RETRYABLE_STATUSES = Object.freeze([429, 503]);

function isRetryableStatus(status, method = 'GET') {
  if (String(method).toUpperCase() !== 'GET') return false;
  return RETRYABLE_STATUSES.includes(Number(status));
}

// Exponential backoff with a ceiling, honouring Retry-After when the server
// sends one. Bounded: `attempt` is 1-based and the caller stops at MAX_ATTEMPTS.
function backoffDelayMs(attempt, { retryAfterSeconds = null, baseMs = 300, maxMs = 5000 } = {}) {
  if (Number.isFinite(retryAfterSeconds) && retryAfterSeconds >= 0) {
    return Math.min(Math.round(retryAfterSeconds * 1000), maxMs);
  }
  const n = Number.isFinite(attempt) && attempt > 0 ? attempt : 1;
  return Math.min(baseMs * Math.pow(2, n - 1), maxMs);
}

// Retry-After is either delta-seconds or an HTTP date. Anything unparseable is
// null, never 0 — a 0 would mean "retry immediately", which is the opposite of
// what an unreadable header should produce.
function parseRetryAfter(headerValue, now = Date.now()) {
  if (typeof headerValue !== 'string' || headerValue.trim() === '') return null;
  const raw = headerValue.trim();
  if (/^\d+$/.test(raw)) return parseInt(raw, 10);
  const when = Date.parse(raw);
  if (Number.isNaN(when)) return null;
  const delta = Math.round((when - now) / 1000);
  return delta > 0 ? delta : 0;
}

// ── login ───────────────────────────────────────────────────────────────────

// [G] "The API Client authentication key must be specified in the payload:
//      For JSON content type {"authenticationkey":"XXXXX"}"
// [P] adds {"domain": ...}, defaulting to "Shared Domain".
//
// ⛔ THE DOMAIN KEY IS ALWAYS SENT, AND THE FALLBACK IS NEVER SILENT. Confirmed
// verbatim from [P] session.py: `json: dict[str, Any] = {"domain": self.domain}`
// is unconditional, and the `domain` property is
// `return "Shared Domain" if not self._params.get("domain") else ...` — so
// Forcepoint's own client ALWAYS sends the key and substitutes the literal
// "Shared Domain" when the caller gave none. Omitting the key would be a request
// shape no known client sends, and nothing in [P] or [G] documents what the
// server does with an absent key, so omitting it would be a guess.
//
// ⛔ What this function therefore does NOT do is default silently. It returns
// `domainConfigured: false` alongside the body, and every caller is obliged to
// surface that — `lib/smcTestResult.js` states the domain in use and names it as
// a fallback. The hazard this guards is specific and was reported: an API client
// that lives in a named administrative domain (THAIUNION) logged into Shared
// Domain instead sees a different element set, or none, and a connectivity check
// that said only "Connected" would give the operator nothing to go on.
//
// [P] login() docstring, quoted: "domain to log in to. If domains are not
// configured, this field will be ignored and api client logged in to 'Shared
// Domain'." So sending it is safe on an SMC with no domains configured.
function buildLoginBody({ apiKey, domain } = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim() === '') {
    throw new Error('SMC login requires an API key.');
  }
  const configured = typeof domain === 'string' && domain.trim() !== '';
  const resolved = configured ? domain.trim() : DEFAULT_DOMAIN;
  return {
    body: { authenticationkey: apiKey, domain: resolved },
    domainUsed: resolved,
    domainConfigured: configured,
  };
}

// One sentence naming the domain actually used, and whether it was chosen or
// fallen back to. Rendered in the connectivity result; a test pins that a blank
// domain never produces a bare "Connected".
function describeDomain({ domainUsed, domainConfigured } = {}) {
  if (domainConfigured) return `Administrative domain: ${domainUsed}.`;
  return (
    `No administrative domain is configured, so SecVault logged in to "${DEFAULT_DOMAIN}" ` +
    '(the same fallback Forcepoint\'s own client uses). If this API client belongs to a named ' +
    'domain, set it on the device — logging in to the wrong domain shows a different set of ' +
    'engines, or none.'
  );
}

// Pulls the session cookie(s) out of a login response.
//
// ⛔ THE COOKIE IS THE SESSION. [G]: "Cookies — The API Client sends back in each
// request all (non-expired) cookies that the server sent", and cookies are the
// default mechanism. [P] confirms the name is JSESSIONID. We keep whatever the
// server set rather than filtering to a known name, because [G] also documents
// an SSL-session mode and says clients return ALL cookies.
function extractSessionCookies(setCookieHeaders) {
  const list = Array.isArray(setCookieHeaders)
    ? setCookieHeaders
    : typeof setCookieHeaders === 'string' && setCookieHeaders
      ? [setCookieHeaders]
      : [];

  const pairs = [];
  for (const header of list) {
    if (typeof header !== 'string') continue;
    const first = header.split(';')[0];
    if (!first || first.indexOf('=') === -1) continue;
    const trimmed = first.trim();
    if (trimmed) pairs.push(trimmed);
  }
  return pairs.length ? pairs.join('; ') : null;
}

// ── failure classification ──────────────────────────────────────────────────

// The five operator-facing categories. Keyed so a caller can branch on the
// category without string-matching the sentence.
const FAILURE = Object.freeze({
  REFUSED: 'connection_refused',
  TIMEOUT: 'timed_out',
  CERTIFICATE: 'certificate_error',
  LOGIN_REJECTED: 'login_rejected',
  PERMISSION_DENIED: 'permission_denied',
  DNS: 'host_not_found',
  UNSUPPORTED_VERSION: 'unsupported_version',
  MALFORMED: 'malformed_response',
  OTHER: 'other',
});

const FAILURE_MESSAGE = Object.freeze({
  [FAILURE.REFUSED]:
    'Connection refused: host reached, but nothing is accepting connections on this port. ' +
    'Check that the SMC API is enabled and the port is correct.',
  [FAILURE.TIMEOUT]:
    'Timed out: no reply. Check firewall rules and routing.',
  [FAILURE.CERTIFICATE]:
    'Certificate error: certificate not trusted.',
  [FAILURE.LOGIN_REJECTED]:
    'Login rejected: check the API key and API client.',
  [FAILURE.PERMISSION_DENIED]:
    'Permission denied: check the API client role and domain.',
  [FAILURE.DNS]:
    'Host not found: the SMC address could not be resolved. Check the host name or address.',
  [FAILURE.MALFORMED]:
    'The SMC answered, but the reply was not the JSON this API returns. Check that the SMC API ' +
    'is enabled on this port and that nothing (a proxy or a captive portal) is answering for it.',
});

// TLS verification failures, by node's own error codes. Measured against a real
// handshake against a self-signed cert: node reports DEPTH_ZERO_SELF_SIGNED_CERT.
const TLS_ERROR_CODES = new Set([
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'ERR_TLS_CERT_ALTNAME_INVALID',
  'EPROTO',
]);

// Classifies a transport-level error or an HTTP status into one of the five
// operator-facing categories.
//
// ⛔ `phase` MATTERS FOR 401. A 401 answering the login request means the key
// was rejected; a 401 on a later request means the session expired, which is
// recoverable and must NOT be reported to the operator as a bad key.
function classifyFailure({ err, status, phase = 'request' } = {}) {
  if (err) {
    const code = err.code || (err.cause && err.cause.code) || null;
    const type = err.type || null; // node-fetch sets type='request-timeout'
    const text = String(err.message || '');

    if (code === 'ECONNREFUSED') return { category: FAILURE.REFUSED, message: FAILURE_MESSAGE[FAILURE.REFUSED] };
    if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return { category: FAILURE.DNS, message: FAILURE_MESSAGE[FAILURE.DNS] };
    if (
      type === 'request-timeout' ||
      code === 'ETIMEDOUT' ||
      code === 'ESOCKETTIMEDOUT' ||
      code === 'UND_ERR_CONNECT_TIMEOUT' ||
      /timeout/i.test(text)
    ) {
      return { category: FAILURE.TIMEOUT, message: FAILURE_MESSAGE[FAILURE.TIMEOUT] };
    }
    if (code && TLS_ERROR_CODES.has(code)) {
      return { category: FAILURE.CERTIFICATE, message: FAILURE_MESSAGE[FAILURE.CERTIFICATE] };
    }
    // A reset mid-handshake is usually TLS on a plaintext port, or the reverse.
    if (code === 'ECONNRESET') {
      return { category: FAILURE.OTHER, message:
        'The connection was reset. If the SMC API is configured without TLS, SecVault still ' +
        'connects over HTTPS — check whether the API is enabled for TLS on this port.' };
    }
    return { category: FAILURE.OTHER, message: text || 'The SMC connection failed.' };
  }

  if (status === 401) {
    if (phase === 'login') {
      return { category: FAILURE.LOGIN_REJECTED, message: FAILURE_MESSAGE[FAILURE.LOGIN_REJECTED] };
    }
    // Not operator-facing: the caller re-logs in once. Named so it cannot be
    // confused with a rejected key.
    return { category: FAILURE.OTHER, message: 'SMC session expired.' };
  }
  if (status === 403) {
    return { category: FAILURE.PERMISSION_DENIED, message: FAILURE_MESSAGE[FAILURE.PERMISSION_DENIED] };
  }
  if (status === 404) {
    return { category: FAILURE.OTHER, message: 'SMC element not found.' };
  }
  if (status === 503) {
    return { category: FAILURE.OTHER, message: 'SMC unavailable.' };
  }
  return { category: FAILURE.OTHER, message: `SMC request failed with status ${status}.` };
}

// ── secret hygiene ──────────────────────────────────────────────────────────

// Belt-and-braces: nothing in this adapter puts the API key into a message, and
// this makes a future mistake non-fatal. Applied to every string that leaves
// smc.js toward a log, an error or an HTTP response.
//
// ⛔ Short secrets are NOT scrubbed, deliberately. Replacing every occurrence of
// a 3-character key would corrupt unrelated text (and a key that short is not
// protectable by redaction anyway); the floor keeps the scrubber from doing more
// damage than the leak it prevents.
const MIN_SCRUBBABLE_SECRET = 8;

function scrubSecret(text, secret) {
  if (typeof text !== 'string' || text === '') return text;
  if (typeof secret !== 'string' || secret.length < MIN_SCRUBBABLE_SECRET) return text;
  return text.split(secret).join('[redacted]');
}

module.exports = {
  VERIFIED_API_VERSIONS,
  DEFAULT_DOMAIN,
  WRITE_METHODS,
  FAILURE,
  FAILURE_MESSAGE,
  MIN_SCRUBBABLE_SECRET,
  RETRYABLE_STATUSES,
  compareVersions,
  pickApiVersion,
  parseEntryPoints,
  resolveEntryPoint,
  rebuildUrl,
  isRetryableStatus,
  backoffDelayMs,
  parseRetryAfter,
  buildLoginBody,
  describeDomain,
  extractSessionCookies,
  classifyFailure,
  scrubSecret,
};
