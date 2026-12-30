// tests/fixtures/mockSmc.js
//
// A mock Forcepoint SMC REST API over real HTTPS, for exercising
// lib/adapters/forcepoint/* without a live SMC.
//
// TEST-ONLY. Nothing under lib/, app/, services/ or components/ requires this
// file, so it is unreachable from `next build` and never ships. It also never
// listens on a fixed port (always :0) and always binds 127.0.0.1, so it cannot
// collide with a sibling app on the shared staging box.
//
// ⛔ EVERY RESPONSE SHAPE HERE IS COPIED FROM THE OFFICIAL 7.4 API USER GUIDE,
// NOT INVENTED. If the mock and the real SMC disagree, the tests are worthless —
// worse than worthless, because they would certify a client that cannot work.
// The shapes, with their source in the guide:
//
//   GET  /api               -> {"version":[{"href":".../7.4/api","rel":"7.4"}]}
//   GET  /<ver>/api         -> {"entry_point":[{"href":"...","rel":"login"}]}
//   POST /<ver>/login       -> 200 + Set-Cookie: JSESSIONID=...
//                              body {"authenticationkey":"...","domain":"..."}
//   PUT  /<ver>/logout      -> 204
//   GET  /<ver>/elements/x  -> {"result":[{"href","name","type"}]}
//   GET  /<ver>/elements/x/1-> the full element
//
// ⛔ NO PAGING (AMENDMENT 8). The guide documents none, and Forcepoint's own
// client implements none, so inventing a `paging.next` here would mean testing
// SecVault against our own guess. The one paging-shaped behaviour the mock DOES
// offer is `extraListFields`, which adds an unrecognised field alongside
// `result` — that exists to prove SecVault flags the collection PARTIAL and logs
// the field name rather than silently assuming it read everything.
//
// ⛔ ALL DATA IS INVENTED. Engine names are MOCK-prefixed and addresses are in
// 10.77.0.0/16, which is not any network this project touches. No real hostname,
// address, serial number or key appears anywhere in this file.

'use strict';

const https = require('https');
const { generateSelfSignedCert } = require('./selfSignedCert');

// The key the mock accepts. Invented, and obviously so.
const VALID_API_KEY = 'mock-smc-key-0000000000000000';
const VALID_DOMAIN = 'MOCKDOMAIN';

// Invented fleet: two single firewalls and one cluster, so "many engines behind
// one SMC" and "a cluster as well as a single" are both represented.
const ENGINES = Object.freeze({
  single_fw: [
    {
      id: 1001,
      name: 'MOCK-FW-ALPHA',
      element: {
        name: 'MOCK-FW-ALPHA',
        engine_version: 'version 7.3.5 #1234',
        key: 1001,
        read_only: false,
        system: false,
        nodes: [{ name: 'MOCK-FW-ALPHA node 1' }],
      },
    },
    {
      id: 1002,
      name: 'MOCK-FW-BRAVO',
      element: {
        name: 'MOCK-FW-BRAVO',
        engine_version: 'version 7.3.5 #1234',
        key: 1002,
        read_only: false,
        system: false,
        nodes: [{ name: 'MOCK-FW-BRAVO node 1' }],
      },
    },
  ],
  fw_cluster: [
    {
      id: 1563,
      name: 'MOCK-CLUSTER-CHARLIE',
      element: {
        name: 'MOCK-CLUSTER-CHARLIE',
        engine_version: 'version 7.3.5 #1234',
        key: 1563,
        read_only: false,
        system: false,
        nodes: [
          { name: 'MOCK-CLUSTER-CHARLIE node 1' },
          { name: 'MOCK-CLUSTER-CHARLIE node 2' },
        ],
      },
    },
  ],
});

// Element types the mock publishes in its entry-point list. `host` is here
// because the guide's own examples use it and because SecVault's connectivity
// probe reads it.
const ELEMENT_RELS = Object.freeze([
  'single_fw',
  'fw_cluster',
  'host',
  'network_elements',
  'service_elements',
  'fw_policy',
]);

/**
 * Starts a mock SMC.
 *
 * @param {object} [options]
 * @param {string[]} [options.versions]        API versions to advertise. Default ['7.3','7.4'].
 * @param {string}   [options.apiKey]          The key that is accepted.
 * @param {string}   [options.expectDomain]    If set, a login naming a different domain is 401'd.
 * @param {string[]} [options.forbiddenRels]   Element rels answered 403.
 * @param {number}   [options.expireAfter]     Invalidate the session after N authenticated requests.
 * @param {number}   [options.slowMs]          Delay every response by this many ms.
 * @param {string[]} [options.malformedPaths]  Path substrings answered with non-JSON.
 * @param {string}   [options.hrefHost]        Host to put in returned hrefs (NAT simulation).
 * @param {string}   [options.hrefScheme]      Scheme to put in returned hrefs. Default 'https'.
 * @param {number}   [options.busyTimes]       Answer the first N element GETs with 503.
 * @param {number}   [options.busyStatus]      503 (default) or 429.
 * @param {object}   [options.extraListFields] Extra top-level fields on list responses.
 * @param {boolean}  [options.noCookieOnLogin] Return 200 from login but set no cookie.
 * @param {string[]} [options.redirectPaths]  Path substrings answered with a 302 to `redirectTo`.
 * @param {string}   [options.redirectTo]     Absolute Location for those redirects.
 */
async function startMockSmc(options = {}) {
  const {
    versions = ['7.3', '7.4'],
    apiKey = VALID_API_KEY,
    expectDomain = null,
    forbiddenRels = [],
    expireAfter = 0,
    slowMs = 0,
    malformedPaths = [],
    hrefHost = null,
    hrefScheme = 'https',
    busyTimes = 0,
    busyStatus = 503,
    extraListFields = null,
    noCookieOnLogin = false,
    redirectPaths = [],
    redirectTo = 'https://evil.test/7.4/elements/host',
  } = options;

  const { cert, key } = generateSelfSignedCert();

  const forbidden = new Set(forbiddenRels);
  const validCookies = new Set();
  let cookieSeq = 0;
  let authedRequests = 0;
  let busyRemaining = busyTimes;

  // ⛔ THE REQUEST LOG IS THE POINT OF THIS MOCK, not a convenience. "Test
  // Connectivity proves the port answers" was finding F5, and the only way to
  // prove the fix is to assert the exact sequence of requests it makes —
  // including that a logout happened and that no request after logon went out
  // without a cookie.
  const requests = [];

  const server = https.createServer({ cert, key }, (req, res) => {
    const url = new URL(req.url, 'https://placeholder');
    const path = url.pathname;
    const cookieHeader = req.headers.cookie || '';
    const presentedCookie = /JSESSIONID=([^;]+)/.exec(cookieHeader);
    const authenticated = !!(presentedCookie && validCookies.has(presentedCookie[1]));

    requests.push({
      method: req.method,
      path,
      query: url.search || '',
      hadCookie: !!presentedCookie,
      authenticated,
      // Recorded so a test can prove the API key is sent ONLY to the login
      // endpoint and never as a header on an ordinary request.
      hadApiKeyHeader: Object.keys(req.headers).some((h) => /api-?key/i.test(h)),
    });

    const base = `${hrefScheme}://${hrefHost || `127.0.0.1:${server.address().port}`}`;

    const send = (status, body, headers = {}) => {
      const finish = () => {
        const payload = typeof body === 'string' ? body : JSON.stringify(body);
        res.writeHead(status, { 'content-type': 'application/json', ...headers });
        res.end(status === 204 ? undefined : payload);
      };
      if (slowMs > 0) setTimeout(finish, slowMs);
      else finish();
    };

    if (malformedPaths.some((p) => path.includes(p))) {
      return send(200, '<html><body>a proxy answered for the SMC</body></html>');
    }

    // ⛔ A 3xx TO ANOTHER HOST. node-fetch's default `redirect: 'follow'` would
    // re-send our Cookie header to whatever Location names — which is exactly
    // how a session cookie leaves the host it was issued for. SecVault sets
    // `redirect: 'manual'`, and this case is what proves it.
    if (redirectPaths.some((p) => path.includes(p))) {
      return send(302, { message: 'moved' }, { location: redirectTo });
    }

    // ── GET /api — the unauthenticated version list ──
    if (req.method === 'GET' && path === '/api') {
      return send(200, {
        version: versions.map((v) => ({ href: `${base}/${v}/api`, rel: v })),
      });
    }

    const versionMatch = /^\/(\d+\.\d+)(\/.*)?$/.exec(path);
    const version = versionMatch ? versionMatch[1] : null;
    if (version && !versions.includes(version)) {
      return send(404, { message: 'unknown API version' });
    }

    // ── GET /<ver>/api — the entry-point list, also unauthenticated ──
    if (req.method === 'GET' && version && path === `/${version}/api`) {
      return send(200, {
        entry_point: [
          { href: `${base}/${version}/login`, rel: 'login' },
          { href: `${base}/${version}/logout`, rel: 'logout' },
          { href: `${base}/${version}/elements`, rel: 'elements' },
          ...ELEMENT_RELS.map((rel) => ({ href: `${base}/${version}/elements/${rel}`, rel })),
        ],
      });
    }

    // ── POST /<ver>/login ──
    if (req.method === 'POST' && version && path === `/${version}/login`) {
      let raw = '';
      req.on('data', (chunk) => {
        raw += chunk;
      });
      req.on('end', () => {
        let body = null;
        try {
          body = JSON.parse(raw);
        } catch (_err) {
          return send(400, { message: 'malformed login body' });
        }
        if (!body || body.authenticationkey !== apiKey) {
          return send(401, { message: 'authentication failed' });
        }
        if (expectDomain !== null && body.domain !== expectDomain) {
          return send(401, { message: 'domain not permitted for this API client' });
        }
        if (noCookieOnLogin) {
          return send(200, { message: 'logged in' });
        }
        cookieSeq += 1;
        const cookie = `mock-session-${cookieSeq}`;
        validCookies.add(cookie);
        authedRequests = 0;
        return send(200, { message: 'logged in' }, {
          'set-cookie': `JSESSIONID=${cookie}; Path=/; HttpOnly`,
        });
      });
      return undefined;
    }

    // ── PUT /<ver>/logout ──
    if (req.method === 'PUT' && version && path === `/${version}/logout`) {
      if (presentedCookie) validCookies.delete(presentedCookie[1]);
      return send(204, '');
    }

    // ── everything below requires a session ──
    if (!path.startsWith(`/${version}/elements`)) {
      return send(404, { message: 'no such service' });
    }
    if (!authenticated) {
      return send(401, { message: 'session expired or not authenticated' });
    }

    authedRequests += 1;
    if (expireAfter > 0 && authedRequests > expireAfter) {
      // The session goes stale mid-collection, exactly as a 30-minute
      // inactivity timeout would do.
      if (presentedCookie) validCookies.delete(presentedCookie[1]);
      return send(401, { message: 'session expired' });
    }

    if (busyRemaining > 0) {
      busyRemaining -= 1;
      return send(busyStatus, { message: 'busy' }, { 'retry-after': '0' });
    }

    const rest = path.slice(`/${version}/elements`.length).replace(/^\//, '');
    const [rel, id] = rest.split('/');

    if (rel && forbidden.has(rel)) {
      return send(403, { message: 'permission denied' });
    }

    // A specific element.
    if (rel && id) {
      const pool = ENGINES[rel] || [];
      const found = pool.find((e) => String(e.id) === id);
      if (!found) return send(404, { message: 'element not found' });
      return send(200, {
        ...found.element,
        link: [{ href: `${base}/${version}/elements/${rel}/${id}`, rel: 'self', type: rel }],
      });
    }

    // A listing.
    const listFor = (name) => {
      if (ENGINES[name]) {
        return ENGINES[name].map((e) => ({
          href: `${base}/${version}/elements/${name}/${e.id}`,
          name: e.name,
          type: name,
        }));
      }
      return [];
    };

    if (!ELEMENT_RELS.includes(rel) && rel !== '') {
      return send(404, { message: 'unknown element type' });
    }

    // The connectivity probe filters for a term nothing matches, which is a
    // complete and legitimate empty answer.
    const filter = url.searchParams.get('filter');
    const items = filter ? [] : listFor(rel);

    return send(200, { result: items, ...(extraListFields || {}) });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;

  return {
    port,
    host: '127.0.0.1',
    cert,
    requests,
    /** Request log as "METHOD /path" strings, for readable assertions. */
    sequence: () => requests.map((r) => `${r.method} ${r.path}`),
    reset: () => {
      requests.length = 0;
    },
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(resolve);
      }),
  };
}

module.exports = {
  startMockSmc,
  VALID_API_KEY,
  VALID_DOMAIN,
  ENGINES,
  ELEMENT_RELS,
};
