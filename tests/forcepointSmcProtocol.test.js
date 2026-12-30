// tests/forcepointSmcProtocol.test.js
//
// The PURE protocol decisions for the Forcepoint SMC REST API — version
// selection, entry-point resolution, NAT-safe URL rebuilding, the retry policy,
// the login body, and failure classification.
//
// Every endpoint fact asserted here is quoted from the official SMC 7.4 API
// User Guide or from Forcepoint's own Python client; see smcProtocol.js's header
// for the citations. These tests exist because the previous implementation
// invented an `SMC-API-KEY` header and an `/api/elements/<type>` path, neither
// of which the API has — and nothing in the repository could tell.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const proto = require('../lib/adapters/forcepoint/smcProtocol');

// ── version selection (F3) ──────────────────────────────────────────────────

test('picks the highest VERIFIED version the SMC offers', () => {
  // The guide's own example advertises exactly this pair.
  const root = {
    version: [
      { href: 'http://localhost:8082/7.3/api', rel: '7.3' },
      { href: 'http://localhost:8082/7.4/api', rel: '7.4' },
    ],
  };
  const picked = proto.pickApiVersion(root);

  assert.equal(picked.ok, true);
  assert.equal(picked.version, '7.4');
  assert.deepEqual(picked.offered, ['7.3', '7.4']);
});

test('7.3 alone is supported — it is the version the target SMC runs', () => {
  const picked = proto.pickApiVersion({ version: [{ rel: '7.3', href: '/7.3/api' }] });
  assert.equal(picked.ok, true);
  assert.equal(picked.version, '7.3');
});

test('⛔ an unverified NEWER version is refused by name, not silently attempted', () => {
  const picked = proto.pickApiVersion({ version: [{ rel: '7.9', href: '/7.9/api' }] });

  assert.equal(picked.ok, false);
  assert.equal(picked.reason, 'unsupported_newer');
  // The message must name BOTH sides and the one-line fix — a refusal nobody can
  // act on is barely better than a wrong answer.
  assert.match(picked.message, /7\.9/);
  assert.match(picked.message, /7\.3, 7\.4/);
  assert.match(picked.message, /VERIFIED_API_VERSIONS/);
});

test('an older-only SMC is refused with the OPPOSITE remedy', () => {
  const picked = proto.pickApiVersion({ version: [{ rel: '6.5', href: '/6.5/api' }] });

  assert.equal(picked.ok, false);
  assert.equal(picked.reason, 'unsupported_older');
  // Upgrading the SMC, not editing SecVault. Collapsing the two directions into
  // one message would send half of the people reading it to the wrong place.
  assert.match(picked.message, /Upgrade the SMC/);
  assert.doesNotMatch(picked.message, /VERIFIED_API_VERSIONS/);
});

test('⛔ "could not read the answer" is NOT "no supported version"', () => {
  // Different faults, different first steps. An unreadable root usually means
  // something other than the SMC API is on this port; an unsupported version
  // means the SMC answered perfectly and we cannot speak it.
  for (const bad of [null, undefined, 'html', [], 42]) {
    const picked = proto.pickApiVersion(bad);
    assert.equal(picked.ok, false, `${JSON.stringify(bad)} must not be ok`);
    assert.equal(picked.reason, 'unreadable');
  }
  // A JSON object with no `version` key at all is also unreadable, not empty.
  assert.equal(proto.pickApiVersion({ entry_point: [] }).reason, 'unreadable');
  // ...whereas a PRESENT but empty array is a real, different answer.
  assert.equal(proto.pickApiVersion({ version: [] }).reason, 'none_offered');
});

test('version comparison is numeric, so 7.10 beats 7.9', () => {
  // A lexical compare gets this backwards, and SMC minor numbers have already
  // passed 9 once (6.10 exists).
  assert.equal(proto.compareVersions('7.10', '7.9'), 1);
  assert.equal(proto.compareVersions('6.10', '7.0'), -1);
  assert.equal(proto.compareVersions('7.4', '7.4'), 0);

  const picked = proto.pickApiVersion(
    { version: [{ rel: '7.9' }, { rel: '7.10' }] },
    { verified: ['7.9', '7.10'] }
  );
  assert.equal(picked.version, '7.10', 'lexically "7.9" > "7.10", numerically it is not');
});

// ── entry points (F2) ───────────────────────────────────────────────────────

test('entry points resolve by rel, and a missing rel is a named refusal', () => {
  const parsed = proto.parseEntryPoints({
    entry_point: [
      { href: 'http://localhost:8082/7.4/login', rel: 'login' },
      { href: 'http://localhost:8082/7.4/logout', rel: 'logout' },
      { href: 'http://localhost:8082/7.4/elements/single_fw', rel: 'single_fw' },
    ],
  });
  assert.equal(parsed.ok, true);

  assert.equal(
    proto.resolveEntryPoint(parsed.entryPoints, 'login').href,
    'http://localhost:8082/7.4/login'
  );

  // `undefined` would be indistinguishable from a resolved-but-empty href and
  // would be string-concatenated into a URL as the text "undefined".
  const missing = proto.resolveEntryPoint(parsed.entryPoints, 'admin_user');
  assert.equal(missing.ok, false);
  assert.equal(missing.missing, true);
  assert.match(missing.message, /published no "admin_user" entry point/);
});

test('an entry-point list that cannot be read is refused, never half-accepted', () => {
  assert.equal(proto.parseEntryPoints(null).ok, false);
  assert.equal(proto.parseEntryPoints({ version: [] }).ok, false);
  assert.equal(proto.parseEntryPoints({ entry_point: [{ rel: 'x' }] }).ok, false,
    'an entry with no href is not usable');
});

// ── NAT-safe URL rebuilding (AMENDMENT 1) ───────────────────────────────────

test('⛔ an href pointing at an INTERNAL address is rebuilt onto the configured host', () => {
  // This is the real deployment: the SMC is behind NAT, and every href in the
  // guide's own examples is the server's view of itself (`http://localhost:8082`).
  const built = proto.rebuildUrl('http://10.77.0.5:8082/7.4/elements/single_fw/1001', {
    smcHost: 'smc.example.test',
    smcPort: 8082,
  });

  assert.equal(built.ok, true);
  assert.equal(built.url, 'https://smc.example.test:8082/7.4/elements/single_fw/1001');
  assert.equal(built.rewritten, true);
  assert.equal(built.originalHost, '10.77.0.5:8082');
});

test('the scheme is taken from our configuration, never from the href', () => {
  // The guide's examples are all http://. We connect over https.
  const built = proto.rebuildUrl('http://localhost:8082/7.4/elements/host', {
    smcHost: '127.0.0.1',
    smcPort: 8082,
  });
  assert.match(built.url, /^https:\/\//);
});

test('⛔ the query string survives — it carries the filter the probe depends on', () => {
  const built = proto.rebuildUrl('http://10.77.0.5:8082/7.4/elements/host?filter=x&exact_match=true', {
    smcHost: '127.0.0.1',
    smcPort: 9999,
  });
  assert.equal(built.url, 'https://127.0.0.1:9999/7.4/elements/host?filter=x&exact_match=true');
});

test('⛔ a protocol-relative href cannot redirect us to another host', () => {
  // `https://host:8082` + `//evil.test/x` resolves to evil.test. This is the
  // same `//`-is-absolute trap lib/sessionPolicy.js documents for the login
  // redirect, reached through an SMC response instead of a query parameter.
  const built = proto.rebuildUrl('//evil.test/7.4/elements/host', {
    smcHost: '127.0.0.1',
    smcPort: 8082,
  });
  assert.equal(built.ok, true);
  assert.equal(built.url, 'https://127.0.0.1:8082/7.4/elements/host');
  assert.ok(!built.url.includes('evil.test'), 'the foreign host must not survive the rebuild');
});

test('a bare path is accepted, with or without a leading slash', () => {
  const conn = { smcHost: '127.0.0.1', smcPort: 8082 };
  assert.equal(proto.rebuildUrl('/api', conn).url, 'https://127.0.0.1:8082/api');
  // Without the guard this produces `https://127.0.0.1:8082api`.
  assert.equal(proto.rebuildUrl('api', conn).url, 'https://127.0.0.1:8082/api');
});

test('a same-host href is not reported as rewritten', () => {
  const built = proto.rebuildUrl('https://127.0.0.1:8082/7.4/elements/host', {
    smcHost: '127.0.0.1',
    smcPort: 8082,
  });
  assert.equal(built.rewritten, false, 'nothing to warn about when the host already matches');
});

// ── retry policy (AMENDMENT 4) ──────────────────────────────────────────────

test('⛔ only GET is retried, and only on 429/503', () => {
  assert.equal(proto.isRetryableStatus(429, 'GET'), true);
  assert.equal(proto.isRetryableStatus(503, 'GET'), true);

  // A rejected login retried in a loop is how an API client gets locked out,
  // and repeating it cannot change the answer.
  assert.equal(proto.isRetryableStatus(503, 'POST'), false);
  assert.equal(proto.isRetryableStatus(429, 'POST'), false);
  assert.equal(proto.isRetryableStatus(503, 'PUT'), false);

  // Forcepoint's own client also retries 409 and 413. Deliberately not copied:
  // 409 answers a write we never make, and 413 will not shrink on a retry.
  assert.equal(proto.isRetryableStatus(409, 'GET'), false);
  assert.equal(proto.isRetryableStatus(413, 'GET'), false);
  assert.equal(proto.isRetryableStatus(401, 'GET'), false);
  assert.equal(proto.isRetryableStatus(500, 'GET'), false);
});

test('backoff grows and is capped', () => {
  assert.equal(proto.backoffDelayMs(1), 300);
  assert.equal(proto.backoffDelayMs(2), 600);
  assert.equal(proto.backoffDelayMs(3), 1200);
  assert.ok(proto.backoffDelayMs(99) <= 5000, 'an unbounded backoff is a hang');
  // Retry-After wins when the server sends one.
  assert.equal(proto.backoffDelayMs(1, { retryAfterSeconds: 2 }), 2000);
});

test('⛔ an unreadable Retry-After is null, never 0', () => {
  // 0 means "retry immediately", which is the opposite of what an unparseable
  // header should produce.
  assert.equal(proto.parseRetryAfter('not-a-date'), null);
  assert.equal(proto.parseRetryAfter(''), null);
  assert.equal(proto.parseRetryAfter(undefined), null);
  assert.equal(proto.parseRetryAfter('5'), 5);
  assert.equal(proto.parseRetryAfter('0'), 0, 'an explicit 0 IS a measured answer');
});

// ── login body and the domain (F6, AMENDMENT 3) ─────────────────────────────

test('the login body matches the guide exactly', () => {
  const { body } = proto.buildLoginBody({ apiKey: 'K123456789', domain: 'MOCKDOMAIN' });
  // Guide: Payload : {"authenticationkey":"sqfTm8UCd6havtycRP7P0001"}
  assert.equal(body.authenticationkey, 'K123456789');
  assert.equal(body.domain, 'MOCKDOMAIN');
});

test('⛔ a blank domain falls back to "Shared Domain" but is FLAGGED, never silent', () => {
  // Confirmed verbatim from Forcepoint's own client: the `domain` key is set
  // unconditionally (`json = {"domain": self.domain}`) and the property returns
  // the literal "Shared Domain" when unset. Omitting the key would be a request
  // shape no known client sends, and nothing documents how the server treats it.
  for (const blank of [undefined, null, '', '   ']) {
    const built = proto.buildLoginBody({ apiKey: 'K123456789', domain: blank });
    assert.equal(built.body.domain, 'Shared Domain', 'the key is always present');
    assert.equal(built.domainConfigured, false, 'and the fallback is reported');
  }

  const chosen = proto.buildLoginBody({ apiKey: 'K123456789', domain: ' THAIUNION ' });
  assert.equal(chosen.body.domain, 'THAIUNION', 'trimmed');
  assert.equal(chosen.domainConfigured, true);
});

test('⛔ the connectivity sentence SAYS which domain was used', () => {
  // The reported failure this guards: an API client in a named domain logged in
  // to Shared Domain sees a different element set, or none, and a bare
  // "Connected" gives the operator nothing to go on.
  const fallback = proto.describeDomain({ domainUsed: 'Shared Domain', domainConfigured: false });
  assert.match(fallback, /No administrative domain is configured/);
  assert.match(fallback, /Shared Domain/);
  assert.match(fallback, /wrong domain|different set of/i);

  const explicit = proto.describeDomain({ domainUsed: 'THAIUNION', domainConfigured: true });
  assert.match(explicit, /THAIUNION/);
  assert.doesNotMatch(explicit, /No administrative domain/);
});

test('login without an API key is refused before any request is built', () => {
  assert.throws(() => proto.buildLoginBody({ apiKey: '' }), /requires an API key/);
  assert.throws(() => proto.buildLoginBody({}), /requires an API key/);
});

// ── session cookie ──────────────────────────────────────────────────────────

test('the session cookie is extracted from Set-Cookie, attributes dropped', () => {
  const cookies = proto.extractSessionCookies([
    'JSESSIONID=abc123; Path=/; HttpOnly; Secure',
  ]);
  assert.equal(cookies, 'JSESSIONID=abc123');
});

test('⛔ every cookie the server set is returned, not just a known name', () => {
  // The guide says the client "sends back in each request all (non-expired)
  // cookies that the server sent", and it documents an SSL-session mode as well
  // as cookies — so filtering to JSESSIONID would break a configuration the
  // guide describes.
  const cookies = proto.extractSessionCookies([
    'JSESSIONID=abc123; Path=/',
    'SMCROUTE=node2; Path=/',
  ]);
  assert.match(cookies, /JSESSIONID=abc123/);
  assert.match(cookies, /SMCROUTE=node2/);
});

test('no cookie at all is null, not an empty string', () => {
  assert.equal(proto.extractSessionCookies(undefined), null);
  assert.equal(proto.extractSessionCookies([]), null);
  assert.equal(proto.extractSessionCookies(['malformed']), null);
});

// ── failure classification (the five operator-facing messages) ──────────────

test('⛔ each of the five failures gets its own named message', () => {
  const refused = proto.classifyFailure({ err: Object.assign(new Error('x'), { code: 'ECONNREFUSED' }) });
  assert.equal(refused.category, proto.FAILURE.REFUSED);
  assert.match(refused.message, /nothing is accepting connections on this port/);
  assert.match(refused.message, /SMC API is enabled and the port is correct/);

  const timeout = proto.classifyFailure({ err: Object.assign(new Error('x'), { type: 'request-timeout' }) });
  assert.equal(timeout.category, proto.FAILURE.TIMEOUT);
  assert.match(timeout.message, /no reply\. Check firewall rules and routing/);

  const tls = proto.classifyFailure({
    err: Object.assign(new Error('x'), { code: 'DEPTH_ZERO_SELF_SIGNED_CERT' }),
  });
  assert.equal(tls.category, proto.FAILURE.CERTIFICATE);
  assert.match(tls.message, /certificate not trusted/);

  const badKey = proto.classifyFailure({ status: 401, phase: 'login' });
  assert.equal(badKey.category, proto.FAILURE.LOGIN_REJECTED);
  assert.match(badKey.message, /check the API key and API client/);

  const denied = proto.classifyFailure({ status: 403 });
  assert.equal(denied.category, proto.FAILURE.PERMISSION_DENIED);
  assert.match(denied.message, /check the API client role and domain/);
});

test('⛔ a 401 MID-SESSION is not a rejected key — the phase decides', () => {
  // Reporting an expired session as "check the API key" sends the operator to
  // rotate a credential that is working perfectly. The session is recoverable;
  // the key is not the fault.
  const expired = proto.classifyFailure({ status: 401, phase: 'request' });
  assert.notEqual(expired.category, proto.FAILURE.LOGIN_REJECTED);
  assert.match(expired.message, /session expired/i);
  assert.doesNotMatch(expired.message, /API key/);
});

test('a timeout is recognised whichever way node reports it', () => {
  for (const err of [
    Object.assign(new Error('x'), { code: 'ETIMEDOUT' }),
    Object.assign(new Error('x'), { code: 'ESOCKETTIMEDOUT' }),
    Object.assign(new Error('network timeout at: https://host'), {}),
  ]) {
    assert.equal(proto.classifyFailure({ err }).category, proto.FAILURE.TIMEOUT);
  }
});

test('DNS failure is its own answer, not a refused connection', () => {
  // "Nothing is listening on that port" and "that name does not resolve" send
  // an operator to two different places.
  const dns = proto.classifyFailure({ err: Object.assign(new Error('x'), { code: 'ENOTFOUND' }) });
  assert.equal(dns.category, proto.FAILURE.DNS);
  assert.match(dns.message, /could not be resolved/);
});

// ── secret hygiene (F11) ────────────────────────────────────────────────────

test('⛔ the API key is scrubbed out of any string that leaves the adapter', () => {
  const key = 'sqfTm8UCd6havtycRP7P0001';
  const leaked = `SMC request failed (https://host/7.4/login?key=${key}): boom`;

  const safe = proto.scrubSecret(leaked, key);
  assert.ok(!safe.includes(key), 'the key must not survive');
  assert.match(safe, /\[redacted\]/);
});

test('a short secret is left alone rather than corrupting the text', () => {
  // Replacing every occurrence of a 3-character key would mangle unrelated
  // words, and a key that short is not protectable by redaction anyway.
  assert.equal(proto.scrubSecret('the cat sat', 'cat'), 'the cat sat');
  assert.ok(proto.MIN_SCRUBBABLE_SECRET >= 8);
});

test('scrubbing is safe on absent input', () => {
  assert.equal(proto.scrubSecret(undefined, 'longenoughkey'), undefined);
  assert.equal(proto.scrubSecret('text', undefined), 'text');
  assert.equal(proto.scrubSecret('text', null), 'text');
});

// ── the read-only contract (point 7 of the review) ──────────────────────────

test('⛔ only login and logout are non-GET', () => {
  // Point 7 of the review: every other call this adapter makes must be a GET.
  // A future write verb has to change this constant, which fails the build here
  // rather than slipping in unnoticed.
  assert.deepEqual(proto.WRITE_METHODS, { login: 'POST', logout: 'PUT' });
});
