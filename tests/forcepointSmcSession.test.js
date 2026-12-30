// tests/forcepointSmcSession.test.js
//
// The Forcepoint SMC transport, exercised against a real HTTPS mock that speaks
// the protocol the official guide documents (tests/fixtures/mockSmc.js).
//
// ⛔ WHAT THIS SUITE IS FOR. Until now nothing in this repository ever opened a
// connection to anything resembling an SMC: `tests/smcTestResult.test.js` covers
// only the verdict formatter, and `npm test` never loads a route or a page. That
// is how an adapter shipped for its whole life sending an authentication header
// the API does not have, to element paths the API does not serve. Every case
// below is a transport behaviour that no amount of source reading would catch.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const smc = require('../lib/adapters/forcepoint/smc');
const proto = require('../lib/adapters/forcepoint/smcProtocol');
const { startMockSmc, VALID_API_KEY } = require('./fixtures/mockSmc');

function connFor(mock, overrides = {}) {
  return {
    smcHost: mock.host,
    smcPort: mock.port,
    apiKey: VALID_API_KEY,
    domain: 'MOCKDOMAIN',
    allowSelfSignedSsl: true,
    ...overrides,
  };
}

// The mock logs every request, and several assertions below read it. Keeping the
// shape-log quiet between tests stops a one-shot log from making a later
// assertion depend on test order.
test.beforeEach(() => smc.resetShapeLogForTests());

// ── 1. the happy path, and the exact request sequence ───────────────────────

test('⛔ login → authorised read → logout, in that order, over the documented paths', async () => {
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));

    assert.equal(session.version, '7.4', 'the newest verified version the mock offers');
    assert.ok(session.cookies, 'a session cookie must have been captured');

    const probe = await smc.probeAuthorizedRead(session);
    assert.equal(probe.ok, true);

    await smc.logout(session);

    assert.deepEqual(mock.sequence(), [
      // Version discovery — unauthenticated, exactly as the guide's logon
      // sequence describes.
      'GET /api',
      'GET /7.4/api',
      // The documented logon.
      'POST /7.4/login',
      // The authorised read that proves the key works (F5).
      'GET /7.4/elements/host',
      // ⛔ And the logout, which previously never happened at all (F7).
      'PUT /7.4/logout',
    ]);
  } finally {
    await mock.close();
  }
});

test('⛔ the API key is sent ONLY in the login body, never as a header', async () => {
  // The previous implementation put `SMC-API-KEY: <key>` on every single
  // request. A full-text search of the 7.4 guide finds no such header.
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));
    await smc.probeAuthorizedRead(session);
    await smc.getEngines(session);
    await smc.logout(session);

    assert.ok(mock.requests.length > 4, 'sanity: several requests were made');
    for (const req of mock.requests) {
      assert.equal(
        req.hadApiKeyHeader,
        false,
        `${req.method} ${req.path} carried an api-key header; the SMC API has no such header`
      );
    }
  } finally {
    await mock.close();
  }
});

test('every request after logon carries the session cookie', async () => {
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));
    await smc.getEngines(session);
    await smc.logout(session);

    const afterLogin = mock.requests.slice(mock.requests.findIndex((r) => r.method === 'POST') + 1);
    assert.ok(afterLogin.length > 0);
    for (const req of afterLogin) {
      assert.equal(req.hadCookie, true, `${req.method} ${req.path} went out with no session cookie`);
    }
  } finally {
    await mock.close();
  }
});

// ── 2. a wrong key ──────────────────────────────────────────────────────────

test('⛔ a wrong API key is REJECTED, and says so — it used to read as "Connected"', async () => {
  const mock = await startMockSmc();
  try {
    await assert.rejects(
      () => smc.login(connFor(mock, { apiKey: 'wrong-key-0000000000000000' })),
      (err) => {
        assert.equal(err.category, proto.FAILURE.LOGIN_REJECTED);
        assert.match(err.message, /check the API key and API client/);
        return true;
      }
    );

    // The port answered and the version list was served perfectly — which is
    // exactly why the old GET /api check could not tell a good key from a bad
    // one.
    assert.deepEqual(mock.sequence(), ['GET /api', 'GET /7.4/api', 'POST /7.4/login']);
  } finally {
    await mock.close();
  }
});

test('⛔ a rejected login is NEVER retried', async () => {
  // Repeating a bad credential cannot change the answer and is how an API
  // client gets locked out. Forcepoint's own client retries on a status list
  // and recurses on 401; deliberately not copied.
  const mock = await startMockSmc();
  try {
    await assert.rejects(() => smc.login(connFor(mock, { apiKey: 'wrong-key-0000000000000000' })));
    const logins = mock.requests.filter((r) => r.method === 'POST');
    assert.equal(logins.length, 1, 'exactly one login attempt');
  } finally {
    await mock.close();
  }
});

test('a wrong DOMAIN is rejected distinctly from a wrong key', async () => {
  // The API client is scoped to one administrative domain; logging in to
  // another is refused by the SMC.
  const mock = await startMockSmc({ expectDomain: 'MOCKDOMAIN' });
  try {
    await assert.rejects(
      () => smc.login(connFor(mock, { domain: 'SOMEWHERE-ELSE' })),
      (err) => err.category === proto.FAILURE.LOGIN_REJECTED
    );
    // ...and the right domain works.
    const session = await smc.login(connFor(mock));
    assert.equal(session.domainConfigured, true);
    assert.equal(session.domainUsed, 'MOCKDOMAIN');
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 3. an expired session ───────────────────────────────────────────────────

test('⛔ a session that expires mid-collection re-logs-in ONCE and retries', async () => {
  // The documented SMC inactivity timeout is 30 minutes, so this is a real
  // mid-collection event, not a corner case.
  const mock = await startMockSmc({ expireAfter: 1 });
  try {
    const session = await smc.login(connFor(mock));

    // First authenticated read succeeds.
    await smc.probeAuthorizedRead(session);
    // The next one meets a 401; the transport must recover rather than fail.
    const listing = await smc.getEngines(session);
    assert.ok(listing.engines.length > 0, 'the retry after re-login must return real data');

    assert.equal(session.reloginCount >= 1, true, 'a re-login must have happened');

    const logins = mock.requests.filter((r) => r.path.endsWith('/login'));
    assert.ok(logins.length >= 2, 'the initial logon plus at least one renewal');
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ re-login is BOUNDED — a permanently 401-ing SMC does not loop', async () => {
  // `expireAfter: 0` plus a server that invalidates on every request would spin
  // forever under Forcepoint's own recursive refresh. Here the session gives up
  // and says why.
  const mock = await startMockSmc({ expireAfter: 1 });
  try {
    const session = await smc.login(connFor(mock));
    session.reloginCount = smc.MAX_RELOGINS_PER_SESSION; // already exhausted

    await assert.rejects(
      () => smc.getEngines(session),
      (err) => {
        assert.match(err.message, /already been renewed/);
        return true;
      }
    );
  } finally {
    await mock.close();
  }
});

// ── 4. a 403 on some elements (F12) ─────────────────────────────────────────

test('⛔ a 403 on ONE element type is recorded and skipped, not fatal', async () => {
  // A Viewer scoped to one administrative domain is EXPECTED to be refused some
  // element types. Before this, one 403 aborted the whole collection.
  const mock = await startMockSmc({ forbiddenRels: ['fw_cluster'] });
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session);

    // The two single firewalls still arrived.
    const names = listing.engines.map((e) => e.name).sort();
    assert.deepEqual(names, ['MOCK-FW-ALPHA', 'MOCK-FW-BRAVO']);

    // ⛔ And the gap is REPORTED, not swallowed. A partial read that presents as
    // complete is the failure this codebase names most often.
    assert.equal(listing.partial, true, 'the listing must declare itself incomplete');
    assert.ok(
      listing.partialReasons.some((r) => r.includes('permission_denied')),
      `expected a permission_denied reason, got ${JSON.stringify(listing.partialReasons)}`
    );
    assert.ok(
      session.skipped.some((s) => s.reason === 'permission_denied' && s.rel === 'fw_cluster'),
      'the skipped element must be recorded with its reason'
    );

    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ EVERY engine type refused is a permissions answer, never "no engines"', async () => {
  // This is the dangerous direction: returning [] here would make a firewall
  // nobody can read look like a fleet with nothing in it.
  const mock = await startMockSmc({
    forbiddenRels: ['single_fw', 'fw_cluster', 'virtual_fw', 'master_engine'],
  });
  try {
    const session = await smc.login(connFor(mock));
    await assert.rejects(
      () => smc.getEngines(session),
      (err) => {
        assert.equal(err.category, proto.FAILURE.PERMISSION_DENIED);
        assert.match(err.message, /check the API client role and domain/);
        return true;
      }
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('the connectivity probe reports a 403 as a permissions problem', async () => {
  const mock = await startMockSmc({ forbiddenRels: ['host'] });
  try {
    const session = await smc.login(connFor(mock));
    const probe = await smc.probeAuthorizedRead(session);

    assert.equal(probe.ok, false);
    assert.equal(probe.reason, 'permission_denied');
    assert.match(probe.message, /API client role and domain/);
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 5. an unsupported version (F3) ──────────────────────────────────────────

test('⛔ an SMC offering only unverified versions is refused by name', async () => {
  const mock = await startMockSmc({ versions: ['9.9'] });
  try {
    await assert.rejects(
      () => smc.login(connFor(mock)),
      (err) => {
        assert.equal(err.category, proto.FAILURE.UNSUPPORTED_VERSION);
        assert.match(err.message, /9\.9/);
        assert.match(err.message, /7\.3, 7\.4/);
        return true;
      }
    );
    // It stopped at discovery — no credential was ever sent to a version we
    // cannot speak.
    assert.deepEqual(mock.sequence(), ['GET /api']);
  } finally {
    await mock.close();
  }
});

test('an SMC offering 7.3 only is used at 7.3', async () => {
  const mock = await startMockSmc({ versions: ['7.3'] });
  try {
    const session = await smc.login(connFor(mock));
    assert.equal(session.version, '7.3');
    assert.match(mock.sequence().join('\n'), /POST \/7\.3\/login/);
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 6. malformed JSON ───────────────────────────────────────────────────────

test('⛔ a non-JSON 200 is a failed read, never an empty result', async () => {
  // A proxy or captive portal answering for the SMC returns HTTP 200 with HTML.
  // Treating that as "no elements" is the failed-read-as-a-fact bug.
  const mock = await startMockSmc({ malformedPaths: ['/elements/'] });
  try {
    const session = await smc.login(connFor(mock));
    await assert.rejects(
      () => smc.getEngines(session),
      (err) => {
        assert.equal(err.category, proto.FAILURE.MALFORMED);
        return true;
      }
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('a malformed version list is refused before any login', async () => {
  const mock = await startMockSmc({ malformedPaths: ['/api'] });
  try {
    await assert.rejects(
      () => smc.login(connFor(mock)),
      (err) => err.category === proto.FAILURE.MALFORMED
    );
    assert.ok(
      !mock.sequence().some((s) => s.includes('login')),
      'no credential may be sent to something that is not answering as an SMC'
    );
  } finally {
    await mock.close();
  }
});

// ── 7. connection refused ───────────────────────────────────────────────────

test('⛔ connection refused gets its own message — this is the live symptom today', async () => {
  // The real SMC's API is not enabled yet and answers ECONNREFUSED on :8082.
  // Start a mock only to claim a port, then close it so the port is dead.
  const mock = await startMockSmc();
  const { host, port } = mock;
  await mock.close();

  await assert.rejects(
    () => smc.login({ smcHost: host, smcPort: port, apiKey: VALID_API_KEY, allowSelfSignedSsl: true }),
    (err) => {
      assert.equal(err.category, proto.FAILURE.REFUSED);
      assert.match(err.message, /nothing is accepting connections on this port/);
      assert.match(err.message, /SMC API is enabled and the port is correct/);
      return true;
    }
  );
});

// ── 8. TLS: self-signed accepted and refused ────────────────────────────────

test('⛔ a self-signed certificate is REFUSED when the option is off', async () => {
  const mock = await startMockSmc();
  try {
    await assert.rejects(
      () => smc.login(connFor(mock, { allowSelfSignedSsl: false })),
      (err) => {
        assert.equal(err.category, proto.FAILURE.CERTIFICATE);
        assert.match(err.message, /certificate not trusted/);
        return true;
      }
    );
  } finally {
    await mock.close();
  }
});

test('the same certificate is accepted when the option is on', async () => {
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock, { allowSelfSignedSsl: true }));
    assert.ok(session.cookies);
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ TLS verification is per-device, not process-wide', async () => {
  // Two SMCs, one strict and one relaxed, in the same process. If the relaxed
  // device disabled verification globally, the strict one would stop failing —
  // which is the whole hazard: one device's setting silently weakening another's.
  const relaxedMock = await startMockSmc();
  const strictMock = await startMockSmc();
  try {
    const relaxed = await smc.login(connFor(relaxedMock, { allowSelfSignedSsl: true }));
    await smc.logout(relaxed);

    await assert.rejects(
      () => smc.login(connFor(strictMock, { allowSelfSignedSsl: false })),
      (err) => err.category === proto.FAILURE.CERTIFICATE
    );

    assert.equal(
      process.env.NODE_TLS_REJECT_UNAUTHORIZED,
      undefined,
      'nothing here may set the process-wide TLS kill switch'
    );
  } finally {
    await relaxedMock.close();
    await strictMock.close();
  }
});

// ── 9. a slow response ──────────────────────────────────────────────────────

test('a slow but healthy SMC still succeeds', async () => {
  const mock = await startMockSmc({ slowMs: 150 });
  try {
    const session = await smc.login(connFor(mock));
    const probe = await smc.probeAuthorizedRead(session);
    assert.equal(probe.ok, true, 'slow is not broken');
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ a response slower than the timeout is a TIMEOUT, with its own message', async () => {
  const previous = process.env.SMC_REQUEST_TIMEOUT_MS;
  process.env.SMC_REQUEST_TIMEOUT_MS = '200';
  const mock = await startMockSmc({ slowMs: 1500 });
  try {
    await assert.rejects(
      () => smc.login(connFor(mock)),
      (err) => {
        assert.equal(err.category, proto.FAILURE.TIMEOUT);
        assert.match(err.message, /no reply\. Check firewall rules and routing/);
        return true;
      }
    );
  } finally {
    if (previous === undefined) delete process.env.SMC_REQUEST_TIMEOUT_MS;
    else process.env.SMC_REQUEST_TIMEOUT_MS = previous;
    await mock.close();
  }
});

// ── 10. internal-IP hrefs behind NAT (AMENDMENT 1) ──────────────────────────

test('⛔ hrefs naming an INTERNAL address are rebuilt onto the configured host', async () => {
  // The real SMC is behind NAT. Every href in the guide's own examples is
  // `http://localhost:8082/...` — the server's view of itself. Followed
  // verbatim, every one of these would reach nothing.
  const mock = await startMockSmc({ hrefHost: '10.77.0.5:8082', hrefScheme: 'http' });
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session);

    // The engine ELEMENTS were fetched by following those hrefs — if the rebuild
    // had not happened, these requests would never have reached the mock.
    assert.equal(listing.engines.length, 3, 'all three invented engines were reached');
    assert.ok(
      mock.sequence().includes('GET /7.4/elements/single_fw/1001'),
      `the element href was followed against the configured host; got ${JSON.stringify(mock.sequence())}`
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ logout works too when its entry-point href names the internal address', async () => {
  // The logout rel comes from the same entry-point list, so a NAT-naive client
  // would fail to log out specifically on the deployments that need it.
  const mock = await startMockSmc({ hrefHost: '10.77.0.5:8082', hrefScheme: 'http' });
  try {
    const session = await smc.login(connFor(mock));
    const result = await smc.logout(session);
    assert.equal(result.ok, true);
    assert.ok(mock.sequence().includes('PUT /7.4/logout'));
  } finally {
    await mock.close();
  }
});

// ── 11. busy server: bounded retry, GET only (AMENDMENT 4) ──────────────────

test('a busy SMC is retried on 503 and then succeeds', async () => {
  const mock = await startMockSmc({ busyTimes: 2, busyStatus: 503 });
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session);
    assert.ok(listing.engines.length > 0, 'the retry must eventually produce real data');
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('429 is retried the same way', async () => {
  const mock = await startMockSmc({ busyTimes: 1, busyStatus: 429 });
  try {
    const session = await smc.login(connFor(mock));
    const probe = await smc.probeAuthorizedRead(session);
    assert.equal(probe.ok, true);
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ retry is BOUNDED — a permanently busy SMC gives up rather than spinning', async () => {
  const mock = await startMockSmc({ busyTimes: 999, busyStatus: 503 });
  try {
    const session = await smc.login(connFor(mock));
    await assert.rejects(() => smc.getEngines(session));

    const elementGets = mock.requests.filter((r) => r.path.includes('/elements/'));
    assert.ok(
      elementGets.length <= smc.MAX_ATTEMPTS + 1,
      `expected at most ${smc.MAX_ATTEMPTS} attempts, saw ${elementGets.length}`
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 12. unknown paging fields (AMENDMENT 8) ─────────────────────────────────

test('⛔ an unrecognised paging field marks the collection PARTIAL and names the field', async () => {
  // Paging is not in the guide and not in Forcepoint's own client, so SecVault
  // does not implement it. What it must never do is assume a response is
  // complete when the server has hinted otherwise — a truncated list that looks
  // complete is the more insidious failure.
  const mock = await startMockSmc({ extraListFields: { paging: { next: 'something' } } });
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session);

    assert.equal(listing.partial, true, 'the collection must declare itself incomplete');
    assert.ok(
      listing.partialReasons.some((r) => r.startsWith('unknown_paging_field')),
      `expected an unknown_paging_field reason, got ${JSON.stringify(listing.partialReasons)}`
    );
    assert.ok(
      session.skipped.some((s) => s.reason === 'unknown_paging_field' && s.fields.includes('paging')),
      'the field NAME must be recorded so paging can be implemented against the real shape'
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('an ordinary complete listing is NOT flagged partial', async () => {
  // The other end of the same guard: if everything were flagged partial, the
  // flag would carry no information.
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session);
    assert.equal(listing.partial, false);
    assert.deepEqual(listing.partialReasons, []);
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 13. no session cookie on a 200 login ────────────────────────────────────

test('⛔ a 200 login that sets no cookie is not a session', async () => {
  // Fortinet's adapter learned the same lesson: /logincheck returns 200 even on
  // a rejected login, so success is judged by a real session cookie, not status.
  const mock = await startMockSmc({ noCookieOnLogin: true });
  try {
    await assert.rejects(
      () => smc.login(connFor(mock)),
      (err) => {
        assert.match(err.message, /set no session cookie/);
        return true;
      }
    );
  } finally {
    await mock.close();
  }
});

// ── 14. concurrency is capped (AMENDMENT 4) ─────────────────────────────────

test('⛔ at most 4 requests are in flight against one SMC by default', async () => {
  assert.equal(smc.DEFAULT_MAX_CONCURRENCY, 4);

  let inFlight = 0;
  let peak = 0;
  const items = Array.from({ length: 40 }, (_, i) => i);

  await smc.mapWithConcurrency(items, async (n) => {
    inFlight += 1;
    peak = Math.max(peak, inFlight);
    await new Promise((resolve) => setTimeout(resolve, 5));
    inFlight -= 1;
    return n * 2;
  }, smc.DEFAULT_MAX_CONCURRENCY);

  assert.equal(peak, 4, `peak concurrency was ${peak}, which is not the configured ceiling`);
});

test('concurrency preserves input order regardless of completion order', async () => {
  // Out-of-order results would silently mis-associate an engine with another
  // engine's element — the kind of bug that produces plausible, wrong data.
  const out = await smc.mapWithConcurrency([5, 1, 4, 2, 3], async (n) => {
    await new Promise((resolve) => setTimeout(resolve, n * 10));
    return n;
  }, 4);
  assert.deepEqual(out, [5, 1, 4, 2, 3]);
});

test('the concurrency ceiling is configurable but clamped', () => {
  const previous = process.env.SMC_MAX_CONCURRENCY;
  try {
    process.env.SMC_MAX_CONCURRENCY = '8';
    assert.equal(smc.resolveConcurrency(), 8);
    // A typo must not become a flood, and must not become zero (which would
    // stall every collection).
    process.env.SMC_MAX_CONCURRENCY = '9999';
    assert.equal(smc.resolveConcurrency(), 16);
    process.env.SMC_MAX_CONCURRENCY = '0';
    assert.equal(smc.resolveConcurrency(), 4);
    process.env.SMC_MAX_CONCURRENCY = 'banana';
    assert.equal(smc.resolveConcurrency(), 4);
  } finally {
    if (previous === undefined) delete process.env.SMC_MAX_CONCURRENCY;
    else process.env.SMC_MAX_CONCURRENCY = previous;
  }
});

// ── 15. no element VALUES are logged (F11 / AMENDMENT 7) ────────────────────

test('⛔ the debug log carries field NAMES and never values', async () => {
  // The previous code logged the complete, unredacted engine element to
  // engine.log. Engine elements are exactly the objects redactEngineElement()
  // exists for, and getConfig() only redacts them later, before persistence —
  // long after this log had put the cleartext on disk.
  const lines = [];
  const realLog = console.log;
  const realWarn = console.warn;
  console.log = (...args) => lines.push(args.join(' '));
  console.warn = () => {};

  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));
    await smc.getEngines(session);
    await smc.logout(session);
  } finally {
    console.log = realLog;
    console.warn = realWarn;
    await mock.close();
  }

  const blob = lines.join('\n');
  assert.ok(blob.includes('[SMC shape]'), 'the shape log must still fire — it is what the first live connect needs');
  // Field NAMES are useful and carry no secret.
  assert.match(blob, /engine_version/);
  // VALUES must not appear. The mock's engines carry an invented version string
  // and invented names; none of them may reach the log.
  assert.ok(!blob.includes('MOCK-FW-ALPHA'), 'an element name is a value, not a field name');
  assert.ok(!blob.includes('7.3.5 #1234'), 'a version VALUE must not be logged');
  assert.ok(!blob.includes(VALID_API_KEY), 'the API key must never appear in any log line');
});

// ── 16. redirects are never followed (AMENDMENT 1) ──────────────────────────

test('⛔ a 3xx is REFUSED, so the session cookie cannot leave the configured host', async () => {
  // node-fetch's default is `redirect: 'follow'`, which would re-send our Cookie
  // header to whatever Location names — including another host. Rebuilding every
  // URL from the configured host is pointless if one 302 can undo it.
  //
  // ⛔ THIS TEST EXISTS BECAUSE A MUTATION SURVIVED. Flipping
  // `redirect: 'manual'` to `'follow'` passed the whole suite: nothing had ever
  // served a 3xx, so the guard could not fire. The mutation round is what found
  // that, not the review.
  const mock = await startMockSmc({ redirectPaths: ['/elements/host'] });
  try {
    const session = await smc.login(connFor(mock));
    const probe = await smc.probeAuthorizedRead(session).then(
      (r) => ({ resolved: r }),
      (err) => ({ err })
    );

    assert.ok(probe.err, 'a redirect must not resolve as a successful read');
    assert.match(probe.err.message, /redirect/i);
    assert.match(probe.err.message, /does not follow redirects/i);
    assert.equal(probe.err.status, 302);

    // And nothing was sent to the foreign host: every request the mock saw is
    // still one of ours, and the client never attempted evil.test.
    assert.ok(
      !mock.sequence().some((s) => s.includes('evil.test')),
      'the redirect target must never be requested'
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

// ── 17. the result cap actually bites (F9) ──────────────────────────────────

test('⛔ a capped listing is TRUNCATED and says so — it must not read as complete', async () => {
  // ⛔ THIS TEST EXISTS BECAUSE A MUTATION SURVIVED. Deleting the cap entirely
  // passed the whole suite, because the mock serves three engines and the cap is
  // 200 — so the guard could never fire against it. A truncated list that looks
  // complete is the more insidious failure: the operator works to the bottom and
  // believes they are finished.
  const mock = await startMockSmc();
  try {
    const session = await smc.login(connFor(mock));
    const listing = await smc.getEngines(session, { cap: 1 });

    // One per engine type, because the cap is applied per listing.
    assert.ok(listing.engines.length < 3, 'the cap must actually reduce the result');
    assert.equal(listing.partial, true, 'a capped listing is not a complete answer');
    assert.ok(
      listing.partialReasons.includes('result_cap_reached'),
      `expected result_cap_reached, got ${JSON.stringify(listing.partialReasons)}`
    );
    assert.ok(
      session.skipped.some((s) => s.reason === 'result_cap_reached'),
      'the truncation must be recorded with a reason, not merely warned about'
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});

test('⛔ an unparseable single ELEMENT read throws rather than resolving to null', async () => {
  // ⛔ ALSO FROM A SURVIVING MUTATION. Deleting smcGet's parse guard was masked
  // on the LIST path (fetchList rejects a null page for its own reasons) but not
  // here: a null from a single-element read is indistinguishable from "this
  // element has no content", which is the failed-read-as-a-fact bug one layer
  // down from where it was fixed.
  const mock = await startMockSmc({ malformedPaths: ['/elements/single_fw/1001'] });
  try {
    const session = await smc.login(connFor(mock));
    await assert.rejects(
      () => smc.smcGet(session, '/7.4/elements/single_fw/1001', { rel: 'single_fw' }),
      (err) => {
        assert.equal(err.category, proto.FAILURE.MALFORMED, 'must be classified, not generic');
        assert.equal(err.status, 200, 'the SMC answered 200 — that is what makes it insidious');
        return true;
      }
    );
    await smc.logout(session);
  } finally {
    await mock.close();
  }
});
