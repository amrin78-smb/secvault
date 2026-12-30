// tests/forcepointAdapterSession.test.js
//
// The Forcepoint ADAPTER against the mock SMC: Test Connectivity's exact request
// sequence, and the shared-session lifecycle.
//
// ⛔ THE SESSION LIFECYCLE IS THE EXPENSIVE HALF OF THIS FEATURE TO GET WRONG.
// `collectAndStore()` runs once PER DEVICE, and one SMC fronts many engines —
// each its own device row. A per-device session means one logon per engine per
// method, none of them closed, each held for the SMC's documented 30-minute
// inactivity timeout. Sixteen engines behind one SMC would leave dozens of
// abandoned sessions on the Management Server every collection cycle.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const credStore = require('../lib/credStore');
const { ForcepointAdapter } = require('../lib/adapters/forcepoint');
const registry = require('../lib/adapters/forcepoint/smcSessionRegistry');
const smc = require('../lib/adapters/forcepoint/smc');
const { startMockSmc, VALID_API_KEY } = require('./fixtures/mockSmc');

// ── credential stubbing ─────────────────────────────────────────────────────
// The adapter decrypts its API key through credStore, which needs a pool and a
// CREDENTIAL_KEY. Neither exists here, and neither is what these tests are
// about — so getCredential is stubbed and restored. The `pool` is still threaded
// through exactly as production does it (CLAUDE.md's Pool Warning: removing it
// builds clean and breaks credential decryption silently at runtime).
const realGetCredential = credStore.getCredential;

function stubCredential(key = VALID_API_KEY) {
  credStore.getCredential = async () => key;
}

test.beforeEach(() => {
  stubCredential();
  smc.resetShapeLogForTests();
});

test.afterEach(async () => {
  credStore.getCredential = realGetCredential;
  await registry.closeAll();
});

function deviceFor(mock, overrides = {}) {
  return {
    id: '00000000-0000-0000-0000-0000000000aa',
    name: 'MOCK-FW-ALPHA',
    vendor: 'forcepoint',
    mgmt_method: 'smc',
    smc_host: mock.host,
    smc_port: mock.port,
    smc_domain: 'MOCKDOMAIN',
    allow_self_signed_ssl: true,
    ...overrides,
  };
}

const fakePool = { query: async () => ({ rows: [] }) };

// ── Test Connectivity: the exact sequence ───────────────────────────────────

test('⛔ Test Connectivity logs in, reads one element, and logs out', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const result = await adapter.testConnectivity();

    assert.equal(result.ok, true, result.message);
    assert.equal(result.apiVersion, '7.4');
    assert.ok(Number.isFinite(result.latency_ms));

    // The sequence an operator's single button press produces, in order.
    assert.deepEqual(mock.sequence(), [
      'GET /api',
      'GET /7.4/api',
      'POST /7.4/login',
      'GET /7.4/elements/host',
      'PUT /7.4/logout',
    ]);
  } finally {
    await mock.close();
  }
});

test('the success message names the version and the domain', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const result = await adapter.testConnectivity();

    assert.match(result.message, /logged in to the SMC API \(version 7\.4\)/);
    assert.match(result.message, /read one element and logged out/);
    assert.match(result.message, /Administrative domain: MOCKDOMAIN/);
    assert.equal(result.domainConfigured, true);
  } finally {
    await mock.close();
  }
});

test('⛔ a BLANK domain still connects but SAYS the fallback was used', async () => {
  // F6 / AMENDMENT 3. The fallback matches Forcepoint's own client, which always
  // sends the key and substitutes "Shared Domain" — but it must not be silent,
  // because an API client that belongs to a named domain and lands in Shared
  // Domain sees a different set of engines, or none.
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({
      device: deviceFor(mock, { smc_domain: null }),
      pool: fakePool,
    });
    const result = await adapter.testConnectivity();

    assert.equal(result.ok, true, result.message);
    assert.equal(result.domainConfigured, false);
    assert.equal(result.domainUsed, 'Shared Domain');
    assert.match(result.message, /No administrative domain is configured/);
    // ⛔ The whole point: this is never a bare "Connected".
    assert.notEqual(result.message.trim(), 'Connected');
  } finally {
    await mock.close();
  }
});

test('⛔ Test Connectivity never throws, whatever happens', async () => {
  // Its contract is { ok, latency_ms, message }. A throw here surfaces in the UI
  // as a raw form-submission error with no explanation.
  const mock = await startMockSmc();
  const { host, port } = mock;
  await mock.close(); // dead port

  const adapter = new ForcepointAdapter({
    device: deviceFor({ host, port }),
    pool: fakePool,
  });
  const result = await adapter.testConnectivity();

  assert.equal(result.ok, false);
  assert.equal(result.category, 'connection_refused');
  assert.match(result.message, /nothing is accepting connections on this port/);
});

test('⛔ a wrong key fails the connectivity check, with the key-specific message', async () => {
  // The regression this is for: the old check called GET /api — which the
  // guide's own logon sequence reads BEFORE authenticating — so a wrong key
  // reported ok:true.
  const mock = await startMockSmc();
  try {
    stubCredential('definitely-the-wrong-key-00000');
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const result = await adapter.testConnectivity();

    assert.equal(result.ok, false);
    assert.equal(result.category, 'login_rejected');
    assert.match(result.message, /check the API key and API client/);
  } finally {
    await mock.close();
  }
});

test('⛔ the API key never appears in a connectivity result', async () => {
  const secret = 'super-secret-smc-key-9999999999';
  const mock = await startMockSmc({ apiKey: 'a-different-key-0000000000000' });
  try {
    stubCredential(secret);
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const result = await adapter.testConnectivity();

    assert.equal(result.ok, false);
    assert.ok(
      !JSON.stringify(result).includes(secret),
      'the key must not reach a message, a category or any other field of the result'
    );
  } finally {
    await mock.close();
  }
});

test('a missing credential is reported as such, not as a network failure', async () => {
  const mock = await startMockSmc();
  try {
    credStore.getCredential = async () => null;
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const result = await adapter.testConnectivity();

    assert.equal(result.ok, false);
    assert.equal(result.category, 'no_credential');
    assert.match(result.message, /save credentials before connecting/);
    // Nothing should have been dialled at all.
    assert.deepEqual(mock.sequence(), []);
  } finally {
    await mock.close();
  }
});

// ── the shared session (AMENDMENT 2 / F7) ───────────────────────────────────

test('⛔ ONE session serves many engines behind the same SMC', async () => {
  const mock = await startMockSmc();
  try {
    // Three device rows, three engines, one SMC — the real shape.
    const devices = ['MOCK-FW-ALPHA', 'MOCK-FW-BRAVO', 'MOCK-CLUSTER-CHARLIE'].map((name, i) =>
      deviceFor(mock, { name, id: `00000000-0000-0000-0000-00000000000${i}` })
    );

    const versions = await Promise.all(
      devices.map((device) => new ForcepointAdapter({ device, pool: fakePool }).getVersion())
    );
    assert.equal(versions.length, 3);
    for (const v of versions) {
      assert.equal(v.version_string, 'version 7.3.5 #1234');
    }

    // ⛔ THE ASSERTION THAT MATTERS: one logon and one logout for three devices.
    const logins = mock.requests.filter((r) => r.path.endsWith('/login'));
    const logouts = mock.requests.filter((r) => r.path.endsWith('/logout'));
    assert.equal(logins.length, 1, `expected 1 logon for 3 engines, saw ${logins.length}`);
    assert.equal(logouts.length, 1, `expected 1 logout, saw ${logouts.length}`);
  } finally {
    await mock.close();
  }
});

test('⛔ two overlapping jobs do not close each other\'s session', async () => {
  // The scheduled collection and an operator pressing "Collect Now" genuinely
  // overlap. Under a "last one out logs out" rule the first to finish would log
  // out from under the second, which would then meet 401s on every remaining
  // request.
  const mock = await startMockSmc();
  try {
    const conn = {
      smcHost: mock.host,
      smcPort: mock.port,
      apiKey: VALID_API_KEY,
      domain: 'MOCKDOMAIN',
      allowSelfSignedSsl: true,
    };

    const jobA = await registry.acquire(conn);
    const jobB = await registry.acquire(conn);

    assert.equal(registry.leaseCountFor(conn), 2, 'both jobs hold a lease');
    assert.equal(jobA.session, jobB.session, 'and they share one session');

    // Job A finishes first.
    await jobA.release();
    assert.equal(
      mock.requests.filter((r) => r.path.endsWith('/logout')).length,
      0,
      'releasing one lease must NOT log out while another job is still working'
    );

    // Job B can still read.
    const probe = await smc.probeAuthorizedRead(jobB.session);
    assert.equal(probe.ok, true, 'the surviving job\'s session must still work');

    // Only when the last lease goes does the logout happen.
    await jobB.release();
    assert.equal(mock.requests.filter((r) => r.path.endsWith('/logout')).length, 1);
    assert.equal(registry.activeSessionCount(), 0);
  } finally {
    await mock.close();
  }
});

test('⛔ the logout happens even when the work THROWS', async () => {
  // A collection that fails — a timeout, an unreadable element, a thrown
  // getRules() — must still release its lease, or the session is never closed
  // and the next cycle opens another one.
  const mock = await startMockSmc();
  try {
    const conn = {
      smcHost: mock.host,
      smcPort: mock.port,
      apiKey: VALID_API_KEY,
      domain: 'MOCKDOMAIN',
      allowSelfSignedSsl: true,
    };

    await assert.rejects(
      () => registry.withSession(conn, async () => {
        throw new Error('collection blew up');
      }),
      /collection blew up/
    );

    assert.equal(
      mock.requests.filter((r) => r.path.endsWith('/logout')).length,
      1,
      'the finally must have logged out despite the throw'
    );
    assert.equal(registry.activeSessionCount(), 0, 'and the registry must not leak the entry');
  } finally {
    await mock.close();
  }
});

test('a failed login leaks no registry entry', async () => {
  const mock = await startMockSmc();
  try {
    const conn = {
      smcHost: mock.host,
      smcPort: mock.port,
      apiKey: 'wrong-key-000000000000000000',
      allowSelfSignedSsl: true,
    };
    await assert.rejects(() => registry.acquire(conn));
    assert.equal(
      registry.activeSessionCount(),
      0,
      'a leaked entry with a dangling lease could never be closed by any later caller'
    );
  } finally {
    await mock.close();
  }
});

test('⛔ concurrent first-use issues ONE logon, not one per caller', async () => {
  // The first cycle after a restart starts every device at once. Without
  // coalescing, each would see "no session yet" and log in simultaneously.
  const mock = await startMockSmc();
  try {
    const conn = {
      smcHost: mock.host,
      smcPort: mock.port,
      apiKey: VALID_API_KEY,
      domain: 'MOCKDOMAIN',
      allowSelfSignedSsl: true,
    };

    const leases = await Promise.all([
      registry.acquire(conn),
      registry.acquire(conn),
      registry.acquire(conn),
      registry.acquire(conn),
    ]);

    assert.equal(mock.requests.filter((r) => r.path.endsWith('/login')).length, 1);
    const [first] = leases;
    for (const lease of leases) {
      assert.equal(lease.session, first.session, 'all callers must share the one session');
    }

    await Promise.all(leases.map((l) => l.release()));
    assert.equal(mock.requests.filter((r) => r.path.endsWith('/logout')).length, 1);
  } finally {
    await mock.close();
  }
});

test('⛔ different SMCs, different API clients and different domains do NOT share a session', async () => {
  // Sharing across domains would serve one domain's elements under the other's
  // name; sharing across API clients would serve one client's permissions to
  // the other.
  const a = await startMockSmc();
  const b = await startMockSmc();
  try {
    const base = { apiKey: VALID_API_KEY, allowSelfSignedSsl: true, domain: 'MOCKDOMAIN' };
    const keys = new Set([
      registry.sessionKeyFor({ ...base, smcHost: a.host, smcPort: a.port }),
      registry.sessionKeyFor({ ...base, smcHost: b.host, smcPort: b.port }),
      registry.sessionKeyFor({ ...base, smcHost: a.host, smcPort: a.port, domain: 'OTHER' }),
      registry.sessionKeyFor({ ...base, smcHost: a.host, smcPort: a.port, apiKey: 'another-key-000000' }),
    ]);
    assert.equal(keys.size, 4, 'each of those four is a distinct session identity');
  } finally {
    await a.close();
    await b.close();
  }
});

test('⛔ the registry key never contains the API key', async () => {
  // A registry key ends up in log lines and error messages. CLAUDE.md's rule is
  // to report a secret's location, never its contents.
  const key = registry.sessionKeyFor({
    smcHost: 'smc.example.test',
    smcPort: 8082,
    domain: 'THAIUNION',
    apiKey: 'a-very-secret-api-key-12345',
  });
  assert.ok(!key.includes('a-very-secret-api-key-12345'));
  assert.match(key, /smc\.example\.test:8082:thaiunion:[0-9a-f]{12}/);
});

// ── getRules collects, and refuses to store an unsound ruleset ──────────────

test('⛔ getRules collects every rule family rather than throwing a placeholder', async () => {
  // In the previous release this threw a named refusal, because the rule model
  // had not been rebuilt yet. It now collects. The detailed rule assertions live
  // in tests/forcepointRules.test.js; this one only pins that the refusal is gone
  // and that the shape handed back is a real ruleset.
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const { rules, partial } = await adapter.getRules();

    assert.ok(Array.isArray(rules), 'the declaring form carries NormalizedRule[] under `rules`');
    assert.equal(partial, false, 'and declares the collection complete');
    assert.ok(rules.length > 0);
    for (const rule of rules) {
      assert.ok(Object.prototype.hasOwnProperty.call(rule, 'sequence_number'));
      assert.equal(rule.hit_count, null, 'the SMC publishes no hit count at all');
    }
  } finally {
    await mock.close();
  }
});

// ── config collection still works over the new transport ────────────────────

test('getConfig collects the engine element and redacts it', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({ device: deviceFor(mock), pool: fakePool });
    const { raw, parsed } = await adapter.getConfig();

    assert.ok(typeof raw === 'string' && raw.length > 0);
    assert.ok(parsed && typeof parsed === 'object');
    // `admin_user` is not published by the mock (it is not in the 7.4 guide
    // either), so the administrator listing must be UNKNOWN — never an empty
    // list, which would read as "this SMC has no administrators".
    assert.equal(parsed.smc_administrators, null);
  } finally {
    await mock.close();
  }
});

test('⛔ an engine name that matches nothing is refused, never guessed at', async () => {
  const mock = await startMockSmc();
  try {
    const adapter = new ForcepointAdapter({
      device: deviceFor(mock, { name: 'NOT-ON-THIS-SMC' }),
      pool: fakePool,
    });
    await assert.rejects(
      () => adapter.getVersion(),
      (err) => {
        assert.match(err.message, /No engine on SMC/);
        // The candidates are named so the operator can fix the device name.
        assert.match(err.message, /MOCK-FW-ALPHA/);
        return true;
      }
    );
  } finally {
    await mock.close();
  }
});

test('⛔ a partly-refused engine listing does not read as "wrong device name"', async () => {
  // Those are different fixes: renaming the device, versus granting the API
  // client a role. The old message only ever offered the first.
  const mock = await startMockSmc({ forbiddenRels: ['single_fw'] });
  try {
    const adapter = new ForcepointAdapter({
      device: deviceFor(mock, { name: 'MOCK-FW-ALPHA' }), // refused type
      pool: fakePool,
    });
    await assert.rejects(
      () => adapter.getVersion(),
      (err) => {
        assert.match(err.message, /INCOMPLETE/);
        assert.match(err.message, /permission_denied/);
        return true;
      }
    );
  } finally {
    await mock.close();
  }
});
