// tests/forcepointSmcTimeout.test.js
//
// The request-timeout path, in a file of its own.
//
// ⛔ WHY IT IS NOT IN tests/forcepointSmcSession.test.js. It is the only test in
// this feature that mutates PROCESS-WIDE state: `SMC_REQUEST_TIMEOUT_MS` is read
// by smc.js at request time, so shrinking it to 200ms affects every request made
// while it is set. It restores the variable in a `finally`, which is correct and
// still not enough — a sibling test in the same file would break in a way that
// looks like a completely different fault (`login()` times out, and the
// assertion that fails is a category check three calls later).
//
// ⛔ THIS IS NOT HYPOTHETICAL. One full-suite run showed
// "EVERY engine type refused is a permissions answer" failing while it passed in
// isolation and in three other full runs. The cause was never proven and may have
// been unrelated load — but a test that mutates global state beside tests that
// make network calls is a flake waiting to be blamed on something else, and the
// fix costs one file.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const smc = require('../lib/adapters/forcepoint/smc');
const proto = require('../lib/adapters/forcepoint/smcProtocol');
const { startMockSmc, VALID_API_KEY } = require('./fixtures/mockSmc');

test('⛔ a response slower than the timeout is a TIMEOUT, with its own message', async () => {
  const previous = process.env.SMC_REQUEST_TIMEOUT_MS;
  process.env.SMC_REQUEST_TIMEOUT_MS = '200';
  const mock = await startMockSmc({ slowMs: 1500 });
  try {
    await assert.rejects(
      () => smc.login({
        smcHost: mock.host,
        smcPort: mock.port,
        apiKey: VALID_API_KEY,
        domain: 'MOCKDOMAIN',
        allowSelfSignedSsl: true,
      }),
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

test('the timeout is clamped at both ends, so a typo cannot hang or break every pull', () => {
  const previous = process.env.SMC_REQUEST_TIMEOUT_MS;
  try {
    process.env.SMC_REQUEST_TIMEOUT_MS = '5';      // below the floor
    assert.equal(smc.resolveTimeoutMs(), smc.DEFAULT_REQUEST_TIMEOUT_MS);
    process.env.SMC_REQUEST_TIMEOUT_MS = '999999'; // above the ceiling
    assert.equal(smc.resolveTimeoutMs(), 120000);
    process.env.SMC_REQUEST_TIMEOUT_MS = 'banana';
    assert.equal(smc.resolveTimeoutMs(), smc.DEFAULT_REQUEST_TIMEOUT_MS);
  } finally {
    if (previous === undefined) delete process.env.SMC_REQUEST_TIMEOUT_MS;
    else process.env.SMC_REQUEST_TIMEOUT_MS = previous;
  }
});
