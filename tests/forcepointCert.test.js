// tests/forcepointCert.test.js
//
// Proves the test-time certificate generator BEFORE anything is built on it.
//
// ⛔ WHY THIS EXISTS AS ITS OWN SUITE. tests/fixtures/selfSignedCert.js builds an
// X.509 certificate by hand in DER, because package.json may carry no
// devDependencies, `openssl` is not on PATH on the Windows staging server, and
// Node can read a certificate but not generate one. A hand-built ASN.1 structure
// that is subtly wrong is exactly the hazard CLAUDE.md records for hand-rolled
// crypto — so the generator is verified against Node's own X.509 parser and a
// real TLS handshake, rather than being trusted because the mock "seems to work".
//
// If this file fails, every other Forcepoint SMC test is meaningless: they would
// all be talking to a server whose identity could not be established.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const https = require('node:https');

const { generateSelfSignedCert } = require('./fixtures/selfSignedCert');

test('the generated certificate parses, and is what it claims to be', () => {
  const { cert, key } = generateSelfSignedCert({ commonName: 'mock-smc' });
  const parsed = new crypto.X509Certificate(cert);

  assert.equal(parsed.subject, 'CN=mock-smc');
  // Self-signed means issuer === subject. Asserted rather than assumed, because
  // getting this wrong produces a certificate that parses and then fails to
  // verify for a reason no test would name.
  assert.equal(parsed.issuer, parsed.subject);
  assert.ok(
    parsed.verify(parsed.publicKey),
    'the certificate must verify against its own public key, or it is not self-signed'
  );
  assert.ok(
    parsed.checkPrivateKey(crypto.createPrivateKey(key)),
    'the returned key and certificate must be a matching pair — a mismatch parses fine ' +
      'and fails only at the next handshake'
  );
});

test('⛔ a SAN is present — without one, Node rejects the host regardless of the CN', () => {
  // CLAUDE.md records that browsers ignore the CN entirely. So does Node's own
  // TLS hostname verification: a CN-only certificate fails with
  // ERR_TLS_CERT_ALTNAME_INVALID even when it is otherwise trusted, which would
  // make the "self-signed accepted" test pass for the WRONG reason.
  const { cert } = generateSelfSignedCert({
    dnsNames: ['localhost', 'mock-smc.invalid'],
    ipAddresses: ['127.0.0.1'],
  });
  const san = new crypto.X509Certificate(cert).subjectAltName;

  assert.match(san, /DNS:localhost/);
  assert.match(san, /DNS:mock-smc\.invalid/);
  assert.match(san, /IP Address:127\.0\.0\.1/);
});

test('the validity window is already open and has not closed', () => {
  const { cert } = generateSelfSignedCert();
  const parsed = new crypto.X509Certificate(cert);
  const now = Date.now();

  // Backdated deliberately: a notBefore of exactly "now" turns a sub-second
  // clock difference into a CERT_NOT_YET_VALID flake.
  assert.ok(Date.parse(parsed.validFrom) < now, 'notBefore must already have passed');
  assert.ok(Date.parse(parsed.validTo) > now, 'notAfter must still be in the future');
});

// ── the property every TLS test in this feature actually depends on ──────────

test('⛔ a real handshake: REFUSED when verification is on, ACCEPTED when off', async () => {
  const { cert, key } = generateSelfSignedCert();
  const server = https.createServer({ cert, key }, (_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  const attempt = (rejectUnauthorized) =>
    new Promise((resolve) => {
      const req = https.get(
        {
          host: '127.0.0.1',
          port,
          path: '/',
          agent: new https.Agent({ rejectUnauthorized }),
        },
        (res) => {
          let body = '';
          res.on('data', (d) => {
            body += d;
          });
          res.on('end', () => resolve({ ok: true, body }));
        }
      );
      req.on('error', (err) => resolve({ ok: false, code: err.code }));
    });

  try {
    const strict = await attempt(true);
    const relaxed = await attempt(false);

    // This is the whole reason a SELF-signed certificate is minted rather than a
    // trusted one: `allow_self_signed_ssl` is under test, and it can only be
    // tested against a certificate Node genuinely refuses.
    assert.equal(strict.ok, false, 'strict verification must REJECT a self-signed certificate');
    assert.equal(
      strict.code,
      'DEPTH_ZERO_SELF_SIGNED_CERT',
      'the rejection code is what smcProtocol classifies as a certificate error — if Node ever ' +
        'changes it, TLS_ERROR_CODES must change with it'
    );

    assert.equal(relaxed.ok, true, 'with verification off the same certificate must be accepted');
    assert.equal(relaxed.body, '{"ok":true}');
  } finally {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
  }
});
