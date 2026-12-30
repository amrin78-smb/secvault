// tests/fixtures/selfSignedCert.js
//
// Mints a self-signed X.509 certificate at TEST TIME, with no dependency of any
// kind. TEST-ONLY — nothing under lib/, app/, services/ or components/ requires
// this file, so it is never reachable from `next build` and never ships.
//
// ⛔ WHY THIS IS HAND-ROLLED RATHER THAN A LIBRARY OR A SHELL-OUT.
//
//  - A library is not available: CLAUDE.md states package.json has NO
//    devDependencies and must keep none, because `Update-SecVault.ps1` runs
//    `npm ci` on a firewall-management server and every devDependency would ship
//    there. There is no cert-generating package among the 19 runtime deps.
//  - `openssl` is not portable enough: `npm test` has to behave identically on
//    the Linux dev box and on the Windows staging server, and openssl is not on
//    PATH there (the installers resolve it out of the Git for Windows
//    installation explicitly). A gate that silently skips on the one machine
//    that is authoritative for PowerShell is the guard-that-cannot-fire pattern.
//  - Node cannot generate a certificate: `crypto.X509Certificate` only READS
//    one; there is no generate counterpart in any Node version.
//
// ⛔ SO THE OUTPUT IS VALIDATED RATHER THAN ASSUMED. A hand-built DER structure
// that is subtly wrong is exactly the risk CLAUDE.md warns about for hand-rolled
// crypto — but unlike a wrong TOTP, a wrong certificate cannot pass silently:
// `https.createServer` rejects it, or the TLS handshake fails, on the first
// test that uses it. tests/forcepointCert.test.js additionally asserts the
// parsed subject, the SAN entries, self-signature verification, and that the
// key and certificate are a matching pair — so the generator is proven before
// anything is built on top of it.
//
// This mints a SELF-SIGNED certificate deliberately: the adapter's
// `allow_self_signed_ssl` behaviour is one of the cases under test, and that
// needs a certificate Node genuinely refuses when verification is on.

'use strict';

const crypto = require('crypto');

// ── minimal DER writers ─────────────────────────────────────────────────────

function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, payload) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

const sequence = (...parts) => tlv(0x30, Buffer.concat(parts));
const setOf = (...parts) => tlv(0x31, Buffer.concat(parts));

function integer(value) {
  let b = Buffer.isBuffer(value) ? value : Buffer.from([value]);
  // DER integers are signed: a leading high bit needs a zero pad or the value
  // reads as negative.
  if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0x00]), b]);
  return tlv(0x02, b);
}

function objectIdentifier(dotted) {
  const parts = dotted.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    if (part < 0x80) {
      out.push(part);
      continue;
    }
    const stack = [];
    let v = part;
    while (v > 0) {
      stack.unshift(v & 0x7f);
      v >>>= 7;
    }
    for (let i = 0; i < stack.length - 1; i++) out.push(stack[i] | 0x80);
    out.push(stack[stack.length - 1]);
  }
  return tlv(0x06, Buffer.from(out));
}

const utf8String = (s) => tlv(0x0c, Buffer.from(s, 'utf8'));
const bitString = (buf) => tlv(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
const nullValue = () => tlv(0x05, Buffer.alloc(0));
const boolean = (v) => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
const octetString = (buf) => tlv(0x04, buf);

function utcTime(date) {
  const p = (n) => String(n).padStart(2, '0');
  const s =
    `${p(date.getUTCFullYear() % 100)}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}Z`;
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

// Context-specific tag. `constructed` distinguishes [n] { ... } from a primitive
// [n] holding raw bytes — SAN entries are primitive, the version and extensions
// wrappers are constructed.
const contextTag = (n, payload, constructed = true) =>
  tlv((constructed ? 0xa0 : 0x80) | n, Buffer.isBuffer(payload) ? payload : Buffer.from(payload));

const OID_SHA256_WITH_RSA = '1.2.840.113549.1.1.11';
const OID_COMMON_NAME = '2.5.4.3';
const OID_SUBJECT_ALT_NAME = '2.5.29.17';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';

/**
 * @returns {{cert: string, key: string}} PEM certificate and PKCS#8 private key.
 */
function generateSelfSignedCert({
  commonName = 'localhost',
  dnsNames = ['localhost'],
  ipAddresses = ['127.0.0.1'],
  days = 1,
} = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  // Node hands back a ready-made SubjectPublicKeyInfo, so the one genuinely
  // fiddly structure does not have to be built by hand.
  const spki = publicKey.export({ type: 'spki', format: 'der' });

  const algorithm = sequence(objectIdentifier(OID_SHA256_WITH_RSA), nullValue());
  // Issuer and subject are the same Name — that is what makes it self-signed.
  const name = sequence(setOf(sequence(objectIdentifier(OID_COMMON_NAME), utf8String(commonName))));

  const now = Date.now();
  // Backdated an hour so a small clock difference between this process and the
  // TLS verifier cannot produce a CERT_NOT_YET_VALID flake.
  const notBefore = new Date(now - 60 * 60 * 1000);
  const notAfter = new Date(now + days * 24 * 60 * 60 * 1000);

  // ⛔ SANs ARE MANDATORY, and not only because CLAUDE.md says browsers ignore
  // the CN: Node's own TLS hostname verification ignores it too, so a cert with
  // only a CN fails with ERR_TLS_CERT_ALTNAME_INVALID even when verification is
  // otherwise satisfied. dNSName is [2] primitive, iPAddress is [7] primitive
  // holding the address as raw bytes.
  const sanEntries = [
    ...dnsNames.map((d) => contextTag(2, Buffer.from(d, 'ascii'), false)),
    ...ipAddresses.map((ip) => contextTag(7, Buffer.from(ip.split('.').map(Number)), false)),
  ];
  const sanExtension = sequence(
    objectIdentifier(OID_SUBJECT_ALT_NAME),
    octetString(sequence(Buffer.concat(sanEntries)))
  );
  const basicConstraints = sequence(
    objectIdentifier(OID_BASIC_CONSTRAINTS),
    boolean(true), // critical
    octetString(sequence(boolean(true))) // cA: TRUE — it signs itself
  );

  const tbsCertificate = sequence(
    contextTag(0, integer(Buffer.from([0x02]))), // version v3
    integer(crypto.randomBytes(8)), // serial number
    algorithm,
    name, // issuer
    sequence(utcTime(notBefore), utcTime(notAfter)),
    name, // subject
    spki,
    contextTag(3, sequence(basicConstraints, sanExtension))
  );

  const signature = crypto.sign('sha256', tbsCertificate, privateKey);
  const der = sequence(tbsCertificate, algorithm, bitString(signature));

  const base64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return {
    cert: `-----BEGIN CERTIFICATE-----\n${base64}\n-----END CERTIFICATE-----\n`,
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

module.exports = { generateSelfSignedCert };
