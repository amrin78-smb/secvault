// tests/sshErrorClass.test.js
//
// ⛔ ssh2 CLASSIFIES ITS OWN ERRORS AND `sshClient.js` THREW THAT AWAY.
//
// Measured on production 2026-12-29: 33,801 recorded failures across two
// firewalls carried exactly THREE distinct message strings, every one of them
// ssh2's own English prose, which nothing parsed. A refused port, a dropped
// SYN, a failed key exchange and a rejected password were indistinguishable.
//
// ⛔ THE PROPERTY THAT MATTERS MOST IS THE REFUSAL TO GUESS. "Timed out while
// waiting for handshake" genuinely cannot say whether TCP connected, because
// ssh2 arms readyTimeout BEFORE sock.connect (verified in the vendored
// client.js: startTimeout() at 1130, sock.connect at 1131), so the window spans
// connect + banner + kex + auth. `tcpConnected` is therefore TRI-STATE and
// `null` is the common answer.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
  CLASSES,
  SILENT_DROP_HINT,
  classifySshError,
  describeSshError,
} = require('../lib/adapters/sshErrorClass');

const mk = (message, level, code) => {
  const e = new Error(message);
  if (level) e.level = level;
  if (code) e.code = code;
  return e;
};

// ── the production case ──────────────────────────────────────────────────

test('⛔ readyTimeout is timeout_unknown_phase with tcpConnected NULL', () => {
  // The one that mattered: this is what all 33,801 production failures were.
  const r = classifySshError(mk('Timed out while waiting for handshake', 'client-timeout'));

  assert.equal(r.errorClass, CLASSES.TIMEOUT_UNKNOWN_PHASE);
  assert.notEqual(r.errorClass, CLASSES.TCP_TIMEOUT, 'must NOT claim the TCP connect timed out');
  assert.equal(r.tcpConnected, null, 'ssh2 cannot tell, so neither may we');
  assert.notEqual(r.tcpConnected, false, 'false would assert something nobody knows');
  assert.match(r.description, /cannot tell/i);
});

test('⛔ the silent-drop hint is a TENDENCY, never a verdict', () => {
  const r = classifySshError(mk('Timed out while waiting for handshake', 'client-timeout'));
  assert.equal(r.hint, SILENT_DROP_HINT);
  // It must hedge: a deny and a wedged sshd produce the identical timeout.
  assert.match(SILENT_DROP_HINT, /usual signature|most often/i);
  for (const word of ['proves', 'confirms', 'is blocked by', 'definitely']) {
    assert.ok(
      !SILENT_DROP_HINT.toLowerCase().includes(word),
      `the hint must not assert a cause ("${word}")`
    );
  }
});

// ── the classes that DO answer tcpConnected ──────────────────────────────

test('a socket code answers tcpConnected definitively', () => {
  const cases = [
    ['ECONNREFUSED', CLASSES.REFUSED, false],
    ['EHOSTUNREACH', CLASSES.UNREACHABLE, false],
    ['ENETUNREACH', CLASSES.UNREACHABLE, false],
    ['ECONNRESET', CLASSES.RESET, true],
    ['ETIMEDOUT', CLASSES.TCP_TIMEOUT, false],
    ['ENOTFOUND', CLASSES.DNS, false],
  ];
  for (const [code, cls, tcp] of cases) {
    const r = classifySshError(mk('x', 'client-socket', code));
    assert.equal(r.errorClass, cls, `${code} -> ${cls}`);
    assert.equal(r.tcpConnected, tcp, `${code} tcpConnected`);
    assert.equal(r.code, code, 'the raw code is carried');
  }
});

test('⛔ a REFUSAL is distinguished from a DROP — the whole point of item 6', () => {
  const refused = classifySshError(mk('connect ECONNREFUSED', 'client-socket', 'ECONNREFUSED'));
  const dropped = classifySshError(mk('Timed out while waiting for handshake', 'client-timeout'));

  assert.notEqual(refused.errorClass, dropped.errorClass);
  // A refusal means the host answered: reachable, nothing listening. A timeout
  // means nothing answered at all.
  assert.equal(refused.tcpConnected, false);
  assert.equal(dropped.tcpConnected, null);
  assert.equal(refused.hint, null, 'a refusal needs no drop hint — it was not dropped');
});

test('authentication and handshake failures PROVE reachability', () => {
  for (const level of ['client-authentication', 'agent']) {
    const r = classifySshError(mk('All configured authentication methods failed', level));
    assert.equal(r.errorClass, CLASSES.AUTH, level);
    assert.equal(r.tcpConnected, true, 'auth cannot fail without a working transport');
  }
  for (const level of ['protocol', 'handshake']) {
    const r = classifySshError(mk('Connection lost before handshake', level));
    assert.equal(r.errorClass, CLASSES.HANDSHAKE, level);
    assert.equal(r.tcpConnected, true);
  }
});

test('⛔ every level ssh2 actually sets is handled', () => {
  // ⛔ DERIVED FROM THE VENDORED LIBRARY, not from a table. The first draft of
  // the classifier omitted `handshake` and `agent` because it worked from a
  // summary; both are real. If ssh2 is upgraded and adds a level, this fails.
  const libDir = path.join(__dirname, '..', 'node_modules', 'ssh2', 'lib');
  const levels = new Set();
  // ⛔ CLIENT SIDE ONLY, AND THE EXCLUSION IS NAMED RATHER THAN SILENT.
  // `server.js` sets `err.level = 'socket'` (line 1231), but SecVault is an SSH
  // CLIENT and never instantiates ssh2's Server — so that level is unreachable
  // here and requiring a mapping for it would be demanding a branch that can
  // never run, which this repo calls the guard-that-cannot-fire pattern.
  // Everything else under lib/ IS reachable and is in scope, including the SFTP
  // module (reachable from a client, even though sshClient only opens
  // shell/exec channels today).
  const EXCLUDED = new Set(['server.js']);
  const walk = (dir) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) walk(full);
      else if (e.name.endsWith('.js') && !EXCLUDED.has(e.name)) {
        const src = fs.readFileSync(full, 'utf8');
        for (const m of src.matchAll(/\.level\s*=\s*'([a-z-]+)'/g)) levels.add(m[1]);
        for (const m of src.matchAll(/makeError\([^,]+,\s*'([a-z-]+)'/g)) levels.add(m[1]);
      }
    }
  };
  walk(libDir);

  assert.ok(levels.size >= 4, `expected >= 4 ssh2 levels, found ${levels.size}: ${[...levels]}`);

  for (const level of levels) {
    const r = classifySshError(mk('something', level));
    // Every known level must resolve to something other than the bare fallback,
    // EXCEPT client-socket with no code, which is honestly unknown.
    if (level === 'client-socket') continue;
    assert.notEqual(
      r.errorClass,
      CLASSES.UNKNOWN,
      `ssh2 emits level "${level}" and the classifier does not handle it`
    );
  }
});

// ── our own errors, and the fallbacks ────────────────────────────────────

test('errors this repo raises itself are recognised as command failures', () => {
  for (const msg of [
    'Timed out after 20000ms waiting for the prompt',
    'Command "get system status" failed on 10.0.0.1:',
  ]) {
    const r = classifySshError(new Error(msg));
    assert.equal(r.errorClass, CLASSES.COMMAND, msg);
    assert.equal(r.tcpConnected, true, 'a command cannot fail before SSH worked');
  }
});

test('⛔ an unrecognised shape is UNKNOWN with tcpConnected null, never a guess', () => {
  for (const bad of [null, undefined, 'a string', 42, {}, new Error('mystery')]) {
    const r = classifySshError(bad);
    assert.equal(r.errorClass, CLASSES.UNKNOWN, `${JSON.stringify(bad)}`);
    assert.equal(r.tcpConnected, null);
  }
});

test('⛔ a client-socket error with no code is UNKNOWN, not a TCP timeout', () => {
  // The phase is known (socket) but the cause is not; inventing ETIMEDOUT here
  // would be the confident-wrong-mechanism trap.
  const r = classifySshError(mk('socket hang up', 'client-socket'));
  assert.equal(r.errorClass, CLASSES.UNKNOWN);
  assert.equal(r.tcpConnected, null);
});

// ── the stored message ───────────────────────────────────────────────────

test('⛔ the original ssh2 text is NEVER discarded', () => {
  // Dropping it is what created this problem; a classification that replaced it
  // would make the next unrecognised shape unreadable too.
  const msg = describeSshError(mk('Timed out while waiting for handshake', 'client-timeout'), {
    host: '10.0.0.1',
    port: 22,
  });
  assert.match(msg, /Timed out while waiting for handshake/, 'the raw text must survive');
  assert.match(msg, /10\.0\.0\.1:22/, 'and the target');
  assert.match(msg, /timeout_unknown_phase/, 'and the class');
  assert.match(msg, /TCP state unknown/, 'and the honest phase');
});

test('describeSshError never throws on a non-Error', () => {
  for (const bad of [null, undefined, 'x', 7]) {
    assert.equal(typeof describeSshError(bad, {}), 'string');
  }
});
