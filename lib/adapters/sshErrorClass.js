// lib/adapters/sshErrorClass.js
//
// What KIND of SSH failure was that?
//
// ⛔ ssh2 ALREADY CLASSIFIES THESE AND WE THREW IT AWAY. Every error ssh2 emits
// carries `err.level`, and socket-level ones also carry `err.code`:
//
//   client-timeout        readyTimeout elapsed       (no code)
//   client-socket         raw net.Socket error       ECONNREFUSED / EHOSTUNREACH
//                                                    / ETIMEDOUT / ECONNRESET
//   client-authentication every auth method failed    (no code)
//   client-dns            name resolution failed      (no code)
//   agent                 agent auth failed          (no code)
//   protocol              'Connection lost before handshake'  (protocol/utils.js)
//   handshake             kex / host-key failure              (protocol/kex.js)
//
// ⛔ THAT LIST WAS READ OUT OF THE VENDORED LIBRARY, NOT A DOC. The first draft
// of this file omitted `handshake` and `agent` because it worked from a summary
// table; both are real (`grep -rn "level = '" node_modules/ssh2/lib`). CLAUDE.md's
// rule about verifying field names against the real thing applies to a
// dependency's internals exactly as it does to a vendor API.
//
// `sshClient.js` constructed a NEW Error from `err.message` alone, so both
// fields were dropped at the one place they existed. Measured across the whole
// repo before this: `err.level` and every one of those codes appeared in
// exactly ONE place — a comment.
//
// The cost, measured on production 2026-12-29: 33,801 recorded failures across
// two firewalls carried exactly THREE distinct message strings, every one of
// them ssh2's own English prose, which nothing parses.
//
// ── ⛔ THE HONEST PART, AND THE REASON THIS IS NOT A SIMPLE LOOKUP ────────
//
// "Timed out while waiting for handshake" CANNOT say whether TCP connected, and
// that is a property of ssh2, not of our code. In `ssh2/lib/client.js`:
//
//   const doConnect = () => {
//     startTimeout();                       // readyTimeout armed HERE
//     sock.connect({ host, port, ... });    // ...BEFORE the connect
//
// so the 15,000 ms budget spans TCP connect + banner + kex + auth as ONE
// undifferentiated window. A FortiGate implicit deny DROPS the SYN rather than
// sending RST, so the OS connect timeout (~21 s on Windows Server: SYN plus two
// retransmits) always LOSES the race to readyTimeout — making that message
// byte-identical to the one a reachable firewall with a wedged sshd produces.
// ssh2 tracks `wasConnected` and `sawHeader` internally and exposes neither.
//
// ⛔ SO `tcpConnected` IS TRI-STATE AND `null` IS THE COMMON ANSWER. Reporting
// a readyTimeout as "TCP timed out" would be a confident wrong mechanism, which
// this codebase records as worse than no mechanism at all — it sends the next
// person to fix the wrong thing. Where we cannot tell, we say we cannot tell.
//
// ⛔ `hint` IS A TENDENCY, NEVER A VERDICT, and is worded as one. The one real
// signal in the old text was accidental: a TIMEOUT rather than ECONNREFUSED is
// the signature of a SILENT DROP — a policy deny — because a closed port sends
// RST and a deny sends nothing. That is what actually happened to TSR_EKC and
// TSR-TL (a broad policy was disabled, so SSH hit the implicit deny), and it
// was in the string the whole time with nothing drawing it.
//
// Pure: no I/O, no clock. Never throws, including on a non-Error argument.

'use strict';

const CLASSES = Object.freeze({
  REFUSED: 'tcp_refused',
  UNREACHABLE: 'tcp_unreachable',
  TCP_TIMEOUT: 'tcp_timeout',
  RESET: 'tcp_reset',
  DNS: 'dns',
  HANDSHAKE: 'ssh_handshake',
  AUTH: 'ssh_auth',
  // ⛔ ITS OWN CLASS, not a flavour of tcp_timeout. See the note above: this is
  // "something timed out and WHICH PHASE is unknowable", which is a different
  // fact from "the TCP connect timed out".
  TIMEOUT_UNKNOWN_PHASE: 'timeout_unknown_phase',
  COMMAND: 'command',
  UNKNOWN: 'unknown',
});

// Operator-facing one-liners. ⛔ Each says what to CHECK, never what is wrong —
// the distinction between evidence and diagnosis that the rest of this product
// keeps.
const DESCRIPTIONS = Object.freeze({
  [CLASSES.REFUSED]:
    'The host answered and actively refused the connection (RST), so it is reachable and nothing is listening on that port.',
  [CLASSES.UNREACHABLE]:
    'The network reported the host as unreachable, so the failure is before the firewall itself.',
  [CLASSES.TCP_TIMEOUT]:
    'The TCP connection itself timed out at the socket layer — no answer of any kind.',
  [CLASSES.RESET]:
    'The connection was established and then reset by the far end.',
  [CLASSES.DNS]: 'The host name could not be resolved.',
  [CLASSES.HANDSHAKE]:
    'TCP connected and the SSH handshake then failed, so the port is open and the service answered.',
  [CLASSES.AUTH]:
    'TCP connected and SSH negotiated, and the credential was rejected — so reachability is proven and the credential is not.',
  [CLASSES.TIMEOUT_UNKNOWN_PHASE]:
    'Timed out before SSH was ready. SecVault cannot tell from this whether TCP connected: the timeout covers the connect, the banner and authentication as one window.',
  [CLASSES.COMMAND]:
    'SSH connected and authenticated, and a command then failed or timed out — so reachability and the credential are both proven.',
  [CLASSES.UNKNOWN]: 'The failure could not be classified.',
});

// ⛔ Worded as a TENDENCY. A deny and a wedged sshd produce the same timeout.
const SILENT_DROP_HINT =
  'A timeout rather than a refusal is the usual signature of traffic being dropped ' +
  'rather than rejected — most often a firewall policy denying it, since a closed ' +
  'port answers with a reset. Worth checking against denied traffic logged from ' +
  "SecVault's own address.";

/**
 * @param {unknown} err  anything a caller caught. Not required to be an Error.
 * @returns {{errorClass:string, tcpConnected:boolean|null, description:string,
 *            hint:string|null, code:string|null, level:string|null}}
 */
function classifySshError(err) {
  const level = err && typeof err.level === 'string' ? err.level : null;
  const code = err && typeof err.code === 'string' ? err.code : null;
  const message = err && typeof err.message === 'string' ? err.message : '';

  const out = (errorClass, tcpConnected, hint = null) => ({
    errorClass,
    tcpConnected,
    description: DESCRIPTIONS[errorClass] || DESCRIPTIONS[CLASSES.UNKNOWN],
    hint,
    code,
    level,
  });

  // ⛔ CODE FIRST. A socket code is the most specific thing available and it
  // answers `tcpConnected` definitively, which no level does.
  switch (code) {
    case 'ECONNREFUSED':
      // Reached the host; nothing listening. TCP did not establish, but the
      // host demonstrably answered.
      return out(CLASSES.REFUSED, false);
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
      return out(CLASSES.UNREACHABLE, false);
    case 'ECONNRESET':
      // A reset implies something was there to reset.
      return out(CLASSES.RESET, true);
    case 'ETIMEDOUT':
      // The SOCKET itself timed out — this one really is a TCP timeout, and it
      // is the case readyTimeout usually pre-empts.
      return out(CLASSES.TCP_TIMEOUT, false, SILENT_DROP_HINT);
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return out(CLASSES.DNS, false);
    default:
      break;
  }

  switch (level) {
    case 'client-dns':
      return out(CLASSES.DNS, false);
    case 'client-authentication':
      // ⛔ Authentication proves the whole transport worked.
      return out(CLASSES.AUTH, true);
    case 'protocol':
      // ssh2's 'Connection lost before handshake' (client.js:753) — the socket
      // was open, so this one DOES answer tcpConnected.
      return out(CLASSES.HANDSHAKE, true);
    case 'handshake':
      // ⛔ VERIFIED AGAINST THE VENDORED LIBRARY, NOT A TABLE. Set in
      // protocol/kex.js (key exchange and host-key parsing), and it was MISSING
      // from the first draft of this file, which enumerated levels from a
      // summary rather than from `grep "level = " node_modules/ssh2/lib`. Key
      // exchange happens after the socket is up.
      return out(CLASSES.HANDSHAKE, true);
    case 'agent':
      // Agent-based auth failed. SecVault authenticates with a password, so
      // this should be unreachable here — classified rather than left to fall
      // through to `unknown`, because a surprise is worth naming.
      return out(CLASSES.AUTH, true);
    case 'client-timeout':
      // ⛔ THE UNKNOWABLE ONE. Never reported as a TCP timeout.
      return out(CLASSES.TIMEOUT_UNKNOWN_PHASE, null, SILENT_DROP_HINT);
    case 'sftp-protocol':
      // ⛔ FOUND BY THE TEST, NOT BY READING. `tests/sshErrorClass.test.js`
      // derives the level set by walking `node_modules/ssh2/lib`, and this one
      // is emitted from the SFTP module — which my hand-built list missed for
      // the second time in one file. SecVault never opens an SFTP channel
      // (sshClient uses shell/exec only), so this should be unreachable here;
      // it is mapped rather than left to fall through because SFTP runs over an
      // already-authenticated channel, so if it ever did appear the transport
      // demonstrably worked, and saying 'unknown' about that would be weaker
      // than the truth.
      return out(CLASSES.COMMAND, true);
    case 'client-socket':
      // A socket error with no code we recognise. The phase is known (socket),
      // the cause is not.
      return out(CLASSES.UNKNOWN, null);
    default:
      break;
  }

  // ⛔ MESSAGE MATCHING IS LAST AND NARROW. It exists only for errors this
  // repository raises ITSELF, where the text is ours and cannot drift under us
  // — never for ssh2's prose, which is the thing that was unparseable in the
  // first place.
  if (/^Timed out after \d+ms waiting for /.test(message) || /^Command ".*" failed on /.test(message)) {
    return out(CLASSES.COMMAND, true);
  }

  return out(CLASSES.UNKNOWN, null);
}

/**
 * The stored message: ssh2's own text plus what we worked out.
 *
 * ⛔ THE ORIGINAL TEXT IS NEVER DISCARDED. Dropping it is what created this
 * problem; a classification that replaced it would make the next unrecognised
 * shape unreadable too.
 */
function describeSshError(err, { host, port } = {}) {
  const c = classifySshError(err);
  const where = host ? ` to ${host}:${port || 22}` : '';
  const raw = (err && err.message) || String(err);
  const phase =
    c.tcpConnected === true
      ? 'TCP connected'
      : c.tcpConnected === false
        ? 'TCP did not connect'
        : 'TCP state unknown';
  return `SSH connection error${where}: ${raw} [${c.errorClass}; ${phase}]`;
}

module.exports = { CLASSES, DESCRIPTIONS, SILENT_DROP_HINT, classifySshError, describeSshError };
