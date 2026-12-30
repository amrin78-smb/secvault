// lib/adapters/forcepoint/smcSessionRegistry.js
// CommonJS ONLY — reached from services/engine-worker.js under plain node.
//
// ⛔ ONE SMC SESSION PER SMC, SHARED BY EVERY ENGINE BEHIND IT (AMENDMENT 2).
//
// The shape of the problem: `collectAndStore()` is called once PER DEVICE, and
// one SMC routinely fronts many engines — each of which is its own SecVault
// device row. Before this, every device built its own connection, and each of
// `getVersion()`, `getRules()`, `getConfig()` and `getObjects()` resolved the
// engine list independently. Under a session protocol that is four logons per
// device per collection, none of them closed, each held for the SMC's documented
// 30-minute inactivity timeout. Sixteen engines behind one SMC would leave ~64
// abandoned sessions on the Management Server every cycle.
//
// So a session is keyed on the SMC, not the device, and reference-counted.
//
// ⛔ REFERENCE COUNTING IS WHAT KEEPS TWO OVERLAPPING JOBS FROM CLOSING EACH
// OTHER'S SESSION. The scheduled collection and an operator pressing "Collect
// Now" can genuinely overlap. With a plain "last one out logs out" rule, the
// first to finish would log out from under the second, which would then see 401s
// on every remaining request and re-login mid-collection. Each holder acquires a
// lease and releases it; the logout happens when the LAST lease is released, not
// the first.
//
// ⛔ THE KEY NEVER CONTAINS THE API KEY. Two devices on the same host with
// different API clients must not share a session (they may have different
// permissions and different domains), so the key is fingerprinted — a truncated
// SHA-256, never the secret itself. A registry key ends up in log lines and
// error messages; CLAUDE.md's rule is to report a secret's location, never its
// contents.

'use strict';

const crypto = require('crypto');
const smc = require('./smc');

// host:port:domain:fingerprint -> entry
const sessions = new Map();

function fingerprint(apiKey) {
  if (typeof apiKey !== 'string' || apiKey === '') return 'nokey';
  return crypto.createHash('sha256').update(apiKey).digest('hex').slice(0, 12);
}

// ⛔ The domain is part of the identity. The same API key logged in to two
// different administrative domains is two different views of the SMC, and
// sharing one session between them would silently serve one domain's elements
// under the other's name.
function sessionKeyFor(conn) {
  const host = String(conn.smcHost || '').toLowerCase();
  const port = conn.smcPort || 8082;
  const domain = String(conn.domain || '').trim().toLowerCase() || '(default)';
  return `${host}:${port}:${domain}:${fingerprint(conn.apiKey)}`;
}

// Acquires a lease on a session for this SMC, logging in only if there is no
// live session already.
//
// Returns { session, release }. The caller MUST call release() in a `finally`.
async function acquire(conn) {
  const key = sessionKeyFor(conn);
  let entry = sessions.get(key);

  if (!entry) {
    entry = { key, leases: 0, session: null, loginPromise: null, closing: null };
    sessions.set(key, entry);
  }

  // Take the lease BEFORE awaiting the login. Otherwise two concurrent callers
  // both see leases === 0, and whichever finishes first can release to zero and
  // log out while the other is still starting up.
  entry.leases += 1;

  try {
    // A login already in flight is awaited rather than duplicated — otherwise
    // the first collection cycle after a restart issues one logon per device
    // simultaneously, which is exactly what this file exists to prevent.
    if (!entry.session) {
      if (!entry.loginPromise) {
        entry.loginPromise = smc.login(conn).then(
          (session) => {
            entry.session = session;
            entry.loginPromise = null;
            return session;
          },
          (err) => {
            entry.loginPromise = null;
            throw err;
          }
        );
      }
      await entry.loginPromise;
    }
  } catch (err) {
    // The lease must come back off on a failed login, or the entry leaks and no
    // later caller can ever close it.
    entry.leases -= 1;
    if (entry.leases <= 0 && !entry.session) sessions.delete(key);
    throw err;
  }

  let released = false;
  const release = async () => {
    // Idempotent: a caller that releases twice (a `finally` plus an explicit
    // call) must not drive the count negative and close a session other holders
    // are still using.
    if (released) return;
    released = true;
    entry.leases -= 1;
    if (entry.leases > 0) return;

    const session = entry.session;
    sessions.delete(key);
    entry.session = null;
    if (session) {
      // logout() never throws — see its own comment.
      await smc.logout(session);
    }
  };

  return { session: entry.session, release };
}

// Runs `fn` with a shared session and releases the lease afterwards, whatever
// happens.
//
// ⛔ THE `finally` IS THE WHOLE POINT (F7). A collection that throws — a timeout,
// an unreadable element, a thrown getRules() — must still release its lease, or
// the session is never logged out and the next cycle starts another one.
async function withSession(conn, fn) {
  const { session, release } = await acquire(conn);
  try {
    return await fn(session);
  } finally {
    await release();
  }
}

// Test and shutdown support. On SIGTERM the engine worker finishes its current
// job and exits; any session still held should be closed rather than abandoned.
async function closeAll() {
  const entries = Array.from(sessions.values());
  sessions.clear();
  for (const entry of entries) {
    if (entry.session) {
      // eslint-disable-next-line no-await-in-loop
      await smc.logout(entry.session);
    }
  }
}

function activeSessionCount() {
  return sessions.size;
}

function leaseCountFor(conn) {
  const entry = sessions.get(sessionKeyFor(conn));
  return entry ? entry.leases : 0;
}

module.exports = {
  acquire,
  withSession,
  closeAll,
  activeSessionCount,
  leaseCountFor,
  sessionKeyFor,
};
