'use strict';
// Pins lib/engines/deviceDeletion.js.
//
// WHY THIS FILE EXISTS: on 2026-09-09 device delete was found to be
// PERMANENTLY BROKEN for any device with syslog history. Two independent
// problems, both reproduced from production:
//
//   1. `DELETE FROM devices` fired the ON DELETE SET NULL FK on
//      `syslog_rollup_hourly`, whose unique key is UNIQUE NULLS NOT DISTINCT,
//      and collided (23505) with the already-present unmatched-sender row for
//      the same bucket. It could never succeed, only roll back after ~4 min.
//   2. While failing it rewrote 3,352,437 `syslog_events` rows holding an
//      exclusive lock on the `devices` row — the same row the collector needs a
//      KEY SHARE lock on to insert ANY event — so ingestion stalled behind it.
//
// The fix is an ORDER, not a patch, so most of what is worth pinning is the
// order and the shape of the SQL rather than a return value. These tests
// therefore assert on the statements the engine BUILDS as well as on how it
// interprets what comes back — the same approach configRetention.test.js takes,
// and for the same reason: a protection that is silently removed must fail a
// build, not a production delete.
//
// ⛔ NO DATABASE. Every test hands the engine a stub pool that records the
// statements it was given and returns canned rowCounts.
//
// ⛔ The failure paths matter more than the happy one here. A delete that half
// works and reports "succeeded" is the failed-read-as-a-fact rule at its most
// expensive, so every stage has a test for what its failure LOOKS like.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const {
  ROLLUP_TABLES,
  COLLIDING_ROLLUP_TABLE,
  FOLDING_HIT_TABLE,
  DEFAULTS,
  DeviceDeleteError,
  countRollupRows,
  countSyslogEvents,
  estimateDeleteImpact,
  deleteRollupRows,
  unlinkSyslogEvents,
  deleteDeviceRow,
  describeSummary,
  runDeviceDeleteJob,
  deviceDeleteScopeRefusal,
  SCOPE_BLOCK_LAST_DEVICE,
  SCOPE_BLOCK_UNREADABLE,
} = require('../lib/engines/deviceDeletion');

const DEVICE = '710506de-d602-459e-8fa1-40b7a318dcd4';
const JOB = { id: 'job-1', device_id: DEVICE };

// --------------------------------------------------------------------------
// Stub pool
// --------------------------------------------------------------------------
//
// `respond(sql, params, callIndex)` returns { rowCount, rows } or throws.
// Every statement (including the dedicated-client ones) is appended to
// `pool.statements` in order, which is what the ordering assertions read.

// ⛔ STAGE 0's DEVICE-SCOPE READ IS ANSWERED CENTRALLY, defaulting to "no
// account would be left unscoped". Every pool factory below predates that
// stage and several answer any unrecognised statement with a non-empty row set
// (see `emptyPool`'s trailing `rows: [{ n: '0' }]`), which the real guard would
// correctly read as "an account WOULD be emptied" and refuse — so without this
// the whole suite would exercise the refusal path and nothing else. The
// statement is still recorded in `statements`, which is what lets the ordering
// assertions prove it runs BEFORE anything destructive.
//
// `scopeRows` / `scopeFails` are how the refusal and the unreadable-check
// paths are reached deliberately.
function makePool(respond, { scopeRows = [], scopeFails = false } = {}) {
  const statements = [];
  const query = async (sql, params) => {
    const text = String(sql);
    statements.push({ sql: text, params: params || [] });
    if (/FROM user_device_scopes/i.test(text)) {
      if (scopeFails) throw new Error('connection terminated unexpectedly');
      return { rowCount: scopeRows.length, rows: scopeRows };
    }
    const result = respond ? respond(text, params || [], statements.length - 1) : undefined;
    if (result === undefined) return { rowCount: 0, rows: [] };
    return { rowCount: 0, rows: [], ...result };
  };
  let released = 0;
  const pool = {
    statements,
    query,
    releases: () => released,
    connect: async () => ({
      query,
      release: () => {
        released += 1;
      },
    }),
  };
  return pool;
}

const sqlsOf = (pool) => pool.statements.map((s) => s.sql);
const firstIndex = (pool, re) => sqlsOf(pool).findIndex((s) => re.test(s));
const lastIndex = (pool, re) => {
  const all = sqlsOf(pool);
  for (let i = all.length - 1; i >= 0; i -= 1) if (re.test(all[i])) return i;
  return -1;
};
const countMatching = (pool, re) => sqlsOf(pool).filter((s) => re.test(s)).length;

// A pool where the device exists but every child population is already drained
// — the cheapest happy path, and also the shape of a re-run after a previous
// attempt got as far as clearing the syslog history.
const emptyPool = (scopeOpts) =>
  makePool((sql) => {
    if (/FOR UPDATE/i.test(sql)) return { rowCount: 1, rows: [{ id: DEVICE }] };
    if (/^DELETE FROM devices/i.test(sql.trim())) return { rowCount: 1, rows: [] };
    return { rowCount: 0, rows: [{ n: '0' }] };
  }, scopeOpts);

// --------------------------------------------------------------------------
// ⛔ STAGE 0 — a delete that would WIDEN somebody's access is refused
// --------------------------------------------------------------------------
//
// `user_device_scopes.device_id` is ON DELETE CASCADE and zero rows for an
// account means UNSCOPED — the whole fleet. Deleting the last firewall in a
// scoped account's scope therefore PROMOTES it to everything.
//
// Two of the three delete paths checked for this; the device detail page's
// `enqueueDeleteAction` did not, and neither did anything downstream — this
// engine, backgroundJobs.js or engine-worker.js — so that path was unguarded
// end to end. These tests exercise the REAL verdict function with a stub pool
// rather than scanning source for the call, because an inverted guard and a
// comment naming the identifier both satisfy a scan.
describe('⛔ stage 0 — the delete is refused when it would widen an account', () => {
  it('proceeds when no account would be left with an empty scope', async () => {
    const got = await deviceDeleteScopeRefusal(emptyPool(), DEVICE);
    assert.deepEqual(got, { ok: true });
  });

  it('refuses and NAMES the accounts that would be emptied', async () => {
    const got = await deviceDeleteScopeRefusal(
      emptyPool({ scopeRows: [{ username: 'contractor' }, { username: 'vn-team' }] }),
      DEVICE,
      { deviceName: 'TSR_EKC' }
    );
    assert.equal(got.ok, false);
    assert.equal(got.reason, SCOPE_BLOCK_LAST_DEVICE);
    assert.deepEqual(got.accounts, ['contractor', 'vn-team']);
    // The operator's next move is to fix a named account's scope, so the
    // sentence has to name it — "forbidden" reads as a broken button.
    assert.match(got.message, /contractor/);
    assert.match(got.message, /vn-team/);
    assert.match(got.message, /TSR_EKC/);
    // And it must state the consequence, not just the refusal: an empty scope
    // meaning "every firewall" is the counter-intuitive half.
    assert.match(got.message, /EVERY firewall/i);
  });

  it('⛔ REFUSES when the check cannot be read — never falls open', async () => {
    const got = await deviceDeleteScopeRefusal(emptyPool({ scopeFails: true }), DEVICE);
    assert.equal(got.ok, false);
    assert.equal(got.reason, SCOPE_BLOCK_UNREADABLE);
    // ⛔ A DISTINCT reason from the emptying case. "We could not check" and
    // "this would empty an account" send an operator to different places: one
    // is retried, the other is fixed first.
    assert.notEqual(got.reason, SCOPE_BLOCK_LAST_DEVICE);
  });

  it('⛔ never throws, whatever the pool does', async () => {
    // A throw here would reach the framework's generic error boundary on the
    // page and an unexplained job failure in the worker. Every caller must get
    // a verdict it can render.
    for (const pool of [
      { query: async () => { throw new Error('ECONNRESET'); } },
      { query: async () => ({}) },
      { query: async () => ({ rows: null }) },
      { query: async () => null,
      },
    ]) {
      const got = await deviceDeleteScopeRefusal(pool, DEVICE);
      assert.equal(got.ok, false, 'an unreadable answer must refuse');
    }
  });

  it('⛔ a malformed answer is UNREADABLE, not "nobody is affected"', async () => {
    // ⛔ THE OUTCOME, NOT WHICH ARM PRODUCES IT. A length test on a non-array
    // is `undefined > 0`, i.e. false, so a malformed answer would PASS a bare
    // length check. In the shipping code this input actually reaches the
    // `catch` (the shared query ends in `rows.map(...)`, which throws on a
    // string) rather than the `!Array.isArray` branch beside it — that branch
    // is a measured equivalent mutant and says so in its own comment. What
    // must hold either way is that the delete does not proceed.
    const got = await deviceDeleteScopeRefusal({ query: async () => ({ rows: 'oops' }) }, DEVICE);
    assert.equal(got.ok, false);
    assert.equal(got.reason, SCOPE_BLOCK_UNREADABLE);
  });

  it('asks the ONE shared question, not a second copy of it', async () => {
    // The derivation test in deviceScopeEnforcement.test.js accepts a delete
    // path that calls this helper instead of the query directly; this is what
    // closes that hop — the helper really does route through
    // lib/deviceScope.js's own statement, including the clause that makes
    // shrinking a scope from three firewalls to two legal.
    const pool = emptyPool();
    await deviceDeleteScopeRefusal(pool, DEVICE);
    const scopeReads = pool.statements.filter((s) => /FROM user_device_scopes/i.test(s.sql));
    assert.equal(scopeReads.length, 1);
    assert.match(scopeReads[0].sql, /NOT EXISTS/i);
    assert.match(scopeReads[0].sql, /other\.device_id <> \$1/);
    assert.equal(scopeReads[0].params[0], DEVICE);
  });

  it('⛔ the JOB refuses too, and BEFORE anything irreversible has run', async () => {
    const pool = emptyPool({ scopeRows: [{ username: 'contractor' }] });
    await assert.rejects(
      () => runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 }),
      (err) => {
        assert.ok(err instanceof DeviceDeleteError);
        assert.equal(err.stage, 'device_scope');
        assert.match(err.message, /contractor/);
        assert.match(err.message, /Nothing was deleted/i);
        return true;
      }
    );
    // ⛔ THE POSITION IS THE SAFETY. Stages 1 and 2 permanently delete the
    // rollups and unlink the raw events, so a refusal after either would leave
    // a half-deleted firewall to protest a scope problem.
    const mutating = pool.statements.filter((s) => /^(DELETE|UPDATE|WITH|BEGIN)/i.test(s.sql.trim()));
    assert.deepEqual(mutating, [], `stage 0 must refuse before any mutation: ${JSON.stringify(mutating)}`);
    assert.equal(countMatching(pool, /DELETE FROM devices/i), 0);
  });

  it('⛔ the JOB fails CLOSED when the check cannot be read', async () => {
    const pool = emptyPool({ scopeFails: true });
    await assert.rejects(
      () => runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 }),
      (err) => {
        assert.equal(err.stage, 'device_scope');
        assert.match(err.message, /could not check/i);
        return true;
      }
    );
    assert.equal(countMatching(pool, /DELETE FROM devices/i), 0);
  });

  it('the scope read is the FIRST statement of a job that proceeds', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    const scope = firstIndex(pool, /FROM user_device_scopes/i);
    const rollup = firstIndex(pool, /DELETE FROM syslog_rollup_hourly/i);
    assert.ok(scope >= 0, 'the job must make the check at all');
    assert.ok(scope < rollup, `scope check at ${scope} must precede stage 1 at ${rollup}`);
  });
});

// --------------------------------------------------------------------------
describe('the order of the three stages', () => {
  it('deletes rollups, then unlinks raw events, then deletes the device row', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });

    const rollup = firstIndex(pool, /DELETE FROM syslog_rollup_hourly/i);
    const events = firstIndex(pool, /UPDATE syslog_events/i);
    const device = lastIndex(pool, /DELETE FROM devices/i);

    assert.ok(rollup >= 0, 'a rollup delete must be issued');
    assert.ok(events >= 0, 'the raw-event unlink must be issued');
    assert.ok(device >= 0, 'the device row must be deleted');
    // Rollups first: that is what leaves the SET NULL FK with nothing to do.
    assert.ok(rollup < events, 'rollups must be cleared before the raw events are touched');
    // The device row LAST: it is the row whose exclusive lock blocks ingestion.
    assert.ok(events < device, 'the device row must go after the raw events are unlinked');
  });

  it('never issues the DELETE FROM devices when an earlier stage failed', async () => {
    const pool = makePool((sql) => {
      if (/DELETE FROM syslog_talker_hourly/i.test(sql)) throw new Error('disk full');
      return { rowCount: 0, rows: [] };
    });
    await assert.rejects(() => runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 }), DeviceDeleteError);
    assert.equal(countMatching(pool, /DELETE FROM devices/i), 0);
  });
});

// --------------------------------------------------------------------------
describe('23505 is impossible by construction, not by luck', () => {
  it('DELETEs the colliding rollup rather than NULLing them', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    // The whole bug was an UPDATE ... SET device_id = NULL on this table.
    // ⛔ If this assertion ever has to be relaxed, the 23505 is back.
    const nulled = sqlsOf(pool).filter(
      (s) => new RegExp(`UPDATE[\\s\\S]*${COLLIDING_ROLLUP_TABLE}[\\s\\S]*device_id\\s*=\\s*NULL`, 'i').test(s)
    );
    assert.deepEqual(nulled, [], 'the colliding rollup must never be NULLed, only deleted');
    assert.ok(countMatching(pool, new RegExp(`DELETE FROM ${COLLIDING_ROLLUP_TABLE}`, 'i')) >= 1);
  });

  it('re-clears the colliding rollup INSIDE the same transaction as the device delete, after taking FOR UPDATE', async () => {
    // Stage 1 runs minutes before stage 3 and the rollup sweep runs every few
    // minutes, so a fresh row can appear in the gap and re-arm the collision.
    // FOR UPDATE conflicts with the FOR KEY SHARE any new referencing write must
    // take, so nothing can be added once it is held; the mop-up then removes
    // whatever landed before it.
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });

    const begin = lastIndex(pool, /^BEGIN$/i);
    const forUpdate = lastIndex(pool, /FROM devices WHERE id = \$1 FOR UPDATE/i);
    const mop = lastIndex(pool, new RegExp(`DELETE FROM ${COLLIDING_ROLLUP_TABLE}`, 'i'));
    const del = lastIndex(pool, /DELETE FROM devices/i);
    const commit = lastIndex(pool, /^COMMIT$/i);

    assert.ok(begin >= 0 && forUpdate > begin, 'the row lock must be taken inside the transaction');
    assert.ok(mop > forUpdate, 'the mop-up must happen AFTER the lock, or new rows can still arrive');
    assert.ok(del > mop, 'the device row must go after the mop-up');
    assert.ok(commit > del, 'and it must all be one committed transaction');
  });

  it('rolls the stage-3 transaction back and releases the client when the device delete fails', async () => {
    const pool = makePool((sql) => {
      if (/^DELETE FROM devices/i.test(sql)) throw new Error('deadlock detected');
      return { rowCount: 1, rows: [{ id: DEVICE }] };
    });
    await assert.rejects(
      () => deleteDeviceRow(pool, DEVICE),
      (err) => /deadlock detected/.test(err.message)
    );
    assert.ok(firstIndex(pool, /^ROLLBACK$/i) >= 0, 'a failed stage 3 must roll back');
    assert.equal(pool.releases(), 1, 'the pooled client must always be released');
  });
});

// --------------------------------------------------------------------------
describe('raw events are evidence — kept, never deleted', () => {
  it('unlinks syslog_events with an UPDATE and never a DELETE', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    assert.equal(
      countMatching(pool, /DELETE FROM syslog_events/i),
      0,
      'the device record goes, the forensic log evidence stays'
    );
    assert.ok(countMatching(pool, /UPDATE syslog_events[\s\S]*device_id = NULL/i) >= 1);
  });

  it('sets device_id NULL — safe because syslog_events has no unique constraint to collide with', async () => {
    // Pinned against schema.sql so this stays true if someone adds one.
    const schema = fs.readFileSync(path.join(__dirname, '..', 'lib', 'schema.sql'), 'utf8');
    const uniques = schema.match(/CREATE UNIQUE INDEX[^;]*ON\s+syslog_events\b[^;]*;/gi) || [];
    assert.deepEqual(
      uniques,
      [],
      'a unique index on syslog_events would make the NULL-unlink collide the same way the rollup did'
    );
  });
});

// --------------------------------------------------------------------------
describe('every syslog rollup is covered, and the list cannot silently drift', () => {
  const schema = fs.readFileSync(path.join(__dirname, '..', 'lib', 'schema.sql'), 'utf8');

  it('ROLLUP_TABLES lists every syslog_*_hourly table in schema.sql', () => {
    const declared = new Set();
    for (const m of schema.matchAll(/CREATE TABLE IF NOT EXISTS\s+(syslog_[a-z0-9_]*_hourly)\b/gi)) {
      declared.add(m[1].toLowerCase());
    }
    assert.ok(declared.size > 0, 'the schema parse must find something, or this test proves nothing');
    const missing = [...declared].filter((t) => !ROLLUP_TABLES.includes(t));
    assert.deepEqual(
      missing,
      [],
      'a new hourly rollup left out of ROLLUP_TABLES cascades during stage 3 while the devices row lock is held — the outage this engine exists to prevent'
    );
  });

  it('the colliding table is cleared first, because it is the one that can fail the whole delete', () => {
    assert.equal(ROLLUP_TABLES[0], COLLIDING_ROLLUP_TABLE);
  });

  it('no OTHER table combines ON DELETE SET NULL with a NULLS NOT DISTINCT unique on device_id', () => {
    // ⛔ This is the general shape of the bug, not the specific instance. Any
    // table that joins this club acquires the same undeleteable-device problem
    // and must be handled here. Conservative: only tables whose CREATE TABLE
    // body this can parse are considered.
    const offenders = [];
    for (const m of schema.matchAll(/CREATE TABLE IF NOT EXISTS\s+([a-z_][a-z0-9_]*)\s*\(([\s\S]*?)\n\)[^;]*;/gi)) {
      const table = m[1].toLowerCase();
      const body = m[2];
      const setNullOnDevice = /device_id[^,]*REFERENCES\s+devices\s*\(id\)\s*ON DELETE SET NULL/i.test(body);
      if (!setNullOnDevice) continue;
      // The unique key may be declared inline or added by a later ALTER.
      // ⛔ Bounded to a SINGLE statement ([^;]*). A cross-statement regex ran
      // happily from one table's ALTER all the way to a LATER table's
      // constraint and reported syslog_events — which has no unique key at all
      // — as an offender. A lint that cries wolf gets deleted.
      const alters =
        schema.match(
          new RegExp(`ALTER TABLE ${table}\\s+ADD CONSTRAINT[^;]*UNIQUE NULLS NOT DISTINCT[^;]*;`, 'gi')
        ) || [];
      const nndBlobs = [
        ...(body.match(/UNIQUE NULLS NOT DISTINCT[\s\S]*?\)/gi) || []),
        ...alters,
      ];
      if (nndBlobs.some((b) => /\bdevice_id\b/.test(b))) offenders.push(table);
    }
    // ⛔ The expected set is DERIVED FROM THE ENGINE'S OWN EXPORTS, never typed
    // out here. A table that joins this club still fails the build until
    // somebody adds handling for it AND names it in the engine — which is the
    // point. Listing it in this test instead would be weakening the guard to
    // accommodate the change that tripped it.
    const handled = [COLLIDING_ROLLUP_TABLE, FOLDING_HIT_TABLE].sort();
    assert.deepEqual(
      offenders.slice().sort(),
      handled,
      `tables with SET NULL + NULLS NOT DISTINCT on device_id must all be handled by deviceDeletion.js; found: ${offenders.join(', ')}`
    );
  });

  // ⛔ The two members of that club are handled in OPPOSITE ways, and the
  // difference is the whole reason indicator_hits needed its own branch.
  it('the rollup is DELETED and the hit table is FOLDED, never the other way round', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });

    // ⛔ THERE ARE TWO FOLD STATEMENTS SINCE v2.244.4 (roadmap row 87b) and
    // this test used to `find` the first thing matching `UPDATE indicator_hits`
    // — which silently became the stage 1b PRE-FOLD, so the assertions below
    // stopped describing the statement they were written for. Both are named,
    // and BOTH must carry the merge semantics: either one degraded into a
    // delete destroys the same evidence.
    const preFold = pool.statements.find((st) => /^\s*WITH src AS/.test(st.sql));
    const mopUp = pool.statements.find((st) => /^\s*WITH collided AS/.test(st.sql));
    assert.ok(preFold, 'expected the bounded stage 1b pre-fold');
    assert.ok(mopUp, 'expected the stage 3 in-transaction mop-up fold');
    for (const st of [preFold, mopUp]) {
      assert.match(st.sql, new RegExp(`UPDATE ${FOLDING_HIT_TABLE}`, 'i'));
    }
    // The mop-up is scoped by device alone; the pre-fold also carries its
    // keyset cursor and its LIMIT, which is what makes it bounded.
    assert.deepEqual(mopUp.params, [DEVICE]);
    assert.equal(preFold.params.length, 3, 'device, cursor, batch size');
    assert.equal(preFold.params[0], DEVICE);

    // ⛔ THE REGRESSION THIS EXISTS TO CATCH: somebody "simplifying" the fold
    // into the same DELETE the rollup gets. That would build clean, pass every
    // other test here, and silently destroy the permanent record of which
    // internal hosts contacted a known indicator — `syslog_events` has long
    // aged out by then, so nothing could reconstruct it.
    for (const st of pool.statements) {
      assert.ok(
        !new RegExp(`DELETE\\s+FROM\\s+${FOLDING_HIT_TABLE}\\s+WHERE\\s+device_id`, 'i').test(st.sql),
        `${FOLDING_HIT_TABLE} must never be deleted wholesale by device_id — fold it`
      );
    }
    // Both merge rather than overwrite, and both match NULL src_ips.
    for (const st of [preFold, mopUp]) {
      // ⛔ THE TARGET IS THE ALREADY-UNATTRIBUTED ROW, AND THIS SURVIVED A
      // MUTATION ROUND UNPINNED on the mop-up. Without it the fold merges this
      // device's hits into whatever row shares the grain — ANOTHER FIREWALL'S
      // — which corrupts the evidence of both instead of preserving either.
      assert.match(st.sql, /t\.device_id IS NULL/);
      assert.match(st.sql, /hit_count\s*=\s*t\.hit_count\s*\+\s*s\.hit_count/i);
      assert.match(st.sql, /LEAST\(/i);
      assert.match(st.sql, /GREATEST\(/i);
      assert.match(st.sql, /src_ip\s+IS NOT DISTINCT FROM\s+s\.src_ip/i);
    }
  });

  it('folds BEFORE the device row goes, inside the same transaction', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    const sqls = pool.statements.map((st) => st.sql);
    // ⛔ THE MOP-UP specifically. A bare `UPDATE indicator_hits` match now
    // finds the stage 1b pre-fold, which runs BEFORE the lock by design — so
    // the unqualified search inverted this test's meaning rather than failing
    // it honestly. The pre-fold's own ordering is asserted in the row 87b block.
    const foldAt = sqls.findIndex((q) => /^\s*WITH collided AS/.test(q));
    const lockAt = sqls.findIndex((q) => /SELECT id FROM devices WHERE id = \$1 FOR UPDATE/i.test(q));
    const delAt = sqls.findIndex((q) => /DELETE FROM devices WHERE id = \$1/i.test(q));
    assert.ok(lockAt >= 0 && foldAt > lockAt, 'the fold must follow the FOR UPDATE lock');
    assert.ok(delAt > foldAt, 'the fold must precede the device-row delete');
  });
});

// --------------------------------------------------------------------------
describe('batches are bounded and the loop cannot run away', () => {
  it('passes the configured batch size as a LIMIT parameter, never an unbounded statement', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { rollupBatchSize: 111, eventBatchSize: 222, eventPauseMs: 0 });
    const rollup = pool.statements.find((s) => /DELETE FROM syslog_rollup_hourly/i.test(s.sql));
    const events = pool.statements.find((s) => /UPDATE syslog_events/i.test(s.sql));
    assert.match(rollup.sql, /LIMIT \$2/);
    assert.deepEqual(rollup.params, [DEVICE, 111]);
    assert.match(events.sql, /LIMIT \$2/);
    assert.deepEqual(events.params, [DEVICE, 222]);
  });

  it('stops looping as soon as a batch comes back short', async () => {
    let calls = 0;
    const pool = makePool((sql) => {
      if (/DELETE FROM syslog_rollup_hourly/i.test(sql)) {
        calls += 1;
        return { rowCount: calls < 3 ? 10 : 4 };
      }
      return { rowCount: 0, rows: [] };
    });
    const deleted = await deleteRollupRows(pool, 'syslog_rollup_hourly', DEVICE, 10, 100);
    assert.equal(deleted, 24);
    assert.equal(calls, 3, 'a short batch means the table is drained — stop, do not probe again');
  });

  it('throws rather than spinning forever when batches never shorten', async () => {
    const pool = makePool(() => ({ rowCount: 10 }));
    await assert.rejects(
      () => deleteRollupRows(pool, 'syslog_talker_hourly', DEVICE, 10, 5),
      /after 5 iterations/
    );
    assert.equal(countMatching(pool, /DELETE FROM syslog_talker_hourly/i), 5);
  });

  it('pauses between raw-event batches so ingestion is never queued behind it for long', async () => {
    let calls = 0;
    const pool = makePool(() => {
      calls += 1;
      return { rowCount: calls < 2 ? 5 : 1 };
    });
    const started = Date.now();
    const n = await unlinkSyslogEvents(pool, DEVICE, {
      batchSize: 5,
      pauseMs: 30,
      maxBatches: 10,
    });
    assert.equal(n, 6);
    assert.ok(Date.now() - started >= 25, 'the yield between batches is what keeps the collector alive');
  });

  it('has bounded defaults, not "no limit"', () => {
    assert.ok(DEFAULTS.rollupBatchSize > 0 && DEFAULTS.rollupBatchSize <= 50000);
    assert.ok(DEFAULTS.eventBatchSize > 0 && DEFAULTS.eventBatchSize <= 100000);
    assert.ok(DEFAULTS.maxBatchesPerTable > 0);
  });
});

// --------------------------------------------------------------------------
describe('resumable and idempotent', () => {
  it('a re-run against an already-clean device succeeds without claiming a fresh deletion', async () => {
    // Stage 3's FOR UPDATE finds no row: the device is already gone, which is
    // the end state we wanted — reached by an earlier attempt.
    const pool = makePool((sql) => {
      if (/FOR UPDATE/i.test(sql)) return { rowCount: 0, rows: [] };
      return { rowCount: 0, rows: [] };
    });
    const summary = await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    assert.equal(summary.deviceRowDeleted, false);
    assert.match(describeSummary(summary), /device row was already absent/);
    // ⛔ And it must not have tried to delete a row it never locked.
    assert.equal(countMatching(pool, /^DELETE FROM devices/i), 0);
    assert.ok(lastIndex(pool, /^COMMIT$/i) >= 0, 'the no-op transaction still commits cleanly');
  });

  it('every stage is scoped to this device only', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 });
    const mutating = pool.statements.filter((s) => /^(DELETE|UPDATE|WITH)/i.test(s.sql.trim()));
    assert.ok(mutating.length > 0);
    for (const s of mutating) {
      assert.match(s.sql, /device_id = \$1|WHERE id = \$1/, `unscoped mutation: ${s.sql}`);
      assert.equal(s.params[0], DEVICE);
    }
  });
});

// --------------------------------------------------------------------------
describe('a failure is reported as a failure, and says what already happened', () => {
  it('names the stage, states the completed work, and says the device was NOT deleted', async () => {
    const pool = makePool((sql) => {
      if (/DELETE FROM syslog_rollup_hourly/i.test(sql)) return { rowCount: 3 };
      if (/DELETE FROM syslog_rule_hits_hourly/i.test(sql)) throw new Error('connection reset');
      return { rowCount: 0, rows: [] };
    });
    await assert.rejects(
      () => runDeviceDeleteJob(pool, JOB, { rollupBatchSize: 10, eventPauseMs: 0 }),
      (err) => {
        assert.ok(err instanceof DeviceDeleteError);
        assert.equal(err.stage, 'rollups');
        assert.match(err.message, /syslog_rule_hits_hourly/);
        assert.match(err.message, /connection reset/);
        assert.match(err.message, /was NOT deleted/);
        // ⛔ The work that DID land must be stated. "It failed" without a
        // partial-progress statement is what makes an operator re-run blind.
        assert.match(err.message, /3 rollup rows deleted/);
        assert.match(err.message, /resumes/);
        assert.equal(err.summary.rollupRowsDeleted, 3);
        return true;
      }
    );
  });

  it('reports committed raw-event batches when a later batch fails', async () => {
    let calls = 0;
    const pool = makePool((sql) => {
      if (/UPDATE syslog_events/i.test(sql)) {
        calls += 1;
        if (calls === 3) throw new Error('server closed the connection');
        return { rowCount: 5 };
      }
      return { rowCount: 0, rows: [{ n: null }] };
    });
    await assert.rejects(
      () => runDeviceDeleteJob(pool, JOB, { eventBatchSize: 5, eventPauseMs: 0 }),
      (err) => {
        assert.equal(err.stage, 'events');
        // Two batches of five committed before the third threw; each batch is
        // its own transaction, so those ten rows are a fact on disk.
        assert.equal(err.summary.eventsUnlinked, 10);
        assert.match(err.message, /10 raw events unlinked \(kept\)/);
        assert.match(err.message, /still point at it/);
        return true;
      }
    );
    assert.equal(countMatching(pool, /^DELETE FROM devices/i), 0);
  });

  it('says the device record REMAINS when only stage 3 failed', async () => {
    const pool = makePool((sql) => {
      if (/^DELETE FROM devices/i.test(sql)) throw new Error('lock timeout');
      if (/FOR UPDATE/i.test(sql)) return { rowCount: 1, rows: [{ id: DEVICE }] };
      return { rowCount: 0, rows: [] };
    });
    await assert.rejects(
      () => runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0 }),
      (err) => {
        assert.equal(err.stage, 'device');
        assert.match(err.message, /device record REMAINS/);
        assert.equal(err.summary.deviceRowDeleted, null);
        return true;
      }
    );
  });

  it('refuses a job with no device_id rather than deleting something arbitrary', async () => {
    await assert.rejects(() => runDeviceDeleteJob(emptyPool(), { id: 'x' }, {}), /no device_id/);
  });

  it('a progress-reporting failure never fails a delete that is working', async () => {
    const pool = emptyPool();
    const summary = await runDeviceDeleteJob(pool, JOB, {
      eventPauseMs: 0,
      onProgress: async () => {
        throw new Error('background_jobs is unreachable');
      },
    });
    assert.equal(summary.deviceRowDeleted, true);
  });
});

// --------------------------------------------------------------------------
describe('sizing is tri-state — "we could not count it" is never zero', () => {
  it('returns an exact count when the raw table answers inside the budget', async () => {
    const pool = makePool((sql) => {
      if (/FROM syslog_events/i.test(sql)) return { rows: [{ n: '3352437' }] };
      return { rows: [] };
    });
    const r = await countSyslogEvents(pool, DEVICE, { timeoutMs: 1000 });
    assert.deepEqual(r, { value: 3352437, exact: true, source: 'syslog_events' });
  });

  it('falls back to the rollup sum and LABELS it inexact when the exact count times out', async () => {
    // Measured live: COUNT(*) on syslog_events for the busiest device did not
    // complete in 8s. The fallback covers all history while the raw table keeps
    // ~30 days, so it is an upper bound and must never be shown as a measurement.
    const pool = makePool((sql) => {
      if (/FROM syslog_events/i.test(sql)) {
        const e = new Error('canceling statement due to statement timeout');
        e.code = '57014';
        throw e;
      }
      if (/FROM syslog_rollup_hourly/i.test(sql)) return { rows: [{ n: '20809660' }] };
      return { rows: [] };
    });
    const r = await countSyslogEvents(pool, DEVICE, { timeoutMs: 1000 });
    assert.equal(r.value, 20809660);
    assert.equal(r.exact, false);
    assert.equal(r.source, 'syslog_rollup_hourly');
  });

  it('returns null, NOT 0, when nothing can answer', async () => {
    const pool = makePool(() => {
      throw new Error('relation does not exist');
    });
    const r = await countSyslogEvents(pool, DEVICE, { timeoutMs: 0 });
    assert.equal(r.value, null, '0 here would read as "this device has no logs" — the opposite of the truth');
    assert.equal(r.exact, false);
  });

  it('treats an empty rollup sum (SQL NULL) as unknown, not as zero', async () => {
    const pool = makePool(() => ({ rows: [{ n: null }] }));
    const r = await countSyslogEvents(pool, DEVICE, { timeoutMs: 0 });
    assert.equal(r.value, null);
  });

  it('skips the expensive exact count entirely when the budget is zero', async () => {
    const pool = makePool(() => ({ rows: [{ n: '5' }] }));
    await countSyslogEvents(pool, DEVICE, { timeoutMs: 0 });
    assert.equal(countMatching(pool, /FROM syslog_events/i), 0, 'a page render must never pay for this');
  });

  it('marks the rollup count partial (total null) when a table cannot be counted', async () => {
    const pool = makePool((sql) => {
      if (/FROM syslog_threat_hourly/i.test(sql)) throw new Error('permission denied');
      return { rows: [{ n: '7' }] };
    });
    const r = await countRollupRows(pool, DEVICE);
    assert.equal(r.partial, true);
    assert.equal(r.total, null, 'an incomplete total must not masquerade as a complete one');
    assert.equal(r.perTable.syslog_threat_hourly, null);
    assert.ok(r.countedTotal > 0, 'what WAS counted is still reported, as a floor');
  });

  it('estimateDeleteImpact never throws, so a sizing failure cannot block the page', async () => {
    const pool = makePool(() => {
      throw new Error('database is starting up');
    });
    const impact = await estimateDeleteImpact(pool, DEVICE);
    assert.equal(impact.rollupRows.total, null);
    assert.equal(impact.syslogEvents.value, null);
  });
});

// --------------------------------------------------------------------------
describe('progress reporting stays honest', () => {
  it('reports a NULL total when the size is not exactly known', async () => {
    const seen = [];
    const pool = makePool((sql) => {
      if (/count\(\*\)[\s\S]*FROM syslog_events/i.test(sql)) throw new Error('too slow');
      if (/sum\(event_count\)/i.test(sql)) return { rows: [{ n: '999' }] };
      if (/FOR UPDATE/i.test(sql)) return { rowCount: 1, rows: [{ id: DEVICE }] };
      return { rowCount: 0, rows: [] };
    });
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0, onProgress: (p) => seen.push(p) });
    const withTotals = seen.filter((p) => p.total !== null && p.total !== undefined);
    assert.deepEqual(
      withTotals,
      [],
      'an approximate size must never be published as progress_total — a bar drawn against a guess is a fabricated measurement'
    );
    assert.ok(seen.some((p) => /could not be counted cheaply/.test(String(p.detail))));
  });

  it('publishes a real total when the exact count succeeded', async () => {
    const seen = [];
    const pool = makePool((sql) => {
      if (/count\(\*\)[\s\S]*FROM syslog_events/i.test(sql)) return { rows: [{ n: '40' }] };
      if (/UPDATE syslog_events/i.test(sql)) return { rowCount: 0 };
      return { rowCount: 0, rows: [] };
    });
    await runDeviceDeleteJob(pool, JOB, { eventPauseMs: 0, onProgress: (p) => seen.push(p) });
    assert.ok(seen.some((p) => p.total === 40));
  });
});

// ── ⛔ THE BATCH CAP WAS 336x TOO SMALL (roadmap row 39) ──────────────────
//
// `maxBatchesPerTable` was 5,000, and its own comment justified it as
// "Generous: 3.35M events / 20k = 168 iterations" — 3.35M being the busiest
// device when that was written on 2026-09-09. Measured on production
// 2026-11-15 over `syslog_rollup_hourly`: TUM(TUTH1) holds **1,127,384,476**
// events, i.e. **56,370 batches** at that batch size, with ITC-SK (1.008B),
// SMT (935M) and OKF(F2) (509M) in the same class. So `unlinkSyslogEvents`
// THREW on four live firewalls after completing 8.9% of the work — a correct
// guard reporting an incorrect bound, which is the hardest kind of wrong to
// notice, because the message reads like a deliberate refusal.
describe('⛔ the unlink cap is sized against the measured fleet', () => {
  const { DEFAULTS } = require('../lib/engines/deviceDeletion');

  // The measurement this is derived from, named so the derivation can be redone
  // rather than guessed at when the fleet grows again.
  const BUSIEST_EVENTS = 1127384476;

  it('covers the busiest measured device with headroom', () => {
    const needed = Math.ceil(BUSIEST_EVENTS / DEFAULTS.eventBatchSize);
    assert.ok(
      DEFAULTS.maxBatchesPerTable >= needed,
      `cap ${DEFAULTS.maxBatchesPerTable} cannot finish the busiest measured device, which needs `
      + `${needed} batches of ${DEFAULTS.eventBatchSize}. Re-derive it against a fresh measurement `
      + 'rather than raising it to whatever makes this pass.'
    );
    assert.ok(
      DEFAULTS.maxBatchesPerTable >= needed * 2,
      'and with at least 2x headroom, so ordinary fleet growth does not trip it again'
    );
  });

  it('⛔ is still a BACKSTOP, not an unbounded loop', () => {
    // A cap that can never fire is as useless as one that always does. The
    // thing that stops a progressing loop is the short-batch early return;
    // this only catches a loop that is not progressing at all.
    assert.ok(Number.isFinite(DEFAULTS.maxBatchesPerTable));
    assert.ok(DEFAULTS.maxBatchesPerTable < 10 * Math.ceil(BUSIEST_EVENTS / DEFAULTS.eventBatchSize),
      'an absurdly large cap stops being a backstop');
    const src = fs.readFileSync(
      path.join(__dirname, '..', 'lib', 'engines', 'deviceDeletion.js'), 'utf8');
    assert.match(src, /if \(n < batchSize\) return updated;/,
      'the short-batch early return is what actually ends a healthy loop');
  });

  it('⛔ the pause is unchanged, because the trade could not be measured', () => {
    // Raising eventBatchSize or lowering eventPauseMs would shorten the ~3.1
    // hours this takes on the busiest device, and both trade directly against
    // the collector's disk — the pause exists so its inserts and the rollup
    // sweep get the disk to themselves. That trade cannot be measured without
    // rewriting a billion live rows, so it was recorded rather than guessed.
    assert.equal(DEFAULTS.eventPauseMs, 200);
    assert.equal(DEFAULTS.eventBatchSize, 20000);
  });

  it('the derivation is written down, not just the number', () => {
    const src = fs.readFileSync(
      path.join(__dirname, '..', 'lib', 'engines', 'deviceDeletion.js'), 'utf8');
    assert.match(src, /1,127,384,476/, 'the measurement the cap rests on must be stated');
    assert.match(src, /56,370 batches/, 'and the arithmetic that turns it into a cap');
  });
});

// --------------------------------------------------------------------------
// ⛔ Stage 1b — the indicator-hit fold is BOUNDED (roadmap row 87b)
// --------------------------------------------------------------------------
//
// The fold used to be ONE UNBOUNDED STATEMENT inside stage 3's transaction,
// after the `FOR UPDATE` — so it held the exclusive `devices` row lock, which
// is the lock the collector needs a FOR KEY SHARE on to insert ANY event for
// ANY device, for however long the fold took. `DEFAULTS.rollupBatchSize` was
// 5000 and nothing applied it here; the comment above it CLAIMED this table was
// in that batch class, which is how it stayed hidden.
//
// The bulk is now folded at stage 1b, in bounded batches, before the lock is
// taken. Stage 3 keeps the fold as its MOP-UP, still unbounded and still in the
// transaction, because that statement is the guarantee the 23505 cannot happen.
describe('⛔ the indicator-hit fold is bounded, and stops on rows SCANNED', () => {
  const { foldIndicatorHits, MIN_UUID } = require('../lib/engines/deviceDeletion');

  const uuidFor = (n) => `00000000-0000-0000-0000-${String(n).padStart(12, '0')}`;
  const preFold = /^\s*WITH src AS/;

  // A table of `batches` full batches followed by one short one. ⛔ `folded` is
  // deliberately 0 on every batch: most hit rows do NOT collide, so a loop that
  // terminated on rows FOLDED would stop after the first batch with the rest of
  // the table untouched.
  const foldPool = (fullBatches, { foldedPerBatch = 0, lastScanned = 7, nullCursorAt = null } = {}) => {
    let seen = 0;
    return makePool((sql) => {
      if (!preFold.test(sql)) return { rowCount: 0, rows: [{ n: '0' }] };
      seen += 1;
      const isFull = seen <= fullBatches;
      const scanned = isFull ? 5000 : lastScanned;
      const maxId = nullCursorAt === seen ? null : uuidFor(seen);
      return { rowCount: 0, rows: [{ scanned: String(scanned), max_id: maxId, folded: String(foldedPerBatch) }] };
    });
  };

  it('keeps going while batches come back FULL even when nothing folds', async () => {
    // ⛔ THE REGRESSION TEST FOR THE WHOLE SHAPE. deleteRollupRows' own
    // `n < batchSize` early return, copied here, returns after batch 1.
    const pool = foldPool(3, { foldedPerBatch: 0 });
    const out = await foldIndicatorHits(pool, DEVICE, 5000, 100);
    assert.equal(countMatching(pool, preFold), 4, 'three full batches plus the short one');
    assert.equal(out.scanned, 15007);
    assert.equal(out.folded, 0, 'nothing collided, and that is a measured zero');
  });

  it('folds what collides and reports it apart from what it scanned', async () => {
    const pool = foldPool(2, { foldedPerBatch: 12, lastScanned: 3 });
    const out = await foldIndicatorHits(pool, DEVICE, 5000, 100);
    assert.equal(out.scanned, 10003);
    assert.equal(out.folded, 36, 'three batches each folding 12');
  });

  it('an empty first batch ends the loop without advancing a cursor', async () => {
    const pool = makePool((sql) =>
      preFold.test(sql)
        ? { rowCount: 0, rows: [{ scanned: '0', max_id: null, folded: '0' }] }
        : { rowCount: 0, rows: [{ n: '0' }] }
    );
    const out = await foldIndicatorHits(pool, DEVICE, 5000, 100);
    assert.deepEqual(out, { folded: 0, scanned: 0 });
    assert.equal(countMatching(pool, preFold), 1);
  });

  it('the cursor starts at the lowest UUID and advances past each batch', async () => {
    const pool = foldPool(2);
    await foldIndicatorHits(pool, DEVICE, 5000, 100);
    const cursors = pool.statements.filter((s) => preFold.test(s.sql)).map((s) => s.params[1]);
    assert.deepEqual(cursors, [MIN_UUID, uuidFor(1), uuidFor(2)]);
    // ⛔ A keyset, not a bare LIMIT: folded rows are deleted and non-colliding
    // ones are not, so a plain LIMIT would re-read the survivors for ever.
    assert.match(sqlsOf(pool).find((s) => preFold.test(s)), /id > \$2/);
  });

  it('a FULL batch that reports no cursor is refused, never re-read', async () => {
    const pool = foldPool(5, { nullCursorAt: 1 });
    await assert.rejects(
      () => foldIndicatorHits(pool, DEVICE, 5000, 100),
      /no cursor/
    );
    assert.equal(countMatching(pool, preFold), 1, 'it stopped rather than spinning');
  });

  it('the cap throws rather than looping against production', async () => {
    const pool = foldPool(Infinity);
    await assert.rejects(
      () => foldIndicatorHits(pool, DEVICE, 5000, 4),
      /after 4 iterations/
    );
    assert.equal(countMatching(pool, preFold), 4);
  });

  it('⛔ keeps IS NOT DISTINCT FROM on src_ip, and the full grain', async () => {
    // src_ip is nullable and the unique key is NULLS NOT DISTINCT, so two NULL
    // src_ips DO collide — `=` would silently miss exactly the rows this
    // statement exists to find, which is the half that destroys evidence.
    const pool = foldPool(0);
    await foldIndicatorHits(pool, DEVICE, 5000, 100);
    const sql = sqlsOf(pool).find((s) => preFold.test(s));
    assert.match(sql, /t\.src_ip IS NOT DISTINCT FROM s\.src_ip/);
    assert.doesNotMatch(sql, /t\.src_ip\s*=\s*s\.src_ip/);
    for (const col of ['indicator_id', 'matched_field', 'observed_value', 'hit_date']) {
      assert.match(sql, new RegExp(`t\\.${col}\\s*=\\s*s\\.${col}`), `grain column ${col}`);
    }
    // The target is the already-unattributed row, never another device's.
    assert.match(sql, /t\.device_id IS NULL/);
  });

  it('⛔ runs BEFORE the device row is locked', async () => {
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB);
    const fold = firstIndex(pool, preFold);
    const lock = firstIndex(pool, /FOR UPDATE/i);
    assert.ok(fold >= 0, 'stage 1b ran');
    assert.ok(lock >= 0, 'stage 3 ran');
    assert.ok(fold < lock, `the pre-fold (${fold}) must precede the lock (${lock})`);
  });

  it('⛔ stage 3 keeps an UNBOUNDED fold inside the transaction', async () => {
    // A bounded guarantee is not a guarantee. If this ever grows a LIMIT, the
    // 23505 goes back to being unlikely rather than impossible.
    const pool = emptyPool();
    await runDeviceDeleteJob(pool, JOB);
    const mop = sqlsOf(pool).find((s) => /^\s*WITH collided AS/.test(s));
    assert.ok(mop, 'the stage 3 mop-up fold is still issued');
    assert.doesNotMatch(mop, /LIMIT/i, 'the mop-up must stay unbounded');
    const mopAt = firstIndex(pool, /^\s*WITH collided AS/);
    assert.ok(firstIndex(pool, /FOR UPDATE/i) < mopAt, 'and still after the lock');
  });

  it('⛔ "folded none" and "never got there" are different in the summary', () => {
    assert.match(describeSummary({ hitsFolded: null, rollupRowsDeleted: 0, eventsUnlinked: 0 }),
      /indicator hits: not reached/);
    assert.match(describeSummary({ hitsFolded: 0, rollupRowsDeleted: 0, eventsUnlinked: 0 }),
      /0 indicator hits folded \(kept\)/);
    // Never "deleted": a folded row's counts survive on the unattributed row.
    assert.doesNotMatch(describeSummary({ hitsFolded: 4, rollupRowsDeleted: 0, eventsUnlinked: 0 }),
      /indicator hits .*deleted/);
  });

  it('records the fold, and what the mop-up still had to do', async () => {
    const pool = makePool((sql) => {
      if (/FOR UPDATE/i.test(sql)) return { rowCount: 1, rows: [{ id: DEVICE }] };
      if (/^\s*WITH collided AS/.test(sql)) return { rowCount: 2, rows: [] };
      if (preFold.test(sql)) return { rowCount: 0, rows: [{ scanned: '9', max_id: null, folded: '5' }] };
      if (/^DELETE FROM devices/i.test(sql.trim())) return { rowCount: 1, rows: [] };
      return { rowCount: 0, rows: [{ n: '0' }] };
    });
    const summary = await runDeviceDeleteJob(pool, JOB);
    assert.equal(summary.hitsFolded, 5);
    assert.equal(summary.hitsScanned, 9);
    // ⛔ deleteDeviceRow has always returned this and nothing read it.
    assert.equal(summary.moppedUpHitRows, 2);
  });
});
