// tests/rulesCollectedBackfill.test.js
//
// ⛔ WHY THIS EXISTS. `devices.last_rules_collected_at` shipped on 2026-09-09
// and NOTHING EVER BACKFILLED IT. It is stamped only by a SUCCESSFUL
// `getRules()` pull (lib/adapters/index.js is the single writer), so on every
// server deployed before that date it stays NULL until the next successful
// rules pull — and on a firewall whose rule collection is already broken, that
// pull never comes. Measured on production 2026-12-29: the TSR firewalls' last
// good rules pull was 2026-08-07, a month BEFORE the column existed, so the
// column was NULL while `firewall_rules` held their full collected ruleset.
//
// The cost is not cosmetic. Two things read that NULL:
//   * `lib/engines/ruleConsolidationData.js` reports `rulesCollected: false`,
//     so surfaces say the ruleset was never collected while the rules sit in
//     the table.
//   * `lib/engines/ruleChangeRequests.js` requires it to be STRICTLY NEWER than
//     a request's `submitted_at` before it will verify a cleanup. A permanent
//     NULL means rule-cleanup verification can never conclude on that device.
//
// ⛔ THE REPAIR IS EVIDENCE, NOT A GUESS, AND THAT IS THE WHOLE ARGUMENT FOR
// DOING IT AT ALL. `collectAndStore` DELETEs a device's `firewall_rules` and
// reinserts them on every successful pull, so `max(firewall_rules.collected_at)`
// IS the moment the last successful pull happened. It is not an estimate of the
// stamp — it is the same event, recorded in a different table.
//
// ⛔ IT MUST NEVER MOVE THE VALUE FORWARD, AND THE GUARD IS DOUBLED (a JS-side
// `IS NULL` filter would be one clause; the UPDATE carries its own). Writing
// `now()` here — or widening this to rows that already hold a stamp — would
// hand the cleanup verifier a timestamp newer than a request's `submitted_at`
// without any pull having happened, and it would then report every requested
// rule as REMOVED. CLAUDE.md: "turning a collection outage into a fabricated
// cleanup". An OLD stamp is the safe direction: it fails the verifier's
// strictly-newer test, which is exactly what a device with no recent pull
// should do.
//
// ⛔ Nothing here connects to Postgres (tests/README.md). The backfill gets a
// STUB pool and what is asserted is the statement's guards, because the entire
// safety of this repair lives in clauses a careless edit could drop with
// nothing failing until a cleanup was signed off that never happened.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { backfillRulesCollectedAt } = require('../lib/migrate');
// ⛔ THE SHARED STRIPPER, not a local regex pair. tests/stripOrder.test.js named
// this file as one it could not judge, which is exactly the push that guard
// exists to apply: a hand-rolled stripper is a second implementation nobody
// checks, and `--` has to be stripped WHOLE-LINE only (it also appears inside
// `var(--sev-crit)` and in ordinary prose).
const { stripComments } = require('./stripComments');

function stubPool(responses) {
  const calls = [];
  const queue = responses.slice();
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      const next = queue.shift();
      if (next instanceof Error) throw next;
      return next || { rows: [], rowCount: 0 };
    },
  };
}

function statementOf(pool) {
  // Comments stripped before any assertion: this file's own prose names the
  // forbidden `now()`, and CLAUDE.md records a guard that read a module's
  // explanatory comment as the thing it forbade.
  return stripComments(pool.calls.map((c) => c.sql).join('\n;\n'), { sql: true });
}

describe('last_rules_collected_at backfill', () => {
  it('only ever touches rows where the stamp is NULL', async () => {
    const pool = stubPool([{ rows: [], rowCount: 4 }]);
    await backfillRulesCollectedAt(pool);
    const sql = statementOf(pool);
    assert.match(
      sql,
      /last_rules_collected_at\s+IS\s+NULL/i,
      'the UPDATE must carry its own IS NULL guard — without it this can move a real stamp'
    );
  });

  it('takes the value from firewall_rules.collected_at and never from now()', async () => {
    const pool = stubPool([{ rows: [], rowCount: 4 }]);
    await backfillRulesCollectedAt(pool);
    const sql = statementOf(pool);
    assert.match(sql, /max\(\s*(?:\w+\.)?collected_at\s*\)/i, 'must derive the stamp from firewall_rules.collected_at');
    assert.match(sql, /firewall_rules/i, 'must read firewall_rules');
    assert.ok(
      !/last_rules_collected_at\s*=\s*now\(\)/i.test(sql),
      'MUST NOT stamp now() — that fabricates a pull and lets the cleanup verifier sign off rules nobody removed'
    );
    assert.ok(
      !/last_rules_collected_at\s*=\s*CURRENT_TIMESTAMP/i.test(sql),
      'CURRENT_TIMESTAMP is now() wearing another name'
    );
  });

  it('writes nothing for a device with no collected rules', async () => {
    // A device with zero firewall_rules rows has no evidence of any pull, so
    // there is nothing honest to write. max() over no rows is NULL, and the
    // statement must exclude it rather than storing a NULL over a NULL.
    const pool = stubPool([{ rows: [], rowCount: 0 }]);
    const out = await backfillRulesCollectedAt(pool);
    const sql = statementOf(pool);
    assert.match(
      sql,
      /IS\s+NOT\s+NULL|HAVING|INNER\s+JOIN|JOIN\s+/i,
      'must restrict to devices that actually have collected rules'
    );
    assert.equal(out.stamped, 0);
  });

  it('never touches last_collected_at', async () => {
    // A different column answering a different question: last_collected_at is
    // stamped when ANY of rules/config/version came back, which is why
    // last_rules_collected_at had to exist in the first place.
    const pool = stubPool([{ rows: [], rowCount: 2 }]);
    await backfillRulesCollectedAt(pool);
    const sql = statementOf(pool);
    assert.ok(
      !/SET[\s\S]*\blast_collected_at\s*=/i.test(sql),
      'the repair must not write last_collected_at'
    );
    assert.ok(
      !/SET[\s\S]*\blast_connectivity_ok\s*=/i.test(sql),
      'the repair must not claim reachability — it read a table, it did not contact a firewall'
    );
  });

  it('reports how many rows it stamped', async () => {
    const pool = stubPool([{ rows: [], rowCount: 7 }]);
    const out = await backfillRulesCollectedAt(pool);
    assert.equal(out.stamped, 7);
  });

  it('an unreadable rowCount is reported as null, never as zero', async () => {
    // "We repaired nothing" and "we could not tell what we repaired" are
    // different facts, and the migrate log prints one of them.
    const pool = stubPool([{ rows: [] }]);
    const out = await backfillRulesCollectedAt(pool);
    assert.equal(out.stamped, null);
  });

  it('propagates a failure rather than reporting a clean run', async () => {
    // migrate.js records only a CLEAN run in the backfill ledger; swallowing
    // the error here would mark a failed repair complete for ever.
    const pool = stubPool([new Error('relation "firewall_rules" does not exist')]);
    await assert.rejects(() => backfillRulesCollectedAt(pool), /firewall_rules/);
  });

  it('is a single statement — no read-then-write window', async () => {
    // Choosing the devices in JS and updating them afterwards would let a real
    // pull land between the two and be overwritten by the older derived value.
    const pool = stubPool([{ rows: [], rowCount: 1 }]);
    await backfillRulesCollectedAt(pool);
    assert.equal(pool.calls.length, 1, 'the repair must be one statement');
  });

  it('is parameterless — nothing user-supplied reaches it', async () => {
    const pool = stubPool([{ rows: [], rowCount: 1 }]);
    await backfillRulesCollectedAt(pool);
    const { params } = pool.calls[0];
    assert.ok(params === undefined || params.length === 0);
  });
});

describe('the six collection states this repair has to leave correct', () => {
  // The repair is one statement, so these are properties of its predicate
  // rather than six separate code paths. Asserted against the statement text
  // because the suite does not connect to Postgres.
  it('never collected / stale / partial / failing / recovered / healthy', async () => {
    const pool = stubPool([{ rows: [], rowCount: 3 }]);
    await backfillRulesCollectedAt(pool);
    const sql = statementOf(pool);

    // never collected  -> no firewall_rules rows -> excluded by the join
    // currently failing -> no recent pull, but OLD rules exist -> stamped with
    //                      the OLD date, which keeps it reading as stale
    // just recovered   -> a pull has already stamped it -> IS NULL excludes it
    // healthy          -> already stamped -> IS NULL excludes it
    assert.match(sql, /last_rules_collected_at\s+IS\s+NULL/i);
    assert.match(sql, /max\(/i);

    // stale / partial: the stamp must be allowed to be arbitrarily old. A
    // repair that refused to write a date older than some window would leave
    // exactly the devices this exists for — the ones whose last good pull
    // predates the column — still NULL.
    assert.ok(
      !/collected_at\s*>\s*now\(\)\s*-/i.test(sql),
      'must not exclude old evidence: the devices needing this repair are the ones whose last pull is oldest'
    );
  });
});
