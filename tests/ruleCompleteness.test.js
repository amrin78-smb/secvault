// tests/ruleCompleteness.test.js
//
// Rule-collection completeness: the shared verdict, and the three consumers that
// must stop concluding from a short rulebase.
//
// ⛔ WHAT THIS SUITE IS FOR. A FAILED rules pull was already safe — getRules()
// throws, the transaction never opens, and last_rules_collected_at is not
// stamped. A PARTIAL pull was not: it succeeds, overwrites the good ruleset with
// a short one, stamps the timestamp, and every absence-based answer computed from
// it is then wrong in the dangerous direction. The sharpest case is rule-change
// verification, which decides a rule was REMOVED by its ABSENCE — so a short pull
// turns a collection gap into a fabricated cleanup success.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const rc = require('../lib/engines/ruleCollectionCompleteness');
const { verifyRequestsForDevice } = require('../lib/engines/ruleChangeRequests');
const { gatherRuleCleanup } = require('../lib/engines/workQueueData');

// ── the shared verdict ──────────────────────────────────────────────────────

test('⛔ a bare array means COMPLETE, and that is a decision with a reason', () => {
  // Five adapters still return NormalizedRule[], and for them the array genuinely
  // IS the complete answer: each either collects the whole rulebase or THROWS.
  // Reading a bare array as "not measured" would look safer and be wrong — it
  // would leave every Sangfor, Cisco ASA, Check Point and Palo Alto ruleset
  // permanently unconcluded and stop the consumers answering questions they can
  // answer perfectly well.
  const out = rc.normaliseRulesResult([{ rule_name: 'r1' }]);
  assert.equal(out.partial, false);
  assert.deepEqual(out.partialReasons, []);
  assert.equal(out.declared, false, 'but it is recorded as UNDECLARED');
  assert.equal(out.rules.length, 1);
});

test('the declaring form is read as given', () => {
  const out = rc.normaliseRulesResult({
    rules: [{ rule_name: 'r1' }],
    partial: true,
    partialReasons: ['missing:permission_denied:fw_ipv6_access_rules'],
    skipped: 3,
  });
  assert.equal(out.partial, true);
  assert.equal(out.skipped, 3);
  assert.equal(out.declared, true);
});

test('⛔ the REASONS decide, not the boolean — a contradiction withholds the conclusion', () => {
  // An adapter that says `partial: false` while handing back reasons has
  // contradicted itself, and the safe reading of a contradiction is the one that
  // does not conclude.
  const lying = rc.normaliseRulesResult({ rules: [], partial: false, partialReasons: ['missing:x'] });
  assert.equal(lying.partial, true);

  // And the other direction: `partial: true` with no reason is still partial. A
  // missing reason must not quietly promote a ruleset back to complete.
  const bare = rc.normaliseRulesResult({ rules: [], partial: true, partialReasons: [] });
  assert.equal(bare.partial, true);
});

test('⛔ an unreadable result THROWS rather than degrading to an empty ruleset', () => {
  // collectAndStore() would DELETE the stored rules and insert nothing.
  for (const bad of [null, undefined, 'html', 42, {}, { rules: 'not-an-array' }]) {
    assert.throws(
      () => rc.normaliseRulesResult(bad),
      /could not be read/,
      `${JSON.stringify(bad)} must throw`
    );
  }
});

test('⛔ only an explicit false permits an absence-based claim', () => {
  assert.equal(rc.allowsAbsenceClaim(false), true);
  assert.equal(rc.allowsAbsenceClaim(true), false);
  // NULL is "never measured" — no ruleset has ever been collected, or the pull
  // predates the column. Not-measured is not permission to conclude.
  assert.equal(rc.allowsAbsenceClaim(null), false);
  assert.equal(rc.allowsAbsenceClaim(undefined), false);
});

test('what gets stored is derived from one normalised result', () => {
  const stored = rc.storedCompleteness(
    rc.normaliseRulesResult({ rules: [], partial: true, partialReasons: ['a', 'b'], skipped: 2 })
  );
  assert.equal(stored.partial, true);
  assert.equal(stored.reason, 'a; b');
  assert.equal(stored.skipped, 2);

  // A complete collection stores a measured false and no reason.
  const clean = rc.storedCompleteness(rc.normaliseRulesResult([]));
  assert.equal(clean.partial, false);
  assert.equal(clean.reason, null);
  assert.equal(clean.skipped, 0);
});

test('a pathological reason cannot write an unbounded value into the column', () => {
  const stored = rc.storedCompleteness(
    rc.normaliseRulesResult({ rules: [], partial: true, partialReasons: ['x'.repeat(5000)] })
  );
  assert.ok(stored.reason.length <= 500);
});

// ── consumer 1: rule-change verification ────────────────────────────────────

function makePool(answer) {
  return {
    query: async (sql, params) => answer(String(sql), params) || { rows: [] },
    connect: async () => ({ query: async () => ({ rows: [] }), release() {} }),
  };
}

function verifyPool({ lastRulesAt, partial, items, liveRules }) {
  return makePool((sql) => {
    if (/last_rules_collected_at[\s\S]*FROM\s+devices/i.test(sql)) {
      return {
        rows: [{
          last_rules_collected_at: lastRulesAt,
          last_rules_partial: partial,
          last_rules_partial_reason: partial ? 'missing:permission_denied:fw_ipv6_access_rules' : null,
        }],
      };
    }
    if (/FROM\s+rule_change_request_items/i.test(sql)) return { rows: items };
    if (/SELECT\s+rule_id_vendor\s+FROM\s+firewall_rules/i.test(sql)) {
      return { rows: liveRules.map((r) => ({ rule_id_vendor: r })) };
    }
    return { rows: [] };
  });
}

const SUBMITTED = '2026-09-01T00:00:00Z';
const PULLED_AFTER = '2026-09-02T00:00:00Z';
const ITEM = { id: 'i1', rule_id_vendor: '101', submitted_at: SUBMITTED, request_type: 'rule_deletion' };

test('⛔ a COMPLETE pull that no longer contains the rule reports REMOVED', async () => {
  const r = await verifyRequestsForDevice(
    verifyPool({ lastRulesAt: PULLED_AFTER, partial: false, items: [ITEM], liveRules: [] }),
    'dev-1'
  );
  assert.equal(r.removed, 1);
  assert.equal(r.unverifiable, 0);
  assert.equal(r.incompleteRuleset, null);
});

test('⛔ a PARTIAL pull reports UNVERIFIABLE — a short ruleset cannot prove a removal', async () => {
  // This is the fabricated-success case. The timestamp is fresh, the rule is
  // absent, and before v2.247.0 that read as "the operator removed it" — when
  // the ruleset simply never contained the rules we could not fetch.
  const r = await verifyRequestsForDevice(
    verifyPool({ lastRulesAt: PULLED_AFTER, partial: true, items: [ITEM], liveRules: [] }),
    'dev-1'
  );
  assert.equal(r.removed, 0, 'nothing may be reported as removed');
  assert.equal(r.unverifiable, 1);
  assert.match(r.incompleteRuleset, /permission_denied/, 'and the caller is told why');
});

test('⛔ but a PARTIAL pull can still prove the OPPOSITE', async () => {
  // Finding the rule means it is there whatever else was missed, so
  // `still_present` survives a partial pull. Withholding that too would make the
  // guard cost information it does not need to cost.
  const r = await verifyRequestsForDevice(
    verifyPool({ lastRulesAt: PULLED_AFTER, partial: true, items: [ITEM], liveRules: ['101'] }),
    'dev-1'
  );
  assert.equal(r.stillPresent, 1);
  assert.equal(r.unverifiable, 0);
});

test('⛔ NOT-MEASURED completeness also withholds the removal verdict', async () => {
  // A device last collected before this column existed reads NULL. That degrades
  // to unverifiable and clears itself on the next pull — the safe direction.
  const r = await verifyRequestsForDevice(
    verifyPool({ lastRulesAt: PULLED_AFTER, partial: null, items: [ITEM], liveRules: [] }),
    'dev-1'
  );
  assert.equal(r.removed, 0);
  assert.equal(r.unverifiable, 1);
});

// ── consumer 3: the work queue's rule_cleanup item ──────────────────────────

function cleanupPool(row) {
  return makePool((sql) => {
    if (/rule_analysis_results/i.test(sql) || /FROM\s+devices/i.test(sql)) return { rows: [row] };
    return { rows: [] };
  });
}

test('⛔ a fresh but INCOMPLETE ruleset grades the cleanup item unmeasured', async () => {
  // The item asserts "these N rules exist on this firewall and should be
  // removed". On a short ruleset the set it was computed from is not the
  // rulebase: shadow and redundant are derived from ordering and overlap across
  // the WHOLE set, so rules that would change the answer may simply be absent.
  const out = await gatherRuleCleanup(
    cleanupPool({
      device_id: 'd1', device_name: 'TSR-TL', n: 2, unused: 0, shadow: 2, redundant: 0,
      rules_stale: false, rules_age_days: 0,
      rules_partial: true, rules_partial_reason: 'missing:vdom_enumeration_failed',
    })
  );
  assert.equal(out.length, 1);
  assert.equal(out[0].evidence, 'unmeasured', 'so it can never reach act_now');
  assert.match(out[0].why, /INCOMPLETE/);
  assert.match(out[0].why, /vdom_enumeration_failed/);
});

test('a fresh and COMPLETE ruleset still grades measured', async () => {
  // The other end of the guard: if everything were unmeasured the grade would
  // carry no information.
  const out = await gatherRuleCleanup(
    cleanupPool({
      device_id: 'd1', device_name: 'TSR-TL', n: 2, unused: 0, shadow: 2, redundant: 0,
      rules_stale: false, rules_age_days: 0, rules_partial: false, rules_partial_reason: null,
    })
  );
  assert.equal(out[0].evidence, 'measured');
  assert.doesNotMatch(out[0].why, /INCOMPLETE/);
});

test('⛔ NOT-MEASURED completeness also demotes the cleanup item', async () => {
  const out = await gatherRuleCleanup(
    cleanupPool({
      device_id: 'd1', device_name: 'TSR-TL', n: 2, unused: 0, shadow: 2, redundant: 0,
      rules_stale: false, rules_age_days: 0, rules_partial: null, rules_partial_reason: null,
    })
  );
  assert.equal(out[0].evidence, 'unmeasured');
});

// ── the claim ───────────────────────────────────────────────────────────────

test('⛔ COMPLETENESS_CLAIM says completeness is never inferred from silence', () => {
  assert.match(rc.COMPLETENESS_CLAIM, /never inferred from the absence of an error/i);
});

test('the operator sentence distinguishes partial from never-collected', () => {
  // Different facts with different first steps: one needs the collection fixed,
  // the other needs a collection at all.
  const partial = rc.describeCompleteness({ partial: true, reason: 'missing:x', skipped: 4 });
  assert.match(partial, /INCOMPLETE/);
  assert.match(partial, /4 element\(s\) were skipped/);

  const never = rc.describeCompleteness({ partial: null });
  assert.match(never, /No ruleset has been collected/);
  assert.notEqual(never, partial);

  // And a complete ruleset says nothing at all — a caveat attached to a sound
  // answer is how caveats become boilerplate.
  assert.equal(rc.describeCompleteness({ partial: false }), null);
});
