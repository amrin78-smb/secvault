// tests/collectionOutcome.test.js
//
// ⛔ ONE DEFINITION OF "DID THIS COLLECTION PRODUCE ANYTHING", AND THE COMMENT
// CLAIMING THERE ALREADY WAS ONE WAS WRONG.
//
// v2.244.26 unified `collectedSomething` across `lib/adapters/index.js` and
// `services/engine-worker.js` and wrote "There is now ONE" into the second
// file. There were still TWO copies, and they did not agree:
//
//   lib/adapters/index.js   result.rulesCount !== null || ...
//   services/engine-worker.js  collectResult.rulesCount != null || ...
//
// `!==` and `!=` differ on `undefined`. For an absent key the adapter's copy
// says COLLECTED SOMETHING and the worker's copy says COLLECTED NOTHING — one
// pull, two contradictory verdicts, which is exactly what unifying the
// predicate was supposed to end. CLAUDE.md records `undefined` as "what a
// method returns when it falls off its own end", and records that shape
// deleting a firewall's whole tunnel set in `getVpnTunnels`.
//
// ⛔ LATENT, NOT LIVE, AND FIXED ANYWAY. Both of `collectAndStore`'s return
// shapes (the ordinary `result` and the monitoring-only early return) spell
// every key with an explicit `null`, so `undefined` is unreachable through
// either path TODAY. That is a property of two object literals, not a
// guarantee, and this is the same call v2.228.12 made about a `fail` mapped to
// `{CUSTOM}`: structural, latent in today's data, fixed rather than waited for.
//
// ⛔ THE SOURCE-SCAN TESTS ARE NOT DECORATION HERE. `services/engine-worker.js`
// registers cron schedules at module load, so `tests/moduleLoad.test.js` lists
// it parse-only and this suite cannot `require()` it. The only way to assert
// that the worker consults the shared definition rather than re-deriving one is
// to read its source — so every such assertion strips comments FIRST (this
// file's own prose names the forbidden operators, and CLAUDE.md records a guard
// that read a module's explanatory comment as the thing it forbade).

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const {
  collectedSomething,
  COLLECTION_OUTCOME_CLAIM,
  STATES,
} = require('../lib/engines/collectionOutcome');

const REPO = path.join(__dirname, '..');


function sourceOf(rel) {
  return stripComments(fs.readFileSync(path.join(REPO, rel), 'utf8'));
}

// ── The predicate itself ──────────────────────────────────────────────────

test('a rules pull that returned rows counts as collected', () => {
  assert.equal(collectedSomething({ rulesCount: 12, configCollected: false, version: null }), true);
});

test('a rules pull that returned ZERO rows still counts as collected', () => {
  // 0 is a MEASURED answer: the firewall genuinely has no rules. Only null
  // means the pull failed. Collapsing the two is the signature bug here.
  assert.equal(collectedSomething({ rulesCount: 0, configCollected: false, version: null }), true);
});

test('a config-only success counts as collected', () => {
  assert.equal(collectedSomething({ rulesCount: null, configCollected: true, version: null }), true);
});

test('a version-only success counts as collected', () => {
  // The case the two copies were unified over: SSH up, policy dump refused by
  // an access profile. The adapter stamps last_collected_at for it, so the
  // worker must agree.
  assert.equal(collectedSomething({ rulesCount: null, configCollected: false, version: '7.4.12' }), true);
});

test('nothing collected is false, not null', () => {
  assert.equal(collectedSomething({ rulesCount: null, configCollected: false, version: null }), false);
});

test('configCollected must be exactly true, never truthy', () => {
  assert.equal(collectedSomething({ rulesCount: null, configCollected: 'yes', version: null }), false);
  assert.equal(collectedSomething({ rulesCount: null, configCollected: 1, version: null }), false);
});

// ── The divergence this module exists to remove ───────────────────────────

test('an ABSENT rulesCount key is NOT MEASURED — null, never a verdict', () => {
  // This is the `!==` / `!=` disagreement, expressed as a contract. An object
  // that does not carry the key cannot be judged: the adapter's old copy said
  // true (undefined !== null), the worker's said false (undefined != null).
  // Neither was right, so the answer is neither.
  assert.equal(collectedSomething({ configCollected: false }), null);
});

test('an explicitly undefined field is NOT MEASURED', () => {
  assert.equal(collectedSomething({ rulesCount: undefined, configCollected: false, version: null }), null);
});

test('a missing or non-object result is NOT MEASURED, never "collected nothing"', () => {
  // Recording `reachable: false` for a result nobody could read is a
  // fabricated failure observation — the same refusal as writing `true` for a
  // connection nobody attempted.
  assert.equal(collectedSomething(null), null);
  assert.equal(collectedSomething(undefined), null);
  assert.equal(collectedSomething('collected'), null);
  assert.equal(collectedSomething(42), null);
});

test('STATES names all three and nothing else', () => {
  assert.deepEqual(
    Object.values(STATES).slice().sort(),
    ['collected', 'nothing', 'unknown']
  );
});

// ── The six states the report asked for, by name ──────────────────────────

test('six collection states resolve to the right verdict', () => {
  const cases = {
    // never collected: the device has never produced anything
    never_collected: [{ rulesCount: null, configCollected: false, version: null }, false],
    // stale: an older successful pull, nothing new this run
    stale: [{ rulesCount: null, configCollected: false, version: null }, false],
    // partial collection: version came back, policy did not
    partial: [{ rulesCount: null, configCollected: false, version: '7.4.12' }, true],
    // currently failing: the run produced nothing at all
    failing: [{ rulesCount: null, configCollected: false, version: null }, false],
    // just recovered: rules pulled again after a run of failures
    recovered: [{ rulesCount: 706, configCollected: true, version: '7.4.12' }, true],
    // healthy: everything came back
    healthy: [{ rulesCount: 706, configCollected: true, version: '7.4.12' }, true],
  };
  for (const [name, [result, expected]] of Object.entries(cases)) {
    assert.equal(collectedSomething(result), expected, `${name} should be ${expected}`);
  }
});

test('the claim names the unit and does not overstate', () => {
  assert.equal(typeof COLLECTION_OUTCOME_CLAIM, 'string');
  assert.ok(COLLECTION_OUTCOME_CLAIM.length > 20);
  for (const forbidden of ['reachable', 'healthy', 'all clear', 'up to date', 'fully collected']) {
    assert.ok(
      !COLLECTION_OUTCOME_CLAIM.toLowerCase().includes(forbidden),
      `claim must not say "${forbidden}": collecting one field is not ${forbidden}`
    );
  }
});

// ── Both call sites route through it, and neither keeps a copy ────────────

const CALLERS = ['lib/adapters/index.js', 'services/engine-worker.js'];

test('both collect call sites import the shared definition', () => {
  for (const rel of CALLERS) {
    const src = sourceOf(rel);
    assert.ok(
      /require\([^)]*collectionOutcome[^)]*\)/.test(src),
      `${rel} must require lib/engines/collectionOutcome`
    );
    // An import alone is not use — CLAUDE.md records a guard satisfied by an
    // import line twice (useFocusTrap, hasFixedVersionsSql).
    assert.ok(
      /collectedSomething\s*\(/.test(src),
      `${rel} must CALL collectedSomething(), not merely import it`
    );
  }
});

test('neither call site re-derives the predicate', () => {
  // The actual regression: two hand-written copies, differing on undefined.
  for (const rel of CALLERS) {
    const src = sourceOf(rel);
    assert.ok(
      !/rulesCount\s*!==?\s*null/.test(src),
      `${rel} still carries its own rulesCount null-check — that is the second definition`
    );
    assert.ok(
      !/configCollected\s*===\s*true\s*\|\|/.test(src),
      `${rel} still ORs configCollected into a local predicate`
    );
  }
});

test('the scan would notice if a caller disappeared', () => {
  // A list of filenames that silently stops matching leaves the guard vacuous.
  for (const rel of CALLERS) {
    assert.ok(fs.existsSync(path.join(REPO, rel)), `${rel} is gone — update CALLERS`);
  }
  assert.equal(CALLERS.length, 2, 'a third collect path needs adding to CALLERS');
});
