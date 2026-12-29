// tests/evidenceAge.test.js
//
// The evidence-age vocabulary. The regression this exists for is the one
// measured on production 2026-12-29: TSR_EKC's CVE match ran at 12:03:54 that
// day against a version row collected 2026-08-07, produced two KEV-listed
// `patch_now` rows whose 7.4 ranges end at 7.4.9 and 7.4.11 on a device running
// 7.4.12, and every surface reported "Assessed 3h ago".

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const {
  EVIDENCE_AS_OF_CLAIM,
  evidenceAge,
  evidenceDay,
  evidenceNote,
  runOverstatesEvidence,
  STATES,
} = require('../lib/engines/evidenceAge');
const { freshnessOf } = require('../lib/engines/complianceFreshness');

const NOW = new Date('2026-12-29T12:03:54+07:00');
const ENV = { CONFIG_PULL_INTERVAL_HOURS: '24' };

// ── the delegation, so the two definitions cannot drift ──────────────────

test('⛔ the state is freshnessOf\'s, delegated and unchanged', () => {
  // If this ever diverges, there are two definitions of "stale" in the product
  // and they will disagree on a boundary day.
  for (const ts of [
    null,
    '',
    'not-a-date',
    '2099-01-01T00:00:00+07:00',
    '2026-12-29T11:00:00+07:00',
    '2026-12-26T12:00:00+07:00',
    '2026-08-07T00:09:49+07:00',
  ]) {
    assert.equal(
      evidenceAge(ts, NOW, ENV).state,
      freshnessOf(ts, NOW, ENV).state,
      `state for ${JSON.stringify(ts)} must come from freshnessOf`
    );
  }
});

// ── the production case ──────────────────────────────────────────────────

test('144-day-old version evidence is stale, measured, and dated', () => {
  const age = evidenceAge('2026-08-07T00:09:49+07:00', NOW, ENV);

  assert.equal(age.state, STATES.STALE);
  assert.equal(age.stale, true);
  assert.equal(age.measured, true);
  assert.equal(evidenceDay(age.asOf), '2026-08-07');
  assert.ok(age.hours > 3000, 'should be thousands of hours');
});

test('⛔ a fresh run over stale evidence is the defect, and is detected', () => {
  const runAge = evidenceAge('2026-12-29T12:03:54+07:00', NOW, ENV);   // ran 0h ago
  const evidence = evidenceAge('2026-08-07T00:09:49+07:00', NOW, ENV); // 144d old

  assert.equal(runAge.state, STATES.FRESH);
  assert.equal(evidence.stale, true);
  assert.equal(
    runOverstatesEvidence(runAge, evidence),
    true,
    'this is exactly the "Assessed 3h ago" over 144-day-old data case'
  );
});

test('a fresh run over fresh evidence overstates nothing', () => {
  const fresh = evidenceAge('2026-12-29T11:00:00+07:00', NOW, ENV);
  assert.equal(runOverstatesEvidence(fresh, fresh), false);
});

test('⛔ an ABSENT evidence timestamp never arms a staleness warning', () => {
  // A device added five minutes ago must not be reported as carrying
  // months-old evidence.
  const age = evidenceAge(null, NOW, ENV);

  assert.equal(age.state, STATES.NEVER);
  assert.equal(age.stale, false, 'never-collected is NOT stale');
  assert.equal(age.measured, false);
  assert.equal(age.asOf, null, 'there is no date to print');
  assert.equal(runOverstatesEvidence(evidenceAge(NOW, NOW, ENV), age), false);
});

test('⛔ an UNREADABLE timestamp is unknown — not stale, not fresh, no date', () => {
  for (const bad of ['not-a-date', '2099-01-01T00:00:00+07:00']) {
    const age = evidenceAge(bad, NOW, ENV);
    assert.equal(age.state, STATES.UNKNOWN, `${bad} must be unknown`);
    assert.equal(age.measured, false, 'an unreadable timestamp is not a measurement');
    assert.equal(age.stale, false, 'and must not arm a staleness warning');
    assert.equal(age.asOf, null);
  }
});

test('never and unknown are DIFFERENT states, both unmeasured', () => {
  // They send an operator to different places: one is "collect this device",
  // the other is "something is wrong with a stored timestamp".
  const never = evidenceAge(null, NOW, ENV);
  const unknown = evidenceAge('rubbish', NOW, ENV);
  assert.notEqual(never.state, unknown.state);
  assert.equal(never.measured, false);
  assert.equal(unknown.measured, false);
});

// ── the date, formatted from local parts ─────────────────────────────────

test('⛔ evidenceDay formats from LOCAL parts, not toISOString', () => {
  // The trap: an early-morning local timestamp in a positive-offset zone has a
  // UTC date one day earlier. Constructed so the two disagree wherever the
  // host is east of UTC; where they agree the assertion is simply satisfied.
  const d = new Date('2026-12-29T02:00:00+07:00');
  const local = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(
    d.getDate()
  ).padStart(2, '0')}`;
  assert.equal(evidenceDay(d), local, 'must equal the LOCAL calendar date');
});

test('evidenceDay refuses a non-date rather than inventing one', () => {
  for (const bad of [null, undefined, 'x', new Date('nope'), 0, {}]) {
    assert.equal(evidenceDay(bad), null);
  }
});

// ── the sentences ────────────────────────────────────────────────────────

test('the stale note names the date AND says what the verdict is still worth', () => {
  const age = evidenceAge('2026-08-07T00:09:49+07:00', NOW, ENV);
  const note = evidenceNote('the running version', age);

  assert.match(note, /2026-08-07/, 'must name the evidence date');
  assert.match(note, /the running version/, 'must use the caller\'s noun verbatim');
  assert.match(note, /as it was then/, 'must say what it still describes');
  // ⛔ Must not read as garbage — that pushes people to ignore the page rather
  // than fix the collection. Same rule complianceFreshness states for its own
  // note.
  for (const word of ['worthless', 'invalid', 'wrong', 'garbage', 'meaningless']) {
    assert.ok(!note.toLowerCase().includes(word), `must not call stale evidence "${word}"`);
  }
});

test('the never note does not pretend a date exists', () => {
  const note = evidenceNote('the running version', evidenceAge(null, NOW, ENV));
  assert.match(note, /has been collected/);
  assert.ok(!/\d{4}-\d{2}-\d{2}/.test(note), 'must print no date');
});

test('the unknown note says the AGE is unreadable, not that evidence is missing', () => {
  const note = evidenceNote('the ruleset', evidenceAge('rubbish', NOW, ENV));
  assert.match(note, /could not be read/);
  assert.ok(!/\d{4}-\d{2}-\d{2}/.test(note));
});

test('a missing age argument never throws and never claims currency', () => {
  for (const bad of [null, undefined, {}, 0, 'x']) {
    const note = evidenceNote('the ruleset', bad);
    assert.equal(typeof note, 'string');
    assert.ok(note.length > 0);
  }
  assert.equal(runOverstatesEvidence(null, null), false);
  assert.equal(runOverstatesEvidence(undefined, undefined), false);
});

// ── the claim ────────────────────────────────────────────────────────────

test('⛔ the as-of claim states the rule and promises no currency', () => {
  assert.match(EVIDENCE_AS_OF_CLAIM, /only as current as the evidence/i);
  for (const word of ['guarantee', 'always current', 'up to date']) {
    assert.ok(
      !EVIDENCE_AS_OF_CLAIM.toLowerCase().includes(word),
      `the claim must not contain "${word}"`
    );
  }
});
