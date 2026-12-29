'use strict';

// tests/workOwnership.test.js
//
// Roadmap 89e — the work queue's ownership layer.
//
// ⛔ WHAT THIS GUARD IS FOR. 89e retired a RECORDED REFUSAL: CLAUDE.md and
// tests/workQueueFilter.test.js both used to fail the build on an owner or
// due-date control, because nothing persisted one. Retiring a refusal is the
// moment to be strictest, because every reason the refusal existed is now a
// property somebody has to keep true in code rather than a thing that cannot
// happen. The three properties are:
//
//   1. ownership never moves a BAND,
//   2. a snooze never REMOVES an item, and
//   3. the dispatcher can never SEE any of it.
//
// ⛔ THE THIRD IS STRUCTURAL AND IS ASSERTED FROM BOTH ENDS. If an owner or a
// snooze could reach gatherWorkQueue(), an item dropped or re-keyed there
// would make notificationDispatch's reconcile step read a live `work_act_now`
// alert as RESOLVED, clear it, and re-raise it on wake — so somebody parking a
// task would silently resolve a security alert. notification_dispatch_log's
// natural key for that alert type is literally 'work:' + an item's key.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const code = (p) => stripComments(read(p));
// ⛔ SQL ASSERTIONS MUST STRIP SQL COMMENTS, AND `sqlInline` IS WHY THAT OPTION
// EXISTS. stripComments' own header: "a caller asserting SQL DOES contain
// something MUST use `sqlInline`." Every positive SQL match below went through
// bare `read()` in the first draft, so commenting a line OUT left its text in
// place and the assertion passed — the snooze CHECK, the item_key UNIQUE and
// the readonly GRANT were all defeatable with a leading `-- `.
const sql = (p) => stripComments(read(p), { sqlInline: true });

const {
  applyOwnership,
  sortByOwnership,
  ownershipSummary,
  snoozeState,
  dueState,
  ackSupport,
  todayKey,
  OWNERSHIP_CLAIM,
  ACK_REFUSAL,
  ACK_SUPPORTED_TYPES,
  MAX_SNOOZE_DAYS,
} = require('../lib/engines/workOwnership');

const {
  isValidItemKey,
  normalisePatch,
  normaliseKeys,
  KEY_PREFIXES,
  WorkOwnershipError,
} = require('../lib/engines/workOwnershipData');

const { bandFor, rankItems } = require('../lib/engines/workQueue');

const NOW = new Date(2026, 11, 6, 12, 0, 0); // 2026-12-06 local

const item = (over) => ({
  key: 'cve:CVE-2026-0001',
  type: 'cve',
  severity: 'critical',
  urgency: 'now',
  evidence: 'measured',
  title: 'A thing',
  why: 'w', action: 'a', done: 'd',
  affects: ['FW1'], deviceIds: ['d1'], count: 1,
  ...over,
});

const row = (over) => ({
  item_key: 'cve:CVE-2026-0001',
  owner: null, due_on: null, snooze_until: null, snooze_reason: null,
  assigned_by: null, updated_at: new Date(),
  ...over,
});

// ── 1. ownership may never move a band ────────────────────────────────────

describe('⛔ ownership never changes what the engines decided', () => {
  it('every engine field survives applyOwnership byte for byte', () => {
    const items = [
      item(),
      item({ key: 'licence:d2', type: 'licence_unknown', urgency: 'soon', evidence: 'unmeasured', severity: 'low' }),
      item({ key: 'diff:d3', type: 'config_diff', urgency: 'soon', evidence: 'measured', severity: 'medium' }),
    ];
    const ranked = rankItems(items);
    const state = new Map([
      // The worst case for this property: an item whose date is long past and
      // whose owner is set, on an item the engine put in `verify`.
      ['licence:d2', row({ item_key: 'licence:d2', owner: 'amrin', due_on: '2020-01-01' })],
    ]);

    // ⛔ THE SNAPSHOT IS TAKEN **BEFORE** THE CALL, AND IT IS A DEEP CLONE.
    // The first draft of this test built `before` from `ranked[i]` AFTER
    // applyOwnership had run — so an in-place write mutated the very object it
    // was about to be compared against, and the comparison was self-
    // satisfying. Measured: inserting `it.severity = 'critical'` for an
    // overdue item passed all 54 assertions, i.e. a typed due date could
    // promote an item's SEVERITY inside the test whose entire purpose is to
    // forbid exactly that. (`band` was caught, but only by the separate
    // explicit band assertion below, and only because `bandFor` reads it.)
    const pristine = JSON.parse(JSON.stringify(ranked));
    const out = applyOwnership(ranked, state, NOW);

    assert.deepEqual(JSON.parse(JSON.stringify(ranked)), pristine,
      'applyOwnership must not write to its input — it builds new objects');

    assert.equal(out.length, ranked.length, 'applyOwnership may not add or drop an item');
    for (let i = 0; i < ranked.length; i += 1) {
      const after = JSON.parse(JSON.stringify(out[i]));
      delete after.ownership;
      assert.deepEqual(after, pristine[i],
        'applyOwnership must add ONLY an `ownership` key and change nothing else');
    }
  });

  it('⛔ an unrecognised band sorts LAST, never above act_now', () => {
    // sortByOwnership's own comment says so; nothing asserted it. With the
    // fallback inverted to -1, an item carrying a band this engine does not
    // know outranked every measured act_now item.
    const sorted = sortByOwnership(applyOwnership([
      { ...item({ key: 'cve:A' }), band: 'act_now' },
      { ...item({ key: 'cve:Z' }), band: 'nonsense' },
    ], new Map(), NOW));
    assert.deepEqual(sorted.map((i) => i.key), ['cve:A', 'cve:Z']);
  });

  it('⛔ an overdue due date does NOT promote an item into act_now', () => {
    // The whole reason this file exists. `act_now` means MEASURED evidence that
    // something is exposed now; a date somebody typed is evidence about a plan.
    const unmeasured = item({ urgency: 'now', evidence: 'unmeasured' });
    assert.equal(bandFor(unmeasured), 'verify', 'precondition: this starts in verify');

    const state = new Map([[unmeasured.key, row({ due_on: '2020-01-01', owner: 'amrin' })]]);
    const [out] = applyOwnership(rankItems([unmeasured]), state, NOW);

    assert.equal(out.ownership.due.state, 'overdue', 'precondition: it IS overdue');
    assert.equal(out.band, 'verify', 'an overdue date must not change the band');
    assert.equal(bandFor(out), 'verify', 'and bandFor must still say so when re-asked');
  });

  it('⛔ a snooze does NOT demote an item out of act_now', () => {
    const urgent = item();
    assert.equal(bandFor(urgent), 'act_now', 'precondition');
    const state = new Map([[urgent.key, row({ snooze_until: '2027-01-01', snooze_reason: 'change window' })]]);
    const [out] = applyOwnership(rankItems([urgent]), state, NOW);
    assert.equal(out.ownership.snooze.state, 'active', 'precondition: it IS parked');
    assert.equal(out.band, 'act_now', 'a park must not move an item out of act_now');
  });
});

// ── 2. a snooze may never remove an item ──────────────────────────────────

describe('⛔ a park sorts, it never filters', () => {
  const items = rankItems([
    item({ key: 'cve:A' }),
    item({ key: 'cve:B' }),
    item({ key: 'cve:C' }),
  ]);
  const state = new Map([
    ['cve:B', row({ item_key: 'cve:B', snooze_until: '2027-01-01', snooze_reason: 'waiting' })],
    ['cve:C', row({ item_key: 'cve:C', due_on: '2020-01-01' })],
  ]);
  const owned = applyOwnership(items, state, NOW);

  it('sortByOwnership returns exactly the same items', () => {
    const sorted = sortByOwnership(owned);
    assert.equal(sorted.length, owned.length);
    assert.deepEqual(
      [...sorted.map((i) => i.key)].sort(),
      [...owned.map((i) => i.key)].sort(),
      'the same set, whatever the order',
    );
  });

  it('the parked item sinks and the overdue one rises, WITHIN the band', () => {
    const sorted = sortByOwnership(owned);
    assert.deepEqual(sorted.map((i) => i.key), ['cve:C', 'cve:A', 'cve:B']);
    // And nothing left its band.
    for (const i of sorted) assert.equal(i.band, 'act_now');
  });

  it('⛔ it never moves an item between bands', () => {
    const mixed = applyOwnership(rankItems([
      item({ key: 'cve:A' }),
      item({ key: 'licence:B', urgency: 'soon', evidence: 'unmeasured' }),
    ]), new Map([
      // Park the act_now one and make the verify one overdue — i.e. push the
      // ownership tiers in exactly the direction that would cross bands if the
      // sort were global rather than within-band.
      ['cve:A', row({ item_key: 'cve:A', snooze_until: '2027-01-01', snooze_reason: 'x' })],
      ['licence:B', row({ item_key: 'licence:B', due_on: '2020-01-01' })],
    ]), NOW);
    const sorted = sortByOwnership(mixed);
    assert.deepEqual(sorted.map((i) => i.band), ['act_now', 'verify'],
      'a parked act_now still outranks an overdue verify');
  });

  it('⛔ an ELAPSED park does not sink — it is work that has come back', () => {
    // The source says an elapsed park is "the one thing the operator asked to
    // be reminded of". Ranking it alongside an active park buried it, and
    // nothing noticed.
    const out = applyOwnership(rankItems([
      item({ key: 'cve:PLAIN' }),
      item({ key: 'cve:ELAPSED' }),
      item({ key: 'cve:ACTIVE' }),
    ]), new Map([
      ['cve:ELAPSED', row({ item_key: 'cve:ELAPSED', snooze_until: '2020-01-01', snooze_reason: 'done waiting' })],
      ['cve:ACTIVE', row({ item_key: 'cve:ACTIVE', snooze_until: '2027-01-01', snooze_reason: 'waiting' })],
    ]), NOW);
    const sorted = sortByOwnership(out);
    assert.equal(sorted[sorted.length - 1].key, 'cve:ACTIVE',
      'only an ACTIVE park sinks');
    assert.ok(sorted.findIndex((i) => i.key === 'cve:ELAPSED')
      < sorted.findIndex((i) => i.key === 'cve:ACTIVE'),
      'an elapsed park must rank above an active one');
  });

  it('the summary counts a parked item in its band exactly as before', () => {
    const { summarise } = require('../lib/engines/workQueue');
    const plain = summarise(items, []);
    const withOwnership = summarise(sortByOwnership(owned), []);
    assert.equal(withOwnership.act_now, plain.act_now);
    assert.equal(withOwnership.total, plain.total);
  });
});

// ── 3. a failed read is not "nobody owns this" ────────────────────────────

describe('⛔ a failed state read is UNKNOWN, never unowned', () => {
  it('a null state leaves ownership null on every item', () => {
    const out = applyOwnership(rankItems([item(), item({ key: 'cve:B' })]), null, NOW);
    assert.equal(out.length, 2);
    for (const i of out) {
      assert.equal(i.ownership, null,
        'null means we do not know — an {owner:null} here would claim nobody owns it');
    }
  });

  it('an EMPTY Map is a real answer and is NOT the same thing', () => {
    const [out] = applyOwnership(rankItems([item()]), new Map(), NOW);
    assert.notEqual(out.ownership, null, 'an empty Map means nobody has assigned anything');
    assert.equal(out.ownership.owner, null);
    assert.equal(out.ownership.snooze.state, 'none');
  });

  it('ownershipSummary reports `unavailable`, never a row of zeros', () => {
    const out = applyOwnership(rankItems([item()]), null, NOW);
    const r = ownershipSummary(out);
    assert.equal(r.unavailable, true);
    // ⛔ EVERY COUNT, NOT JUST THE TWO THIS USED TO CHECK. Asserting only
    // `owned`/`unowned` left `overdue: 0, snoozed: 0, unreadable: 0` passing —
    // a failed read reporting "0 overdue, 0 parked", the exact claim this
    // branch exists to refuse, in the test named after refusing it.
    for (const k of ['owned', 'unowned', 'overdue', 'snoozed', 'unreadable']) {
      assert.equal(r[k], null, `${k} must be null when the read failed, never 0`);
    }
  });

  it('⛔ an unreadable date is counted SEPARATELY and never folded in', () => {
    // The engine says these are "never folded into any of the counts above",
    // and nothing checked it: counting an unreadable park as `snoozed` and an
    // unreadable due date as `overdue` passed every assertion.
    const out = applyOwnership(rankItems([
      item({ key: 'cve:A' }),
      item({ key: 'cve:B' }),
    ]), new Map([
      ['cve:A', row({ item_key: 'cve:A', snooze_until: '2027-01-01', snooze_reason: null })],
      ['cve:B', row({ item_key: 'cve:B', due_on: 'rubbish' })],
    ]), NOW);
    const r = ownershipSummary(out);
    assert.equal(r.unreadable, 2, 'both unreadable dates must be counted');
    assert.equal(r.snoozed, 0, 'an unreadable park is NOT a park');
    assert.equal(r.overdue, 0, 'an unreadable due date is NOT overdue');
  });

  it('and reports real counts when the read worked', () => {
    const out = applyOwnership(rankItems([item(), item({ key: 'cve:B' })]),
      new Map([['cve:CVE-2026-0001', row({ owner: 'amrin' })]]), NOW);
    const s = ownershipSummary(out);
    assert.equal(s.unavailable, false);
    assert.equal(s.owned, 1);
    assert.equal(s.unowned, 1);
    assert.deepEqual(s.owners, ['amrin']);
  });
});

// ── 4. the date states ────────────────────────────────────────────────────

describe('⛔ snooze and due states, including every unreadable shape', () => {
  it('a snooze is INCLUSIVE of its last day', () => {
    const today = todayKey(NOW);
    assert.equal(snoozeState(row({ snooze_until: today, snooze_reason: 'x' }), NOW).state, 'active',
      'the stored day is the LAST day it applies — an exclusive test un-parks a day early');
  });

  it('the day after is elapsed', () => {
    assert.equal(snoozeState(row({ snooze_until: '2026-12-05', snooze_reason: 'x' }), NOW).state, 'elapsed');
  });

  it('no snooze is `none`', () => {
    assert.equal(snoozeState(row(), NOW).state, 'none');
  });

  it('⛔ a snooze with NO REASON is unreadable, never active', () => {
    // Unwritable through this product (the CHECK constraint refuses it), so
    // reaching here means a hand-edited row — and parking a critical item on
    // one is exactly what the constraint exists to prevent.
    assert.equal(snoozeState(row({ snooze_until: '2027-01-01', snooze_reason: null }), NOW).state,
      'unreadable');
    assert.equal(snoozeState(row({ snooze_until: '2027-01-01', snooze_reason: '   ' }), NOW).state,
      'unreadable');
  });

  it('⛔ an unreadable snooze DATE is not a park either', () => {
    assert.equal(snoozeState(row({ snooze_until: 'not-a-date', snooze_reason: 'x' }), NOW).state,
      'unreadable');
  });

  it('due states cover overdue, today, upcoming, none and unreadable', () => {
    assert.equal(dueState(row({ due_on: '2020-01-01' }), NOW).state, 'overdue');
    assert.equal(dueState(row({ due_on: todayKey(NOW) }), NOW).state, 'today');
    assert.equal(dueState(row({ due_on: '2099-01-01' }), NOW).state, 'upcoming');
    assert.equal(dueState(row(), NOW).state, 'none');
    assert.equal(dueState(row({ due_on: 'rubbish' }), NOW).state, 'unreadable');
  });

  it('an unreadable date yields no date rather than a plausible one', () => {
    assert.equal(dueState(row({ due_on: 'rubbish' }), NOW).on, null);
  });

  it('⛔ a pg DATE arrives as a local-midnight Date and must round-trip', () => {
    // pg parses a `date` column into a JS Date at LOCAL midnight. Formatting
    // that with toISOString() hands back the PREVIOUS day east of UTC, which is
    // what mislabelled all 100 compliance snapshots before v2.228.2.
    const asPgWouldGiveIt = new Date(2026, 11, 15); // local midnight, 2026-12-15
    assert.equal(dueState(row({ due_on: asPgWouldGiveIt }), NOW).on, '2026-12-15');
  });

  it('⛔ neither engine file formats a date with toISOString', () => {
    for (const f of ['lib/engines/workOwnership.js', 'components/work/WorkQueueList.js']) {
      assert.doesNotMatch(code(f), /toISOString\(\)\.slice/,
        `${f} must build a day key from LOCAL parts — see the compliance-trend incident`);
    }
  });

  it('⛔ it reuses the exported isoDay rather than writing a third DATE reader', () => {
    // CLAUDE.md: "a third reader of a DATE column must reuse one of them rather
    // than write a third."
    //
    // ⛔ THE IMPORT LINE ALONE WAS NOT EVIDENCE, AND THAT IS THIS REPO'S
    // MOST-REPEATED TEST DEFECT. Matching only the `require` passed on a file
    // that imported isoDay under an unused alias and hand-rolled a third
    // reader beside it — the `useFocusTrap` shape CLAUDE.md already records.
    const src = code('lib/engines/workOwnership.js');
    assert.match(src, /require\('\.\/complianceTrend'\)/, 'it must import the shared reader');
    assert.match(src, /\bisoDay\(/, 'and it must actually CALL it');
    assert.doesNotMatch(src, /function\s+isoDay|isoDay\s*=\s*[({]/,
      'a local isoDay is the third reader CLAUDE.md forbids');
  });

  it('⛔ and the reuse is proven by BEHAVIOUR under a real east-of-UTC zone', () => {
    // A source scan cannot tell a correct reader from a plausible one. This
    // drives the real function from a pg-shaped local-midnight Date in a child
    // process with TZ forced, which is the only shape that can fail — the same
    // method tests/complianceTrendZone.test.js uses, and for the same reason:
    // under a UTC host the broken code is correct.
    const { execFileSync } = require('node:child_process');
    const script = `
      // ⛔ JSON.stringify, NOT a bare interpolation. On Windows path.join yields
      // C:\\Apps\\SecVault\\lib\\... and embedding that in a JS string literal turns
      // \\A, \\l and \\e into escape sequences, so the child process required a path
      // that does not exist. Measured on staging 2026-12-29: this test failed there
      // and passed on Linux, so the behavioural half of the isoDay reuse proof had
      // never actually run on the server platform.
      const { dueState } = require(${JSON.stringify(path.join(ROOT, 'lib/engines/workOwnership.js'))});
      const d = new Date(2026, 11, 15);
      process.stdout.write(String(dueState({ due_on: d }, new Date(2026, 11, 6)).on));
    `;
    for (const tz of ['Asia/Bangkok', 'Pacific/Kiritimati', 'UTC', 'America/New_York']) {
      const out = execFileSync(process.execPath, ['-e', script], {
        env: { ...process.env, TZ: tz }, encoding: 'utf8',
      });
      assert.equal(out, '2026-12-15',
        `under TZ=${tz} a pg DATE must read back as its own day, not the one before`);
    }
  });
});

// ── 5. the write validation ───────────────────────────────────────────────

describe('⛔ normalisePatch: absent, null and a value are three instructions', () => {
  it('an ABSENT field is left alone', () => {
    const p = normalisePatch({ owner: 'amrin' }, NOW);
    assert.equal(p.setOwner, true);
    assert.equal(p.setDue, false, 'a due date nobody mentioned must not be touched');
    assert.equal(p.setSnooze, false);
  });

  it('an explicit null CLEARS', () => {
    const p = normalisePatch({ owner: null }, NOW);
    assert.equal(p.setOwner, true);
    assert.equal(p.owner, null);
  });

  it('⛔ a snooze needs a reason, by name', () => {
    assert.throws(() => normalisePatch({ snoozeUntil: '2026-12-20' }, NOW),
      (e) => e instanceof WorkOwnershipError && /needs a reason/i.test(e.message));
    assert.throws(() => normalisePatch({ snoozeUntil: '2026-12-20', snoozeReason: '  ' }, NOW),
      /needs a reason/i);
  });

  it('⛔ a snooze may not run past the ceiling', () => {
    // ⛔ THE NUMBER IS PINNED SEPARATELY FROM THE BEHAVIOUR, because deriving
    // the test input FROM the constant made the test self-satisfying: setting
    // MAX_SNOOZE_DAYS to 36500 moved `tooFar` with it and the assertion
    // passed, so "parked until 2126" was accepted by the guard whose whole
    // purpose is the ceiling.
    assert.equal(MAX_SNOOZE_DAYS, 90, 'the ceiling is 90 days — change this deliberately');
    // A FIXED date, far beyond any sane ceiling, that must be refused whatever
    // the constant says.
    assert.throws(() => normalisePatch({ snoozeUntil: '2099-12-31', snoozeReason: 'x' }, NOW),
      /may not run more than/);
    // And one just inside it must be accepted, so the guard is not simply "no".
    const ok = normalisePatch({ snoozeUntil: '2026-12-20', snoozeReason: 'x' }, NOW);
    assert.equal(ok.snoozeUntil, '2026-12-20');
  });

  it('the snooze date and its reason always move together', () => {
    // Binding them to one flag is what makes the table's CHECK unreachable
    // from an otherwise reasonable patch.
    const p = normalisePatch({ snoozeUntil: '2026-12-20', snoozeReason: 'window' }, NOW);
    assert.equal(p.setSnooze, true);
    assert.equal(p.snoozeUntil, '2026-12-20');
    assert.equal(p.snoozeReason, 'window');
    const cleared = normalisePatch({ snoozeUntil: null }, NOW);
    assert.equal(cleared.snoozeUntil, null);
    assert.equal(cleared.snoozeReason, null, 'clearing the date must clear the reason');
  });

  it('⛔ a date that passes the regex but is not real is refused', () => {
    // Postgres would raise 22008 and surface as a 500.
    assert.throws(() => normalisePatch({ dueOn: '2026-02-31' }, NOW), /not a real date/);
    assert.throws(() => normalisePatch({ dueOn: '2026-13-01' }, NOW), /not a real date/);
  });

  it('a PAST due date is allowed — overdue is a real state', () => {
    const p = normalisePatch({ dueOn: '2020-01-01' }, NOW);
    assert.equal(p.dueOn, '2020-01-01');
  });

  it('an empty patch is refused rather than silently doing nothing', () => {
    assert.throws(() => normalisePatch({}, NOW), /Nothing to change/);
  });
});

describe('⛔ an item key must be one a source could really emit', () => {
  it('the allow-list is EXACTLY what workQueueData emits', () => {
    // ⛔ DERIVED FROM SOURCE, BOTH ENDS. A hand-copied list of eighteen strings
    // would be right today and wrong at the next source — and a prefix missing
    // from the allow-list means an operator cannot assign a real item, while an
    // extra one means rows accumulate for keys nothing will ever produce.
    const src = stripComments(read('lib/engines/workQueueData.js'));
    const emitted = [...new Set(
      [...src.matchAll(/key:\s*[`'"]([a-z_-]+):/g)].map((m) => m[1]),
    )].sort();
    assert.ok(emitted.length >= 15, `the producer scan found only ${emitted.length} prefixes`);
    assert.deepEqual([...KEY_PREFIXES].sort(), emitted,
      'KEY_PREFIXES must equal the prefixes workQueueData actually emits');
  });

  it('accepts the real shapes', () => {
    for (const k of [
      'cve:CVE-2026-0001',
      'licence:3f1a5b7c-1111-4222-8333-444455556666',
      'seg:External->Internal',
      'ingest:silent',
      'coverage-unchecked:3f1a5b7c-1111-4222-8333-444455556666',
      'os_lifecycle:3f1a5b7c-1111-4222-8333-444455556666',
    ]) assert.ok(isValidItemKey(k), `${k} should be valid`);
  });

  it('⛔ refuses a prefix no source emits, and does not accept it by prefix match', () => {
    assert.ok(!isValidItemKey('coverage-anything:x'),
      'the prefix is everything before the FIRST colon — never a startsWith test');
    assert.ok(!isValidItemKey('nonsense:x'));
    assert.ok(!isValidItemKey('cve'), 'no colon at all');
    assert.ok(!isValidItemKey(''));
    assert.ok(!isValidItemKey(null));
    assert.ok(!isValidItemKey(`cve:${'x'.repeat(400)}`), 'an unbounded key is an unbounded statement');
  });

  it('normaliseKeys de-duplicates, bounds and names the bad one', () => {
    assert.deepEqual(normaliseKeys(['cve:A', 'cve:A']), ['cve:A']);
    assert.throws(() => normaliseKeys([]), /No items selected/);
    assert.throws(() => normaliseKeys(['bogus:x']), /bogus:x/);
    assert.throws(() => normaliseKeys(new Array(900).fill('cve:A').map((v, i) => `cve:A${i}`)),
      /At most/);
  });
});

// ── 6. the ack refusal ────────────────────────────────────────────────────

describe('⛔ acknowledging is NOT a mark-as-done', () => {
  it('config_diff is the only acknowledgeable type', () => {
    assert.deepEqual(ACK_SUPPORTED_TYPES, ['config_diff']);
    assert.equal(ackSupport('config_diff').supported, true);
    for (const t of ['cve', 'compliance', 'rule_cleanup', 'licence', 'coverage_gap', '']) {
      assert.equal(ackSupport(t).supported, false, `${t} must not be acknowledgeable`);
      assert.equal(ackSupport(t).reason, ACK_REFUSAL);
    }
  });

  it('⛔ rule_cleanup is refused although finding_acknowledgements exists', () => {
    // The work item is an AGGREGATE, so one tick would acknowledge 31 findings;
    // and its own `done` promises a RE-COLLECTED RULESET.
    assert.equal(ackSupport('rule_cleanup').supported, false);
  });

  it('the route refuses an unsupported type for the WHOLE request', () => {
    // A partial success reported as a success is how an operator comes to
    // believe a CVE was signed off.
    //
    // ⛔ THE STATUS IS SCOPED TO THE BRANCH. Asserting `/if \(unsupported\.length\)/`
    // and `/status: 400/` as two unconnected matches was defeatable by
    // changing ONLY that branch to 200 — the other 400 (the empty-selection
    // guard, 27 lines earlier) satisfied the second match on its own. So a
    // selection containing a live patch_now CVE returned success.
    const src = code('app/api/work/acknowledge/route.js');
    const at = src.indexOf('if (unsupported.length)');
    assert.ok(at > 0, 'the unsupported-type branch must exist');
    const branch = src.slice(at, src.indexOf('if (bad.length)', at));
    assert.ok(branch.length > 50, 'the branch slice must not be empty');
    assert.match(branch, /status: 400/, 'the refusal must be a 400, in THIS branch');
    assert.match(branch, /unsupported/, 'and it must name what was refused');
    assert.match(src, /ackSupport\(/, 'it must use the one shared definition');
  });

  it('the bulk control is DISABLED with the reason, never hidden', () => {
    const src = code('components/work/WorkQueueList.js');
    assert.match(src, /disabled=\{busy \|\| ackable\.length === 0 \|\| unackable > 0\}/);
    // ⛔ BOTH USES, SPECIFICALLY. Matching the bare identifier passed on a file
    // that kept the import and replaced both renders with a locally-written
    // paraphrase — which is exactly what "the reason must be rendered, not
    // invented locally" forbids.
    assert.match(src, /title=\{unackable > 0 \? ACK_REFUSAL : undefined\}/,
      'the hover must carry the shared string');
    assert.match(src, /\{' '\}\{ACK_REFUSAL\}/,
      'and so must the on-screen sentence');
  });

  it('⛔ the refusal is on screen, not only in a title attribute', () => {
    const src = code('components/work/WorkQueueList.js');
    // Touch never reaches a hover.
    assert.match(src, /\{unackable > 0 \? \(\s*<p/,
      'the ack refusal must render as text, not only as a `title`');
  });

  it('⛔ there is ONE acknowledger, shared with the per-diff route', () => {
    // ⛔ A FUNCTION, NOT A FILE THAT EXISTS. `fs.existsSync` passes on an empty
    // file, so the export is asserted instead.
    const mod = require('../lib/engines/configDiffAck');
    assert.equal(typeof mod.acknowledgeConfigDiffs, 'function');

    for (const f of ['app/api/work/acknowledge/route.js', 'app/api/devices/[id]/diffs/[diffId]/route.js']) {
      const src = code(f);
      // ⛔ A CALL, NOT A MENTION. Matching the bare identifier passed on a
      // route that kept the import, deleted the call, and set
      // `const acknowledged = pairs` — acknowledging nothing while reporting
      // every change signed off.
      assert.match(src, /await acknowledgeConfigDiffs\(/,
        `${f} must CALL the shared acknowledger, not merely import it`);
      // ⛔ TOLERANT OF WHITESPACE AND A SCHEMA QUALIFIER. `/UPDATE\s+config_diffs/`
      // was defeated by `UPDATE public.config_diffs` — a second inline copy
      // that had also dropped the device_id predicate, so one firewall's diff
      // id could clear another firewall's change.
      assert.doesNotMatch(src, /\bUPDATE\b[\s\S]{0,40}?config_diffs/i,
        `${f} must not carry its own UPDATE — two copies decide whether a real change stays on the queue`);
    }
  });
});

// ── 7. the dispatcher structurally cannot see any of this ─────────────────

describe('⛔ the outbound alerting path cannot observe ownership', () => {
  it('workQueueData.js does not import the ownership layer', () => {
    const src = code('lib/engines/workQueueData.js');
    assert.doesNotMatch(src, /workOwnership/,
      'gatherWorkQueue is what the work_act_now poll calls — an owner or a park '
      + 'reaching it would let a person parking a task resolve a security alert');
  });

  it('notificationDispatch.js does not import it either', () => {
    assert.doesNotMatch(code('lib/engines/notificationDispatch.js'), /workOwnership/);
  });

  it('⛔ and the PAGE is where it is applied — asserted from the other end', () => {
    // One-ended, this pair would pass over a repo where nothing applied
    // ownership at all, which is the inert-guard shape this suite exists for.
    //
    // ⛔ IT FOLLOWS THE DATA, NOT THE CALL LIST. Three presence-only matches
    // passed on a page that computed `applyOwnership(...)` into a variable and
    // then DISCARDED it — `sortByOwnership(ranked)` instead of
    // `sortByOwnership(owned)`. That is the `getThreatCoverage` shape CLAUDE.md
    // records (a read awaited into a variable a widget never referenced),
    // reproduced inside the test written to assert the wiring.
    const src = code('app/(dashboard)/work/page.js');

    const stateVar = /const (\w+) = await loadWorkItemState\(/.exec(src);
    assert.ok(stateVar, 'the page must read the stored state');

    const ownedVar = /const (\w+) = applyOwnership\(/.exec(src);
    assert.ok(ownedVar, 'the page must apply ownership');
    assert.ok(new RegExp(`applyOwnership\\([^)]*\\b${stateVar[1]}\\b`).test(src),
      'applyOwnership must be handed the state that was just read');

    const sortedVar = /const (\w+) = sortByOwnership\(/.exec(src);
    assert.ok(sortedVar, 'the page must sort by ownership');
    assert.ok(new RegExp(`sortByOwnership\\(\\s*${ownedVar[1]}\\s*\\)`).test(src),
      `sortByOwnership must be handed applyOwnership's result (${ownedVar[1]}), not the raw list`);

    // And that result is what reaches the board.
    assert.ok(new RegExp(`summarise\\(${sortedVar[1]}`).test(src)
      || new RegExp(`const items = ${sortedVar[1]}`).test(src)
      || sortedVar[1] === 'items',
      'the sorted, ownership-bearing list must be the one the page renders');
  });

  it('⛔ both new routes gate on OPERATE, which nothing else in npm test covers', () => {
    // `npm run apisweep` checks this properly, but only against a running
    // server — so deleting the gate outright passed every in-process test.
    for (const f of ['app/api/work/ownership/route.js', 'app/api/work/acknowledge/route.js']) {
      const src = code(f);
      assert.match(src, /if \(!can\(session, OPERATE\)\) \{\s*return forbiddenResponse\(OPERATE\);/,
        `${f} must refuse without the OPERATE capability`);
      // ⛔ AND THE GATE MUST PRECEDE THE WRITE. A check after the mutation is
      // not a gate.
      const gateAt = src.indexOf('if (!can(session, OPERATE))');
      const writeAt = Math.max(src.indexOf('setWorkItemState('), src.indexOf('acknowledgeConfigDiffs('));
      assert.ok(gateAt > 0 && writeAt > 0 && gateAt < writeAt,
        `${f} must check the capability BEFORE it writes`);
    }
  });

  it('the summary is still computed on the UNFILTERED list', () => {
    const src = code('app/(dashboard)/work/page.js');
    const summaryAt = src.indexOf('summarise(items');
    const filterAt = src.indexOf('filterWorkItems(items');
    assert.ok(summaryAt > 0 && filterAt > 0, 'both calls must be present');
    assert.ok(summaryAt < filterAt, 'summarise must run before the filter narrows anything');
    assert.doesNotMatch(src, /summarise\(shown/, 'a filter must never become an all-clear');
  });
});

// ── 8. the schema contract ────────────────────────────────────────────────

describe('⛔ the stored shape', () => {
  // ⛔ COMMENT-STRIPPED, VIA `sqlInline`. Every positive assertion in this
  // block read the RAW file in its first draft, so commenting a line out left
  // its text behind and the assertion still passed: `-- CHECK (snooze_until IS
  // NULL ...` and `-- item_key TEXT NOT NULL UNIQUE,` both sailed through,
  // the second leaving the upsert's `ON CONFLICT (item_key)` to fail at
  // runtime. The one assertion that survived mutation was the `$`-anchored
  // owner-is-TEXT line, which is why everything here is anchored too.
  const schema = sql('lib/schema.sql');
  const table = schema.slice(schema.indexOf('CREATE TABLE IF NOT EXISTS work_item_state'));
  const body = table.slice(0, table.indexOf('\n);'));

  it('the scan is looking at a real table body, not an empty slice', () => {
    // A vacuous slice would make every assertion below pass trivially.
    assert.ok(body.length > 100, `the stripped table body is only ${body.length} chars`);
    assert.match(body, /CREATE TABLE IF NOT EXISTS work_item_state/);
  });

  it('the table exists with the columns the engine reads', () => {
    for (const col of ['item_key', 'owner', 'due_on', 'snooze_until', 'snooze_reason', 'assigned_by', 'updated_at']) {
      assert.match(body, new RegExp(`^\\s*${col}\\s`, 'm'), `work_item_state needs ${col}`);
    }
  });

  it('⛔ every column the upsert names really exists', () => {
    // tests/sqlColumns.test.js cannot reach this statement — its INSERT selects
    // FROM unnest(), so there is no table to resolve the target against, and it
    // is NAMED in that file's UPSERT_UNREACHABLE with this test as the reason.
    // So the column check happens here, the way tests/indicatorStore.test.js
    // does for its own unreachable upsert.
    const src = read('lib/engines/workOwnershipData.js');
    const stmt = src.slice(src.indexOf('INSERT INTO work_item_state'));
    const upsert = stmt.slice(0, stmt.indexOf('RETURNING'));
    const named = [...new Set([...upsert.matchAll(/\b(item_key|owner|due_on|snooze_until|snooze_reason|assigned_by|updated_at)\b/g)].map((m) => m[1]))];
    assert.ok(named.length >= 7, `the scan found only ${named.length} columns — it may have gone vacuous`);
    for (const col of named) {
      assert.match(body, new RegExp(`^\\s*${col}\\s`, 'm'),
        `the upsert names ${col}, which work_item_state does not have`);
    }
  });

  it('⛔ item_key is UNIQUE — the upsert depends on it', () => {
    assert.match(body, /^\s*item_key\s+TEXT\s+NOT NULL\s+UNIQUE\s*,?\s*$/m,
      'anchored, so a commented-out or redefined column cannot satisfy it');
  });

  it('⛔ owner is TEXT and NOT a foreign key', () => {
    assert.match(body, /^\s*owner\s+TEXT\s*,?\s*$/m);
    assert.doesNotMatch(body, /owner[^\n]*REFERENCES/i,
      'an FK cannot name an LDAP or Entra account — the user_device_scopes defect');
  });

  it('⛔ there is no FK to devices at all', () => {
    assert.doesNotMatch(body, /REFERENCES\s+devices/i,
      'an item may span the whole fleet and name no device');
  });

  it('⛔ a snooze without a reason is refused by a CHECK, with the NULL test first', () => {
    assert.match(body, /CHECK \(snooze_until IS NULL/);
    assert.match(body, /snooze_reason IS NOT NULL AND length\(btrim\(snooze_reason\)\) > 0/,
      'length(btrim(NULL)) > 0 is NULL, and a CHECK is SATISFIED by NULL');
  });

  it('the readonly roles can read it', () => {
    // ⛔ STRIPPED: prefixing the GRANT with `-- ` passed the raw-text version,
    // so the readonly roles could lose access with the guard green.
    assert.match(sql('lib/schema-grants.sql'),
      /GRANT SELECT ON TABLE work_item_state TO claude_readonly, nocvault_readonly;/);
  });

  it('⛔ both routes are classified in the device-scope register as blocked', () => {
    // ⛔ THE REGISTER IS IMPORTED AND READ AS DATA, NOT MATCHED AS TEXT.
    // The regex version passed when both entries were commented out and
    // re-added as 'aware' — the old text still matched. Reading the value is
    // immune to comments entirely. (`AWARE_FLOOR` in
    // tests/deviceScopeCoverage.test.js is a MINIMUM, so a spurious extra
    // `aware` does not fail there either — nothing else would have caught it.)
    const { COVERAGE } = require('../lib/deviceScopeCoverage');
    assert.ok(COVERAGE && typeof COVERAGE === 'object', 'the register must be importable');
    assert.ok(Object.keys(COVERAGE).length > 100,
      'the register must be the real one, not an empty object');
    for (const r of ['app/api/work/ownership/route.js', 'app/api/work/acknowledge/route.js']) {
      assert.equal(COVERAGE[r], 'blocked',
        `${r} must be blocked — an item key embeds a device id`);
    }
  });
});

// ── 9. what it claims ─────────────────────────────────────────────────────

describe('⛔ the claim does not overreach', () => {
  it('OWNERSHIP_CLAIM says what it never changes', () => {
    // ⛔ THE NEGATION IS BOUND TO THE NOUN, NOT COUNTED BESIDE IT. A
    // bag-of-words check ("contains `never`, `band`, `severity`, `evidence`")
    // was satisfied by a claim stating the OPPOSITE of all three properties:
    // "An overdue due date raises an item's band and its severity. A park
    // removes it from the queue and from alerting. The evidence grade is never
    // shown." Every required word present, every meaning inverted.
    assert.match(OWNERSHIP_CLAIM, /never\s+change[^.]*\bband\b/i,
      'it must say it never CHANGES a band, in those words');
    assert.match(OWNERSHIP_CLAIM, /never\s+change[^.]*\bseverity\b/i);
    assert.match(OWNERSHIP_CLAIM, /never\s+change[^.]*\bevidence\b/i);
    assert.match(OWNERSHIP_CLAIM, /never\s+change[^.]*alerted/i);
  });

  it('⛔ nothing in the claim or the refusal reads as evidence about a firewall', () => {
    for (const str of [OWNERSHIP_CLAIM, ACK_REFUSAL]) {
      // ⛔ `promot`/`raise`/`remove` ARE IN THIS LIST because the inverted
      // claim above used exactly those verbs and sailed past a list that
      // contained none of them.
      for (const bad of ['resolved', 'fixed', 'verified', 'no longer affected', 'safe',
        'promot', 'raise', 'removes it']) {
        assert.ok(!new RegExp(bad, 'i').test(str), `"${bad}" overclaims in: ${str}`);
      }
    }
  });

  it('the page states that a park changes nothing measured', () => {
    // ⛔ COMMENT-STRIPPED. The raw-text version passed when both phrases were
    // deleted from the render and left behind in a `{/* */}` JSX comment — the
    // page's honesty sentence gone, only the prose remaining. This is the
    // `notificationChannels.js` trap (a scan reading a file's own prose as
    // evidence), which CLAUDE.md records biting the device-scope check too.
    const src = code('components/work/WorkQueueBoard.js');
    assert.match(src, /still counted in the band totals/i);
    assert.match(src, /still dispatched/i);
    // And the parked chip's own tooltip makes the same promise.
    assert.match(code('components/work/WorkQueueList.js'), /still alerted on/i);
  });
});
