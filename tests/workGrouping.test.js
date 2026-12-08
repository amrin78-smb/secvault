'use strict';

// tests/workGrouping.test.js
//
// Roadmap 89e, the root-cause GROUPING half (deferred out of v2.244.15 because
// it moves item keys, and those keys are also work_act_now's dispatch dedup
// identity).
//
// ⛔ THE PROPERTY THIS SUITE EXISTS FOR IS THE SAME ONE THE OWNERSHIP HALF HAD
// TO HOLD, REACHED FROM THE OTHER DIRECTION: grouping may never move an item
// between bands. Ownership could have promoted on a typed date; grouping could
// promote or demote by averaging the fields `bandFor()` reads. Both are
// refused structurally rather than carefully — here by PARTITIONING on
// (urgency, evidence) so a group is uniform in both by construction.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const ROOT = path.join(__dirname, '..');
const code = (p) => stripComments(fs.readFileSync(path.join(ROOT, p), 'utf8'));

const { groupByRootCause, GROUP_MIN_DEVICES, worstSeverity } = require('../lib/engines/workGrouping');
const { bandFor } = require('../lib/engines/workQueue');
const { isValidItemKey } = require('../lib/engines/workOwnershipData');

const SPEC = {
  keyPrefix: 'licence',
  title: ({ count, devices }) => `${count} licences across ${devices} firewalls`,
  why: ({ count, devices }) => `${count} over ${devices}`,
};

const it_ = (dev, over) => ({
  type: 'licence',
  key: `licence:${dev}`,
  title: `t-${dev}`,
  why: 'w', action: 'a', done: 'd',
  severity: 'high', urgency: 'now', evidence: 'reported',
  deviceIds: [dev], affects: [`FW-${dev}`], count: 1,
  magnitude: 1,
  href: '/lifecycle',
  ...over,
});

const many = (n, over) => Array.from({ length: n }, (_, i) => it_(`d${i}`, over));

describe('⛔ grouping may never move an item between bands', () => {
  it('partitions on (urgency, evidence) rather than averaging either', () => {
    const mixed = [
      ...many(3, { urgency: 'now', evidence: 'reported' }),
      ...many(3, { urgency: 'soon', evidence: 'reported' }),
    ].map((x, i) => ({ ...x, key: `licence:k${i}`, deviceIds: [`k${i}`], affects: [`FW${i}`] }));

    const out = groupByRootCause(mixed, SPEC);
    assert.equal(out.length, 2, 'two partitions, two items — never one blended item');
    const bands = out.map((o) => bandFor(o)).sort();
    assert.deepEqual(bands, ['act_now', 'scheduled'],
      'each group keeps the band its members were already in');
  });

  it('⛔ a group never lands in a band none of its members was in', () => {
    // The naive implementations both fail here: taking the WEAKEST evidence
    // demotes measured urgent work into `verify`, and taking the STRONGEST
    // promotes a guess into `act_now`, which this product forbids outright.
    for (const [urgency, evidence] of [
      ['now', 'measured'], ['now', 'reported'], ['soon', 'measured'],
      ['now', 'unmeasured'], ['soon', 'unmeasured'],
    ]) {
      const group = many(4, { urgency, evidence })
        .map((x, i) => ({ ...x, deviceIds: [`${urgency}${evidence}${i}`], affects: [`FW${i}`] }));
      const expected = bandFor(group[0]);
      const out = groupByRootCause(group, SPEC);
      assert.equal(out.length, 1, 'a uniform group collapses to one');
      assert.equal(bandFor(out[0]), expected,
        `(${urgency}, ${evidence}) must stay in ${expected}`);
    }
  });

  it('⛔ it carries urgency and evidence through UNCHANGED', () => {
    const out = groupByRootCause(many(4, { urgency: 'soon', evidence: 'unmeasured' })
      .map((x, i) => ({ ...x, deviceIds: [`u${i}`], affects: [`FW${i}`] })), SPEC);
    assert.equal(out[0].urgency, 'soon');
    assert.equal(out[0].evidence, 'unmeasured');
  });
});

describe('⛔ nothing is lost when rows collapse', () => {
  const group = [
    it_('a', { count: 3, deviceIds: ['a'], affects: ['FW-a'] }),
    it_('b', { count: 2, deviceIds: ['b'], affects: ['FW-b'] }),
    it_('c', { count: 5, deviceIds: ['c'], affects: ['FW-c'], severity: 'critical' }),
  ];
  const [g] = groupByRootCause(group, SPEC);

  it('counts SUM', () => assert.equal(g.count, 10));
  it('devices are unioned', () => assert.deepEqual([...g.deviceIds].sort(), ['a', 'b', 'c']));
  it('affects are unioned and sorted', () => assert.deepEqual(g.affects, ['FW-a', 'FW-b', 'FW-c']));
  it('⛔ severity is the WORST, because severity only ranks within a band', () => {
    assert.equal(g.severity, 'critical');
  });
  it('⛔ magnitude is FIREWALLS, never the item count and never the display count', () => {
    // CLAUDE.md records the mis-ranking this prevents: sorting on `count`
    // compared entitlements against firewalls against dropped datagrams.
    assert.equal(g.magnitude, 3, 'three firewalls');
    assert.notEqual(g.magnitude, g.count, 'ten entitlements is not ten firewalls');
  });
  it('⛔ the aggregation is DISCLOSED, so a grouped row cannot pass as a single one', () => {
    assert.equal(g.groupedFrom, 3);
  });
  it('a duplicate firewall across two items is counted ONCE', () => {
    const dup = groupByRootCause([
      it_('a', { count: 1, deviceIds: ['a'], affects: ['FW-a'] }),
      it_('a2', { count: 1, deviceIds: ['a'], affects: ['FW-a'] }),
      it_('b', { count: 1, deviceIds: ['b'], affects: ['FW-b'] }),
      it_('c', { count: 1, deviceIds: ['c'], affects: ['FW-c'] }),
    ], SPEC);
    assert.equal(dup[0].magnitude, 3, 'three distinct firewalls, four items');
  });
});

describe('⛔ the threshold, and what it protects', () => {
  // ⛔ INVERTED IN v2.244.20, DELIBERATELY. These used to assert that the group
  // DISSOLVES below GROUP_MIN_DEVICES. That is what made the key a function of
  // the DATA: 3 expired licences grouped, one renewal re-keyed the remaining
  // two, and notificationDispatch cleared `work:licence:fleet-now` as RESOLVED
  // while raising two fresh alerts for firewalls still expired. The threshold's
  // READABILITY reason was right and is kept — it now decides whether the title
  // NAMES or COUNTS, which no consumer keys on.
  it(`the group forms at ANY size, so the key never depends on membership`, () => {
    const two = [it_('a', { deviceIds: ['a'], affects: ['FW-A'] }),
                 it_('b', { deviceIds: ['b'], affects: ['FW-B'] })];
    const out = groupByRootCause(two, SPEC);
    assert.equal(out.length, 1, 'one group, not two per-device rows');
    assert.match(out[0].key, /^licence:fleet-/);
  });

  it(`⛔ below ${GROUP_MIN_DEVICES} firewalls the title NAMES them rather than counting`, () => {
    const two = [it_('a', { deviceIds: ['a'], affects: ['FW-A'] }),
                 it_('b', { deviceIds: ['b'], affects: ['FW-B'] })];
    const [g] = groupByRootCause(two, { ...SPEC, title: (a) => JSON.stringify(a.named) });
    assert.equal(g.title, 'true', 'named must be true below the threshold');
    const [h] = groupByRootCause(
      many(4).map((x, i) => ({ ...x, deviceIds: [`z${i}`], affects: [`FW${i}`] })),
      { ...SPEC, title: (a) => JSON.stringify(a.named) },
    );
    assert.equal(h.title, 'false', 'named must be false at or above it');
  });

  it('⛔ `named` counts FIREWALLS, not items', () => {
    // Four items naming two firewalls is still two firewalls to visit.
    const [g] = groupByRootCause([
      it_('a', { deviceIds: ['a'] }), it_('a2', { deviceIds: ['a'] }),
      it_('b', { deviceIds: ['b'] }), it_('b2', { deviceIds: ['b'] }),
    ], { ...SPEC, title: (a) => JSON.stringify(a.named) });
    assert.equal(g.title, 'true', 'two firewalls is below the threshold however many items say so');
  });

  it('an empty list and a junk list are handled without throwing', () => {
    assert.deepEqual(groupByRootCause([], SPEC), []);
    assert.deepEqual(groupByRootCause(null, SPEC), []);
    assert.equal(groupByRootCause([null, undefined], SPEC).length, 0);
  });
});

describe('⛔ the key stays usable by ownership AND by the dispatcher', () => {
  const [g] = groupByRootCause(many(4).map((x, i) => ({ ...x, deviceIds: [`q${i}`], affects: [`FW${i}`] })), SPEC);

  it('it carries the WHOLE partition — urgency AND evidence', () => {
    // ⛔ This test used to assert `g.key === 'licence:fleet-now'` and call that
    // "carries the partition". The partition is (urgency, evidence); the key
    // was urgency alone, so the exact collision the title names was the one it
    // could not see — and the test encoded the bug rather than catching it.
    const [s] = groupByRootCause(many(4, { urgency: 'soon' })
      .map((x, i) => ({ ...x, deviceIds: [`r${i}`], affects: [`FW${i}`] })), SPEC);
    assert.notEqual(g.key, s.key, 'two urgencies must not share a key');

    // Same urgency, different EVIDENCE — which bandFor() reads, so these land
    // in two different BANDS. This is the pair that collided.
    const measured = groupByRootCause(many(4, { urgency: 'now', evidence: 'measured' })
      .map((x, i) => ({ ...x, deviceIds: [`m${i}`], affects: [`FW${i}`] })), SPEC);
    const unmeasured = groupByRootCause(many(4, { urgency: 'now', evidence: 'unmeasured' })
      .map((x, i) => ({ ...x, deviceIds: [`u${i}`], affects: [`FW${i}`] })), SPEC);
    assert.notEqual(
      measured[0].key, unmeasured[0].key,
      'act_now and verify groups sharing one key would share a work_item_state row, '
      + 'share a checkbox, and let the dispatcher alert only the first of them',
    );
  });

  it('⛔ it is a key work_item_state will accept — otherwise a group cannot be OWNED', () => {
    assert.ok(isValidItemKey(g.key), `${g.key} must pass the ownership key allow-list`);
  });

  it('⛔ it is STABLE as membership changes — INCLUDING ACROSS THE THRESHOLD', () => {
    // ⛔ The old version compared 5 against 4, both ABOVE GROUP_MIN_DEVICES,
    // where the key was a constant. The one membership change that mattered —
    // crossing the threshold, which is the renewal this feature's own comment
    // uses as its example — was untested, and it was the case that broke.
    const keyAt = (n) => groupByRootCause(
      many(n).map((x, i) => ({ ...x, deviceIds: [`s${i}`], affects: [`FW${i}`] })), SPEC,
    )[0].key;
    const keys = [5, 4, 3, 2, 1].map(keyAt);
    assert.equal(new Set(keys).size, 1,
      `a firewall leaving must not churn the key at ANY size (got ${JSON.stringify(keys)}) — `
      + 'a changed key makes the dispatcher clear a live act_now alert as RESOLVED and raise '
      + 'fresh ones for firewalls whose licences are still expired');
  });
});

describe('⛔ only the two licence sources group, and the refusals are enforced', () => {
  const src = code('lib/engines/workQueueData.js');

  it('the licence gather groups both its halves', () => {
    assert.match(src, /groupByRootCause\(xs, EXPIRING_SPEC\(truncated\)\)/);
    assert.match(src, /groupByRootCause\(xs, UNKNOWN_SPEC\(truncated\)\)/);
  });

  it('⛔ exactly TWO call sites — a third source grouping is a product decision', () => {
    // Measured 2026-12-06 on production: of the five types that LOOK
    // fragmented, only the two licence ones are one job fragmented N ways.
    // rule_cleanup is per-firewall by deliberate design, compliance is already
    // grouped by check, and coverage_gap carries different first steps behind
    // one type. See lib/engines/workGrouping.js for each refusal.
    const calls = (src.match(/groupByRootCause\(/g) || []).length;
    assert.equal(calls, 2, `expected 2 grouping call sites, found ${calls}`);
  });

  it('⛔ the three refusals are DATA with a reason each, not prose', () => {
    // ⛔ THIS ASSERTION IS WHY `GROUPING_REFUSED` EXISTS. Its first draft read
    // the module's SOURCE for the three type names — and `code()` strips
    // comments, so it failed, correctly: the reasons were only in a comment
    // block, and a comment cannot be checked. Making them an exported frozen
    // object turned a note into a decision a build can hold.
    const { GROUPING_REFUSED } = require('../lib/engines/workGrouping');
    assert.deepEqual(Object.keys(GROUPING_REFUSED).sort(),
      ['compliance', 'coverage_gap', 'rule_cleanup']);
    for (const [type, reason] of Object.entries(GROUPING_REFUSED)) {
      assert.ok(typeof reason === 'string' && reason.length > 80,
        `${type} needs a real reason, not a placeholder`);
      assert.match(reason, /[Mm]easured|DECISION|already grouped|FIRST STEPS/,
        `${type}'s reason must rest on a measurement or a named decision`);
    }
  });

  it('⛔ a refused type may not also be grouped — the two cannot contradict', () => {
    const { GROUPING_REFUSED } = require('../lib/engines/workGrouping');
    // The grouping call sites name their prefix; a refused TYPE must not appear
    // as a keyPrefix anywhere in the gather.
    for (const type of Object.keys(GROUPING_REFUSED)) {
      assert.ok(!new RegExp(`keyPrefix:\\s*'${type}'`).test(src),
        `${type} is listed as refused and is being grouped — pick one`);
    }
  });

  it('⛔ CAP BEFORE GROUP — the disclosure compares DEVICE rows', () => {
    // Grouping first would hand withCap a two-item list to compare against a
    // sixteen-device COUNT, and the banner would read "showing 2 of 16" over a
    // complete queue. A truncation banner that cries wolf is spent.
    const capAt = src.indexOf('await withCap(expiringItems');
    const groupAt = src.indexOf('groupByRootCause(xs, EXPIRING_SPEC');
    assert.ok(capAt > 0 && groupAt > 0);
    assert.ok(capAt < groupAt, 'withCap must run before the grouping it wraps');
    assert.match(src, /function mapCapped\(capped, fn\)/,
      'the transform must go through mapCapped, which preserves truncatedFrom');
  });

  it('⛔ a truncated group says "at least" rather than printing a capped count as whole', () => {
    assert.match(src, /atLeast\(truncated\)/);
    assert.match(src, /const atLeast = \(t\) => \(t \? 'at least ' : ''\)/);
  });

  it('⛔ the per-firewall breakdown COUNTS the remainder rather than dropping it', () => {
    assert.match(src, /and \$\{rest\} more firewall/);
  });
});

describe('worstSeverity', () => {
  it('ranks the documented order', () => {
    assert.equal(worstSeverity([{ severity: 'low' }, { severity: 'critical' }, { severity: 'medium' }]), 'critical');
    assert.equal(worstSeverity([{ severity: 'info' }, { severity: 'low' }]), 'low');
  });
  it('⛔ an unrecognised severity contributes nothing rather than winning', () => {
    assert.equal(worstSeverity([{ severity: 'nonsense' }, { severity: 'medium' }]), 'medium');
  });
  it('an entirely unrecognised group keeps the first value rather than inventing one', () => {
    assert.equal(worstSeverity([{ severity: 'nonsense' }]), 'nonsense');
  });
});

describe('⛔ a grouped row discloses itself on screen', () => {
  it('the board renders groupedFrom, hueless, on the CLOSED row', () => {
    const ui = code('components/work/WorkQueueList.js');
    assert.match(ui, /item\.groupedFrom > 1 \? \(/,
      'a grouped item must be distinguishable from a single one without expanding it');
    // ⛔ Inside <summary>, i.e. on the collapsed row — not behind the click.
    const sum = ui.slice(ui.indexOf('<summary>'), ui.indexOf('</summary>'));
    assert.match(sum, /groupedFrom/,
      'the marker must be on the closed row, where the scan happens');
    // ⛔ Hueless: an aggregation is not a severity.
    const at = ui.indexOf('item.groupedFrom > 1');
    const block = ui.slice(at, at + 700);
    assert.doesNotMatch(block, /--sev-|--red|--orange|--yellow|--tint-danger/,
      'a grouping marker may not borrow a severity colour');
  });
});
