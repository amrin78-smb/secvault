'use strict';
// Pins lib/engines/workQueue.js and buildWorkQueueAnswer — the single ranked
// feed across every engine (Phase 3).
//
// ⛔ THIS FEATURE HAS EXACTLY TWO WAYS TO FAIL, and both produce a page that
// looks better than the truth:
//
//   1. EVERYTHING BECOMES URGENT. CLAUDE.md already records this outcome from
//      the rejected `log_hit` definition, which would have moved ~all 155
//      assessments to patch_now: "a queue where everything is urgent has no
//      prioritisation left". The guard is that `act_now` is a claim about
//      EVIDENCE — an item SecVault could not measure may never enter it,
//      however loudly its source declares itself urgent.
//
//   2. A FAILED SOURCE MAKES THE QUEUE LOOK CLEAN. If the compliance query
//      throws and the queue simply renders five fewer items, it is shortest and
//      most reassuring at precisely the moment it is least trustworthy. This is
//      the codebase's oldest bug — a failed read recorded as an affirmative
//      value — applied to the to-do list itself.
//
// The third rule worth pinning is that `verify` is a REAL band, not a bin. The
// items in it (a licence expiry that would not parse, a firewall that cannot be
// collected from) are the ones every competing product silently drops, and a
// firewall SecVault cannot read otherwise looks like the healthiest device on
// the fleet because it contributes no findings to anything.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const {
  bandFor, rankItems, summarise, WORK_BANDS, magnitudeOf,
} = require('../lib/engines/workQueue');
const {
  groupBy,
  withCap,
  combineCapped,
  runSource,
  tunnelStatusOf,
  gatherWorkQueue,
  gatherCoverageGaps,
  NEVER_ACT_NOW_SOURCES,
  gatherPatchNow,
  gatherConfigDiffs,
  gatherLicences,
  gatherRuleCleanup,
  gatherTunnelsDown,
  gatherCollectionGaps,
  gatherSegmentation,
  gatherIngestDrops,
  gatherApplications,
  PER_SOURCE_CAP,
  TUNNEL_STATE_FRESH_HOURS,
} = require('../lib/engines/workQueueData');
const { buildWorkQueueAnswer } = require('../lib/answers');

// A pool stub, per tests/README.md: returns canned rows and records the SQL it
// was handed, so a query's ORDER BY and predicate can be asserted without a
// database. `queue` is consumed one result per query() call, in order.
function stubPool(queue) {
  const seen = [];
  const results = queue.slice();
  return {
    sql: seen,
    async query(text, params) {
      seen.push({ text, params });
      const next = results.shift();
      if (next instanceof Error) throw next;
      return { rows: next === undefined ? [] : next };
    },
  };
}

const item = (over) => ({
  type: 'cve',
  key: 'k',
  title: 't',
  severity: 'high',
  urgency: 'soon',
  evidence: 'reported',
  count: 1,
  deviceIds: ['d1'],
  ...over,
});

describe('banding', () => {
  it('measured + urgent is act_now', () => {
    assert.equal(bandFor(item({ evidence: 'measured', urgency: 'now' })), 'act_now');
  });

  it('reported + urgent is still act_now', () => {
    // A KEV-listed CVE on an affected version is the vendor's word plus our
    // version match. That is enough to act on; it is not a measurement.
    assert.equal(bandFor(item({ evidence: 'reported', urgency: 'now' })), 'act_now');
  });

  it('non-urgent is scheduled', () => {
    assert.equal(bandFor(item({ evidence: 'measured', urgency: 'soon' })), 'scheduled');
  });

  it('⛔ UNMEASURED CAN NEVER BE act_now, however urgent the source says it is', () => {
    // The load-bearing line. A source cannot promote a guess by declaring it
    // urgent — `act_now` is a claim about evidence we do not have.
    assert.equal(bandFor(item({ evidence: 'unmeasured', urgency: 'now' })), 'verify');
    assert.equal(bandFor(item({ evidence: 'unmeasured', urgency: 'soon' })), 'verify');
  });

  it('⛔ an unknown or missing evidence value fails CLOSED to verify', () => {
    // Never fall through to act_now on a typo.
    assert.equal(bandFor(item({ evidence: undefined })), 'verify');
    assert.equal(bandFor(item({ evidence: 'probably' })), 'verify');
    assert.equal(bandFor({}), 'verify');
    assert.equal(bandFor(null), 'verify');
  });
});

describe('ranking', () => {
  it('orders by band first', () => {
    const ranked = rankItems([
      item({ key: 'c', evidence: 'unmeasured' }),
      item({ key: 'b', evidence: 'measured', urgency: 'soon' }),
      item({ key: 'a', evidence: 'measured', urgency: 'now' }),
    ]);
    assert.deepEqual(ranked.map((r) => r.band), ['act_now', 'scheduled', 'verify']);
  });

  it('orders by severity inside a band', () => {
    const ranked = rankItems([
      item({ key: 'low', severity: 'low', urgency: 'now', evidence: 'measured' }),
      item({ key: 'crit', severity: 'critical', urgency: 'now', evidence: 'measured' }),
    ]);
    assert.equal(ranked[0].key, 'crit');
  });

  it('an item spanning more firewalls outranks one of the same kind on fewer', () => {
    const ranked = rankItems([
      item({ key: 'small', magnitude: 3, urgency: 'soon', evidence: 'measured' }),
      item({ key: 'big', magnitude: 90, urgency: 'soon', evidence: 'measured' }),
    ]);
    assert.equal(ranked[0].key, 'big');
  });

  it('falls back to the deviceIds length when a source supplied no magnitude', () => {
    const ranked = rankItems([
      item({ key: 'one', urgency: 'soon', evidence: 'measured', deviceIds: ['d1'] }),
      item({ key: 'three', urgency: 'soon', evidence: 'measured', deviceIds: ['d1', 'd2', 'd3'] }),
    ]);
    assert.equal(ranked[0].key, 'three');
  });

  it('⛔ a huge DISPLAY count does not outrank anything — `count` is not one unit', () => {
    // The live incident: 324,875 dropped syslog datagrams. `count` means
    // dropped datagrams there, affected firewalls for a CVE, entitlements for a
    // licence and permitting rules for a segmentation violation — so while the
    // sort read `count`, the ingest item pinned itself permanently above every
    // other high-severity item, purely because syslog is counted in bigger
    // numbers than firewalls are. Ranking is on `magnitude`, which is always
    // "how many firewalls is this about".
    const ranked = rankItems([
      item({ key: 'ingest', title: 'A', count: 324875, magnitude: 1, urgency: 'now', evidence: 'measured' }),
      item({ key: 'cve', title: 'B', count: 3, magnitude: 3, urgency: 'now', evidence: 'measured' }),
    ]);
    assert.equal(ranked[0].key, 'cve');
  });

  it('⛔ an item with no magnitude falls back to 1, NEVER to its display count', () => {
    // The fallback is where the bug would silently return: an item that omits
    // magnitude must not be allowed to borrow its display count and start
    // winning again.
    assert.equal(magnitudeOf({ count: 324875 }), 1);
    assert.equal(magnitudeOf({ count: 99, deviceIds: [] }), 1);
    assert.equal(magnitudeOf({ magnitude: 0, deviceIds: ['a', 'b'] }), 2);
    assert.equal(magnitudeOf({ magnitude: 'x', count: 50 }), 1);
    assert.equal(magnitudeOf(null), 1);
    // Duplicated device ids are one firewall, not two.
    assert.equal(magnitudeOf({ deviceIds: ['d1', 'd1', null] }), 1);
  });

  it('⛔ is STABLE across identical inputs', () => {
    // A queue that reorders itself between refreshes destroys the one thing a
    // queue is for. Two items alike in every rank key fall back to the title.
    const mk = () => [
      item({ key: 'z', title: 'Zebra', urgency: 'soon', evidence: 'measured' }),
      item({ key: 'a', title: 'Apple', urgency: 'soon', evidence: 'measured' }),
    ];
    assert.deepEqual(rankItems(mk()).map((r) => r.title), rankItems(mk()).map((r) => r.title));
    assert.equal(rankItems(mk())[0].title, 'Apple');
  });

  it('does not mutate its input', () => {
    const input = [item({ key: 'x' })];
    rankItems(input);
    assert.equal(input[0].band, undefined);
  });

  it('survives junk', () => {
    assert.deepEqual(rankItems(null), []);
    assert.deepEqual(rankItems([null, undefined]), []);
  });
});

describe('⛔ a failed source is never silently zero', () => {
  it('counts and names failed sources', () => {
    const s = summarise([], [
      { key: 'cve', ok: true },
      { key: 'compliance', ok: false, error: 'relation does not exist' },
    ]);
    assert.equal(s.sourcesFailed, 1);
    assert.equal(s.sourcesTotal, 2);
    assert.deepEqual(s.failedSources, [{ key: 'compliance', error: 'relation does not exist' }]);
  });

  it('⛔ REFUSES an all-clear when a source failed, even with an empty queue', () => {
    // The most dangerous sentence this page can print. An operator who reads
    // "nothing outstanding" closes the tab.
    const a = buildWorkQueueAnswer(summarise([], [
      { key: 'cve', ok: true },
      { key: 'compliance', ok: false, error: 'boom' },
    ]));
    assert.notEqual(a.tone, 'ok');
    assert.match(a.lead + ' ' + a.sentence, /could not be built|not a complete picture/);
    assert.match(a.coverage, /could not be read/);
  });

  it('allows the all-clear only when every source ran and nothing is unverifiable', () => {
    const a = buildWorkQueueAnswer(summarise([], [{ key: 'cve', ok: true }]));
    assert.equal(a.tone, 'ok');
    assert.equal(a.coverage, null);
    assert.match(a.lead, /Nothing is outstanding/);
  });

  it('⛔ REFUSES an all-clear while anything sits in verify', () => {
    const items = rankItems([item({ evidence: 'unmeasured' })]);
    const a = buildWorkQueueAnswer(summarise(items, [{ key: 'licence', ok: true }]));
    assert.notEqual(a.tone, 'ok');
    assert.match(a.coverage, /cannot verify/);
  });
});

describe('the summary', () => {
  it('counts each band and de-duplicates devices across items', () => {
    const items = rankItems([
      item({ key: 'a', urgency: 'now', evidence: 'measured', deviceIds: ['d1'] }),
      item({ key: 'b', urgency: 'soon', evidence: 'measured', deviceIds: ['d1', 'd2'] }),
      item({ key: 'c', evidence: 'unmeasured', deviceIds: ['d2'] }),
    ]);
    const s = summarise(items, []);
    assert.equal(s.total, 3);
    assert.equal(s.act_now, 1);
    assert.equal(s.scheduled, 1);
    assert.equal(s.verify, 1);
    assert.equal(s.deviceCount, 2);
  });

  it('leads with the act_now count when there is one', () => {
    const items = rankItems([
      item({ key: 'a', urgency: 'now', evidence: 'measured' }),
      item({ key: 'b', urgency: 'soon', evidence: 'measured' }),
    ]);
    const a = buildWorkQueueAnswer(summarise(items, [{ key: 'x', ok: true }]));
    assert.equal(a.tone, 'critical');
    assert.match(a.lead, /1 item needs attention now/);
    assert.match(a.sentence, /1 more scheduled/);
  });

  it('never throws on junk', () => {
    for (const bad of [null, undefined, {}, { act_now: 'x' }]) {
      const a = buildWorkQueueAnswer(bad);
      assert.equal(typeof a.sentence, 'string');
    }
    assert.equal(summarise(null, null).total, 0);
  });

  it('the three bands are the documented three', () => {
    assert.deepEqual(WORK_BANDS, ['act_now', 'scheduled', 'verify']);
  });
});

describe('⛔ a cap that bit is disclosed', () => {
  it('carries the shown/total through the summary', () => {
    // Live on the first run: 74 critical/high compliance failures existed, the
    // cap returned 50, and the page reported nothing. A truncated list looks
    // complete, which makes this the more insidious of the two ways the queue
    // can be shorter than the truth.
    const s = summarise([], [{ key: 'compliance', ok: true, count: 50, truncatedFrom: 74 }]);
    assert.equal(s.sourcesTruncated, 1);
    assert.deepEqual(s.truncatedSources, [{ key: 'compliance', shown: 50, of: 74 }]);
  });

  it('says so in the coverage line, with the real numbers', () => {
    const a = buildWorkQueueAnswer(
      summarise([], [{ key: 'compliance', ok: true, count: 50, truncatedFrom: 74 }])
    );
    assert.match(a.coverage, /only 50 of 74 compliance items are listed/);
  });

  it('⛔ still discloses the cap when even the count failed', () => {
    const a = buildWorkQueueAnswer(
      summarise([], [{ key: 'cve', ok: true, count: 50, truncatedFrom: 'unknown' }])
    );
    assert.match(a.coverage, /more work than is listed here/);
  });

  it('an uncapped source reports no truncation', () => {
    const s = summarise([], [{ key: 'cve', ok: true, count: 3, truncatedFrom: null }]);
    assert.equal(s.sourcesTruncated, 0);
  });
});

describe('⛔ grouping — an item is a decision, not a fact', () => {
  // These assert the SHAPE the gathers must produce, because the rule is easy
  // to state and was missed on the first pass: one compliance check failing on
  // five firewalls shipped as five items repeating an identical remediation,
  // which is precisely the wall of duplicated prose a queue exists to replace.
  it('a grouped item keeps every affected device in deviceIds', () => {
    const grouped = item({
      key: 'compliance:any-any',
      count: 5,
      deviceIds: ['d1', 'd2', 'd3', 'd4', 'd5'],
      urgency: 'now',
      evidence: 'measured',
      severity: 'critical',
    });
    const s = summarise(rankItems([grouped]), []);
    assert.equal(s.total, 1, 'one decision, not five');
    assert.equal(s.deviceCount, 5, 'but the scope is not lost');
  });

  it('a grouped item outranks a smaller one of the same severity', () => {
    // Breadth has to stay visible in the ordering after aggregation — but as
    // the FIREWALL count, which is the one unit every source shares.
    const ranked = rankItems([
      item({
        key: 'one', count: 1, magnitude: 1, urgency: 'now', evidence: 'measured', severity: 'critical',
      }),
      item({
        key: 'five', count: 5, magnitude: 5, urgency: 'now', evidence: 'measured', severity: 'critical',
      }),
    ]);
    assert.equal(ranked[0].key, 'five');
  });
});

// ────────────────────────────────────────────────────────────────────────────
// THE GATHER HALF (lib/engines/workQueueData.js).
//
// ⛔ These were unreachable from a test until the module exported them, and
// three real bugs were living in exactly the functions it did not export: a
// non-deterministic group cut, a cap that announced "showing 50 of 50", and one
// device's fixed version printed as the instruction for every device in a
// group. "It needs a pool" is not a reason to leave logic untested — the pool
// is a stub that returns canned rows.
// ────────────────────────────────────────────────────────────────────────────

describe('groupBy — one decision, not one row', () => {
  it('collapses rows sharing a key and hands the whole group to the merge', () => {
    const out = groupBy(
      [{ k: 'a', d: 1 }, { k: 'b', d: 2 }, { k: 'a', d: 3 }],
      (x) => x.k,
      (group) => ({ key: group[0].k, n: group.length, ds: group.map((g) => g.d) })
    );
    assert.equal(out.length, 2);
    assert.deepEqual(out[0], { key: 'a', n: 2, ds: [1, 3] });
  });

  it('preserves first-seen key order, so the merge output is deterministic', () => {
    const out = groupBy([{ k: 'z' }, { k: 'a' }, { k: 'z' }], (x) => x.k, (g) => g[0].k);
    assert.deepEqual(out, ['z', 'a']);
  });
});

describe('⛔ withCap — a cap is disclosed only when something is actually hidden', () => {
  const items = (n) => Array.from({ length: n }, (_, i) => ({ key: `i${i}` }));

  it('a short list is returned untouched and never runs the count', async () => {
    let counted = false;
    const out = await withCap(items(3), async () => { counted = true; return { rows: [{ n: 99 }] }; });
    assert.ok(Array.isArray(out));
    assert.equal(out.length, 3);
    assert.equal(counted, false, 'the COUNT costs a query and is only worth it when the cap bit');
  });

  it('⛔ exactly at the cap with a true total of exactly the cap is NOT truncated', async () => {
    // The false positive: the old guard was `items.length < PER_SOURCE_CAP`, so
    // 50 items out of a true 50 reported "showing 50 of 50" and lit the
    // truncation banner over a list with nothing missing from it. A banner that
    // cries wolf is spent by the first time it is right.
    const out = await withCap(items(PER_SOURCE_CAP), async () => ({ rows: [{ n: PER_SOURCE_CAP }] }));
    assert.ok(Array.isArray(out), 'no truncation envelope');
    assert.equal(out.length, PER_SOURCE_CAP);
  });

  it('reports the real total when the cap genuinely cut the list', async () => {
    const out = await withCap(items(PER_SOURCE_CAP), async () => ({ rows: [{ n: 74 }] }));
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 74);
  });

  it('⛔ still discloses the cap when the COUNT itself failed', async () => {
    // Losing the number is tolerable; losing the disclosure is not.
    const out = await withCap(items(PER_SOURCE_CAP), async () => { throw new Error('boom'); });
    assert.equal(out.truncatedFrom, 'unknown');
    assert.equal(out.items.length, PER_SOURCE_CAP);
  });

  it('⛔ discloses rather than trusting a COUNT that came back unusable', async () => {
    // A NULL/absent/NaN count is not a measurement of zero rows hidden.
    for (const bad of [[], [{ n: null }], [{ n: 'plenty' }]]) {
      const out = await withCap(items(PER_SOURCE_CAP), async () => ({ rows: bad }));
      assert.equal(out.truncatedFrom, 'unknown');
    }
  });

  it('slices the list itself, so an over-cap in-memory list is both cut AND disclosed', async () => {
    const out = await withCap(items(63), async () => ({ rows: [{ n: 63 }] }));
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 63);
  });
});

describe('combineCapped — a source that asks two questions', () => {
  it('returns a plain array when neither half was cut', () => {
    const out = combineCapped([[{ a: 1 }], [{ b: 2 }]]);
    assert.ok(Array.isArray(out));
    assert.equal(out.length, 2);
  });

  it('⛔ a cut in EITHER half truncates the whole source, and the total covers both', () => {
    const out = combineCapped([
      { items: [{ a: 1 }], truncatedFrom: 60 },
      [{ b: 2 }, { b: 3 }],
    ]);
    assert.equal(out.items.length, 3);
    assert.equal(out.truncatedFrom, 62, '60 truncated + 2 complete');
  });

  it('⛔ an uncountable half makes the combined total unknown, never a short sum', () => {
    // A sum quietly missing a term reads as exact and is not.
    const out = combineCapped([
      { items: [{ a: 1 }], truncatedFrom: 'unknown' },
      { items: [{ b: 2 }], truncatedFrom: 12 },
    ]);
    assert.equal(out.truncatedFrom, 'unknown');
  });
});

describe('runSource — a throw is reported, never an empty list', () => {
  it('reports ok:false with the message', async () => {
    const out = await runSource('compliance', async () => { throw new Error('relation does not exist'); });
    assert.equal(out.ok, false);
    assert.equal(out.items.length, 0);
    assert.equal(out.error, 'relation does not exist');
  });

  it('carries truncatedFrom through from a capped gather', async () => {
    const out = await runSource('cve', async () => ({ items: [1, 2], truncatedFrom: 74 }));
    assert.equal(out.ok, true);
    assert.equal(out.count, 2);
    assert.equal(out.truncatedFrom, 74);
  });

  it('accepts a plain array and reports no truncation', async () => {
    const out = await runSource('cve', async () => [1, 2, 3]);
    assert.deepEqual([out.ok, out.count, out.truncatedFrom], [true, 3, null]);
  });
});

describe('the CVE source', () => {
  const cveRow = (over) => ({
    cve_id: 'CVE-2026-1', title: 't', cvss_score: 9.8, kev_listed: false, vendor: 'paloalto',
    device_id: 'd1', device_name: 'FW-1', asset_criticality: 'normal',
    log_hit: null, config_applies: 'yes', fixed_in: '11.1.4-h1',
    ...over,
  });

  it('⛔ orders on a UNIQUE tail, so the row cut cannot vary between refreshes', async () => {
    // kev_listed and cvss_score tie across whole blocks of rows, and the rows
    // are GROUPED after the LIMIT — so a plan-dependent cut moved devices in
    // and out of a CVE's group and rewrote the item's own title ("on 3
    // firewalls" / "on 2 firewalls") between two loads of the same page.
    const pool = stubPool([[cveRow()]]);
    await gatherPatchNow(pool);
    assert.match(pool.sql[0].text, /ORDER BY[\s\S]*a\.cve_id, d\.name/);
  });

  it('groups per CVE and carries every device, with magnitude in firewalls', async () => {
    const pool = stubPool([[
      cveRow({ device_id: 'd1', device_name: 'FW-1' }),
      cveRow({ device_id: 'd2', device_name: 'FW-2' }),
      cveRow({ device_id: 'd3', device_name: 'FW-3' }),
    ]]);
    const out = await gatherPatchNow(pool);
    assert.equal(out.length, 1, 'one patch decision');
    assert.equal(out[0].count, 3);
    assert.equal(out[0].magnitude, 3);
    assert.deepEqual(out[0].deviceIds, ['d1', 'd2', 'd3']);
  });

  it('names the fixed version when every device in the group shares one', async () => {
    const pool = stubPool([[
      cveRow({ fixed_in: '11.1.4-h1' }),
      cveRow({ device_id: 'd2', fixed_in: '11.1.4-h1' }),
    ]]);
    const out = await gatherPatchNow(pool);
    assert.equal(out[0].action, 'Upgrade to 11.1.4-h1.');
  });

  it('⛔ REFUSES to print one device’s fixed version as the instruction for all of them', async () => {
    // `fixed_in` is per-assessment. Two firewalls on different maintenance
    // branches are legitimately fixed by different releases, and printing
    // group[0]'s value told the operator of the 11.1 box to DOWNGRADE it, in a
    // sentence that sounded certain.
    const pool = stubPool([[
      cveRow({ device_id: 'd1', fixed_in: '10.1.14-h2' }),
      cveRow({ device_id: 'd2', fixed_in: '11.1.4-h1' }),
    ]]);
    const out = await gatherPatchNow(pool);
    assert.match(out[0].action, /differ by device/);
    assert.match(out[0].action, /10\.1\.14-h2/);
    assert.match(out[0].action, /11\.1\.4-h1/);
  });

  it('⛔ a group where only SOME devices have a recorded fix is also a mixture', async () => {
    const pool = stubPool([[
      cveRow({ device_id: 'd1', fixed_in: '11.1.4-h1' }),
      cveRow({ device_id: 'd2', fixed_in: null }),
    ]]);
    const out = await gatherPatchNow(pool);
    assert.match(out[0].action, /differ by device/);
    assert.match(out[0].action, /no recorded fixed version/);
  });

  it('says so plainly when no device has a recorded fix', async () => {
    const pool = stubPool([[cveRow({ fixed_in: null }), cveRow({ device_id: 'd2', fixed_in: null })]]);
    const out = await gatherPatchNow(pool);
    assert.match(out[0].action, /No fixed version is recorded/);
  });

  it('⛔ discloses its cap — it was the one grouping source that never did', async () => {
    const many = Array.from({ length: 60 }, (_, i) => cveRow({ cve_id: `CVE-2026-${i}` }));
    const pool = stubPool([many, [{ n: 60 }]]);
    const out = await gatherPatchNow(pool);
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 60);
    assert.match(pool.sql[1].text, /count\(DISTINCT a\.cve_id\)/, 'counted in the unit the items are in');
  });
});

describe('the config-diff source', () => {
  const diffRow = (i) => ({
    id: `diff-${i}`, detected_at: '2026-09-01T00:00:00Z', change_summary: 's',
    device_id: `d${i}`, device_name: `FW-${i}`,
  });

  it('⛔ discloses its cap instead of ending the backlog at 50 in silence', async () => {
    const pool = stubPool([Array.from({ length: PER_SOURCE_CAP }, (_, i) => diffRow(i)), [{ n: 137 }]]);
    const out = await gatherConfigDiffs(pool);
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 137);
  });

  it('breaks the detected_at tie on the row id', async () => {
    const pool = stubPool([[diffRow(1)]]);
    await gatherConfigDiffs(pool);
    assert.match(pool.sql[0].text, /ORDER BY cd\.detected_at DESC, cd\.id/);
  });

  it('one unreviewed change is one firewall, whatever it contains', async () => {
    const pool = stubPool([[diffRow(1)]]);
    const out = await gatherConfigDiffs(pool);
    assert.equal(out[0].magnitude, 1);
  });
});

describe('the licence source', () => {
  it('⛔ ranks on firewalls, not on the entitlement count it displays', async () => {
    const pool = stubPool([
      [{ device_id: 'd1', device_name: 'ITC-SK', within_horizon: 11, expired: 1, soonest: '2026-09-20' }],
      [],
    ]);
    const out = await gatherLicences(pool);
    assert.equal(out[0].count, 1, 'the display count is the expired entitlements');
    assert.equal(out[0].magnitude, 1, 'but the item is about one firewall');
  });

  it('⛔ discloses a cap in EITHER half, and totals both', async () => {
    const expiring = Array.from({ length: PER_SOURCE_CAP }, (_, i) => ({
      device_id: `d${i}`, device_name: `FW-${i}`, within_horizon: 2, expired: 0, soonest: '2026-09-20',
    }));
    const pool = stubPool([expiring, [{ device_id: 'u1', device_name: 'FW-U', n: 4 }], [{ n: 71 }]]);
    const out = await gatherLicences(pool);

    // ⛔ THE DISCLOSURE IS THIS TEST'S SUBJECT AND IS UNCHANGED BY GROUPING.
    // The cap is still decided on DEVICE rows (see mapCapped), so the total is
    // still the exact sum of both halves.
    assert.equal(out.truncatedFrom, 72, '71 expiring-device total + 1 uncapped unknown-expiry device');

    // ⛔ THE ITEM COUNT CHANGED, AND THAT IS ROADMAP 89e WORKING RATHER THAN A
    // REGRESSION. The 50 capped expiring rows all share (urgency, evidence) so
    // they collapse to ONE fleet item; the unknown half has a single firewall,
    // which is below GROUP_MIN_DEVICES and so stays as its own per-device row.
    assert.equal(out.items.length, 2, 'one grouped expiring item + one ungrouped unknown item');
    const grouped = out.items.find((i) => i.groupedFrom);
    assert.equal(grouped.groupedFrom, PER_SOURCE_CAP, 'it stands for all 50 capped rows');

    // ⛔ AND A GROUP BUILT FROM A CAPPED SET MAY NOT PRINT ITS COUNT AS IF IT
    // WERE THE WHOLE FLEET. Without this the title would read "100 licences
    // expiring across 50 firewalls" over a set that was cut at 50 of 71.
    assert.match(grouped.title, /^at least /,
      'a truncated group must hedge its own headline number');
    assert.match(grouped.why, /cap bit before this was grouped/,
      'and say why, in the item itself rather than only in the page banner');
  });

  it('an unparseable expiry is unmeasured, so it lands in verify', async () => {
    const pool = stubPool([[], [{ device_id: 'd1', device_name: 'FW-1', n: 44 }]]);
    const out = await gatherLicences(pool);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
  });
});

describe('the rule-cleanup source', () => {
  // ⛔ A ROW DEFAULTS TO A **COMPLETE** RULESET (v2.247.0). The gather now projects
  // devices.last_rules_partial, and the item is graded `unmeasured` when the
  // ruleset is stale OR incomplete. Left undefined this reads as NULL —
  // completeness never measured — which correctly demotes every fixture,
  // including the ones whose whole point is the MEASURED path.
  const cleanupRow = (over) => ({
    device_id: 'd1', device_name: 'TSR-TL', n: 2, unused: 0, shadow: 2, redundant: 0,
    rules_partial: false, rules_partial_reason: null, ...over,
  });

  it('⛔ does NOT claim measured-zero backing for a device with no unused rules', async () => {
    // Live: TSR-TL has 2 shadowed rules and 0 unused ones, and this item stated
    // "every 'never used' rule here is backed by a measured zero hit count"
    // about no rules at all. An evidence claim attached to an empty set teaches
    // the reader that the sentence is boilerplate — so they discount it next
    // time, over 89 rules where it is true and load-bearing.
    const pool = stubPool([[cleanupRow()]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /2 shadowed/);
    assert.doesNotMatch(out[0].why, /never used/);
    assert.doesNotMatch(out[0].why, /measured zero/);
  });

  it('makes the claim when there ARE unused rules behind it', async () => {
    const pool = stubPool([[cleanupRow({ n: 132, unused: 89, shadow: 43 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /89 never used/);
    assert.match(out[0].why, /measured zero hit count/);
  });

  it('⛔ discloses its cap, counted in devices — the unit its items are in', async () => {
    const many = Array.from(
      { length: PER_SOURCE_CAP },
      (_, i) => cleanupRow({ device_id: `d${i}`, device_name: `FW-${i}` })
    );
    const pool = stubPool([many, [{ n: 58 }]]);
    const out = await gatherRuleCleanup(pool);
    assert.equal(out.truncatedFrom, 58);
  });

  // ⛔ THE RULESET AGE, AND WHY THIS ITEM MAY NOT PRESENT AS ACTIONABLE WITHOUT IT.
  // Measured on production 2026-12-01: TSR_EKC last yielded a successful rules
  // pull on 2026-08-25 (98 days) and TSR-TL on 2026-09-11 (80), while BOTH were
  // still logging over a million events a day — live firewalls whose management
  // SSH had been refused for three months. So this item read "Clean up 22 rules
  // … backed by a measured zero hit count" about a rulebase nobody had read
  // since August, beside a `verify` item in the same queue saying that firewall's
  // findings were 116 days old.
  //
  // ⛔ THE BAND MOVES WHEN THE RULESET IS STALE, REVERSING AN EARLIER DECISION
  // RECORDED HERE. This block used to assert `evidence === 'measured'` on the
  // stale branch, arguing that an uncollectable firewall has ONE problem and
  // `collection_gap` already owns it in `verify`. Two things are wrong with that.
  //
  // First, the item contradicted itself on screen: it sat in `Scheduled` — which
  // workQueue.js defines as "real, CONFIRMED, not urgent" — directly above its
  // own `done` field saying "nothing here can be confirmed until a rules pull
  // succeeds". One of the two had to give, and the `done` field is the true one.
  //
  // Second, the duplication argument was already settled the other way by
  // gatherCoverageGaps on 2026-09-27, in this same engine: the stale-findings
  // item is deliberately NOT suppressed by the `collection_gap` exclusion,
  // because "cannot be reached" and "being read as current and 51 days old" are
  // different decisions with different first steps. The band grades EVIDENCE; it
  // is not a tidiness budget.
  it('⛔ states the ruleset age when the rules are stale, stops promising a '
    + 'verification it cannot deliver, and drops out of `scheduled`', async () => {
    const pool = stubPool([[cleanupRow({ n: 22, unused: 20, shadow: 2, rules_stale: true, rules_age_days: 98 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /last collected 98 days ago/);
    assert.match(out[0].why, /may no longer exist on the device/);
    // The hit-count claim SURVIVES here — 20 of these 22 findings DO rest on a
    // measured zero, so the measurement still holds and only the rulebase is
    // being qualified.
    assert.match(out[0].why, /measured zero hit count/);
    assert.match(out[0].why, /The hit counts are current/);
    assert.match(out[0].action, /Restore collection from this firewall FIRST/);
    assert.match(out[0].action, /cannot be verified/);
    assert.doesNotMatch(out[0].done, /reaches "verified"/);
    assert.match(out[0].done, /until a rules pull succeeds/);
    // ⛔ THE OUTCOME, NOT THE GRADE ALONE: an item whose own completion condition
    // is "SecVault cannot confirm this" belongs in the band that means exactly
    // that. `unmeasured` is how bandFor() is reached, `verify` is the point.
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    // `urgency` is NOT the lever — a stale ruleset is not more urgent, and
    // 'soon' is what keeps this item out of `act_now` under either grade.
    assert.equal(out[0].urgency, 'soon');
  });

  // ⛔ THE HIT-COUNT CLAIM IN THE STALE WARNING IS THE SAME DEFECT AS THE `why`
  // CLAIM, ONE SENTENCE OVER. "The hit counts are current" was unconditional, so
  // on a shadow-only item it asserted currency about a set holding no hit counts
  // at all. Only `unused` requires a measured zero; `shadow` and `redundant` are
  // derived from rule ordering and overlap and consult no traffic.
  it('⛔ a stale SHADOW-ONLY item claims nothing about hit counts', async () => {
    // The live shape: TSR-TL, 2 shadowed and 0 unused.
    const pool = stubPool([[cleanupRow({ n: 2, unused: 0, shadow: 2, rules_stale: true, rules_age_days: 80 })]]);
    const out = await gatherRuleCleanup(pool);
    // The stale warning itself still renders — only the unsupported half went.
    assert.match(out[0].why, /last collected 80 days ago/);
    assert.match(out[0].why, /may no longer exist on the device/);
    assert.doesNotMatch(out[0].why, /hit count/);
    assert.doesNotMatch(out[0].why, /are current/);
    // And the honest statement for this shape is STRONGER than silence: with no
    // unused rows, every input came out of the stale rulebase.
    assert.match(out[0].why, /Nothing in this item rests on current data/);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
  });

  it('a stale UNUSED-ONLY item does make the hit-count claim', async () => {
    const pool = stubPool([[cleanupRow({ n: 20, unused: 20, shadow: 0, rules_stale: true, rules_age_days: 98 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /The hit counts are current/);
    assert.doesNotMatch(out[0].why, /Nothing in this item rests on current data/);
  });

  it('⛔ a REDUNDANT-only stale item is treated like shadow, not like unused', async () => {
    // Pinned separately because `redundant` is the finding type most easily
    // mistaken for traffic-backed: it reads as "this rule does nothing", which
    // sounds like a usage claim and is purely a structural one.
    const pool = stubPool([[cleanupRow({ n: 3, unused: 0, shadow: 0, redundant: 3, rules_stale: true, rules_age_days: 40 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /3 redundant/);
    assert.doesNotMatch(out[0].why, /hit count/);
    assert.equal(out[0].evidence, 'unmeasured');
  });

  // ⛔ THE ONE THING THIS CHANGE MAY NOT TOUCH. notificationDispatch.js keys its
  // dedupe log on `work:${it.key}` and its reconcile step clears every logged
  // natural_key ABSENT from the returned list — so a key that moved with the
  // staleness of a ruleset would resolve a live alert and re-raise it as fresh,
  // flipping every time a collection succeeded or lapsed.
  it('⛔ the item key does not depend on staleness — a changed natural_key would '
    + 'resolve-and-re-raise a live alert', async () => {
    const fresh = await gatherRuleCleanup(stubPool([[cleanupRow({ rules_stale: false, rules_age_days: 1 })]]));
    const stale = await gatherRuleCleanup(stubPool([[cleanupRow({ rules_stale: true, rules_age_days: 98 })]]));
    assert.equal(fresh[0].key, 'cleanup:d1');
    assert.equal(stale[0].key, fresh[0].key);
    assert.equal(stale[0].href, fresh[0].href);
    assert.equal(stale[0].type, fresh[0].type);
  });

  // ⛔ AND NEITHER BRANCH MAY REACH `act_now`, WHICH IS WHAT MAKES THE BAND MOVE
  // FREE OF OUTBOUND CONSEQUENCE: the dispatcher's `work_act_now` fetcher takes
  // the `act_now` band ALONE, so scheduled -> verify moves this item between two
  // bands it already ignores. If a later change ever gives this source
  // `urgency: 'now'`, this assertion goes red and that reasoning has to be redone.
  it('⛔ no rule_cleanup item can reach `act_now` under either evidence grade', async () => {
    for (const stale of [false, true]) {
      const out = await gatherRuleCleanup(stubPool([
        [cleanupRow({ unused: 89, shadow: 43, rules_stale: stale, rules_age_days: stale ? 98 : 1 })],
      ]));
      assert.notEqual(bandFor(out[0]), 'act_now');
    }
  });

  it('⛔ a NEVER-collected ruleset is stale, not fresh — the third state', async () => {
    // `last_rules_collected_at IS NULL` is "no successful pull has ever happened",
    // which must read as stale. Coercing it to fresh is the failed-read-as-a-fact
    // bug on the one field that decides whether this recommendation is actionable.
    const pool = stubPool([[cleanupRow({ rules_stale: true, rules_age_days: null })]]);
    const out = await gatherRuleCleanup(pool);
    assert.match(out[0].why, /was NEVER collected/);
    assert.doesNotMatch(out[0].why, /null|undefined|NaN/);
    assert.match(out[0].action, /Restore collection/);
  });

  it('a freshly-collected ruleset keeps the original action, promise and grade', async () => {
    const pool = stubPool([[cleanupRow({ n: 132, unused: 89, shadow: 43, rules_stale: false, rules_age_days: 1 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.doesNotMatch(out[0].why, /may no longer exist/);
    assert.match(out[0].action, /Build a change request/);
    assert.match(out[0].done, /reaches "verified"/);
    // ⛔ PINNED FROM THE OTHER END: the stale branch above must not become a
    // blanket demotion. A freshly-collected ruleset IS measured — `unused` by a
    // measured zero hit count, `shadow`/`redundant` by a real computation over a
    // real rulebase — so this item is `scheduled` and belongs there.
    assert.equal(out[0].evidence, 'measured');
    assert.equal(bandFor(out[0]), 'scheduled');
  });

  it('⛔ a fresh SHADOW-ONLY item is still `measured` — structural is not unmeasured', async () => {
    // The fix above must not be read as "no hit counts means unmeasured".
    // Shadowing is computed from a rulebase SecVault actually read; what makes
    // the stale branch unmeasured is that nobody read the rulebase, not that no
    // traffic was consulted.
    const pool = stubPool([[cleanupRow({ n: 2, unused: 0, shadow: 2, rules_stale: false, rules_age_days: 1 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.equal(out[0].evidence, 'measured');
    assert.equal(bandFor(out[0]), 'scheduled');
  });

  it('a 132-finding backlog on one firewall has magnitude 1, not 132', async () => {
    const pool = stubPool([[cleanupRow({ n: 132, unused: 89, shadow: 43 })]]);
    const out = await gatherRuleCleanup(pool);
    assert.equal(out[0].count, 132);
    assert.equal(out[0].magnitude, 1);
  });
});

describe('⛔ the tunnel source — an unreadable state is not a healthy one', () => {
  const hoursAgo = (h) => new Date(Date.now() - h * 3600 * 1000).toISOString();
  const tunnel = (over) => ({
    id: 't1', name: 'BRANCH-1', peer: '203.0.113.5', status: 'down',
    collected_at: hoursAgo(1), device_id: 'd1', device_name: 'FW-1', ...over,
  });

  it('classifies vendor verbs, and refuses to guess at the ones it does not know', () => {
    assert.equal(tunnelStatusOf('down'), 'down');
    assert.equal(tunnelStatusOf(' DISCONNECTED '), 'down');
    assert.equal(tunnelStatusOf('up'), 'up');
    assert.equal(tunnelStatusOf('established'), 'up');
    // ⛔ The whole point: none of these are 'up'.
    assert.equal(tunnelStatusOf(null), 'unreadable');
    assert.equal(tunnelStatusOf(''), 'unreadable');
    assert.equal(tunnelStatusOf('   '), 'unreadable');
    assert.equal(tunnelStatusOf('phase2-negotiating'), 'unreadable');
  });

  it('⛔ selects by NOT-up, so an unknown verb reaches the queue instead of vanishing', async () => {
    // The old predicate was a positive `IN ('down','inactive','disconnected')`,
    // which silently classified NULL and every unrecognised vendor verb as
    // healthy — a failed read recorded as an affirmative "fine", and invisible
    // because the symptom is SILENCE.
    const pool = stubPool([[]]);
    await gatherTunnelsDown(pool);
    assert.match(pool.sql[0].text, /NOT IN \('up','active','connected','established'\)/);
    assert.match(pool.sql[0].text, /t\.status IS NULL/);
  });

  it('a fresh "down" reading is measured and urgent', async () => {
    const pool = stubPool([[tunnel()]]);
    const out = await gatherTunnelsDown(pool);
    assert.equal(out[0].type, 'tunnel');
    assert.equal(out[0].evidence, 'measured');
    assert.equal(bandFor(out[0]), 'act_now');
  });

  it('⛔ a STALE "down" reading is demoted to unmeasured and lands in verify', async () => {
    // Only the latest snapshot per device is kept, so "this tunnel is down" is
    // a statement about now only if the snapshot is recent. A four-day-old
    // reading asserted as a current measurement is a stale fact in a fresh
    // one's clothes — and collected_at was already selected and thrown away.
    const pool = stubPool([[tunnel({ collected_at: hoursAgo(TUNNEL_STATE_FRESH_HOURS + 5) })]]);
    const out = await gatherTunnelsDown(pool);
    assert.equal(out[0].type, 'tunnel_stale');
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    assert.match(out[0].why, /may have recovered since/);
  });

  it('⛔ a NULL or unrecognised status becomes its own verify-band item', async () => {
    const pool = stubPool([[
      tunnel({ id: 't2', status: null }),
      tunnel({ id: 't3', status: 'phase2-negotiating' }),
    ]]);
    const out = await gatherTunnelsDown(pool);
    assert.deepEqual(out.map((o) => o.type), ['tunnel_unknown', 'tunnel_unknown']);
    assert.deepEqual(out.map((o) => bandFor(o)), ['verify', 'verify']);
    assert.match(out[0].why, /nothing at all/);
    assert.match(out[1].why, /phase2-negotiating/);
    // ⛔ It must never read as an all-clear.
    assert.match(out[0].why, /NOT evidence that the tunnel is healthy/);
  });

  it('a missing collected_at is treated as stale, never as fresh', async () => {
    const pool = stubPool([[tunnel({ collected_at: null })]]);
    const out = await gatherTunnelsDown(pool);
    assert.equal(out[0].type, 'tunnel_stale');
    assert.equal(out[0].evidence, 'unmeasured');
  });

  it('discloses its cap', async () => {
    const many = Array.from({ length: PER_SOURCE_CAP }, (_, i) => tunnel({ id: `t${i}` }));
    const pool = stubPool([many, [{ n: 66 }]]);
    const out = await gatherTunnelsDown(pool);
    assert.equal(out.truncatedFrom, 66);
  });
});

describe('the collection-gap source', () => {
  it('⛔ discloses its cap — it measures the hole in every other number here', async () => {
    const many = Array.from({ length: PER_SOURCE_CAP }, (_, i) => ({
      device_id: `d${i}`, device_name: `FW-${i}`, vendor: 'fortinet', mgmt_method: 'ssh',
      last_collected_at: null, last_connectivity_ok: false, last_connectivity_checked_at: null,
    }));
    const pool = stubPool([many, [{ n: 63 }]]);
    const out = await gatherCollectionGaps(pool);
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 63);
    assert.equal(bandFor(out.items[0]), 'verify');
  });

  it('breaks the NULL last_collected_at tie on the device name', async () => {
    const pool = stubPool([[]]);
    await gatherCollectionGaps(pool);
    assert.match(pool.sql[0].text, /ORDER BY d\.last_collected_at NULLS FIRST, d\.name/);
  });
});

describe('⛔ the segmentation source — four verdicts, not two', () => {
  const intent = (over) => ({
    id: 'i1', sourceZone: 'guest', destZone: 'server', expectation: 'deny',
    verdict: 'violation_active', permittingRuleCount: 2,
    examples: [
      { deviceId: 'd1', deviceName: 'FW-1' },
      { deviceId: 'd2', deviceName: 'FW-2' },
    ],
    ...over,
  });
  const run = (intents) => gatherSegmentation(null, { intents });

  it('keeps the two measured violations banded as before', async () => {
    const out = await run([
      intent({ id: 'a', verdict: 'violation_active' }),
      intent({ id: 'b', verdict: 'violation_permitted' }),
    ]);
    assert.deepEqual(out.map((o) => bandFor(o)), ['act_now', 'scheduled']);
    assert.deepEqual(out.map((o) => o.severity), ['critical', 'high']);
  });

  it('⛔ INCLUDES violation_unverified, as unmeasured — it must be assumed live', async () => {
    // Dropping it made the queue quietest about the firewalls SecVault can see
    // least: Fortinet over SSH reports no hit counts at all, so every violation
    // on those devices is unverified, and every one of them was omitted.
    const out = await run([intent({ verdict: 'violation_unverified' })]);
    assert.equal(out.length, 1);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    assert.match(out[0].why, /assumed live/);
    assert.match(out[0].action, /Treat the path as live/);
  });

  it('⛔ INCLUDES unknown, and says plainly that no ruleset was collected', async () => {
    // An untested boundary rendered as nothing at all reads as a satisfied one.
    const out = await run([intent({ verdict: 'unknown', permittingRuleCount: 0, examples: [] })]);
    assert.equal(out.length, 1);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    assert.match(out[0].why, /No ruleset has been collected/);
    assert.match(out[0].why, /not the same as it holding/);
    assert.match(out[0].title, /cannot be judged/);
  });

  it('still ignores the verdicts that are not violations', async () => {
    const out = await run([
      intent({ verdict: 'ok_blocked' }),
      intent({ verdict: 'ok_in_use' }),
      intent({ verdict: 'unused_permission' }),
      intent({ verdict: 'ok_unverified' }),
      intent({ verdict: 'expected_allow_missing' }),
    ]);
    assert.equal(out.length, 0);
  });

  it('⛔ SAYS the device list is a sample rather than implying completeness', async () => {
    // segmentation.js exposes at most five `examples` per intent, so a
    // violation permitted by 40 rules across 12 firewalls contributes at most
    // five device ids — understating summary.deviceCount with no "and N more"
    // to warn the reader, because the object does not carry the information to
    // write one.
    const out = await run([intent({
      permittingRuleCount: 40,
      examples: [1, 2, 3, 4, 5].map((i) => ({ deviceId: `d${i}`, deviceName: `FW-${i}` })),
    })]);
    assert.equal(out[0].affectsPartial, true);
    assert.equal(out[0].deviceIdsPartial, true);
    assert.match(out[0].why, /only the first 5 of 40 permitting rules/);
    assert.match(out[0].why, /more firewalls than the ones named here/);
    // describeAffected summarises the tail instead of printing five names.
    assert.deepEqual(out[0].affects, ['FW-1', 'FW-2', 'FW-3', 'FW-4', 'and 1 more']);
  });

  it('does not cry sample when every permitting rule was exposed', async () => {
    const out = await run([intent({ permittingRuleCount: 2 })]);
    assert.equal(out[0].affectsPartial, false);
    assert.doesNotMatch(out[0].why, /only the first/);
  });

  it('⛔ ranks on firewalls, not on the permitting-rule count it displays', async () => {
    const out = await run([intent({ permittingRuleCount: 40 })]);
    assert.equal(out[0].count, 40);
    assert.equal(out[0].magnitude, 2, 'two distinct firewalls in the exposed examples');
  });

  it('discloses its own cap exactly, since every intent is already in memory', async () => {
    const many = Array.from({ length: 55 }, (_, i) => intent({ id: `i${i}` }));
    const out = await gatherSegmentation(null, { intents: many });
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 55);
  });

  // ── the hole this source had in outbound alerting ──────────────────
  //
  // ⛔ THIS BLOCK REPLACES A TEST THAT PINNED THE BUG AS THE CONTRACT. It read
  // "a missing or malformed segmentation result is an empty list, not a throw"
  // and asserted `gatherSegmentation(null, null)` was `[]`. That is what the
  // 15-minute dispatch poll gets — `fetchOpenWorkQueue` passes no precomputed
  // results — so the source reported `{ok: true, count: 0}` on every cycle and
  // a `violation_active`, the only segmentation verdict reaching `act_now`,
  // could never leave the page. Fixed v2.228.5.

  it('⛔ WITH NO PRECOMPUTED RESULT IT EVALUATES, rather than reporting a silent zero', async () => {
    // The regression guard: restore `if (!segmentationResult) return []` and
    // this goes red, because the evaluation is never reached.
    const pool = {
      sql: [],
      async query(text) {
        this.sql.push(text);
        if (this.sql.length === 1) return { rows: [{ n: 1 }] };
        throw new Error('the evaluation was reached');
      },
    };
    await assert.rejects(() => gatherSegmentation(pool), /the evaluation was reached/);
    assert.match(pool.sql[0], /count\(\*\)[^]*segmentation_intents/);
  });

  it('⛔ nothing declared costs ONE count, not a whole-fleet rule load', async () => {
    // evaluateSegmentation() loads every active device's rules AND the
    // per-device traffic evidence behind them — 9.8s cold against the reference
    // deployment 2026-11-14, over 1,803 rules and 16 firewalls. With no
    // declared boundary there is nothing to evaluate, and zero is the one
    // honest empty this source has. (Its marginal cost inside gatherWorkQueue
    // is ~112ms, because the eleven sources run concurrently — but this probe
    // is what keeps even that off a fleet that has declared nothing.)
    const pool = stubPool([[{ n: 0 }]]);
    const out = await gatherSegmentation(pool);
    assert.deepEqual(out, []);
    assert.equal(pool.sql.length, 1, 'no fleet load');
    assert.match(pool.sql[0].text, /count\(\*\)[^]*segmentation_intents/);
  });

  it('⛔ the probe FAILS OPEN — an unreadable count is not "no boundary is declared"', async () => {
    const pool = {
      sql: [],
      async query(text) {
        this.sql.push(text);
        if (this.sql.length === 1) return { rows: [{ n: null }] };
        throw new Error('the evaluation was reached');
      },
    };
    await assert.rejects(() => gatherSegmentation(pool), /the evaluation was reached/);
  });

  it('⛔ THE TWO EXPENSIVE SOURCES NOW BEHAVE ALIKE, which is what was missing', async () => {
    // The asymmetry WAS the bug: gatherApplications had always evaluated for
    // itself behind a COUNT, and gatherSegmentation had not. Pinned side by
    // side so one cannot regress without the comparison failing.
    const zero = () => stubPool([[{ n: 0 }]]);
    const [seg, app] = [zero(), zero()];
    assert.deepEqual(await gatherSegmentation(seg), []);
    assert.deepEqual(await gatherApplications(app), []);
    assert.equal(seg.sql.length, 1);
    assert.equal(app.sql.length, 1);
  });

  it('⛔ a result handed in WITHOUT an `intents` array throws; it used to be []', async () => {
    // evaluateSegmentation always returns one, so this shape is a broken
    // result — and "broken" reported as "nothing outstanding" is the same
    // substitution, one layer in. runSource() banners it instead.
    await assert.rejects(() => gatherSegmentation(null, {}), /not a fleet with no violations/);
    await assert.rejects(
      () => gatherSegmentation(null, { intents: 'nope' }),
      /carried no `intents` array/
    );
    const reported = await runSource('segmentation', () => gatherSegmentation(null, {}));
    assert.equal(reported.ok, false, 'a failed source, never a quiet empty one');
  });

  it('an intents array holding nothing actionable is a REAL empty list', async () => {
    // The distinction the throw above exists to preserve: intents were read,
    // and none of them is a violation.
    assert.deepEqual(
      await gatherSegmentation(null, { intents: [null, { verdict: 'nonsense' }] }),
      []
    );
    assert.deepEqual(await gatherSegmentation(null, { intents: [] }), []);
  });
});

describe('the ingest source', () => {
  it('⛔ a 324,875-event drop is one collector problem, not 324,875 firewalls', async () => {
    const pool = stubPool([[{ dropped: '324875', received: '9000000', last_at: '2026-09-12T10:00:00Z' }]]);
    const out = await gatherIngestDrops(pool);
    assert.equal(out[0].type, 'ingest_drop');
    assert.equal(out[0].count, 324875, 'the scale stays visible where it belongs');
    assert.equal(out[0].magnitude, 1);
    // And with that magnitude it no longer pins itself above real exposure.
    const ranked = rankItems([
      out[0],
      {
        type: 'cve', title: 'Patch', severity: 'high', urgency: 'now',
        evidence: 'measured', count: 3, magnitude: 3,
      },
    ]);
    assert.equal(ranked[0].type, 'cve');
  });

  it('a silent collector is still unmeasured, and still magnitude 1', async () => {
    const pool = stubPool([[{ dropped: '0', received: '0', last_at: null }]]);
    const out = await gatherIngestDrops(pool);
    assert.equal(out[0].type, 'ingest_silent');
    assert.equal(bandFor(out[0]), 'verify');
    assert.equal(out[0].magnitude, 1);
  });
});

describe('⛔ the application source — a decision per application, not a row per flow', () => {
  // The evaluator's own output shape (lib/engines/applicationViewData.js's
  // evaluateAllApplications), hand-built so the queue's judgement can be pinned
  // without a fleet, a database or a rulebase.
  const flow = (state, over) => ({
    flow: { id: 'f1' },
    finding: { state, label: state },
    unverified: false,
    invalid: false,
    permittedBy: [],
    blockedBy: [],
    ...over,
  });
  const app = (flows, over) => ({
    application: { id: 'a1', name: 'SAP', criticality: 'normal', ...(over || {}).application },
    flows,
    summary: null,
  });
  const result = (applications, over) => ({
    applications, errors: [], orphans: null, coverage: null, windowDays: 30, ...over,
  });
  const run = (applications, over) => gatherApplications(null, result(applications, over));

  const permitted = [{ deviceId: 'd1', deviceName: 'FW-1', rules: [{ ruleId: '7' }] }];

  it('collapses many problem flows into ONE item, with the count travelling alongside', async () => {
    // A real declaration is exhaustive — thirty flows for one application — so
    // an item per flow would grow the queue with the SIZE OF THE DECLARATION
    // rather than with the outstanding work.
    const out = await run([app([
      flow('violation', { permittedBy: permitted }),
      flow('broken'),
      flow('partial', { permittedBy: permitted }),
      flow('ok'),
    ])]);
    assert.equal(out.length, 1);
    assert.equal(out[0].count, 3, 'three problem flows, one decision');
    assert.equal(out[0].key, 'app:a1');
    assert.equal(out[0].href, '/applications');
    assert.match(out[0].title, /SAP: 3 declared flows are not satisfied/);
  });

  it('⛔ WE COULD NOT MEASURE THIS: an unverified flow lands in verify, never act_now', async () => {
    // The case this whole band exists for. A `violation` is the loudest thing
    // this source can produce — but if the evaluation itself was incomplete (a
    // rule referencing an object the firewall never reported, a firewall with
    // no collected ruleset) then the claim rests on a partial read, and
    // `act_now` is a claim about EVIDENCE rather than about importance.
    const out = await run([app([
      flow('violation', { unverified: true, permittedBy: permitted }),
    ])]);
    assert.equal(out.length, 1);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    assert.notEqual(bandFor(out[0]), 'act_now');
    assert.match(out[0].why, /could not fully verify 1 of 1/);
    assert.match(out[0].why, /needs a person/);
  });

  it('⛔ ONE unverified flow is enough — it is not outvoted by verified ones', async () => {
    const out = await run([app([
      flow('violation', { permittedBy: permitted }),
      flow('violation', { permittedBy: permitted }),
      flow('broken', { unverified: true }),
    ])]);
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    // and the confirmed problems are still named, not buried by the demotion
    assert.match(out[0].why, /2 flows are permitted by a rule but declared off-limits/);
  });

  it('⛔ a fully verified violation is `reported` AT MOST — never `measured`', async () => {
    // SecVault read the rulebase. It did not observe a packet, and no stored
    // rollup carries both ends of a flow, so per-flow usage is not answerable
    // at all — the item's own words have to say so.
    const out = await run([app([flow('violation', { permittedBy: permitted })])]);
    assert.equal(out[0].evidence, 'reported');
    assert.notEqual(out[0].evidence, 'measured');
    assert.equal(bandFor(out[0]), 'act_now');
    assert.match(out[0].why, /read the rules; it did not observe traffic/);
    assert.match(out[0].why, /per-flow usage is not answerable/);
  });

  it('⛔ does NOT pad the queue with `unspecified` or `ok_unverified`', async () => {
    // Neither is confirmed work. An item whose first step is "find out whether
    // this is even a problem" is how a queue stops being used — the same
    // exclusion already applied to compliance `warning`/`na`.
    const out = await run([app([
      flow('ok'),
      flow('ok_unverified', { unverified: true }),
      flow('unspecified'),
    ])]);
    assert.deepEqual(out, []);
  });

  it('counts an unreadable flow as work — it is the operator’s own data to fix', async () => {
    const out = await run([app([flow('invalid', { unverified: true, invalid: true })])]);
    assert.equal(out.length, 1);
    assert.equal(out[0].severity, 'low', 'a typo is not an exposure');
    assert.equal(out[0].evidence, 'unmeasured');
    assert.equal(bandFor(out[0]), 'verify');
    assert.match(out[0].why, /could not be read at all/);
    assert.match(out[0].action, /Correct the flow definition/);
  });

  it('a critical application raises the severity, not the band', async () => {
    const out = await run([{
      application: { id: 'a1', name: 'SAP', criticality: 'critical' },
      flows: [flow('violation', { permittedBy: permitted })],
    }]);
    assert.equal(out[0].severity, 'critical');
    assert.equal(bandFor(out[0]), 'act_now');
  });

  it('⛔ ranks on firewalls, not on the flow count it displays', async () => {
    const out = await run([app([
      flow('violation', { permittedBy: [
        { deviceId: 'd1', deviceName: 'FW-1' },
        { deviceId: 'd2', deviceName: 'FW-2' },
      ] }),
      flow('violation', { permittedBy: [{ deviceId: 'd1', deviceName: 'FW-1' }] }),
      flow('broken', { blockedBy: [{ deviceId: 'd3', deviceName: 'FW-3' }] }),
    ])]);
    assert.equal(out[0].count, 3, 'flows');
    assert.equal(out[0].magnitude, 3, 'distinct firewalls');
    assert.deepEqual(out[0].affects, ['FW-1', 'FW-2', 'FW-3']);
  });

  it('a broken flow nothing permits still gets the magnitude floor, not a zero', async () => {
    const out = await run([app([flow('broken')])]);
    assert.deepEqual(out[0].deviceIds, []);
    assert.equal(out[0].magnitude, 1);
  });

  it('there is no "mark as done" — the item clears off the next collected ruleset', async () => {
    const out = await run([app([flow('broken')])]);
    assert.match(out[0].done, /NEXT collected ruleset/);
    assert.match(out[0].done, /never because\s+someone marked it done|never because someone marked it done/);
  });

  it('discloses its own cap exactly, since every application is already in memory', async () => {
    const many = Array.from({ length: 55 }, (_, i) => ({
      application: { id: `a${i}`, name: `App ${i}`, criticality: 'normal' },
      flows: [flow('broken')],
    }));
    const out = await gatherApplications(null, result(many));
    assert.equal(out.items.length, PER_SOURCE_CAP);
    assert.equal(out.truncatedFrom, 55);
  });

  it('⛔ the orphan COVERAGE figure never becomes a queue item', async () => {
    // With nothing declared this fleet reports ~1,095 unclaimed allow rules.
    // That is a statement about the completeness of the declaration, not work —
    // and as an item it would bury every real one behind an alarming number.
    const out = await gatherApplications(null, result([], {
      orphans: {
        allowRules: 1095, claimedRules: 0, unclaimedRules: 1095, claimedPct: 0,
        byDevice: [{ deviceId: 'd1', deviceName: 'FW-1', count: 700 }],
        isCoverageNotFinding: true,
      },
    }));
    assert.deepEqual(out, []);
  });

  it('⛔ an evaluator that reported an error is RE-RAISED, never a quiet empty list', async () => {
    // evaluateAllApplications() collects its own failures into `errors` instead
    // of throwing, so without this the source would contribute zero items and
    // look like "nothing to do" — this file's oldest bug, one level up.
    await assert.rejects(
      () => gatherApplications(null, result([], { errors: [{ source: 'fleet_rules', error: 'boom' }] })),
      /fleet_rules: boom/
    );
    const reported = await runSource('application', () => gatherApplications(
      null, result([], { errors: [{ source: 'fleet_rules', error: 'boom' }] })
    ));
    assert.equal(reported.ok, false);
    assert.equal(reported.items.length, 0);
    assert.match(reported.error, /boom/);
  });

  it('⛔ nothing declared costs ONE count, not a whole-fleet rule load', async () => {
    // The reason this source may live in this file at all. loadFleet() reads
    // every active device's rules, objects and traffic evidence; CLAUDE.md
    // moved segmentation out of here for exactly that cost. With no declaration
    // there is nothing to evaluate, and the probe says so for the price of one
    // COUNT on a tiny table.
    const pool = stubPool([[{ n: 0 }]]);
    const out = await gatherApplications(pool);
    assert.deepEqual(out, []);
    assert.equal(pool.sql.length, 1, 'no fleet load');
    assert.match(pool.sql[0].text, /count\(\*\)[^]*application_flows/);
  });

  it('⛔ the probe FAILS OPEN — an unreadable count is not "nothing is declared"', async () => {
    // Substituting "we could not read the count" for "there is nothing there"
    // would switch a whole source off in silence.
    const pool = stubPool([[{ n: null }], new Error('the evaluation was reached')]);
    await assert.rejects(() => gatherApplications(pool), /the evaluation was reached/);
  });
});

// ────────────────────────────────────────────────────────────────────────────
// ⛔ THE COVERAGE SOURCE — the one that deleted an item and reported success
// ────────────────────────────────────────────────────────────────────────────
//
// Measured on the live fleet 2026-09-27, with the pool throwing ONLY on the
// log-evidence read and every other query healthy:
//
//   healthy                14 items, ok: true, no failed sources
//   log-evidence failing   13 items, ok: true, NO failed sources  <- OKF(F2) gone
//
// OKF(F2) reports 38 of 38 rules with no hit count, read straight off
// `firewall_rules.hit_count` and wholly independent of the enrichment that
// failed. That is "a short queue reading as a clean one", which this file's own
// header says two mechanisms prevent.

const RULE_USAGE_GATES = [
  'unused-rule findings', 'rule cleanup requests', 'segmentation "did it happen"',
];

const regCell = (over = {}) => ({
  key: 'ruleUsage',
  label: 'Rule usage (hit counts)',
  state: 'absent',
  detail: 'No hit counts at all (38 of 38 rules).',
  gates: RULE_USAGE_GATES,
  weight: 3,
  share: null,
  certain: true,
  mitigationUnknown: false,
  ageDays: null,
  ...over,
});

const regEntry = (over = {}) => {
  const gaps = over.gaps || [regCell()];
  return {
    deviceId: 'd-okf',
    deviceName: 'OKF(F2)',
    vendor: 'fortinet',
    cells: gaps,
    gapCount: gaps.length,
    answersWithheld: gaps.reduce((n, g) => n + (g.weight || 0), 0),
    blockedEngines: [...new Set(gaps.flatMap((g) => g.gates || []))],
    staleFindings: null,
    uncertainCount: gaps.filter((g) => g.certain === false).length,
    mitigationUnknownCount: gaps.filter((g) => g.mitigationUnknown === true).length,
    fullyCovered: false,
    ...over,
    gaps,
  };
};

const register = (entries, failures = []) => ({
  entries, summary: {}, failures, generatedAt: '2026-09-27T00:00:00.000Z',
});

// The `owned` query — the devices `collection_gap` already reports.
const ownedPool = (ids = []) => stubPool([ids.map((id) => ({ id }))]);

describe('⛔ the coverage source never shortens the queue in silence', () => {
  it('⛔ a rule_log_evidence failure still produces the item', async () => {
    // The enrichment that could have SHRUNK the gap failed; the gap itself came
    // off `firewall_rules.hit_count` and is a fact. The old model marked the
    // whole cell `certain: false`, the gather dropped unconfirmed gaps, and the
    // firewall left the queue with `ok: true` and no banner.
    const reg = register(
      [regEntry({ gaps: [regCell({ mitigationUnknown: true })] })],
      [{ source: 'rule_log_evidence', error: 'canceling statement due to statement timeout' }]
    );
    const out = await gatherCoverageGaps(ownedPool(), reg);
    assert.equal(out.length, 1, 'the firewall was deleted from the queue by an enrichment failure');
    assert.match(out[0].title, /OKF\(F2\)/);
    // ⛔ And the caveat is stated rather than swallowed: the gap is a FLOOR.
    assert.match(out[0].why, /floor/i);
  });

  it('a healthy register produces the same item without the floor caveat', async () => {
    const out = await gatherCoverageGaps(ownedPool(), register([regEntry()]));
    assert.equal(out.length, 1);
    assert.doesNotMatch(out[0].why, /floor/i);
  });

  it('⛔ a device whose every gap is UNCHECKED gets an item, never silence', async () => {
    // It claims no gap — the title and the action are both about the failed
    // CHECK — but a firewall vanishing from the queue is indistinguishable from
    // a firewall with nothing wrong.
    const out = await gatherCoverageGaps(ownedPool(), register([
      regEntry({ gaps: [regCell({ certain: false, detail: 'Syslog coverage could not be read.' })] }),
    ]));
    assert.equal(out.length, 1);
    assert.match(out[0].title, /could not be read/i);
    assert.match(out[0].why, /not a confirmed blind spot/i);
    assert.notEqual(out[0].key, 'coverage:d-okf', 'it must not share the gap item key');
  });

  it('a REGISTER failure is still fatal — an empty register is not a clean fleet', async () => {
    await assert.rejects(
      () => gatherCoverageGaps(ownedPool(), register([], [{ source: 'coverage_counts', error: 'boom' }])),
      /coverage_counts: boom/
    );
  });

  it('a fully-covered firewall contributes nothing', async () => {
    const out = await gatherCoverageGaps(ownedPool(), register([
      regEntry({ gaps: [], fullyCovered: true }),
    ]));
    assert.deepEqual(out, []);
  });
});

describe('⛔ stale findings reach the queue even when collection is also failing', () => {
  // ⛔ LIVE, THE EXCLUSION COVERED EXACTLY THE TWO DEVICES WITH STALE FINDINGS.
  // `collection_gap` owns {TSR-TL, TSR_EKC}, which are precisely the two
  // carrying 51-day and 15-day-old findings — so the register's self-declared
  // loudest state and its distinct action were dead on this fleet, and
  // `collection_gap`'s item says nothing at all about stale findings.
  const staleEntry = (over = {}) => regEntry({
    deviceId: 'd-ekc',
    deviceName: 'TSR_EKC',
    staleFindings: {
      ageDays: 51,
      findingCount: 38,
      neverCollected: true,
      detail: 'Rule analysis last ran 51 days ago, and rule collection has never succeeded. '
        + 'Its 38 findings are shown elsewhere with nothing marking them as that old.',
    },
    ...over,
  });

  it('⛔ an uncollectable firewall STILL reports its stale findings', async () => {
    const out = await gatherCoverageGaps(ownedPool(['d-ekc']), register([staleEntry()]));
    assert.equal(out.length, 1, 'the stale branch was dead on the live fleet');
    assert.match(out[0].title, /51 days old and shown as current/);
    assert.equal(out[0].severity, 'high');
    assert.equal(out[0].key, 'coverage-stale:d-ekc');
  });

  it('and says which of the two problems it is, so it does not duplicate collection_gap', async () => {
    const owned = await gatherCoverageGaps(ownedPool(['d-ekc']), register([staleEntry()]));
    assert.match(owned[0].why, /reported separately/i);
    assert.match(owned[0].action, /historical rather than current/i);

    const reachable = await gatherCoverageGaps(ownedPool([]), register([staleEntry()]));
    const stale = reachable.find((i) => i.key === 'coverage-stale:d-ekc');
    assert.match(stale.action, /Re-run collection and rule analysis/i);
    assert.doesNotMatch(stale.why, /reported separately/i);
  });

  it('a reachable firewall gets TWO items — the stale answer and the missing evidence', async () => {
    const out = await gatherCoverageGaps(ownedPool([]), register([staleEntry()]));
    assert.deepEqual(out.map((i) => i.key).sort(), ['coverage-stale:d-ekc', 'coverage:d-ekc']);
  });

  it('an uncollectable firewall gets NO gap item — collection_gap owns that step', async () => {
    const out = await gatherCoverageGaps(ownedPool(['d-ekc']), register([staleEntry()]));
    assert.equal(out.filter((i) => i.key === 'coverage:d-ekc').length, 0);
  });

  it('an uncollectable firewall with no stale findings contributes nothing at all', async () => {
    const out = await gatherCoverageGaps(ownedPool(['d-okf']), register([regEntry()]));
    assert.deepEqual(out, []);
  });
});

describe('⛔ the item is described and ranked by the gaps it CONFIRMED', () => {
  // `blockedEngines` and `answersWithheld` are computed over EVERY gap, uncertain
  // ones included — so two lines after refusing to confirm a gap, the item was
  // using it for its own text and its own severity.
  const mixed = () => register([regEntry({
    gaps: [
      regCell({ weight: 3 }),
      regCell({
        key: 'syslog',
        label: 'Syslog',
        detail: 'Syslog coverage could not be read.',
        gates: ['log_hit (CVE priority rule 2)', 'traffic evidence', 'rule-hit correlation', 'VPN detections'],
        weight: 4,
        certain: false,
      }),
    ],
  })]);

  it('the severity comes from the confirmed weight, not from answersWithheld', async () => {
    const [gap] = await gatherCoverageGaps(ownedPool(), mixed());
    // Confirmed weight is 3; answersWithheld is 7 and would have read medium.
    assert.equal(gap.severity, 'low');
  });

  it('the unconfirmed gap contributes neither its text nor its gated answers', async () => {
    const [gap] = await gatherCoverageGaps(ownedPool(), mixed());
    assert.doesNotMatch(gap.why, /Syslog coverage could not be read/);
    assert.doesNotMatch(gap.why, /VPN detections/);
    assert.match(gap.why, /38 of 38 rules/);
    assert.equal(gap.count, 1, 'the count is confirmed gaps only');
  });

  it('a heavy CONFIRMED gap set does still read medium', async () => {
    const [gap] = await gatherCoverageGaps(ownedPool(), register([regEntry({
      gaps: [
        regCell({ weight: 3 }),
        regCell({
          key: 'objects', label: 'Object resolution', weight: 3, gates: ['application impact'],
        }),
      ],
    })]));
    assert.equal(gap.severity, 'medium');
  });
});

describe('⛔ the coverage source can never contribute an act_now alert', () => {
  it('every item it produces is unmeasured, so the declaration is earned', async () => {
    // ⛔ NEVER_ACT_NOW_SOURCES is what lets the outbound dispatcher omit this
    // source entirely. A declaration is not evidence, so it is asserted here
    // against every shape the gather can emit.
    const shapes = [
      register([regEntry()]),
      register([regEntry({ gaps: [regCell({ certain: false })] })]),
      register([regEntry({
        staleFindings: {
          ageDays: 51, findingCount: 38, neverCollected: true, detail: 'old.',
        },
      })]),
    ];
    for (const reg of shapes) {
      const out = await gatherCoverageGaps(ownedPool(), reg);
      assert.ok(out.length > 0);
      for (const entry of out) {
        assert.equal(entry.evidence, 'unmeasured', `${entry.key} claimed more than unmeasured`);
        assert.notEqual(bandFor(entry), 'act_now', `${entry.key} reached act_now`);
      }
    }
    assert.ok(NEVER_ACT_NOW_SOURCES.includes('coverage'));
  });

  it('⛔ EVERY declared source reaches the queue — the wiring, not the gather', async () => {
    // ⛔ FOUND BY MUTATION, AND IT SURVIVED EVERYTHING ELSE. Deleting one
    // `source(...)` line from gatherWorkQueue's Promise.all left the whole
    // suite GREEN: each gather is tested directly, and nothing asserted that
    // anybody CALLS it. That is the same shape CLAUDE.md records twice — the
    // `corpusAdvanceErrors` contributor that could be dropped with 44 tests
    // passing, and `getThreatCoverage` awaited into a variable a widget never
    // referenced. A source silently unwired contributes zero items for ever,
    // and the queue looks CLEANER for it.
    //
    // ⛔ THE LIST IS WRITTEN OUT, NOT DERIVED FROM THE RESULT. Deriving it
    // would make this assertion true by construction — the defect wearing the
    // guard's clothes. Adding a source means adding it here, deliberately.
    const DECLARED = [
      'cve', 'compliance', 'config_diff', 'licence', 'rule_cleanup', 'tunnel',
      'collection_gap', 'monitoring_only', 'segmentation', 'ingest',
      'application', 'coverage', 'os_lifecycle',
    ];
    const angry = { async query() { throw new Error('nope'); } };
    const { sources } = await gatherWorkQueue(angry);
    const keys = sources.map((s) => s.key);
    for (const key of DECLARED) {
      assert.ok(keys.includes(key), `source "${key}" is not wired into gatherWorkQueue`);
    }
    // And nothing undeclared appeared, which would mean this list went stale
    // in the other direction.
    assert.deepEqual([...keys].sort(), [...DECLARED].sort());
  });

  it('⛔ an omitted source is REPORTED as omitted, never simply absent', async () => {
    // A source that stops appearing is indistinguishable from one that silently
    // broke. Every other source here fails (the stub throws), which is what
    // makes the omitted one reporting ok: true meaningful.
    const angry = { async query() { throw new Error('nope'); } };
    const { sources } = await gatherWorkQueue(angry, { omitSources: ['coverage'] });
    const coverage = sources.find((s) => s.key === 'coverage');
    assert.equal(coverage.omitted, true);
    assert.equal(coverage.ok, true, 'an omission is not a failure');
    assert.equal(coverage.count, 0);
    assert.equal(coverage.truncatedFrom, undefined, 'an omitted source cannot truncate');
    assert.ok(sources.some((s) => s.key === 'cve' && s.ok === false), 'the others still ran');
  });

  it('nothing is omitted unless a caller asks', async () => {
    const angry = { async query() { throw new Error('nope'); } };
    const { sources } = await gatherWorkQueue(angry);
    assert.ok(sources.every((s) => !s.omitted), 'the default gathers everything');
  });
});
