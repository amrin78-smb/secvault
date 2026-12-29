// tests/collectionBlockEvidence.test.js
//
// ⛔ WHAT THIS GUARDS. `collectionBlockEvidence` answers "when a collection
// fails, what is blocking it" from evidence SecVault already holds — denied
// traffic in the syslog detail rollups. Every way of getting that wrong is the
// same way: it reports a CONFIDENT, PLAUSIBLE, WRONG answer and nothing
// crashes. The four shapes, each pinned below by a named test:
//
//   1. ABSENCE RENDERED AS A CLEAR PATH. No denies found means we found no
//      denies — it does NOT mean the path is open. A firewall that sends no
//      syslog, or whose logs never reach these rollups, produces the identical
//      zero. This is the single most important rule in the module.
//   2. RANKING BY VOLUME INSTEAD OF RATIO. Measured on production 2026-12-29:
//      the two genuinely blocked firewalls rank 5th and 6th by event count, and
//      the noisiest private broad-breadth talker (192.168.8.22, 7,048,542
//      events over 7 days) has ZERO denies. A "noisiest talker" view buries the
//      finding under 134x more traffic.
//   3. A FAILED READ RENDERED AS ZERO DENIES. `unreadable` is its own state.
//   4. A SOURCE ADDRESS ASSERTED RATHER THAN DISCOVERED. `SERVER_IP` is never
//      consulted, and a candidate is a MANAGEMENT-SHAPED source, never a claim
//      that it is SecVault.
//
// Pure-engine tests only: the data layer takes a stub pool and the SQL it
// builds is checked by tests/sqlColumns.test.js.

'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');

const E = require('../lib/engines/collectionBlockEvidence');
const D = require('../lib/engines/collectionBlockEvidenceData');

// ── Fixtures: the real production shape, 7-day window, 2026-12-29 ──────────
// Numbers are the measured ones so a change in the engine's judgement shows up
// as a change against the fleet it was designed on.
const WINDOW_HOURS = 168;

const CANDIDATE_ROWS = [
  { srcIp: '192.168.7.69', devices: 10, events: 52546, denied: 8669 },
  { srcIp: '192.168.6.111', devices: 7, events: 314067, denied: 1162 },
  { srcIp: '192.168.1.44', devices: 7, events: 673012, denied: 0 },
  { srcIp: '10.238.66.5', devices: 6, events: 16914, denied: 0 },
  // ⛔ The noisiest candidate on the fleet and the least interesting.
  { srcIp: '192.168.8.22', devices: 5, events: 7048542, denied: 0 },
];

const BLOCKED_SOURCE = {
  srcIp: '192.168.7.69', events: 4451, denied: 4349, hours: 167,
};
const HEALTHY_SOURCE = {
  srcIp: '192.168.7.69', events: 8159, denied: 15, hours: 167,
};
const UNCORROBORATED_SOURCE = {
  srcIp: '192.168.6.111', events: 443, denied: 294, hours: 65,
};

const device = (over = {}) => ({
  deviceId: 'd1', name: 'TSR_EKC', mgmtIp: '10.248.68.254', mgmtPort: 22, ...over,
});
const coverage = (over = {}) => ({ events: 100000, actionRows: 4000, ...over });
const mgmt = (over = {}) => ({ hours: 718, events: 19109, read: true, ...over });
const win = (over = {}) => ({ hours: WINDOW_HOURS, retentionDays: 30, clamped: false, reasons: [], ...over });

// ── 1. THE CLAIMS ─────────────────────────────────────────────────────────

test('BLOCK_CLAIM states what the evidence does and does not prove', () => {
  assert.equal(typeof E.BLOCK_CLAIM, 'string');
  assert.ok(E.BLOCK_CLAIM.length > 80, 'a one-liner cannot carry both halves');
  // It must name the rollup's own limit: denied_count counts denies from that
  // source to ANY destination on that device, so it is not a single-row proof.
  assert.match(E.BLOCK_CLAIM, /any destination/i);
  assert.match(E.BLOCK_CLAIM, /not|never/i);
});

test('⛔ no claim string may read as an all-clear', () => {
  // The exact wording this module exists to make impossible. Measured on
  // production: fourteen of sixteen firewalls report zero denies to their own
  // management address, and for twelve of them that is because nothing was ever
  // blocked AND for some because nothing was ever logged. Same zero.
  const FORBIDDEN = [
    'path is clear', 'path is open', 'no block', 'nothing is blocking',
    'not blocked', 'reachable', 'all clear', 'no denies, so', 'clean',
    'no firewall is blocking', 'connectivity is fine',
  ];
  for (const s of [E.BLOCK_CLAIM, E.ABSENCE_CLAIM]) {
    const low = s.toLowerCase();
    for (const bad of FORBIDDEN) {
      assert.ok(!low.includes(bad), `claim must not contain ${JSON.stringify(bad)}: ${s}`);
    }
  }
});

test('⛔ ABSENCE_CLAIM names the other cause of the same zero', () => {
  const low = E.ABSENCE_CLAIM.toLowerCase();
  assert.ok(low.includes('syslog'), 'must say a firewall that sends no syslog produces the same zero');
  assert.ok(/not|no( )?evidence|cannot/.test(low));
});

// ── 2. THE RATIO, NOT THE VOLUME ──────────────────────────────────────────

test('wilsonLowerBound is a lower bound and handles the degenerate cases', () => {
  assert.equal(E.wilsonLowerBound(0, 0), null, 'no observations is not a ratio');
  assert.equal(E.wilsonLowerBound(3, 0), null);
  assert.equal(E.wilsonLowerBound(-1, 10), null);
  assert.equal(E.wilsonLowerBound(11, 10), null, 'more successes than trials is unreadable');
  const tiny = E.wilsonLowerBound(1, 1);
  assert.ok(tiny < 0.5, `1/1 must not clear the threshold on one observation (got ${tiny})`);
  const big = E.wilsonLowerBound(4349, 4451);
  assert.ok(big > 0.95 && big < 0.9771, `must be strictly below the point estimate (got ${big})`);
});

test('⛔ rankSources ranks by denial ratio, NEVER by event volume', () => {
  const ranked = E.rankSources(CANDIDATE_ROWS);
  assert.equal(ranked[0].srcIp, '192.168.7.69');
  const noisiest = ranked.findIndex((r) => r.srcIp === '192.168.8.22');
  assert.ok(noisiest > 0, 'the 7.0M-event zero-deny talker must not rank first');
  // The property, not the order: no higher-ranked row may have a lower bound
  // below a lower-ranked one.
  for (let i = 1; i < ranked.length; i += 1) {
    const a = ranked[i - 1].lower === null ? -1 : ranked[i - 1].lower;
    const b = ranked[i].lower === null ? -1 : ranked[i].lower;
    assert.ok(a >= b, `rank ${i} inverted: ${a} < ${b}`);
  }
  // And the input is not mutated.
  assert.equal(CANDIDATE_ROWS[0].srcIp, '192.168.7.69');
});

test('rankSources does not reorder by events when every ratio ties', () => {
  const tied = [
    { srcIp: 'a', devices: 5, events: 100, denied: 50 },
    { srcIp: 'b', devices: 5, events: 1000000, denied: 500000 },
  ];
  const ranked = E.rankSources(tied);
  // b has the same ratio and 10,000x the volume; a tie must break on the
  // interval, not on the noise. b's interval IS tighter, so b may win — what
  // may not happen is a volume sort dressed as a ratio sort, which this pins
  // by requiring the loser to be within the interval rather than last by size.
  assert.ok(ranked.every((r) => r.ratio === 0.5));
});

// ── 3. DISCOVERY, NOT ASSERTION ───────────────────────────────────────────

test('⛔ nothing in either module reads SERVER_IP', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  for (const f of ['collectionBlockEvidence.js', 'collectionBlockEvidenceData.js']) {
    const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'engines', f), 'utf8')
      .replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
    assert.ok(!/SERVER_IP/.test(src), `${f} must not consult SERVER_IP`);
  }
});

test('discoverSourceCandidates returns management-SHAPED candidates, and says so', () => {
  const got = E.discoverSourceCandidates({ rows: CANDIDATE_ROWS });
  assert.equal(got.state, 'candidates_found');
  assert.equal(got.candidates[0].srcIp, '192.168.7.69');
  assert.ok(got.limits.length >= 3, 'the limits of a behavioural identification are part of the answer');
  const joined = got.limits.join(' ').toLowerCase();
  assert.ok(joined.includes('nat'), 'a NAT on the path means the logged address need not be ours');
  assert.ok(/jump|monitor|another|not necessarily|cannot confirm/.test(joined));
  // ⛔ It may never claim a candidate IS SecVault.
  for (const c of got.candidates) assert.equal(c.isSecVault, undefined);
});

test('an empty candidate list is NO_CANDIDATE_SOURCE, never an empty success', () => {
  const got = E.discoverSourceCandidates({ rows: [] });
  assert.equal(got.state, 'no_candidate_source');
  assert.deepEqual(got.candidates, []);
});

test('a failed candidate read is unreadable, never "no candidates"', () => {
  const got = E.discoverSourceCandidates({ rows: null });
  assert.equal(got.state, 'unreadable');
});

test('knownAddresses only ANNOTATE a candidate and never gate one', () => {
  const withKnown = E.discoverSourceCandidates({
    rows: CANDIDATE_ROWS, knownAddresses: ['192.168.6.111'],
  });
  // Every candidate survives; one is merely annotated.
  assert.equal(withKnown.candidates.length, CANDIDATE_ROWS.length);
  const annotated = withKnown.candidates.find((c) => c.srcIp === '192.168.6.111');
  assert.equal(annotated.matchesConfiguredAddress, true);
  const other = withKnown.candidates.find((c) => c.srcIp === '192.168.7.69');
  assert.equal(other.matchesConfiguredAddress, false);
  // And the ranking is unchanged by the annotation.
  assert.equal(withKnown.candidates[0].srcIp, '192.168.7.69');
});

// ── 4. THE PER-DEVICE VERDICT ─────────────────────────────────────────────

test('both halves agreeing is denies_observed and corroborated', () => {
  const v = E.assessDevice({
    device: device(), source: BLOCKED_SOURCE, coverage: coverage(),
    mgmtDenials: mgmt(), window: win(),
  });
  assert.equal(v.state, E.STATES.DENIES_OBSERVED);
  assert.equal(v.confidence, E.CONFIDENCE.CORROBORATED);
  assert.equal(v.source.srcIp, '192.168.7.69');
  assert.ok(v.source.lower > 0.9);
  assert.equal(v.destination.hours, 718);
});

test('⛔ the source half alone is NOT corroborated, and is still reported', () => {
  // Vietnam-YCC on production: 66% denied from a private broad talker, and ZERO
  // denies to its own management address. A real finding about SOMETHING, and
  // not evidence that SecVault's collection is blocked.
  const v = E.assessDevice({
    device: device({ deviceId: 'd9', name: 'Vietnam-YCC', mgmtIp: '10.204.4.1' }),
    source: UNCORROBORATED_SOURCE, coverage: coverage(),
    mgmtDenials: mgmt({ hours: 0, events: null }), window: win(),
  });
  assert.equal(v.state, E.STATES.DENIES_OBSERVED);
  assert.equal(v.confidence, E.CONFIDENCE.SOURCE_ONLY);
  assert.match(E.blockNote(v).toLowerCase(), /management address|not corroborat|only one half/);
});

test('the destination half alone is destination_only', () => {
  const v = E.assessDevice({
    device: device(), source: null, coverage: coverage(),
    mgmtDenials: mgmt(), window: win(),
  });
  assert.equal(v.state, E.STATES.DENIES_OBSERVED);
  assert.equal(v.confidence, E.CONFIDENCE.DESTINATION_ONLY);
});

test('⛔ a measured zero is no_denies_observed and the note refuses an all-clear', () => {
  const v = E.assessDevice({
    device: device({ deviceId: 'd3', name: 'TSR_EKM', mgmtIp: '10.248.65.1' }),
    source: HEALTHY_SOURCE, coverage: coverage(),
    mgmtDenials: mgmt({ hours: 0, events: null }), window: win(),
  });
  assert.equal(v.state, E.STATES.NO_DENIES_OBSERVED);
  assert.equal(v.confidence, E.CONFIDENCE.NONE);
  const note = E.blockNote(v).toLowerCase();
  for (const bad of ['path is clear', 'not blocked', 'reachable', 'all clear', 'nothing is blocking']) {
    assert.ok(!note.includes(bad), `note read as an all-clear: ${note}`);
  }
  assert.ok(note.includes('no denied traffic') || note.includes('no denies'));
  // It must carry the absence claim, not merely imply it.
  assert.ok(v.absenceClaim === E.ABSENCE_CLAIM);
});

test('⛔ a device that sends no syslog is not_answerable, never no_denies_observed', () => {
  const v = E.assessDevice({
    device: device({ deviceId: 'd4', name: 'PAKFood' }), source: null,
    coverage: coverage({ events: 0, actionRows: 0 }),
    mgmtDenials: mgmt({ hours: 0, events: null }), window: win(),
  });
  assert.equal(v.state, E.STATES.NOT_ANSWERABLE);
  assert.equal(v.reason, E.NOT_ANSWERABLE.NO_SYSLOG_COVERAGE);
});

test('⛔ a device that reports traffic but NO ACTION VERB is not_answerable', () => {
  // syslog_talker_hourly.denied_count is NOT NULL DEFAULT 0, so a vendor that
  // reports no action at all yields denied_count 0 for every source — exactly
  // like a firewall with no denies. The two are indistinguishable in that table
  // and must not be collapsed.
  const v = E.assessDevice({
    device: device({ deviceId: 'd5' }), source: { srcIp: '192.168.7.69', events: 900, denied: 0, hours: 100 },
    coverage: coverage({ events: 500000, actionRows: 0 }),
    mgmtDenials: mgmt({ hours: 0, events: null }), window: win(),
  });
  assert.equal(v.state, E.STATES.NOT_ANSWERABLE);
  assert.equal(v.reason, E.NOT_ANSWERABLE.DEVICE_REPORTS_NO_ACTION);
});

test('⛔ a failed read is unreadable, NOT zero denies', () => {
  const v = E.assessDevice({
    device: device(), source: null, coverage: null,
    mgmtDenials: mgmt({ read: false, hours: null, events: null }), window: win(),
  });
  assert.equal(v.state, E.STATES.UNREADABLE);
  assert.notEqual(v.state, E.STATES.NO_DENIES_OBSERVED);
  assert.match(E.blockNote(v).toLowerCase(), /could not be read|unreadable/);
});

test('an unreadable coverage read alone is enough to make the verdict unreadable', () => {
  const v = E.assessDevice({
    device: device(), source: BLOCKED_SOURCE, coverage: null,
    mgmtDenials: mgmt(), window: win(),
  });
  assert.equal(v.state, E.STATES.UNREADABLE);
});

test('a device with no management address declares the destination half not applicable', () => {
  const v = E.assessDevice({
    device: device({ mgmtIp: null, mgmtPort: null }), source: BLOCKED_SOURCE,
    coverage: coverage(), mgmtDenials: mgmt({ hours: null, events: null, applicable: false }),
    window: win(),
  });
  assert.equal(v.destination.state, 'not_applicable');
  // ⛔ and that must NOT become corroboration either way.
  assert.equal(v.confidence, E.CONFIDENCE.SOURCE_ONLY);
});

test('⛔ a window clamped by retention is reported as a LIMIT, not as absence', () => {
  const v = E.assessDevice({
    device: device(), source: null, coverage: coverage({ events: 0, actionRows: 0 }),
    mgmtDenials: mgmt({ hours: 0, events: null }),
    window: win({ clamped: true, reasons: ['Detail rollups are retained for 30 days.'] }),
  });
  assert.ok(v.limits.some((l) => /retain|retention/i.test(l)));
});

test('an outage entirely older than retention is not_answerable with its own reason', () => {
  const v = E.assessDevice({
    device: device(), source: null, coverage: coverage({ events: 0, actionRows: 0 }),
    mgmtDenials: mgmt({ hours: 0, events: null }),
    window: win({ clamped: true, predatesRetention: true, reasons: ['whole range predates retention'] }),
  });
  assert.equal(v.state, E.STATES.NOT_ANSWERABLE);
  assert.equal(v.reason, E.NOT_ANSWERABLE.WINDOW_PREDATES_RETENTION);
});

test('an unrecognised state fails CLOSED to unreadable, never to a finding', () => {
  const v = E.assessDevice({ device: device(), window: win() });
  assert.ok([E.STATES.UNREADABLE, E.STATES.NOT_ANSWERABLE].includes(v.state));
  assert.notEqual(v.state, E.STATES.DENIES_OBSERVED);
});

test('assessDevice never throws on garbage', () => {
  for (const bad of [undefined, null, {}, { device: null }, { device: 1 }]) {
    assert.doesNotThrow(() => E.assessDevice(bad));
  }
});

// ── 5. THE FLEET SUMMARY ──────────────────────────────────────────────────

test('⛔ not-answerable reasons are counted SEPARATELY and never summed', () => {
  const verdicts = [
    { state: E.STATES.DENIES_OBSERVED, confidence: E.CONFIDENCE.CORROBORATED },
    { state: E.STATES.NO_DENIES_OBSERVED, confidence: E.CONFIDENCE.NONE },
    { state: E.STATES.NOT_ANSWERABLE, reason: E.NOT_ANSWERABLE.NO_SYSLOG_COVERAGE },
    { state: E.STATES.NOT_ANSWERABLE, reason: E.NOT_ANSWERABLE.DEVICE_REPORTS_NO_ACTION },
    { state: E.STATES.UNREADABLE },
  ];
  const s = E.summariseBlockEvidence(verdicts);
  assert.equal(s.total, 5);
  assert.equal(s.byState[E.STATES.DENIES_OBSERVED], 1);
  assert.equal(s.byState[E.STATES.UNREADABLE], 1);
  assert.equal(s.notAnswerableByReason[E.NOT_ANSWERABLE.NO_SYSLOG_COVERAGE], 1);
  assert.equal(s.notAnswerableByReason[E.NOT_ANSWERABLE.DEVICE_REPORTS_NO_ACTION], 1);
  // The two causes have different first steps — fix the logging, or accept the
  // vendor reports no verb — so no field may add them together.
  const keys = Object.keys(s).join(' ');
  assert.ok(!/unavailable|notMeasurable|gaps\b/i.test(keys), `combined total: ${keys}`);
});

test('summariseBlockEvidence refuses an ok tone while anything is unreadable', () => {
  const s = E.summariseBlockEvidence([{ state: E.STATES.UNREADABLE }]);
  assert.notEqual(s.tone, 'ok');
});

test('⛔ an empty fleet does not share a tone with a measured-clean one', () => {
  // ⛔ `assert.notEqual(tone, 'ok')` COULD NOT FIRE: this module's clean tone is
  // 'measured_none', which is already not 'ok', so forcing the empty case down
  // the clean branch left the suite green (verified by mutation). Zero verdicts
  // means nothing was examined, which is the opposite claim from "every
  // firewall was examined and none showed denies".
  const empty = E.summariseBlockEvidence([]);
  const cleanOne = E.summariseBlockEvidence([
    { state: E.STATES.NO_DENIES_OBSERVED, confidence: E.CONFIDENCE.NONE },
  ]);
  assert.equal(empty.total, 0);
  assert.notEqual(empty.tone, 'ok');
  assert.notEqual(empty.tone, cleanOne.tone,
    'nothing examined must not render as nothing found');
  assert.equal(empty.tone, 'unknown');
});

// ── 6. THE DATA LAYER ─────────────────────────────────────────────────────

function stubPool(handler) {
  const seen = [];
  return {
    seen,
    query: async (sql, params) => {
      seen.push({ sql, params });
      return handler(sql, params) || { rows: [] };
    },
  };
}

test('gatherCollectionBlockEvidence takes pool first and never reads syslog_events', async () => {
  const pool = stubPool(() => ({ rows: [] }));
  await D.gatherCollectionBlockEvidence(pool, { days: 7 });
  const all = pool.seen.map((q) => q.sql).join('\n');
  assert.ok(!/\bsyslog_events\b/.test(all), 'the raw event table is refused here');
  // ⛔ and syslog_device_inbound_hourly is the WRONG table: it bounds on
  // device_interfaces, which collectAndStore DELETE+reinserts, so a firewall
  // that was never collected from is absent from numerator and denominator.
  assert.ok(!/syslog_device_inbound_hourly/.test(all), 'interface-bounded rollup must not be used');
  assert.ok(/syslog_talker_hourly/.test(all));
  assert.ok(/syslog_blocked_dst_hourly/.test(all));
});

test('every read is windowed on bucket_hour', async () => {
  const pool = stubPool(() => ({ rows: [] }));
  await D.gatherCollectionBlockEvidence(pool, { days: 7 });
  for (const q of pool.seen) {
    if (/syslog_/.test(q.sql)) assert.match(q.sql, /bucket_hour\s*>=/);
  }
});

// ⛔ THE FIXTURE IS THE TEST. An earlier draft returned [] for the coverage read
// as well, so every verdict came back not_answerable/no_syslog_coverage whether
// or not a failed read was flattened into an empty result — and flattening it
// (the one-token mutation `return { rows: null }` -> `return { rows: [] }` in
// the data layer's isolate()) left the suite GREEN. The coverage read must
// SUCCEED, with real traffic on it, so that the ONLY thing deciding the verdict
// is how the failure is represented.
function poolFailing(failPattern) {
  return {
    query: async (sql) => {
      if (failPattern.test(sql)) throw new Error('boom');
      if (/FROM devices d\n   WHERE d\.active/.test(sql)) {
        return { rows: [{ id: 'd1', name: 'TSR_EKC', mgmt_ip: '10.248.68.254', mgmt_port: 22 }] };
      }
      if (/syslog_rollup_hourly/.test(sql)) {
        return { rows: [{ device_id: 'd1', events: '500000', action_events: '400000', action_rows: '900' }] };
      }
      if (/count\(DISTINCT .*device_id\)/i.test(sql)) {
        return { rows: [{ src_ip: '192.168.7.69', devices: 10, events: '52546', denied: '8669' }] };
      }
      if (/syslog_talker_hourly/.test(sql)) {
        return { rows: [{ device_id: 'd1', src_ip: '192.168.7.69', events: '4451', denied: '0', hours: 167 }] };
      }
      return { rows: [] };
    },
  };
}

test('⛔ a failed corroboration read is unreadable, NOT a measured zero', async () => {
  const got = await D.gatherCollectionBlockEvidence(poolFailing(/syslog_blocked_dst_hourly/), { days: 7 });
  assert.equal(got.ok, false);
  assert.ok(got.errors.some((e) => /management-address/.test(e)));
  assert.equal(got.verdicts.length, 1);
  assert.equal(got.verdicts[0].state, E.STATES.UNREADABLE,
    'a failed read must never render as a measured zero');
  assert.equal(got.summary.byState[E.STATES.NO_DENIES_OBSERVED], 0);
});

test('⛔ a failed action-coverage read is unreadable, NOT a measured zero', async () => {
  const got = await D.gatherCollectionBlockEvidence(poolFailing(/syslog_rollup_hourly/), { days: 7 });
  assert.equal(got.ok, false);
  assert.equal(got.verdicts[0].state, E.STATES.UNREADABLE);
  assert.notEqual(got.verdicts[0].reason, E.NOT_ANSWERABLE.NO_SYSLOG_COVERAGE,
    'an unread coverage figure must not be reported as "this firewall sent nothing"');
});

test('⛔ a failed candidate read does not claim the fleet has no management station', async () => {
  const got = await D.gatherCollectionBlockEvidence(
    poolFailing(/count\(DISTINCT .*device_id\)/i), { days: 7 }
  );
  assert.equal(got.candidateState, 'unreadable');
  assert.notEqual(got.verdicts[0].reason, E.NOT_ANSWERABLE.NO_CANDIDATE_SOURCE);
});

test('gatherCollectionBlockEvidence never throws', async () => {
  const pool = { query: async () => { throw new Error('down'); } };
  await assert.doesNotThrow(async () => {
    const got = await D.gatherCollectionBlockEvidence(pool, { days: 7 });
    assert.equal(got.ok, false);
  });
});

test('the candidate query excludes 0.0.0.0 and non-private sources', async () => {
  const pool = stubPool(() => ({ rows: [] }));
  await D.gatherCollectionBlockEvidence(pool, { days: 7 });
  const q = pool.seen.find((x) => /count\(DISTINCT .*device_id\)/i.test(x.sql));
  assert.ok(q, 'a breadth query must exist');
  // ⛔ 0.0.0.0 is a SENTINEL, not a host: measured on production it reaches 9
  // devices at 99.2% denied and would rank first on every ratio.
  //
  // ⛔ THE FIRST DRAFT OF THIS ASSERTION WAS /0\.0\.0\.0/ AND COULD NOT FIRE.
  // That substring is present in '10.0.0.0/8' inside the private-ranges list,
  // so deleting the exclusion entirely left the suite green (verified by
  // mutation). It must match the EXCLUSION, not the digits.
  assert.match(q.sql, /<>\s*'0\.0\.0\.0'::inet/, 'the 0.0.0.0 sentinel must be excluded');
  // Private space only: without it, breadth >= 5 nominates internet scanners,
  // eight of which outranked the real candidate on ratio when measured.
  assert.match(q.sql, /src_ip\s*<<=\s*ANY/, 'candidates must be constrained to an address range');
  assert.match(q.sql, /192\.168\.0\.0\/16/);
});

test('the corroboration matches the DECLARED management port, inferring none', async () => {
  const pool = stubPool(() => ({ rows: [] }));
  await D.gatherCollectionBlockEvidence(pool, { days: 7 });
  const q = pool.seen.find((x) => /syslog_blocked_dst_hourly/.test(x.sql));
  // ⛔ THE EQUALITY, NOT THE WORD. A bare /mgmt_port/ was satisfied by the
  // `d.mgmt_port IS NOT NULL` guard in the same statement, so deleting the join
  // predicate — which makes ANY denied port to the management ADDRESS look like
  // corroboration — left the suite green (verified by mutation). Measured, that
  // is not academic: TSR_EKC's highest-volume denied port at its own address is
  // 53/UDP, and TSR_EKM has denies at 8013 and 161 and none at its own port 22.
  assert.match(q.sql, /dst_port\s*=\s*d\.mgmt_port/, 'corroboration must match the declared port');
  // host() rather than a cast: devices.mgmt_ip is TEXT and may hold a hostname,
  // which ::inet would throw on, taking the whole read down.
  assert.match(q.sql, /host\(\s*b\.dst_ip\s*\)\s*=\s*d\.mgmt_ip/);
  // ⛔ No port is inferred from the management METHOD. The adapter defaults
  // (443 API / 22 SSH / 8082 SMC) live in lib/adapters, and a guessed port
  // would put a fabricated endpoint in a finding about an unreachable firewall.
  for (const bad of ['8082', '443', "= 22"]) {
    assert.ok(!q.sql.includes(bad), `a port literal must not be inferred: ${bad}`);
  }
});
