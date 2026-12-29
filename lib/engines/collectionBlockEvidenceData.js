// lib/engines/collectionBlockEvidenceData.js
//
// The reads behind lib/engines/collectionBlockEvidence.js. Four aggregates over
// the syslog DETAIL rollups, no raw-event access, nothing contacted.
//
// ⛔ `syslog_events` IS REFUSED HERE, and a test enforces it. The question
// "which denies involved this address" over raw events has no index that can
// help it (there is none on src_ip or dst_ip), the partitions run ~28M rows a
// day, and CLAUDE.md records the same refusal for VPN traffic attribution and
// log search. The whole point of this feature is that the answer is already in
// an aggregate.
//
// ⛔ `syslog_device_inbound_hourly` IS ALSO REFUSED, for a reason specific to
// this feature. It bounds on `device_interfaces`, which `collectAndStore`
// DELETE+reinserts, so a firewall that has never been successfully collected
// from has no interface rows, the rollup has no address to bound on, and it is
// absent from the numerator AND the denominator. Measured: TSR_EKC, the very
// firewall this feature is about, was missing from a 2.9M-row table for all 30
// days, while `syslog_blocked_dst_hourly` — which takes no interface bound —
// held the fact throughout. The fault erased the evidence of itself.
//
// ⛔ EVERY READ IS ISOLATED AND A FAILURE IS REPORTED, NEVER ABSORBED. A
// failing read must not contribute "no denies": the page would look best when
// it is least trustworthy. The affected verdicts come back `unreadable`.
//
// Measured cost on production 2026-12-29 over a 7-day window, from the dev box
// across the VPN (so each round trip is paid twice over what the server pays):
// candidates 4.5s, per-device profiles 0.54s, management denials 4.1s. The
// candidate sweep is the expensive one — `syslog_talker_hourly` is 6.27M rows /
// 1,988 MB with an index on `bucket_hour` only.

'use strict';

// ⛔ ONE WINDOW RESOLVER, NOT A THIRD. lib/reports/trafficWindow.js already
// clamps a requested range to SYSLOG_DETAIL_RETENTION_DAYS and reports WHY it
// clamped, which is exactly the "report retention as a limit, not as absence"
// rule this engine needs. Writing a second one is how the two come to disagree
// about which days exist.
const { resolveWindow, detailRetentionDays, HOUR_MS } = require('../reports/trafficWindow');
const {
  STATES, NOT_ANSWERABLE, discoverSourceCandidates, assessDevice, summariseBlockEvidence,
} = require('./collectionBlockEvidence');

// Default evidence window. ⛔ SHORTER THAN RETENTION ON PURPOSE, the same call
// LOG_HIT_LOOKBACK_DAYS makes: a blocked poller is denied in essentially every
// hour (measured 167 of 168 over 7 days, 718 of 720 over 30), so a week answers
// the question at a fraction of the scan. The cost of the shorter window is
// stated rather than hidden — an outage that ENDED more than the window ago
// leaves nothing, and that is reported as a limit, never as absence.
const DEFAULT_DAYS = 7;

// ⛔ PRIVATE ADDRESS SPACE ONLY, AND `0.0.0.0` EXCLUDED, both expressed in SQL
// rather than JS. PostgreSQL's `inet` containment is the authority on what an
// address range holds, and a second implementation in JS would be free to drift
// from it on exactly the edge cases (short-form addresses, IPv6-mapped v4)
// where a wrong answer is invisible.
//
// ⛔ WITHOUT THE PRIVATE FILTER THIS FEATURE NOMINATES AN INTERNET SCANNER.
// Measured over 48 hours with breadth >= 5 and no address filter: the real
// candidate (10 firewalls) was followed immediately by eight public scanners at
// 6-8 firewalls each with near-100% denial ratios, every one of which outranks
// it on the ratio this engine sorts by.
//
// ⛔ AND `0.0.0.0` IS A SENTINEL, NOT A HOST — 9 firewalls, 44,809 of 45,193
// events denied (99.2%). It would have ranked FIRST among private candidates.
// Recording it as a talker is the fabricated-value shape CLAUDE.md bans; what
// is in our power here is refusing to read it as one.
const PRIVATE_RANGES = "ARRAY['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16']::inet[]";

const CANDIDATE_SQL = `
  SELECT t.src_ip::text AS src_ip,
         count(DISTINCT t.device_id)::int AS devices,
         sum(t.event_count)::bigint AS events,
         sum(t.denied_count)::bigint AS denied
    FROM syslog_talker_hourly t
   WHERE t.bucket_hour >= $1::timestamptz
     AND t.bucket_hour <  $2::timestamptz
     AND t.src_ip <<= ANY(${PRIVATE_RANGES})
     AND t.src_ip <> '0.0.0.0'::inet
   GROUP BY 1
  HAVING count(DISTINCT t.device_id) >= $3::int
   ORDER BY 2 DESC
   LIMIT 50`;

const PROFILE_SQL = `
  SELECT t.device_id,
         t.src_ip::text AS src_ip,
         sum(t.event_count)::bigint AS events,
         sum(t.denied_count)::bigint AS denied,
         count(DISTINCT t.bucket_hour)::int AS hours
    FROM syslog_talker_hourly t
   WHERE t.bucket_hour >= $1::timestamptz
     AND t.bucket_hour <  $2::timestamptz
     AND t.src_ip = ANY($3::inet[])
     AND t.device_id IS NOT NULL
   GROUP BY 1, 2`;

// ⛔ THE ONLY PLACE "did this vendor report an action at all" SURVIVES.
// `syslog_talker_hourly.denied_count` is NOT NULL DEFAULT 0 and that table has
// no action column, so without this read a firewall whose vendor emits no
// allow/deny verb is INDISTINGUISHABLE from one with no denies. Same split
// lib/reports/trafficWindow.js's `action_rows` draws, for the same reason.
const COVERAGE_SQL = `
  SELECT r.device_id,
         sum(r.event_count)::bigint AS events,
         sum(r.event_count) FILTER (WHERE r.action IS NOT NULL)::bigint AS action_events,
         count(*) FILTER (WHERE r.action IS NOT NULL)::bigint AS action_rows
    FROM syslog_rollup_hourly r
   WHERE r.bucket_hour >= $1::timestamptz
     AND r.bucket_hour <  $2::timestamptz
     AND r.device_id IS NOT NULL
   GROUP BY 1`;

// ⛔ `host(b.dst_ip) = d.mgmt_ip`, NEVER `b.dst_ip = d.mgmt_ip::inet`.
// `devices.mgmt_ip` is TEXT and may legitimately hold a hostname, on which the
// cast raises `invalid input syntax for type inet` and takes the whole read
// down — converting an inventory detail into a failed query. `host()` renders
// the stored INET in its canonical text form, so the comparison cannot throw.
//
// ⛔ MATCHED ON THE DECLARED `mgmt_port`, WITH NO PORT INFERRED. Measured, all
// 16 active firewalls with a management address have one set, and the
// difference it makes is the whole verdict: TSR_EKC's highest-VOLUME denied
// port at its own address is 53/UDP, while port 22 — the one its configured
// method uses — carries 19,109 denies across 718 of 720 hours. A device with
// no declared port yields `applicable: false` rather than a guess.
//
// ⛔ A LEFT JOIN, so a firewall with no denies at all still produces a row with
// `hours = 0` and `events = NULL`. Dropping it would make "we looked and found
// nothing" and "we never looked" the same shape.
const MGMT_SQL = `
  SELECT d.id AS device_id,
         count(DISTINCT b.bucket_hour)::int AS hours,
         sum(b.event_count)::bigint AS events
    FROM devices d
    LEFT JOIN syslog_blocked_dst_hourly b
      ON b.device_id = d.id
     AND b.bucket_hour >= $1::timestamptz
     AND b.bucket_hour <  $2::timestamptz
     AND host(b.dst_ip) = d.mgmt_ip
     AND b.dst_port = d.mgmt_port
   WHERE d.active = true
     AND d.mgmt_ip IS NOT NULL
     AND d.mgmt_port IS NOT NULL
   GROUP BY 1`;

const DEVICE_SQL = `
  SELECT d.id, d.name, d.vendor, d.mgmt_ip, d.mgmt_port, d.mgmt_method,
         d.last_collected_at
    FROM devices d
   WHERE d.active = true
   ORDER BY d.name ASC`;

/**
 * Run one read, isolated.
 *
 * ⛔ Returns `{rows: null}` on failure, NEVER `{rows: []}`. An empty array is a
 * successful read that found nothing, which every caller below treats as a
 * measurement; null is the absence of a measurement.
 */
async function isolate(label, errors, fn) {
  try {
    return { rows: await fn() };
  } catch (err) {
    errors.push(`${label}: ${err && err.message ? err.message : String(err)}`);
    return { rows: null };
  }
}

const n = (v) => {
  const x = Number(v);
  return Number.isFinite(x) ? x : null;
};

/**
 * What is blocking collection, per firewall, from evidence already held.
 *
 * ⛔ NEVER THROWS. Returns `{ok:false, errors}` with the verdicts it could
 * reach, because a page that renders nothing is indistinguishable from a fleet
 * with nothing to report.
 *
 * @param {import('pg').Pool} pool
 * @param {{days?:number, now?:Date, deviceIds?:string[], knownAddresses?:string[],
 *          minDevices?:number}} [opts]
 */
async function gatherCollectionBlockEvidence(pool, opts = {}) {
  const errors = [];
  const now = opts.now instanceof Date ? opts.now : new Date();
  const retentionDays = detailRetentionDays();
  const days = n(opts.days) && n(opts.days) > 0 ? Math.trunc(n(opts.days)) : DEFAULT_DAYS;
  const requestedFrom = new Date(now.getTime() - days * 24 * HOUR_MS);
  const w = resolveWindow(requestedFrom, now, now, retentionDays);
  // ⛔ A window whose whole requested range fell outside retention is a
  // DELETED-evidence fact, not an absence one, and `resolveWindow` already says
  // so in its reasons. It is carried through as its own flag rather than being
  // re-derived, so the two cannot disagree.
  const predatesRetention = w.reasons.some((r) => /predates what is retained/i.test(r));
  const window = {
    from: w.from, to: w.to, hours: w.hours,
    retentionDays, clamped: w.clamped, reasons: w.reasons, predatesRetention,
  };

  if (!pool || typeof pool.query !== 'function') {
    return {
      ok: false, window, candidates: [], candidateLimits: [], verdicts: [],
      summary: summariseBlockEvidence([]), errors: ['no pool was supplied'],
    };
  }

  const wp = [window.from, window.to];
  const minDevices = n(opts.minDevices) || undefined;

  const devicesRead = await isolate('devices', errors, async () => (await pool.query(DEVICE_SQL)).rows);
  if (!devicesRead.rows) {
    return {
      ok: false, window, candidates: [], candidateLimits: [], verdicts: [],
      summary: summariseBlockEvidence([]), errors,
    };
  }
  const wanted = Array.isArray(opts.deviceIds) && opts.deviceIds.length
    ? new Set(opts.deviceIds.map(String)) : null;
  const devices = devicesRead.rows
    .filter((r) => !wanted || wanted.has(String(r.id)))
    .map((r) => ({
      deviceId: r.id,
      name: r.name,
      vendor: r.vendor,
      mgmtIp: r.mgmt_ip || null,
      mgmtPort: n(r.mgmt_port),
      mgmtMethod: r.mgmt_method || null,
      lastCollectedAt: r.last_collected_at || null,
    }));

  const candRead = await isolate('source candidates', errors, async () => (
    await pool.query(CANDIDATE_SQL, [...wp, minDevices || 5])
  ).rows.map((r) => ({
    srcIp: r.src_ip,
    devices: n(r.devices),
    events: n(r.events),
    denied: n(r.denied),
  })));
  const discovery = discoverSourceCandidates({
    rows: candRead.rows,
    knownAddresses: opts.knownAddresses,
    minDevices,
  });

  const ips = discovery.candidates.map((c) => c.srcIp).filter(Boolean);
  const profRead = ips.length
    ? await isolate('source profiles', errors, async () => (
      await pool.query(PROFILE_SQL, [...wp, ips])
    ).rows)
    // ⛔ No candidates means no profile query to run, which is a SKIP and not a
    // failure. `[]` here is correct precisely because nothing was asked.
    : { rows: [] };

  const covRead = await isolate('action coverage', errors, async () => (
    await pool.query(COVERAGE_SQL, wp)
  ).rows);

  const mgmtRead = await isolate('management-address denials', errors, async () => (
    await pool.query(MGMT_SQL, wp)
  ).rows);

  // ── Index the reads. ⛔ A null read stays null all the way to the verdict;
  // it is never flattened into an empty Map, because an empty Map means "the
  // read succeeded and this device was not in it".
  const bestSource = new Map();
  if (profRead.rows) {
    // ⛔ RANKED BY THE SAME RULE THE ENGINE RANKS BY, which is why the choice is
    // delegated rather than made with a local comparator: picking the source
    // with the most EVENTS here would reintroduce the volume sort one layer
    // below the function that refuses it.
    const { rankSources } = require('./collectionBlockEvidence');
    const byDevice = new Map();
    for (const r of profRead.rows) {
      const k = String(r.device_id);
      if (!byDevice.has(k)) byDevice.set(k, []);
      byDevice.get(k).push({
        srcIp: r.src_ip, events: n(r.events), denied: n(r.denied), hours: n(r.hours),
      });
    }
    for (const [k, list] of byDevice) bestSource.set(k, rankSources(list)[0] || null);
  }

  const coverageById = covRead.rows ? new Map(covRead.rows.map((r) => [String(r.device_id), {
    events: n(r.events),
    actionRows: n(r.action_rows),
    actionEvents: n(r.action_events),
  }])) : null;

  const mgmtById = mgmtRead.rows ? new Map(mgmtRead.rows.map((r) => [String(r.device_id), {
    hours: n(r.hours), events: n(r.events), read: true,
  }])) : null;

  const verdicts = devices.map((device) => {
    const k = String(device.deviceId);
    // ⛔ A DEVICE ABSENT FROM A SUCCESSFUL COVERAGE READ SENT NOTHING. That is a
    // real measured zero and the right input for NO_SYSLOG_COVERAGE — but only
    // because the read SUCCEEDED. When it did not, the coverage is null and the
    // verdict is `unreadable`.
    const coverage = coverageById ? (coverageById.get(k) || { events: 0, actionRows: 0, actionEvents: 0 }) : null;
    let mgmtDenials;
    if (!mgmtById) mgmtDenials = { read: false, hours: null, events: null };
    else if (!device.mgmtIp || device.mgmtPort === null) {
      mgmtDenials = { read: true, applicable: false, hours: null, events: null };
    } else {
      mgmtDenials = mgmtById.get(k) || { read: true, hours: 0, events: null };
    }
    return assessDevice({
      device,
      source: profRead.rows ? (bestSource.get(k) || null) : null,
      coverage,
      mgmtDenials,
      window,
      // ⛔ TRI-STATE. `false` only when the candidate read SUCCEEDED and found
      // none; an unreadable candidate read leaves this undefined so it cannot
      // be reported as "no management station exists on this fleet".
      candidatesFound: discovery.state === 'unreadable'
        ? undefined
        : discovery.state !== NOT_ANSWERABLE.NO_CANDIDATE_SOURCE,
    });
  });

  return {
    ok: errors.length === 0,
    window,
    candidates: discovery.candidates,
    candidateState: discovery.state,
    candidateLimits: discovery.limits,
    verdicts,
    summary: summariseBlockEvidence(verdicts),
    errors,
  };
}

module.exports = {
  gatherCollectionBlockEvidence,
  DEFAULT_DAYS,
  STATES,
  // Exported for tests/sqlColumns.test.js and for anybody re-deriving the cost.
  CANDIDATE_SQL,
  PROFILE_SQL,
  COVERAGE_SQL,
  MGMT_SQL,
  DEVICE_SQL,
};
