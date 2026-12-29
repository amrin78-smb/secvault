// lib/engines/notificationDispatch.js
// CommonJS ONLY — required by services/engine-worker.js's
// runNotificationDispatchJob(). See lib/schema.sql's notification_channels/
// notification_dispatch_log table comments for the full design rationale.
//
// Plain console.log/warn/error for internal logging, same convention as
// every other lib/engines/*.js and lib/feeds/*.js file in this codebase —
// winston `logger` is defined locally inside services/engine-worker.js, not
// shared as a module; the job wrapper there does its own start/finish/
// duration logging around this function's return value.

'use strict';

const { listEnabledChannelsWithSecrets, recordChannelSuccess, recordChannelError } = require('../notificationChannels');
const { dispatchNotification } = require('../notify');
const { gatherWorkQueue, NEVER_ACT_NOW_SOURCES } = require('./workQueueData');
const { bandFor } = require('./workQueue');

const { ANOMALY_ALERT_TYPES } = require('./anomalyDetections');
// ⛔ UNBOUNDED by design — a 3-day poll-health window cannot answer
// "failing since when", which is the whole content of this alert.
const { getFailureSpans } = require('./connectivityHistory');
// ⛔ A log-only firewall is not failing: nothing was going to dial it.
const { isMonitoringOnly } = require('../monitoringOnly');
const { fetchOpenAnomalies } = require('./anomalyDetectionsData');

// \u26d4 THE ANOMALY DETECTORS ARE ONE ALERT TYPE EACH, NOT ONE COMBINED TYPE,
// AND THAT IS THE TOGGLE. `notification_channels.alert_types[]` already gates
// per type through the Settings panel, so subscribing to a detector is how it
// is switched on and unsubscribing is how it is switched off — no new env var,
// no new page, no second vocabulary. One noisy detector therefore cannot
// silence the valuable one.
//
// \u26d4 AND THE TOGGLE GATES DISPATCH, NEVER DETECTION. `gatherAnomalies` runs
// regardless; the subscription decides only whether the finding reaches a
// channel. A switch that stopped the measurement would reproduce this
// codebase's most-repeated bug — a thing that is not assessed renders healthy.
//
// This is deliberately the OPPOSITE call from `work_act_now`, which collapses
// twelve sources into ONE type. There the sources already share a vocabulary
// (severity, urgency, evidence) and twelve types would have invented a fourth;
// here each detector measures a DIFFERENT fact with its own measured alert rate,
// and an operator muting denied-traffic spikes must not thereby mute a firewall
// going dark.
const ALERT_TYPES = [
  'patch_now_cve', 'compliance_critical', 'config_diff', 'ingest_drop', 'work_act_now',
  // ⛔ ADDED v2.244.26. A long collection failure could not reach ANY channel
  // before it, and not because none was configured: its only route was
  // `work_act_now`, which filters `bandFor(it) === 'act_now'`, while
  // `gatherCollectionGaps` hardcodes `evidence: 'unmeasured'` and
  // `workQueue.js` returns `verify` for everything unmeasured, unconditionally.
  // So it was STRUCTURALLY incapable of notifying, at any duration, on any
  // fleet, with every channel subscribed to every type. Measured on production
  // 2026-12-29: `notification_dispatch_log` held ZERO rows, ever, for all
  // eight types — but configuring a channel would have changed nothing here.
  'collection_failing',
  ...ANOMALY_ALERT_TYPES,
];

// ⛔ ESCALATION THRESHOLDS, AND THE REASON THEY ARE DAYS AND NOT A RATE.
// `gatherCollectionGaps` emits a flat severity and the ONLY thing that changed
// with time was the title wording, at a single 7-day boundary — so day 8 and
// day 146 rendered byte-identically. These are STATED CADENCES, not
// derivations, and are labelled as such: 7 days is one week of missed daily
// pulls, 30 is a month.
const COLLECTION_FAILING_WARN_DAYS = 7;
const COLLECTION_FAILING_SEVERE_DAYS = 30;

// Same ack semantics as app/api/events/route.js's fetchPatchNow — "open" =
// no acknowledgement row, or one still in the 'new' status.
async function fetchOpenPatchNowCve(pool) {
  const { rows } = await pool.query(
    `SELECT dca.device_id, dca.advisory_id, d.name AS device_name, a.cve_id, a.cvss_score,
            (dca.device_id::text || ':' || dca.advisory_id::text) AS natural_key
     FROM device_cve_assessments dca
     JOIN advisories a ON a.id = dca.advisory_id
     JOIN devices d ON d.id = dca.device_id
     LEFT JOIN cve_assessment_acknowledgements caa
       ON caa.device_id = dca.device_id AND caa.advisory_id = dca.advisory_id
     WHERE dca.priority_band = 'patch_now' AND d.active = true
       AND (caa.status IS NULL OR caa.status = 'new')`
  );
  return rows.map((r) => ({
    naturalKey: r.natural_key,
    deviceId: r.device_id,
    deviceName: r.device_name,
    title: `Patch Now — ${r.cve_id}`,
    summary: `${r.device_name}: ${r.cve_id}${r.cvss_score != null ? ` (CVSS ${r.cvss_score})` : ''} requires immediate patching.`,
    path: `/alerts?type=patch_now&device_id=${r.device_id}`,
  }));
}

// audit_findings has NO acknowledgement mechanism today (see lib/schema.sql's
// own comment on that table) — "open" is simply every currently-failing
// critical check. This is new surface area, not an extension of an existing
// Fleet Alerts query (app/(dashboard)/alerts/page.js only covers patch_now
// and config_diff).
async function fetchOpenComplianceCritical(pool) {
  const { rows } = await pool.query(
    `SELECT af.device_id, af.check_id, d.name AS device_name, ac.name AS check_name, af.detail,
            (af.device_id::text || ':' || af.check_id::text) AS natural_key
     FROM audit_findings af
     JOIN audit_checks ac ON ac.id = af.check_id
     JOIN devices d ON d.id = af.device_id
     WHERE af.status = 'fail' AND ac.severity = 'critical' AND d.active = true`
  );
  return rows.map((r) => ({
    naturalKey: r.natural_key,
    deviceId: r.device_id,
    deviceName: r.device_name,
    title: `Critical Compliance Failure — ${r.check_name}`,
    summary: `${r.device_name}: ${r.check_name}${r.detail ? ` — ${r.detail}` : ''}`,
    path: `/compliance/${r.device_id}`,
  }));
}

// Same ack semantics as app/api/events/route.js's fetchConfigDiffs.
async function fetchOpenConfigDiff(pool) {
  const { rows } = await pool.query(
    `SELECT cd.id AS diff_id, cd.device_id, d.name AS device_name, cd.change_summary,
            cd.id::text AS natural_key
     FROM config_diffs cd
     JOIN devices d ON d.id = cd.device_id
     WHERE cd.acknowledged_at IS NULL AND d.active = true`
  );
  return rows.map((r) => ({
    naturalKey: r.natural_key,
    deviceId: r.device_id,
    deviceName: r.device_name,
    title: `Config Change Detected — ${r.device_name}`,
    summary: r.change_summary || `An unacknowledged config change was detected on ${r.device_name}.`,
    path: `/devices/${r.device_id}/changes#diff-${r.diff_id}`,
  }));
}

// ⛔ A MEASURED CLAIM ABOUT SECVAULT'S OWN REACH — NOT A CLAIM ABOUT THE FIREWALL.
// That distinction is what lets this alert exist beside `collection_gap`'s
// deliberate `unmeasured` grade without weakening it. `collection_gap` says "we
// cannot see this firewall, so its posture is unknown", which is correctly
// `verify` and must stay so. THIS says "collection has failed N consecutive
// times since a known date, and the newest error was X" — every part of which
// SecVault measured directly, 921 times over for one firewall. The two are
// different facts about different subjects.
//
// ⛔ IT IS KEYED ON (device, source) AND ONLY ON `collect`. A firewall whose
// metrics poll works and whose collect does not is not failing as a whole —
// CLAUDE.md records OKF(F2) reporting "collect 0/14" while its collect had just
// succeeded, because one source's failure was attributed to the device.
//
// ⛔ THE NATURAL KEY CARRIES NO DATE AND NO COUNT. `notification_dispatch_log`
// reconciles on it, so a key containing the failure count would resolve and
// re-raise the alert on EVERY cycle — the churn CLAUDE.md records from
// v2.228.10's moving window boundary. Severity escalates; identity does not.
async function fetchOpenCollectionFailing(pool, now = new Date()) {
  const spans = await getFailureSpans(pool);
  const { rows: deviceRows } = await pool.query(
    `SELECT d.id, d.name, d.mgmt_method FROM devices d WHERE d.active = true`
  );
  const byId = new Map(deviceRows.map((d) => [d.id, d]));

  const out = [];
  for (const [key, span] of spans) {
    if (span.source !== 'collect') continue;
    const device = byId.get(span.deviceId);
    if (!device) continue;
    // ⛔ A LOG-ONLY FIREWALL IS NOT FAILING. Nothing was ever going to dial it,
    // and `collectAndStore` returns early — the same skip the rule-version-pull
    // loop makes, for the same reason.
    if (isMonitoringOnly(device)) continue;
    // Nothing has failed since the last success.
    if (!span.firstFailureAt || !span.failuresSince) continue;

    const since = new Date(span.firstFailureAt);
    if (Number.isNaN(since.getTime())) continue;
    const days = Math.floor((now.getTime() - since.getTime()) / 86400000);
    // ⛔ Below the warn threshold this is ordinary transient failure and must
    // not page anybody. A firewall that misses one nightly pull is not news.
    if (days < COLLECTION_FAILING_WARN_DAYS) continue;

    const severe = days >= COLLECTION_FAILING_SEVERE_DAYS;
    const sinceDay = since.toISOString().slice(0, 10);
    // ⛔ The CLASS, when we have one. NULL means NOT CLASSIFIED (every row
    // written before v2.244.26), which is said as such rather than as 'unknown'.
    const cause = span.lastErrorClass
      ? ` Most recent failure classified as ${span.lastErrorClass}.`
      : ' The failures predate error classification, so no cause is recorded.';
    const reach =
      span.lastTcpConnected === true
        ? ' The firewall was reachable on the network, so this is not a routing problem.'
        : span.lastTcpConnected === false
          ? ' Nothing answered on the network.'
          : '';

    out.push({
      naturalKey: `${span.deviceId}:collect`,
      deviceId: span.deviceId,
      deviceName: device.name,
      title:
        (severe ? 'Collection failing for over a month — ' : 'Collection failing — ') + device.name,
      summary:
        `SecVault has not collected from ${device.name} since ${sinceDay} — ` +
        `${span.failuresSince} consecutive failed attempts over ${days} days.` +
        cause +
        reach +
        ' Nothing on this firewall has been re-assessed in that time, so its CVE,' +
        ' compliance and rule findings describe how it was configured then.',
      path: `/devices/${span.deviceId}`,
      severe,
    });
  }
  return out;
}

// ⛔ THE FIRST ALERT DRIVEN BY A MEASUREMENT RATHER THAN A STATE CHANGE, and it
// exists because the measurement was already being taken and nobody was reading it.
//
// `syslog_ingest_stats.dropped` is incremented whenever the in-memory buffer is full
// and a datagram is refused. The collector logs it and persists it faithfully — and on
// 2026-09-12 a query found 324,875 datagrams dropped across two incidents, the most
// recent three days earlier, which nobody had noticed. ⛔ The loss is INVISIBLE in the
// aggregates: the hour containing 51,669 dropped events was the BUSIEST hour of that
// day. No traffic graph can show this; only this counter can.
//
// ⛔ There is NO device to attribute it to, and that is correct rather than a gap. A
// full buffer refuses whatever arrives next, from whichever firewall — blaming one
// device would invent an attribution the data cannot support. deviceId stays null.
//
// ⛔ The natural key is the FLUSH TIMESTAMP, not a constant. A constant key would
// dedupe every future incident against the first one forever; keying per incident
// means a genuine recurrence re-notifies, which is the whole point of
// notification_dispatch_log carrying cleared_at rather than being write-once.
const INGEST_DROP_LOOKBACK_HOURS = 48;
// ⛔ A CAP THAT THROWS, NOT A `LIMIT` THAT TRUNCATES — see the refusal below.
const INGEST_DROP_CAP = 50;

async function fetchOpenIngestDrop(pool) {
  const { rows } = await pool.query(
    `SELECT recorded_at, received, stored, dropped,
            ('ingest_drop:' || recorded_at::text) AS natural_key
       FROM syslog_ingest_stats
      WHERE dropped > 0
        AND recorded_at > now() - ($1 || ' hours')::interval
      ORDER BY recorded_at DESC
      LIMIT ${INGEST_DROP_CAP + 1}`
    , [String(INGEST_DROP_LOOKBACK_HOURS)]
  );
  // ⛔ TRUNCATION THROWS; IT DOES NOT RETURN A SHORTER LIST. `openKeys` is
  // built from what this returns, and the reconcile step then clears every
  // logged row whose natural_key is ABSENT from it — so a list cut at the cap
  // would read the oldest drop windows as RESOLVED. That is an unacknowledged,
  // unrecoverable loss of security events rendered on screen as fixed, and it
  // would then re-notify on recovery.
  //
  // ⛔ `fetchOpenWorkQueue` ALREADY DOES EXACTLY THIS, FOR EXACTLY THIS REASON,
  // and CLAUDE.md spells the hazard out under `work_act_now`: "Returning that
  // shorter list would let the dispatcher's reconcile step read every missing
  // natural_key as RESOLVED and clear real, still-open security work — then
  // re-notify on recovery." This fetcher carried a bare `LIMIT 50` instead, so
  // the one fetcher whose subject is LOST EVENTS was the one without the guard.
  //
  // ⛔ REACHABLE, THOUGH NOT YET REACHED. One row is written per flush
  // (`SYSLOG_FLUSH_MS`, 2s by default), so the ~290-second stall this codebase
  // already records would have produced ~145 rows in ONE incident, 95 of them
  // past the cap. Live history holds a single row with `dropped > 0`, so 1 is
  // far below 50 today. Silence for one cycle is recoverable; a false all-clear
  // is not — the dispatcher's caller logs the throw and leaves the log alone.
  if (rows.length > INGEST_DROP_CAP) {
    throw new Error(
      `fetchOpenIngestDrop: more than ${INGEST_DROP_CAP} open ingest-drop window(s) in the `
      + `last ${INGEST_DROP_LOOKBACK_HOURS}h. Refusing to return a truncated list, because `
      + 'the reconcile step would read every window beyond the cap as RESOLVED and clear it.'
    );
  }
  return rows.map((r) => ({
    naturalKey: r.natural_key,
    // See the note above: a full buffer has no single culprit device.
    deviceId: null,
    deviceName: null,
    title: 'Syslog events dropped — ingest buffer full',
    summary:
      `${Number(r.dropped).toLocaleString()} syslog datagram(s) were refused because the `
      + `collector buffer was full (received ${Number(r.received).toLocaleString()}, stored `
      + `${Number(r.stored).toLocaleString()}). These events are NOT recoverable and will not `
      + `appear in any report or rollup.`,
    path: '/logs',
  }));
}
// ── work queue ──────────────────────────────────────────────────────
//
// ⛔ ONE ALERT TYPE, FED BY THE `act_now` BAND — NOT TWELVE, AND NOT THE WHOLE
// QUEUE. The work queue already gathers from ten sources and already decides
// what deserves a human; dispatching each source as its own alert type would
// invent a FOURTH vocabulary beside the three that were found disagreeing with
// each other, and subscribing to `scheduled` or `verify` would mail out work
// that is by definition not urgent.
//
// ⛔ IT IS ALSO THE ANSWER TO THE NOISE PROBLEM THAT GOT AN ALERT REMOVED
// BEFORE. `new_finding` was taken out of the Alerts feed on 2026-07-20 on
// direct user feedback, because rule-level findings belong in the Rule hygiene
// tabs rather than a curated feed. `act_now` cannot repeat that: an item is a
// DECISION, not a finding (1,132 rule findings appear as one item per
// firewall), and bandFor() refuses to admit anything `unmeasured` however
// urgent its source claimed to be.
//
// ⛔ A FAILED SOURCE THROWS, AND THAT IS THE WHOLE SAFETY PROPERTY. gatherWorkQueue
// isolates each source: a throwing one contributes zero items and reports
// {ok:false}. If this returned that shorter list, the reconcile step above would
// read every missing key as RESOLVED and mark real, still-open security work as
// cleared — then re-notify when the source recovered. Throwing makes the
// dispatch loop `continue` BEFORE the reconcile, so an incomplete queue changes
// nothing at all. Silence for one cycle is recoverable; a false all-clear is not.
//
// ⛔ TRUNCATION COUNTS AS INCOMPLETE TOO. PER_SOURCE_CAP (50) can bite, and a
// capped list is exactly as dangerous here as a failed one: the items past the
// cap would be reconciled away as resolved.
async function fetchOpenWorkQueue(pool) {
  // No pre-computed results are passed. `segmentation` and `application` are the
  // two expensive sources, and each now puts a single COUNT on its own tiny
  // declaration table in front of the whole-fleet load, so a poll costs two
  // counts while nothing is declared.
  //
  // ⛔ SEGMENTATION USED TO RETURN A SILENT `[]` HERE, AND THAT WAS A LIVE HOLE
  // IN THIS ALERT TYPE (fixed v2.228.5). gatherSegmentation() could only read
  // what a caller handed it; this fetcher hands it nothing, so the source
  // reported `{ok: true, count: 0}` on every cycle — passing BOTH guards below,
  // because an incomplete source that claims to be complete is exactly what
  // they cannot see. A `violation_active` is the only segmentation verdict that
  // reaches `act_now`, it is the most urgent item this type carries, and it
  // could sit on /work indefinitely without a single channel being told.
  // ⛔ AND THE COST OF FIXING IT IS ~112ms A POLL, NOT THE ~6s FIRST CLAIMED.
  // The first figure recorded here compared a run before the fix with a run
  // after it that had a different PostgreSQL cache state, so it measured a cold
  // read. Re-measured in one process, alternating both paths three times over
  // the same warm pool: median 2,906ms with the source free against 3,018ms
  // self-evaluating. gatherWorkQueue runs its eleven sources under one
  // Promise.all, so segmentation's queries overlap with the other ten. A cold
  // standalone evaluateSegmentation() is 9.8s over 1,803 rules and 16
  // firewalls, which is what /work pays on a cold render, not what this adds.
  // Either way it could not be avoided: `violation_active` is defined by a
  // MEASURED hit count on a permitting rule, so the traffic evidence IS the
  // answer.
  //
  // ⛔ AND THE COVERAGE SOURCE IS OMITTED OUTRIGHT, WHICH FIXES A SUPPRESSION
  // BUG AS WELL AS A COST. Its items are `unmeasured` by construction, so
  // `bandFor()` discards every one of them here — but it emits ONE PER
  // NON-FULLY-COVERED FIREWALL, and the register's premise is that essentially
  // every firewall has a gap (live: 16 of 16). Past PER_SOURCE_CAP (50) it sets
  // `truncatedFrom`, and the guard below then throws on EVERY poll — so a fleet
  // above ~50 firewalls would have permanently silenced ALL `work_act_now`
  // alerting, structurally, with no way to recover, on account of a source that
  // could never contribute an alert. It also cost the register's 2+N queries and
  // a 720-hour aggregate (~730 ms) every 15 minutes for items guaranteed to be
  // discarded.
  //
  // ⛔ ONLY A SOURCE IN NEVER_ACT_NOW_SOURCES MAY BE OMITTED, and only because
  // this fetcher consumes the `act_now` band alone: the reconcile step clears
  // any natural_key absent from the returned list, so omitting a source that
  // COULD produce an act_now item would clear real work as resolved — exactly
  // what the two guards below refuse to allow. A test asserts this list is a
  // subset of that constant.
  const { items, sources } = await gatherWorkQueue(pool, {
    omitSources: NEVER_ACT_NOW_SOURCES,
  });

  const broken = (sources || []).filter((s) => s && s.ok === false);
  if (broken.length > 0) {
    throw new Error(
      `work queue incomplete — ${broken.length} source(s) failed `
      + `(${broken.map((s) => `${s.key}: ${s.error}`).join('; ')}). `
      + 'Refusing to reconcile: a short list would clear still-open work as resolved.'
    );
  }
  const truncated = (sources || []).filter((s) => s && s.truncatedFrom);
  if (truncated.length > 0) {
    throw new Error(
      `work queue truncated — ${truncated.map((s) => `${s.key} showed ${s.count} of ${s.truncatedFrom}`).join('; ')}. `
      + 'Refusing to reconcile: the items past the cap would be cleared as resolved.'
    );
  }

  return items
    .filter((it) => bandFor(it) === 'act_now')
    .map((it) => {
      // ⛔ ONE DEVICE OR NONE. An item can span several firewalls (one CVE on
      // three of them), and naming the first would be a fabricated attribution
      // — the same rule fetchOpenIngestDrop follows for a full buffer with no
      // culprit device. `affects` already says who is involved, in words.
      const ids = Array.isArray(it.deviceIds) ? it.deviceIds.filter(Boolean) : [];
      const single = ids.length === 1 ? ids[0] : null;
      return {
        // Already namespaced by source (`cve:CVE-2026-24858`), already stable
        // across runs — which is exactly what the dedupe key needs.
        naturalKey: `work:${it.key}`,
        deviceId: single,
        deviceName: single ? (it.affects || null) : null,
        title: it.title,
        summary: [it.why, it.affects ? `Affects: ${it.affects}.` : null, it.action]
          .filter(Boolean).join(' '),
        path: it.href || '/work',
      };
    });
}

const OPEN_ITEM_FETCHERS = {
  work_act_now: fetchOpenWorkQueue,
  ingest_drop: fetchOpenIngestDrop,
  patch_now_cve: fetchOpenPatchNowCve,
  compliance_critical: fetchOpenComplianceCritical,
  config_diff: fetchOpenConfigDiff,
  collection_failing: fetchOpenCollectionFailing,
  // \u26d4 These THROW on a load failure rather than returning a shorter list.
  // The reconcile above clears every natural_key NOT in the returned list, so a
  // partial result would mark real, still-open findings RESOLVED and then
  // re-notify on recovery. A throw reaches the per-type catch and `continue`s
  // BEFORE the reconcile, so nothing changes. Same property work_act_now has.
  anomaly_device_silent: (pool) => fetchOpenAnomalies(pool, 'device_silent'),
  anomaly_denied_spike: (pool) => fetchOpenAnomalies(pool, 'denied_spike'),
  anomaly_volume_collapse: (pool) => fetchOpenAnomalies(pool, 'volume_collapse'),
};

// \u26d4 EVERY ALERT TYPE MUST HAVE A FETCHER. The dispatch loop calls
// OPEN_ITEM_FETCHERS[alertType] directly; a type listed without one throws
// `undefined is not a function` inside the per-type try, which logs an error
// and silently skips that type FOR EVER. Checked at load so it cannot ship.
for (const t of ALERT_TYPES) {
  if (typeof OPEN_ITEM_FETCHERS[t] !== 'function') {
    throw new Error(`notificationDispatch: alert type "${t}" has no fetcher in OPEN_ITEM_FETCHERS`);
  }
}

function buildMessage(alertType, item, baseUrl) {
  return {
    alertType,
    title: item.title,
    summary: item.summary,
    deviceName: item.deviceName,
    url: baseUrl ? `${baseUrl}${item.path}` : item.path,
  };
}

/**
 * Best-effort, non-fatal per item/channel — one bad webhook or one malformed
 * item must never stop the rest of the poll. See lib/schema.sql's
 * notification_dispatch_log comment for why cleared_at (not a one-time
 * UNIQUE row) is required for a genuine re-occurrence to re-notify, and why
 * the dispatch_log write happens AFTER the send attempts (a crash mid-send
 * risks one duplicate message next tick, never a silently-lost alert).
 * @param {import('pg').Pool} pool
 * @returns {Promise<{dispatched: number, errors: number}>}
 */
async function runNotificationDispatch(pool) {
  const channels = await listEnabledChannelsWithSecrets(pool);
  if (channels.length === 0) {
    return { dispatched: 0, errors: 0 }; // nothing configured — cheap early-out, no queries needed
  }

  const baseUrl = (process.env.NEXTAUTH_URL || '').replace(/\/$/, '');
  let dispatched = 0;
  let errors = 0;

  for (const alertType of ALERT_TYPES) {
    let openItems;
    try {
      openItems = await OPEN_ITEM_FETCHERS[alertType](pool);
    } catch (err) {
      console.error(`[notification-dispatch] failed to fetch open items for ${alertType}: ${err.message}`);
      errors += 1;
      continue;
    }
    const openKeys = openItems.map((i) => i.naturalKey);

    try {
      // Reconcile: anything no longer open gets cleared, which is what lets a
      // genuine future re-occurrence re-notify (see table comment).
      await pool.query(
        `UPDATE notification_dispatch_log SET cleared_at = now()
         WHERE alert_type = $1 AND cleared_at IS NULL AND NOT (natural_key = ANY($2::text[]))`,
        [alertType, openKeys]
      );
    } catch (err) {
      console.error(`[notification-dispatch] failed to reconcile dispatch log for ${alertType}: ${err.message}`);
      errors += 1;
    }

    for (const item of openItems) {
      try {
        const { rows: active } = await pool.query(
          `SELECT id FROM notification_dispatch_log WHERE alert_type = $1 AND natural_key = $2 AND cleared_at IS NULL`,
          [alertType, item.naturalKey]
        );
        if (active.length > 0) continue; // already notified, still open

        const targets = channels.filter((c) => Array.isArray(c.alertTypes) && c.alertTypes.includes(alertType));
        if (targets.length === 0) continue; // nothing configured for this alert type — don't claim it

        const message = buildMessage(alertType, item, baseUrl);
        let deliveredToAny = false;
        for (const channel of targets) {
          try {
            await dispatchNotification(channel, message);
            await recordChannelSuccess(channel.id, pool);
            deliveredToAny = true;
          } catch (err) {
            console.warn(`[notification-dispatch] channel "${channel.name}" failed: ${err.message}`);
            await recordChannelError(channel.id, err.message, pool);
          }
        }

        // ⛔ ONLY claim the alert if it actually reached somebody.
        //
        // The dispatch-log row used to be written unconditionally, so an alert
        // whose every channel FAILED was recorded as delivered. The next tick's
        // "already notified, still open" check then skipped it forever: a
        // KEV-listed patch_now CVE could be silently never delivered and never
        // retried, while the job logged {dispatched: 1, errors: 0} — a clean
        // success. That contradicted this function's own contract above
        // ("never a silently-lost alert").
        //
        // complianceReport.js already gets this right for the same pattern:
        // it tracks a send count and does not write a success row when zero
        // sends succeeded, so the unique index cannot block a later retry.
        if (!deliveredToAny) {
          console.error(
            `[notification-dispatch] NOT delivered — every channel failed for ${alertType}/${item.naturalKey}; leaving it unlogged so the next tick retries`
          );
          errors += 1;
          continue;
        }

        await pool.query(
          `INSERT INTO notification_dispatch_log (alert_type, natural_key, device_id)
           VALUES ($1, $2, $3)
           ON CONFLICT (alert_type, natural_key) DO UPDATE SET dispatched_at = now(), cleared_at = NULL`,
          [alertType, item.naturalKey, item.deviceId]
        );
        dispatched += 1;
      } catch (itemErr) {
        console.error(`[notification-dispatch] item failed (${alertType}/${item.naturalKey}): ${itemErr.message}`);
        errors += 1;
      }
    }
  }

  return { dispatched, errors };
}

module.exports = {
  runNotificationDispatch,
  // Exported so tests/alertTypeRegistry.test.js can compare this list against
  // the API's and the UI's. They disagreed in both directions until 2026-09-21
  // and nothing could see it: ingest_drop was dispatchable but not persistable,
  // which made it undeliverable by anyone.
  ALERT_TYPES,
  // Exported for tests/workQueueAlerts.test.js. The property worth pinning is
  // the work-queue fetcher's REFUSAL: given an incomplete gather it must throw
  // rather than return a short list, because the loop above reads every missing
  // key as resolved.
  OPEN_ITEM_FETCHERS,
};
