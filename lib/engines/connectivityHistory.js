// lib/engines/connectivityHistory.js
//
// Append-only fleet reachability log. See device_connectivity_history in
// lib/schema.sql for why it exists (devices.last_connectivity_ok is a single
// overwritten value, written only by the manual test button).
//
// CommonJS — called from API routes AND from services/engine-worker.js /
// lib/adapters/index.js under plain node.

'use strict';

// ⛔ 'vpn' WAS MISSING HERE until 2026-09-09, and the omission was silent and
// actively misleading. recordConnectivity falls back to 'collect' for an
// unrecognised source, so every VPN-poll observation — added 2026-08-25
// specifically so a failing VPN poll would stop reading as healthy — was filed
// under 'collect' instead. The tooltip then attributed a VPN failure to a
// collect that had never run, and OKF(F2) reported "collect 0/14" while its
// actual collect had just succeeded.
//
// ⛔ Any new poller MUST add its source here. The fallback exists so a bad
// source string cannot lose an observation entirely, but it buys that by
// misattributing it, which is worse when nobody checks. Keep this set in step
// with every recordConnectivity caller in services/engine-worker.js.
const VALID_SOURCES = new Set(['test', 'collect', 'metrics', 'vpn']);

/**
 * Record one reachability observation.
 *
 * ⛔ NEVER THROWS. Every caller is doing something more important than logging
 * (running a connectivity test, collecting a config, polling metrics) and must
 * not fail because this insert did. A lost history row is a cosmetic gap in a
 * chart; a thrown error here would break a collect.
 *
 * @param {import('pg').Pool} pool
 * @param {string} deviceId
 * @param {{reachable:boolean, latencyMs?:number|null, source:string, message?:string|null}} obs
 */
async function recordConnectivity(pool, deviceId, obs) {
  try {
    if (!pool || !deviceId || !obs) return;
    const source = VALID_SOURCES.has(obs.source) ? obs.source : 'collect';
    const latency = Number.isFinite(obs.latencyMs) ? Math.round(obs.latencyMs) : null;
    // ⛔ BOTH COLUMNS DEFAULT TO NULL, NEVER TO A VALUE. `errorClass` absent
    // means NOT CLASSIFIED (every row before v2.244.26, and any caller that does
    // not supply one), which is a different fact from classified-as-unknown.
    // `tcpConnected` is TRI-STATE and `undefined` must not collapse to false —
    // ssh2's readyTimeout genuinely cannot tell, and false would assert that
    // TCP did not connect when nobody knows.
    const errorClass = typeof obs.errorClass === 'string' && obs.errorClass ? obs.errorClass : null;
    const tcpConnected = obs.tcpConnected === true || obs.tcpConnected === false ? obs.tcpConnected : null;
    await pool.query(
      `INSERT INTO device_connectivity_history
         (device_id, reachable, latency_ms, source, message, error_class, tcp_connected)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [deviceId, obs.reachable === true, latency, source, obs.message || null, errorClass, tcpConnected]
    );
  } catch (_err) {
    // Deliberately swallowed — see the never-throws note above.
  }
}

/**
 * Fleet reachability over a window, bucketed for a sparkline.
 *
 * ⛔ Returns the REAL sample density, not a fixed-width series. Buckets with no
 * observation are omitted entirely rather than emitted as zero — a gap in
 * sampling is not the same fact as "nothing was reachable", and drawing it as
 * a line to zero would invent an outage. The caller renders what it gets and
 * states the window.
 */
async function getFleetConnectivityTrend(pool, hours = 24, bucketMinutes = 60) {
  const { rows } = await pool.query(
    `SELECT
       to_timestamp(floor(extract(epoch FROM dch.checked_at) / ($2 * 60)) * ($2 * 60)) AS bucket,
       COUNT(DISTINCT dch.device_id) FILTER (WHERE dch.reachable)::int AS reachable,
       COUNT(DISTINCT dch.device_id)::int AS checked
     FROM device_connectivity_history dch
     JOIN devices d ON d.id = dch.device_id
     WHERE d.active = true
       AND dch.checked_at > now() - ($1 || ' hours')::interval
     GROUP BY bucket
     ORDER BY bucket`,
    [String(hours), bucketMinutes]
  );
  return rows.map((r) => ({
    bucket: r.bucket,
    reachable: r.reachable,
    checked: r.checked,
  }));
}

/**
 * Current reachability split, from the LATEST observation per device.
 * A device with no observation at all is 'never checked' — distinct from
 * 'unreachable', which is a measured failure.
 */
async function getFleetConnectivityNow(pool) {
  const { rows } = await pool.query(
    `WITH latest AS (
       SELECT DISTINCT ON (dch.device_id) dch.device_id, dch.reachable
         FROM device_connectivity_history dch
         JOIN devices d ON d.id = dch.device_id
        WHERE d.active = true
        ORDER BY dch.device_id, dch.checked_at DESC
     )
     SELECT
       (SELECT COUNT(*)::int FROM devices WHERE active = true) AS total,
       COUNT(*) FILTER (WHERE latest.reachable)::int AS reachable,
       COUNT(*) FILTER (WHERE NOT latest.reachable)::int AS unreachable
     FROM latest`
  );
  const r = rows[0] || { total: 0, reachable: 0, unreachable: 0 };
  return {
    total: r.total,
    reachable: r.reachable,
    unreachable: r.unreachable,
    neverChecked: Math.max(0, r.total - r.reachable - r.unreachable),
  };
}

/**
 * Per-device polling health over a window — the thing that would have surfaced
 * TSR_EKC (fully unreachable since 2026-08-06, every poll failing, logged only
 * to engine.log) and TUG (~23% of VPN polls timing out) without anyone having
 * to read a log file.
 *
 * ⛔ Reported PER SOURCE, not as one blended number. TUG is 166/166 on metrics
 * and badly degraded on vpn; averaging those to "88% healthy" hides exactly the
 * failure worth seeing. `worstRate` is the lowest per-source rate, because a
 * device is as broken as its most broken collector.
 *
 * `lastSuccessAt` is the newest SUCCESSFUL observation of any kind. A device
 * with no successful poll in days is the strongest signal available and does
 * not depend on the rate at all.
 */
async function getDevicePollHealth(pool, { days = 3 } = {}) {
  const { rows } = await pool.query(
    `SELECT h.device_id, h.source,
            COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE h.reachable)::int AS ok,
            MAX(h.checked_at) FILTER (WHERE h.reachable) AS last_ok,
            (ARRAY_AGG(h.message ORDER BY h.checked_at DESC)
               FILTER (WHERE NOT h.reachable AND h.message IS NOT NULL))[1] AS last_error
       FROM device_connectivity_history h
       JOIN devices d ON d.id = h.device_id
      WHERE d.active = true AND h.checked_at > now() - ($1 || ' days')::interval
      GROUP BY h.device_id, h.source`,
    [String(days)]
  );

  const byDevice = new Map();
  for (const r of rows) {
    if (!byDevice.has(r.device_id)) {
      byDevice.set(r.device_id, {
        deviceId: r.device_id,
        sources: {},
        worstRate: null,
        // ⛔ WHICH source is worst, not just how bad. "0% of polls succeeding"
        // with no subject reads as "nothing about this device works" — it was
        // shown for OKF(F2) on 2026-09-09 while two of its three sources were
        // green and it had just been collected in full. A rate is only
        // actionable if the operator knows what it is a rate OF.
        worstSource: null,
        lastSuccessAt: null,
        lastError: null,
      });
    }
    const d = byDevice.get(r.device_id);
    const rate = r.total > 0 ? r.ok / r.total : null;
    d.sources[r.source] = { total: r.total, ok: r.ok, rate };
    if (rate !== null && (d.worstRate === null || rate < d.worstRate)) {
      d.worstRate = rate;
      d.worstSource = r.source;
    }
    if (r.last_ok && (!d.lastSuccessAt || new Date(r.last_ok) > new Date(d.lastSuccessAt))) d.lastSuccessAt = r.last_ok;
    if (r.last_error && !d.lastError) d.lastError = r.last_error;
  }
  return byDevice;
}

// Bands for the UI. Deliberately coarse — this answers "should I look at this
// device", not "exactly how degraded is it".
// ⛔ `unknown` is NOT `healthy`: a device with no observations at all has not
// been proven fine, and must not render as if it had.
function pollHealthBand(health) {
  if (!health || health.worstRate === null || health.worstRate === undefined) return 'unknown';
  if (health.worstRate === 0) return 'failing';
  if (health.worstRate < 0.8) return 'degraded';
  if (health.worstRate < 0.98) return 'flaky';
  return 'healthy';
}
/**
 * How long has this device been failing, and what is the newest error?
 *
 * ⛔ UNBOUNDED BY DESIGN, AND THAT IS THE WHOLE POINT. `getDevicePollHealth`
 * runs over a 3-DAY window at every call site, so on the 108-day and >=146-day
 * outages measured on production 2026-12-29 it reported `lastSuccessAt: null`
 * and the operator could not learn WHEN collection stopped from any surface —
 * while the row sat in this table, which has no retention job and held 146 days
 * of history. A rate over three days cannot answer "since when".
 *
 * ⛔ IT IS A SEPARATE, EXPLICIT CALL rather than a wider default on
 * `getDevicePollHealth`, because that function feeds a RATE and widening its
 * window would silently change every band on `/devices` and the fleet map. The
 * two answer different questions and must keep different windows.
 *
 * ⛔ PER (device, source). A device whose `metrics` poll works and whose
 * `collect` does not is not "failing since" one date — CLAUDE.md records
 * OKF(F2) reporting "collect 0/14" while its collect had just succeeded,
 * because one source's failure was attributed to the device as a whole.
 *
 * ⛔ `firstFailureAt` is the first failure AFTER the last success, never the
 * first failure ever. Those diverge on any device that has recovered once.
 *
 * Returns a Map keyed `${device_id}:${source}`. ⛔ A device with NO rows is
 * ABSENT from the map, never an entry claiming zero failures.
 */
async function getFailureSpans(pool, deviceIds = null) {
  const params = [];
  let filter = '';
  if (Array.isArray(deviceIds) && deviceIds.length > 0) {
    params.push(deviceIds);
    filter = 'WHERE h.device_id = ANY($1::uuid[])';
  }
  const { rows } = await pool.query(
    `WITH last_ok AS (
       SELECT device_id, source, MAX(checked_at) FILTER (WHERE reachable) AS last_ok_at
         FROM device_connectivity_history h
         ${filter}
        GROUP BY device_id, source
     )
     SELECT h.device_id, h.source,
            l.last_ok_at,
            MIN(h.checked_at) FILTER (
              WHERE NOT h.reachable AND (l.last_ok_at IS NULL OR h.checked_at > l.last_ok_at)
            ) AS first_failure_at,
            COUNT(*) FILTER (
              WHERE NOT h.reachable AND (l.last_ok_at IS NULL OR h.checked_at > l.last_ok_at)
            )::int AS failures_since,
            (ARRAY_AGG(h.message ORDER BY h.checked_at DESC)
               FILTER (WHERE NOT h.reachable AND h.message IS NOT NULL))[1] AS last_error,
            (ARRAY_AGG(h.error_class ORDER BY h.checked_at DESC)
               FILTER (WHERE NOT h.reachable AND h.error_class IS NOT NULL))[1] AS last_error_class,
            (ARRAY_AGG(h.tcp_connected ORDER BY h.checked_at DESC)
               FILTER (WHERE NOT h.reachable AND h.tcp_connected IS NOT NULL))[1] AS last_tcp_connected
       FROM device_connectivity_history h
       JOIN last_ok l ON l.device_id = h.device_id AND l.source = h.source
       ${filter}
      GROUP BY h.device_id, h.source, l.last_ok_at`,
    params
  );

  const out = new Map();
  for (const r of rows) {
    out.set(`${r.device_id}:${r.source}`, {
      deviceId: r.device_id,
      source: r.source,
      lastSuccessAt: r.last_ok_at || null,
      firstFailureAt: r.first_failure_at || null,
      // ⛔ 0 here is a MEASURED zero (nothing has failed since the last
      // success), which is why the absent-device case is absence from the Map
      // rather than a zero-valued entry.
      failuresSince: Number.isFinite(r.failures_since) ? r.failures_since : null,
      lastError: r.last_error || null,
      // NULL = not classified (every pre-v2.244.26 row), never 'unknown'.
      lastErrorClass: r.last_error_class || null,
      // ⛔ TRI-STATE. Absent stays null; it must not render as false.
      lastTcpConnected:
        r.last_tcp_connected === true || r.last_tcp_connected === false
          ? r.last_tcp_connected
          : null,
    });
  }
  return out;
}

module.exports = {
  recordConnectivity,
  getFailureSpans,
  getDevicePollHealth,
  pollHealthBand,
  getFleetConnectivityTrend,
  getFleetConnectivityNow,
  VALID_SOURCES,
};
