// lib/engines/fleetHeadline.js
//
// The six numbers behind the dashboard's headline stat cards, plus the fleet
// Security Score, gathered in ONE place.
//
// ⛔ WHY THIS FILE EXISTS. These values are needed by two independent callers:
// the dashboard server component (renders them now) and
// services/engine-worker.js's nightly snapshot job (stores them so tomorrow's
// dashboard can show a "vs yesterday" delta). If each computed its own, the
// delta would silently compare two DIFFERENT definitions of the same metric and
// show drift that never happened. One function, both callers.
//
// CommonJS — the engine worker runs under plain node.

'use strict';

const { computeRiskScoreFromCounts } = require('./riskScore');
const { computeSecurityScore } = require('./securityScore');
const { computeFleetComplianceScores } = require('./dashboardSnapshot');
const { STALE_AFTER_DAYS } = require('./coverageRegister');

/**
 * Per-device rule-analysis severity counts -> one risk score per device, using
 * the SAME engine the per-device risk pages use. Devices with no analysis rows
 * are absent from the result entirely (not scored 0) so hygieneSubscore can
 * tell "clean ruleset" from "never analysed".
 */
async function getDeviceRiskScores(pool) {
  const { rows } = await pool.query(
    `SELECT rar.device_id,
            COUNT(*) FILTER (WHERE rar.severity = 'critical')::int AS critical,
            COUNT(*) FILTER (WHERE rar.severity = 'high')::int     AS high,
            COUNT(*) FILTER (WHERE rar.severity = 'medium')::int   AS medium,
            COUNT(*) FILTER (WHERE rar.severity = 'info')::int     AS info
       FROM rule_analysis_results rar
       JOIN devices d ON d.id = rar.device_id
      WHERE d.active = true
      GROUP BY rar.device_id`
  );
  // ⛔ computeRiskScoreFromCounts returns {score, band, raw} — NOT a bare
  // number. Passing the object straight through made every element fail
  // hygieneSubscore's Number.isFinite check, so the whole 30%-weighted rule
  // hygiene component silently reported "not measurable" and dropped out of
  // the denominator: the fleet scored purely on vulnerability + compliance
  // while looking completely healthy about it. Caught only by running this
  // against the real fleet before wiring any UI to it.
  return rows.map((r) => computeRiskScoreFromCounts(r).score);
}

/**
 * Device-level CVE exposure. ⛔ Counts DISTINCT DEVICES, not assessments, and
 * the scheduled bucket EXCLUDES any device already counted as patch_now —
 * otherwise one badly-off device is penalized twice by
 * vulnerabilitySubscore().
 */
async function getCveExposure(pool) {
  const { rows } = await pool.query(
    `SELECT
       COUNT(DISTINCT dca.device_id) FILTER (WHERE dca.priority_band = 'patch_now')::int AS devices_patch_now,
       COUNT(DISTINCT dca.device_id) FILTER (
         WHERE dca.priority_band = 'scheduled'
           AND dca.device_id NOT IN (
             SELECT device_id FROM device_cve_assessments WHERE priority_band = 'patch_now'
           )
       )::int AS devices_scheduled,
       COUNT(*) FILTER (WHERE dca.priority_band = 'patch_now')::int AS patch_now_count
     FROM device_cve_assessments dca
     JOIN devices d ON d.id = dca.device_id
     WHERE d.active = true`
  );
  return rows[0] || { devices_patch_now: 0, devices_scheduled: 0, patch_now_count: 0 };
}

async function getDeviceCounts(pool) {
  const { rows } = await pool.query(
    // ⛔ `cve_assessed` is a SEPARATE count from `total`, and the two must not
    // be used interchangeably. `total` is every active device; `cve_assessed`
    // is the devices an assessment has actually RUN for. Using `total` as the
    // denominator of the vulnerability sub-score counts a never-assessed device
    // as an assessed-and-clean one — never assessed recorded as no
    // vulnerabilities found, which is this codebase's most repeated bug.
    //
    // On a live 16-device fleet with 15 assessed, that read 51 where the honest
    // denominator gives 48. The number to worry about is not that gap but the
    // fresh install: with NOTHING assessed, vulnerability scores a perfect 100
    // at its full 40% weight and the dashboard headline announces excellent
    // security for a fleet SecVault has never looked at.
    //
    // Two signals ORed, matching computeTiles/CveCell/deviceInventory: a
    // timestamp proves a run happened, and surviving assessment rows prove one
    // happened even if the timestamp predates that column. ANDing them would
    // report the whole fleet unmeasured until the matcher next runs.
    //
    // ⛔ THE TWO COLLECTION COUNTS RIDE ON THIS SCAN AND COST NOTHING.
    // v2.218.0's Overview asks a third question beside "what is wrong" and
    // "how are we doing" — "can any of this be trusted" — and that needs to
    // know how much of the fleet has actually been collected from recently.
    // They are FILTERs on a scan of `devices` that was already happening, so
    // there is no new query and no new round trip; adding a second statement
    // for them would have put a fleet query on the landing page to answer a
    // question this one was already in a position to answer.
    //
    // ⛔ STALE_AFTER_DAYS COMES FROM coverageRegister.js, NOT A LITERAL HERE.
    // /coverage is the page this section links to, and a summary that called a
    // device stale on a different threshold from the register it points at
    // would send the operator to a page that disagrees with the line they
    // clicked. One definition, imported.
    `SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE last_connectivity_ok = true)::int AS online,
            COUNT(*) FILTER (
              WHERE last_cve_assessed_at IS NOT NULL
                 OR EXISTS (SELECT 1 FROM device_cve_assessments dca
                             WHERE dca.device_id = devices.id)
            )::int AS cve_assessed,
            -- ⛔ NEVER COLLECTED IS ITS OWN COUNT, not folded into "stale".
            -- A device nothing has ever been pulled from and one whose pull is
            -- eight days old send the operator to different places: the first
            -- is a credential or reachability problem, the second is a job that
            -- stopped running. Collapsing them loses which.
            -- ⛔ A MONITORING-ONLY FIREWALL IS EXCLUDED. Its last_collected_at
            -- is NULL BY DESIGN AND FOR EVER, so counting it here put a
            -- permanent amber "N/M CURRENT" chip on all 30 dashboard pages
            -- whose documented meaning is "a credential or reachability
            -- problem" -- a chip that could never clear, which is how an
            -- operator learns to ignore the one that matters.
            -- ⛔ And devicesOnline feeds the executive summary's "Firewalls
            -- reachable" with betterWhen higher, so the month a log-only
            -- firewall was added the PDF that leaves the building showed a
            -- fleet reachability REGRESSION. The gap is reported by the work
            -- queue's monitoring_only source, in words, instead.
            COUNT(*) FILTER (WHERE last_collected_at IS NULL
                             AND mgmt_method IS DISTINCT FROM 'syslog')::int AS never_collected,
            COUNT(*) FILTER (
              WHERE last_collected_at IS NOT NULL
                AND last_collected_at >= now() - ($1::int * INTERVAL '1 day')
            )::int AS collected_fresh,
            -- COUNTED, SO THE RESIDUAL CAN BE PARTITIONED HONESTLY.
            -- Excluding a log-only firewall from never_collected (above) did
            -- not remove it from total, so every consumer deriving a third
            -- bucket by subtraction silently absorbed it. lib/dataHealth.js
            -- did exactly that and reported it as "last collected over N days
            -- ago" -- a FALSE sentence, on all 30 dashboard pages, about a
            -- firewall whose last_collected_at is NULL by design. Reported as
            -- its own number; never summed with either of the other two,
            -- because a deliberate state and a job that stopped running send
            -- an operator to different places.
            -- (No backticks in here: this is inside a template literal.)
            COUNT(*) FILTER (WHERE mgmt_method = 'syslog')::int AS monitoring_only
       FROM devices WHERE active = true`,
    [STALE_AFTER_DAYS]
  );
  return rows[0] || {
    total: 0, online: 0, cve_assessed: 0, never_collected: 0, collected_fresh: 0,
    monitoring_only: 0,
  };
}

async function getRuleCounts(pool) {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS total,
            COUNT(*) FILTER (WHERE fr.enabled = true)::int AS enabled
       FROM firewall_rules fr
       JOIN devices d ON d.id = fr.device_id
      WHERE d.active = true`
  );
  return rows[0] || { total: 0, enabled: 0 };
}

/** Findings that genuinely need a human today — critical + high only. */
async function getHighRiskCount(pool) {
  const { rows } = await pool.query(
    `SELECT COUNT(*)::int AS n
       FROM rule_analysis_results rar
       JOIN devices d ON d.id = rar.device_id
      WHERE d.active = true AND rar.severity IN ('critical', 'high')`
  );
  return rows[0]?.n ?? 0;
}


// ── What "assessed" means, and why it is defined ONCE ─────────────────────
//
// ⛔ TWO FILES CARRIED DIFFERENT DEFINITIONS AND WOULD HAVE DISAGREED IN PUBLIC.
// This engine counted a device assessed if it had a timestamp OR any assessment
// row; lib/reports/vulnerabilityPosture.js required the timestamp alone. They
// agree on the live fleet today (16 of 16 either way, and ZERO devices with
// rows but no stamp — measured), so nothing is wrong on screen right now. But
// the dashboard and the Vulnerability Posture PDF describe the SAME fleet, and
// a reader holding both would have had no way to tell which number to believe.
//
// The broader rule is the correct one. `devices.last_cve_assessed_at` was added
// in v2.91.0 precisely to separate "assessed and clean" from "never assessed";
// rows written before it existed carry assessments with no stamp, and those
// devices WERE assessed. Requiring the stamp alone would report a real
// assessment as an absent one — the failed-read-as-a-fact rule, inverted.
//
// Exported in BOTH forms because one caller asks the database and the other
// filters rows already in memory. Keeping them adjacent is the point: a change
// to one that is not made to the other is visible here rather than three files
// apart.
// ⛔ THERE IS DELIBERATELY NO SECOND COPY OF THE SQL HERE. Exporting the
// condition as its own template literal — to interpolate it, or just to hold it
// beside the JS form — broke tests/sqlColumns.test.js twice: that guard parses
// every SQL literal in the repo and checks each identifier against the live
// schema, and a bare fragment has no FROM, so `last_cve_assessed_at` resolved
// against `device_cve_assessments` and failed. Interpolating instead made the
// whole query unparseable and the guard silently stopped checking it.
//
// Trading a working guard for tidier source is a bad deal. The SQL below is
// written out once, where the guard can read it; the JS form is `isAssessed`;
// and tests/fleetHeadline assertions pin that the two carry the SAME two
// signals, so they cannot drift apart without something failing.

/**
 * @param {object} device a devices row
 * @param {Set<string>} deviceIdsWithAssessments ids that have at least one
 *   device_cve_assessments row — the in-memory equivalent of the EXISTS above.
 */
function isAssessed(device, deviceIdsWithAssessments) {
  if (!device) return false;
  if (device.last_cve_assessed_at) return true;
  return Boolean(deviceIdsWithAssessments && deviceIdsWithAssessments.has(device.id));
}

/**
 * Everything the headline row needs, in one round of queries.
 * @returns {Promise<{deviceCount, devicesOnline, rulesTotal, rulesEnabled,
 *   patchNowCount, highRiskCount, complianceScore, securityScore,
 *   securityComponents}>}
 */
async function getFleetHeadline(pool) {
  const [devices, rules, cve, highRisk, riskScores, compliance] = await Promise.all([
    getDeviceCounts(pool),
    getRuleCounts(pool),
    getCveExposure(pool),
    getHighRiskCount(pool),
    getDeviceRiskScores(pool),
    computeFleetComplianceScores(pool),
  ]);

  const security = computeSecurityScore({
    // ⛔ cve_assessed, NOT total — see getDeviceCounts. Zero assessed devices
    // makes vulnerabilitySubscore return null, so computeSecurityScore drops
    // the component from the denominator instead of scoring the fleet 100 for
    // a question nobody has asked yet.
    activeDevices: devices.cve_assessed,
    devicesWithPatchNow: cve.devices_patch_now,
    devicesWithScheduled: cve.devices_scheduled,
    deviceRiskScores: riskScores,
    fleetCompliancePct: compliance.overall,
  });

  return {
    deviceCount: devices.total,
    devicesOnline: devices.online,
    // Coverage, so the tile can SAY what it left out rather than quietly
    // averaging over a smaller fleet than the one on screen.
    devicesCveAssessed: devices.cve_assessed,
    // ⛔ THE TRUST SECTION'S INPUTS (v2.218.0). Three separate counts, never
    // one "coverage percentage": "collected in the last week", "collected, but
    // longer ago than that" and "never collected at all" are three different
    // problems with three different first steps, and a single percentage is
    // the shape that hides which one you have.
    devicesCollectedFresh: devices.collected_fresh,
    devicesNeverCollected: devices.never_collected,
    collectionStaleAfterDays: STALE_AFTER_DAYS,
    rulesTotal: rules.total,
    rulesEnabled: rules.enabled,
    patchNowCount: cve.patch_now_count,
    // ⛔ TWO DIFFERENT QUESTIONS. patch_now_count is COUNT(*) over
    // device_cve_assessments (one row per device + advisory); devices_patch_now
    // is COUNT(DISTINCT device_id). Measured live: 3 assessments, 3 devices, ONE
    // advisory. The dashboard sentence said "3 vulnerabilities" until this value
    // was exposed — it was already computed here and passed to
    // computeSecurityScore, just never returned, so the UI had only the number
    // that could not answer the question it was being asked.
    devicesWithPatchNow: cve.devices_patch_now,
    highRiskCount: highRisk,
    complianceScore: compliance.overall,
    // ⛔ A PASS-THROUGH of counts computeFleetComplianceScores already computed
    // — no extra query, no schema change. They exist so the evidence drawer can
    // show the arithmetic behind the score, in particular that `na` never
    // entered the denominator. Additive: the nightly snapshot job writes named
    // columns and is unaffected.
    // ⛔ THE OVERALL COUNTS, NOT THE PER-STANDARD MAP — and the two stopped
    // agreeing in v2.228.12. `overall` used to be built by summing the
    // per-standard buckets, so handing the drawer that map reproduced the
    // score's own arithmetic exactly, which is what evidence.js's comment
    // means by "rather than being a tidier-looking parallel version". `overall`
    // now counts each finding ONCE, in (device, check) pairs, so the summed
    // map would render e.g. `479 ÷ 1016` and then `→ 48%` — the drawer that
    // exists to show where a figure came from contradicting it on screen, in
    // the one place an operator opens specifically to check.
    // ⛔ Wrapped in a one-key object so `complianceScoreEvidence`'s loop is
    // UNCHANGED: it iterates the keys of a per-standard map and reads
    // `{pass,fail,warning}` off each, and its null-not-zero accumulator
    // discipline (an empty object is not three zeros) is the part that must not
    // be disturbed. A second shape in that function would be a second thing to
    // get wrong.
    complianceCounts: compliance.overallCounts ? { overall: compliance.overallCounts } : null,
    securityScore: security.score,
    securityComponents: security.components,
  };
}

/**
 * Yesterday's stored headline values, for the "vs yesterday" deltas.
 * ⛔ Returns null when there is no prior row, and each field may itself be null
 * (rows written before v2.53.0 have no headline columns). The caller must show
 * NO delta in that case — never a 0, which reads as "unchanged" when the truth
 * is "unknown".
 */
async function getPreviousHeadline(pool) {
  const { rows } = await pool.query(
    `SELECT device_count, devices_online, rules_total, rules_enabled,
            patch_now_count, high_risk_count, security_score,
            compliance_overall_score, snapshot_date
       FROM fleet_dashboard_snapshots
      WHERE snapshot_date < CURRENT_DATE
      ORDER BY snapshot_date DESC
      LIMIT 1`
  );
  return rows[0] || null;
}

/**
 * The last `days` daily snapshots, newest first — the 30-day sparklines
 * (roadmap 89g).
 *
 * ⛔ ONE QUERY FOR EVERY HEADLINE FIGURE, which is what makes the feature
 * affordable on a page whose load time is a recorded problem. Each metric is a
 * COLUMN of one row per day, so there is nothing to fan out: measured on
 * production at **27ms for 14 metrics x 30 rows**. An earlier reading of this
 * item assumed six per-tile reads and nearly refused it on a cost that does not
 * exist.
 *
 * ⛔ THE COLUMN LIST IS THE SAME ONE `getPreviousHeadline` USES, so the
 * sparkline and the delta badge beside it can never be drawn from different
 * fields. ⛔ Every one of those columns is NULLABLE by design (rows written
 * before v2.53.0 carry no headline values), and `buildSparkline` treats a null
 * as a HOLE rather than a zero — `Number(null)` is 0 and finite, which on a
 * patch_now sparkline would draw a reassuring dip to the floor on a day nothing
 * ran.
 *
 * ⛔ IT RETURNS [] ON A FAILED READ, NEVER THROWS, AND THAT IS SAFE ONLY
 * BECAUSE AN EMPTY SERIES DRAWS NOTHING. `buildSparkline([])` refuses with
 * `no_snapshots` and the component renders null, so a failed read costs the
 * sparklines and not the Overview. It cannot be mistaken for a flat line.
 */
async function getHeadlineHistory(pool, days = 30) {
  const n = Number.isFinite(Number(days)) ? Math.max(7, Math.min(90, Number(days))) : 30;
  try {
    const { rows } = await pool.query(
      `SELECT snapshot_date, device_count, devices_online, rules_total, rules_enabled,
              patch_now_count, high_risk_count, security_score, compliance_overall_score
         FROM fleet_dashboard_snapshots
        ORDER BY snapshot_date DESC
        LIMIT $1`,
      [n]
    );
    return rows;
  } catch (err) {
    console.warn(`[fleet headline] 30-day history read failed: ${err.message}`);
    return [];
  }
}

module.exports = {
  isAssessed,
  // ⛔ EXPORTED FOR THE HEADER'S COLLECTION INDICATOR (v2.221.0), which needs
  // these four counts on every page and must not pay for getFleetHeadline's
  // security score and compliance roll-up to get them. It returns the RAW row
  // keys (total / collected_fresh / never_collected) — the decorated
  // deviceCount/devicesCollectedFresh names belong to getFleetHeadline, and
  // reading the decorated names off this function is exactly the mistake that
  // made the indicator render COLLECTION UNKNOWN on a fleet it could count.
  getDeviceCounts,
  getFleetHeadline,
  getPreviousHeadline,
  getHeadlineHistory,
  getDeviceRiskScores,
  getCveExposure,
};
