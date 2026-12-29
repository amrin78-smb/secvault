// lib/engines/snmpFreshness.js
//
// Is the latest metric sample still a READING, or only a record of one?
//
// ⛔ WHY IT IS HERE AND NOT IN A PAGE. These helpers were written inside
// `app/(dashboard)/devices/[id]/snmp/page.js`, because the two components that
// surface this data are `'use client'` and a server component cannot call a
// function imported from a client module. But the Overview card on
// `app/(dashboard)/devices/[id]/page.js` renders THE SAME FOUR TILES OVER THE
// SAME `latest` ROW, so leaving the verdict in one page meant the other had to
// derive it again -- and two derivations of one sample's freshness WILL
// eventually disagree about that sample. `SnmpMetricsCharts.js`'s own header
// tells that exact story about `sampleConfidence`: "two copies that could drift
// apart about the same sample". Moved verbatim on integration, 2026-12-29, so
// both surfaces import one answer.
//
// Pure: no DB, no I/O. `now` and `env` are always arguments. Never throws.

'use strict';

const { evidenceAge, evidenceDay, STATES } = require('./evidenceAge');

// ── ⛔ IS THE LATEST SAMPLE STILL A READING? ──────────────────────────────
//
// `snmp_metric_snapshots` has NO `recorded_at` — the column is `sampled_at` —
// and `getSnmpHistory` below reads it with no window, so "the latest sample" is
// simply the newest row that exists, HOWEVER OLD. These four tiles printed its
// cpu/memory/session/uptime values as the current state of the firewall with
// nothing grading their age.
//
// Measured on production 2026-12-29: TSR_EKC's samples stop 2026-08-07 09:16
// and resume 2026-12-29 15:22 — 144 days during which this page rendered an
// August CPU percentage, an August memory percentage, an August session count
// and an August UPTIME (which is not merely old, it is wrong) in --series-*
// ink inside solid-bordered tiles. The only qualifier was an --text-xs line
// BELOW the sparkline reading "Last polled: 2026-08-07 09:16 UTC": an absolute
// UTC string, against a UTC+7 fleet, that no tile consulted.
//
// ⛔ THE READ IS NOT WINDOWED, DELIBERATELY. A `sampled_at > now() - interval`
// bound would fix the tiles by DELETING the history — a firewall last polled in
// August would lose its charts entirely and read as "never polled", which
// swaps one wrong answer for another. The age is GRADED instead: the tiles
// withhold, the charts keep every sample they ever had, and the one axis that
// can honestly carry an old reading (a time axis) still carries it.
//
// ⛔ ONE STATE MACHINE, NOT A SECOND THRESHOLD. `evidenceAge` (and through it
// `complianceFreshness.freshnessOf`) already grades a collection timestamp
// cadence-relatively and already gets never / unparseable / future right. It
// takes `env` as an argument precisely so a caller can state its own cadence,
// so the SNMP cadence is injected rather than a rival constant being invented.
//
// ⛔ AND THE CADENCE IS HONESTLY A CONSTANT TODAY, WHICH IS SAID OUT LOUD
// RATHER THAN DRESSED UP AS A DERIVATION. `pullIntervalHours` clamps to at
// least ONE HOUR (it has to — a sub-hour value used to truncate to 0 and switch
// staleness off entirely), and `SNMP_POLL_INTERVAL_MINUTES` is clamped 5..59 by
// services/engine-worker.js, so EVERY legal value lands under an hour and
// resolves to a 1-hour cadence. The effective thresholds are therefore AGEING
// past 2h and STALE past 7h whatever the interval is set to. The division is
// kept because it is the correct expression and starts working the day that
// 5..59 window widens; what it must not do is imply the numbers move now.
//
// ⛔ 2h MATCHES THE ONE MEASURED PRECEDENT IN THE PRODUCT.
// `vpnTunnelHealth.DEFAULT_STALE_AFTER_MINUTES` is 120 for a 5..59-minute poll,
// justified there as "at least two and usually four consecutive polls that did
// not write a snapshot — comfortably past normal jitter, well short of nobody
// noticed for a day". At the 15-minute default, 2h is 8 missed polls and 7h is
// 28. A deploy costs at most one poll, so neither fires on an upgrade.
const POLL_DEFAULT_MINUTES = 15;

// Mirrors services/engine-worker.js's getSnmpPollIntervalMinutes() clamp, minus
// its logger. ⛔ An out-of-range or unparseable value falls back to the default
// rather than disabling the grading — the SESSION_IDLE_MINUTES rule: a typo must
// never silently switch a control off.
function pollIntervalMinutes(env) {
  const raw = parseInt((env || {}).SNMP_POLL_INTERVAL_MINUTES, 10);
  if (Number.isInteger(raw) && raw >= 5 && raw <= 59) return raw;
  return POLL_DEFAULT_MINUTES;
}

// ⛔ THREE WAYS OF NOT HAVING A CURRENT READING, AND THEY SEND AN OPERATOR TO
// THREE DIFFERENT PLACES. "Never sampled" is a credential or a disabled poll;
// "stale" is a poll that was working and stopped; "unknown" is a timestamp
// SecVault itself could not read. None of them is any of the others, and none
// of them is a zero.
function sampleReason(age, minutes) {
  if (!age || age.state === STATES.NEVER) {
    return 'This firewall has never been sampled, so there is no reading to show. '
      + 'That is a gap in collection, not a healthy result.';
  }
  if (age.state === STATES.UNKNOWN) {
    return 'The last sample\'s own timestamp could not be read, so how current these '
      + 'readings are is unknown.';
  }
  if (age.stale) {
    return `The last sample was taken on ${evidenceDay(age.asOf)}, far longer ago than the `
      + `${minutes}-minute poll interval. It describes the device as it was then, so it is `
      + 'withheld here rather than shown as a current reading — the history below still carries it.';
  }
  return null;
}

/**
 * Grade the newest stored sample. Pure: `now` and `env` are arguments.
 *
 * `usable` is the one question the tiles ask — may this reading be printed as
 * the firewall's current state? ⛔ It is `measured && !stale`, reusing
 * `evidenceAge`'s own boolean rather than re-cutting the scale here, so this
 * page and anything else that grades a sample cannot disagree about one row.
 */
function snmpSampleFreshness(latest, now = new Date(), env = process.env) {
  const minutes = pollIntervalMinutes(env);
  const age = evidenceAge(latest ? latest.sampled_at : null, now, {
    CONFIG_PULL_INTERVAL_HOURS: String(minutes / 60),
  });
  return {
    ...age,
    pollMinutes: minutes,
    // ⛔ An AGEING sample is still shown, with its age beside it, exactly as an
    // ageing compliance score is. Withholding at 2h would dash the tiles on any
    // firewall whose polling hiccuped over lunch, and a page that cries wolf
    // gets ignored — which is how the 144-day case survived in the first place.
    usable: age.measured && !age.stale,
    reason: sampleReason(age, minutes),
  };
}

// ⛔ A poll that RAN and returned nothing for one metric is its own gap, and it
// is not the sample being old. Same tri-state rule as firewall_rules.hit_count,
// and the same sentence SnmpMetricsCharts' tooltips already use.
const NO_READING = 'The poll ran but this device did not return this metric.';

/**
 * May this one tile print its number?
 *
 * Returns `{ok:true}` or `{ok:false, reason}`. ⛔ The sample's age is tested
 * FIRST: a stale sample's non-null CPU figure is still not today's CPU.
 */
function metricTile(freshness, raw) {
  if (!freshness.usable) return { ok: false, reason: freshness.reason };
  if (raw === null || raw === undefined) return { ok: false, reason: NO_READING };
  return { ok: true, reason: null };
}

module.exports = {
  POLL_DEFAULT_MINUTES,
  NO_READING,
  pollIntervalMinutes,
  sampleReason,
  snmpSampleFreshness,
  metricTile,
};
