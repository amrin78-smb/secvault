import Link from 'next/link';
import { describeConfigChange } from '../../lib/configChangeSummary';
import { pool } from '../../lib/db';
import Card, { CardBody } from '../ui/Card';
import Badge from '../ui/Badge';
import { classifyDiff } from '../../lib/engines/configDiff';
import { evidenceAge, evidenceDay } from '../../lib/engines/evidenceAge';

// Per-device Overview tab card: config-change summary over the trailing
// `days` window for ONE device. Near-exact analog of
// components/dashboard/ConfigChangesWidget.js (the fleet-wide version of
// this same card) -- see that file's own header comment for why the
// Added/Removed/Modified breakdown is real data (config_diffs.diff is a
// structured jsonb object, read via jsonb_array_length()), not a fabricated
// split. Two real differences from the fleet widget, both grounded in data
// this app already has (lib/schema.sql's config_diffs table):
//   1. Scoped to one already-resolved device_id -- no `d.active = true`
//      join needed, unlike the fleet-wide widget which spans every device.
//   2. Each row also shows a real Acknowledged/Unacknowledged badge, from
//      config_diffs.acknowledged_at, alongside a DERIVED High/Medium/Low
//      Impact badge -- see impactForDiff() below for why the latter is
//      computed, not stored.
//
// `days` is passed as a numeric bound parameter, never string-concatenated
// into the query, per CLAUDE.md's "always parameterized queries" rule.

async function getConfigChanges(dbPool, deviceId, days) {
  const { rows } = await dbPool.query(
    `SELECT cd.id, cd.diff, cd.change_summary, cd.detected_at, cd.acknowledged_at, cd.acknowledged_by,
            COALESCE(jsonb_array_length(cd.diff->'added'), 0) AS added_count,
            COALESCE(jsonb_array_length(cd.diff->'removed'), 0) AS removed_count,
            COALESCE(jsonb_array_length(cd.diff->'modified'), 0) AS modified_count
     FROM config_diffs cd
     WHERE cd.device_id = $1
       AND cd.detected_at > now() - ($2::int * interval '1 day')
     ORDER BY cd.detected_at DESC`,
    [deviceId, days]
  );
  return rows;
}

// ⛔ "No configuration changes" IS A CLAIM ABOUT STABILITY, and it is only
// sayable if SecVault has actually been comparing configurations. config_diffs
// rows are written by collectAndStore when a pull produces a config that
// DIFFERS from the previous snapshot — so a device that has never been
// collected, or has exactly one snapshot, has zero diffs for a reason that has
// nothing to do with the firewall being stable. Rendered as "No configuration
// changes in the last 7 days" that is a failed read reported as a reassuring
// fact, the same shape as the Support tile's old green "All current".
//
// Two OBSERVATIONS is the real threshold: change detection needs a predecessor
// to compare against, so a single collection can never produce a diff.
//
// ⛔ SUM(observation_count), not COUNT(*). Since write-time dedupe (v2.92.0)
// an unchanged pull UPDATEs the surviving row rather than inserting, so a ROW
// is a distinct CONFIGURATION and no longer a COLLECTION. Counting rows would
// tell an operator that a device collected 60 times has nothing to compare
// against — reporting our own storage efficiency as a coverage gap, which is
// the failed-read-as-a-fact rule wearing a new hat.
//
// coalesce because a pre-dedupe row can hold NULL until the backfill runs;
// one observation each is exactly what those rows were.
//
// ⛔ AND IT NOW READS AN EVIDENCE TIMESTAMP, WHICH IS THE WHOLE FIX. The count
// above has NO TIME PREDICATE, while getConfigChanges() beside it is windowed
// — two halves answering two different questions, and the reassuring half won.
// Measured on production 2026-12-29: TSR_EKC held 10 snapshots, every one of
// them collected 4–7 August, and 0 config_diffs rows, with collection dead for
// 144 days. `snapshot_count >= 2` was true, so the card rendered "No
// configuration changes detected in the last 7 days … so this is a real
// comparison, not a gap." It was a gap, four months wide.
//
// ⛔ `max(collected_at)` FROM device_configs, NOT devices.last_collected_at.
// lib/deviceContext.js records why: on that same device `last_collected_at`
// read 2026-08-25 while every artefact behind it stopped on 2026-08-07 — the
// one staleness signal every surface rendered was 18 days NEWER than anything
// it described. Dedupe keeps `collected_at` meaning "the most recent moment
// this configuration was OBSERVED" (lib/schema.sql), so the max of it is
// exactly the newest evidence a diff could have been computed from.
async function getConfigCoverage(dbPool, deviceId) {
  const { rows } = await dbPool.query(
    `SELECT COALESCE(SUM(COALESCE(observation_count, 1)), 0)::int AS snapshot_count,
            max(collected_at) AS last_collected_at
       FROM device_configs WHERE device_id = $1`,
    [deviceId]
  );
  return rows[0] || { snapshot_count: 0, last_collected_at: null };
}

// ── The shared verdict ──────────────────────────────────────────────────────
//
// ⛔ ONE DEFINITION, THREE SURFACES. This card, the fleet-wide
// components/dashboard/ConfigChangesWidget.js and
// app/(dashboard)/devices/[id]/changes/page.js all made the same claim, and
// only this one had any gate at all. Two implementations of "may we say the
// configuration is unchanged" would eventually disagree, and the one that
// drifted loose would be publishing a false all-clear on a security product.
// It lives in this file rather than in lib/ because the pure engine it needs
// (evidenceAge) already exists and this is the only piece left — a sentence
// and its licence, not a second engine.
//
// ⛔ FIVE STATES, DELIBERATELY NOT FOUR, because the five send an operator to
// five different places: add the device to collection, wait for the next pull,
// FIX collection, fix SecVault's own read, or nothing at all. Collapsing any
// pair loses which one you have — the call capacityForecast.js makes between
// `no_log_coverage` and `bytes_not_summable`.
export const CHANGE_EVIDENCE_STATES = Object.freeze({
  NEVER_COLLECTED: 'never_collected',
  ONE_SNAPSHOT: 'one_snapshot',
  NOT_IN_WINDOW: 'not_in_window',
  EVIDENCE_UNREADABLE: 'evidence_unreadable',
  COMPARED: 'compared',
});

// ⛔ The negation clause, written ONCE. Every non-comparable sentence that
// mentions the word "unchanged" has to deny it in the same breath, and
// tests/configChangeCoverage.test.js pins that from both ends. A sentence that
// merely OMITS the claim still reads as "nothing to report".
const NOT_UNCHANGED = 'This is NOT a statement that the configuration is unchanged';

const MS_PER_DAY = 86400000;

/** A snapshot count we can act on, or null. ⛔ Never a fabricated 0. */
function readCount(value) {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.trunc(n);
}

/**
 * May this surface say "no configuration changes", and if not, why not?
 *
 * @param {number|string|null} snapshotCount  SUM(observation_count), lifetime.
 * @param {Date|string|null} lastCollectedAt  max(device_configs.collected_at).
 * @param {number|null} days  the window the sentence names; null for an
 *   all-time list, which has no window to fall outside of.
 *
 * Pure: `now` and `env` are always arguments. Never throws.
 */
export function configChangeEvidence({
  snapshotCount,
  lastCollectedAt,
  days = null,
  now = new Date(),
  env = undefined,
} = {}) {
  const count = readCount(snapshotCount);
  const window = Number.isFinite(Number(days)) && Number(days) > 0 ? Number(days) : null;
  const windowPhrase = window ? `the last ${window} day${window === 1 ? '' : 's'}` : null;

  const base = { comparable: false, snapshotCount: count, asOf: null, asOfDay: null, age: null };

  // ⛔ AN UNREADABLE COUNT FAILS CLOSED. `Number(null)` is 0 and 0 is finite,
  // so a bare Number() guard would turn "the coverage read failed" into "this
  // device has no snapshots" — a different and more confident claim.
  if (count === null) {
    return {
      ...base,
      state: CHANGE_EVIDENCE_STATES.EVIDENCE_UNREADABLE,
      message:
        'SecVault could not read how many configuration snapshots it holds for this firewall, '
        + `so whether anything has changed is UNKNOWN. ${NOT_UNCHANGED}.`,
    };
  }

  if (count === 0) {
    return {
      ...base,
      state: CHANGE_EVIDENCE_STATES.NEVER_COLLECTED,
      message:
        'No configuration has ever been collected from this firewall, so change detection has '
        + `nothing to compare. ${NOT_UNCHANGED} — run Collect Now on the Manage tab.`,
    };
  }

  // ⛔ BEFORE the date check, deliberately. With one observation there is no
  // predecessor, so no date makes a comparison possible and the actionable
  // statement is "wait for the next pull" whatever the timestamp says.
  if (count < 2) {
    return {
      ...base,
      state: CHANGE_EVIDENCE_STATES.ONE_SNAPSHOT,
      message:
        'Only one configuration snapshot has been collected from this firewall. A change is a '
        + 'difference between two snapshots, so nothing can be detected until the next successful '
        + `pull. ${NOT_UNCHANGED}.`,
    };
  }

  // ⛔ THE STALENESS DECISION AND THE DATE BOTH COME FROM lib/engines/
  // evidenceAge.js, which delegates its state machine to
  // complianceFreshness.freshnessOf — cadence-relative to
  // CONFIG_PULL_INTERVAL_HOURS, and already right about never/unparseable/
  // future. A second freshness definition here would be a second opinion about
  // the same firewall on the same screen.
  const age = env === undefined ? evidenceAge(lastCollectedAt, now) : evidenceAge(lastCollectedAt, now, env);
  const asOf = age.asOf;
  const asOfDay = evidenceDay(asOf);

  // We hold snapshots but cannot say when the newest was taken: unparseable,
  // or in the future (a clock disagreement). ⛔ Distinct from "never
  // collected" — the rows are right there — and distinct from a measured gap.
  if (!age.measured || !asOfDay) {
    return {
      ...base,
      age,
      state: CHANGE_EVIDENCE_STATES.EVIDENCE_UNREADABLE,
      message:
        `SecVault holds ${count} configuration snapshots for this firewall but could not read `
        + 'when the most recent one was collected, so whether anything has changed is UNKNOWN. '
        + `${NOT_UNCHANGED}.`,
    };
  }

  // ⛔ TWO DISJUNCTS, AND NEITHER IS REDUNDANT.
  //
  // `age.stale` is the cadence judgement: collection is overdue by seven pull
  // intervals, so the tail between the last pull and now was never covered,
  // whatever window the sentence names.
  //
  // `outsideWindow` is arithmetic against the sentence's OWN window, and it is
  // the guard a long cadence would otherwise defeat: at
  // CONFIG_PULL_INTERVAL_HOURS=720 `stale` lands at 210 days, so the real
  // 144-day outage above grades merely `ageing` while the card still claims a
  // 7-day comparison. It is NOT a second freshness definition — it asks
  // whether any collection landed inside the period being described.
  const outsideWindow = window !== null && asOf.getTime() < now.getTime() - window * MS_PER_DAY;

  if (age.stale || outsideWindow) {
    const lead = windowPhrase
      ? `Changes in ${windowPhrase} could NOT be measured. SecVault`
      : 'SecVault';
    return {
      ...base,
      age,
      asOf,
      asOfDay,
      state: CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW,
      message:
        `${lead} last collected a configuration from this firewall on ${asOfDay}, so whether `
        + `anything has changed since then is UNKNOWN. This is a gap in collection, and `
        + `${NOT_UNCHANGED}.`,
    };
  }

  return {
    ...base,
    age,
    asOf,
    asOfDay,
    comparable: true,
    state: CHANGE_EVIDENCE_STATES.COMPARED,
    message: windowPhrase
      ? `No configuration changes detected in ${windowPhrase}. SecVault holds ${count} `
        + `configuration snapshots for this firewall, the most recent collected on ${asOfDay}, `
        + 'so this is a real comparison, not a gap.'
      : `No configuration changes have been detected on this firewall. SecVault holds ${count} `
        + `configuration snapshots, the most recent collected on ${asOfDay}, so this is a real `
        + 'comparison, not a gap.',
  };
}

/**
 * The fleet-wide roll-up, built from the SAME per-device verdict.
 *
 * ⛔ `rows === null` IS AN UNREADABLE READ, NOT AN EMPTY FLEET. The two are
 * opposite instructions and an empty array is the more reassuring of them.
 *
 * ⛔ THE GAP COUNTS ARE REPORTED SEPARATELY AND NEVER SUMMED. "3 firewalls
 * could not be compared" hides that one needs onboarding, one needs a second
 * pull and one needs its collection fixed; the test refuses any combined field.
 */
export function fleetChangeEvidence(rows, { days = null, now = new Date(), env = undefined } = {}) {
  const windowPhrase = Number(days) > 0
    ? `the last ${Number(days)} day${Number(days) === 1 ? '' : 's'}`
    : 'any window SecVault can measure';

  if (!Array.isArray(rows)) {
    return {
      measured: false,
      total: null,
      comparable: 0,
      anyComparable: false,
      neverCollected: null,
      oneSnapshot: null,
      notInWindow: null,
      evidenceUnreadable: null,
      verdicts: [],
      message:
        'SecVault could not read which firewalls hold configuration snapshots, so whether '
        + `anything has changed in ${windowPhrase} is UNKNOWN. ${NOT_UNCHANGED} anywhere on the `
        + 'fleet.',
    };
  }

  const verdicts = rows.map((r) =>
    configChangeEvidence({
      snapshotCount: r.snapshotCount ?? r.snapshot_count,
      lastCollectedAt: r.lastCollectedAt ?? r.last_collected_at ?? null,
      days,
      now,
      env,
    })
  );
  const count = (s) => verdicts.filter((v) => v.state === s).length;
  const out = {
    measured: true,
    total: verdicts.length,
    comparable: verdicts.filter((v) => v.comparable).length,
    neverCollected: count(CHANGE_EVIDENCE_STATES.NEVER_COLLECTED),
    oneSnapshot: count(CHANGE_EVIDENCE_STATES.ONE_SNAPSHOT),
    notInWindow: count(CHANGE_EVIDENCE_STATES.NOT_IN_WINDOW),
    evidenceUnreadable: count(CHANGE_EVIDENCE_STATES.EVIDENCE_UNREADABLE),
    verdicts,
  };
  out.anyComparable = out.comparable > 0;

  const gaps = [];
  if (out.notInWindow) gaps.push(`${out.notInWindow} last collected before this window`);
  if (out.oneSnapshot) gaps.push(`${out.oneSnapshot} with only one snapshot`);
  if (out.neverCollected) gaps.push(`${out.neverCollected} never collected`);
  if (out.evidenceUnreadable) gaps.push(`${out.evidenceUnreadable} whose collection date could not be read`);
  const gapClause = gaps.length ? `${gaps.join(', ')}.` : '';

  if (out.total === 0) {
    out.message = 'No active firewall is in the inventory, so there is nothing to compare.';
  } else if (!out.anyComparable) {
    // ⛔ Not one firewall could be compared. The shortest sentence here is the
    // dangerous one: silence over an uncollected fleet reads as a quiet fleet.
    out.message =
      `None of the ${out.total} active firewalls could be compared over ${windowPhrase} — `
      + `${gapClause} This is a gap in collection, not a clean result.`;
  } else if (gaps.length) {
    out.message =
      `No configuration changes in ${windowPhrase} across the ${out.comparable} of ${out.total} `
      + `firewalls SecVault could compare. The rest were not compared: ${gapClause}`;
  } else {
    out.message = `No configuration changes in ${windowPhrase} across all ${out.total} firewalls.`;
  }
  return out;
}

/**
 * The sentence an operator actually reads.
 *
 * ⛔ HUELESS WHEN NOT COMPARABLE. A gap in OUR collection is not a severity of
 * the customer's, so it never borrows from the severity ramp — the rule
 * components/ui/NotMeasured.js states and the reason StatCard's dashed border
 * exists. ⛔ And it is plain visible text: a load-bearing honesty sentence may
 * not sit inside a <details> or a title attribute, where most readers never
 * meet it.
 *
 * Presentational and pool-free on purpose, so the three call sites render one
 * appearance and tests/configChangeCoverage.test.js can render it directly.
 */
export function ConfigChangeEvidenceNote({ evidence, compact = false }) {
  if (!evidence) return null;
  const gap = !evidence.comparable;
  return (
    <div
      style={{
        border: `1px ${gap ? 'dashed' : 'solid'} var(--border)`,
        borderRadius: 'var(--radius)',
        padding: compact ? 'var(--s3)' : 'var(--s4) var(--s3)',
        textAlign: 'center',
        fontSize: 'var(--text-base)',
        color: gap ? 'var(--unmeasured)' : 'var(--text-muted)',
      }}
    >
      <span style={{ display: 'inline-block', maxWidth: '68ch' }}>{evidence.message}</span>
    </div>
  );
}

// Section labels that classifyDiff() (lib/engines/configDiff.js) can produce
// which represent an actual rulebase/policy change -- always High regardless
// of ruleChanges, since a device where individual rule names can't be
// resolved (e.g. Palo Alto XML/API's array-indexed rulebase -- see that
// file's own RULE_PATH_MARKER/classifyPath() comments) still lands here via
// the generic section bucket rather than the rule table.
const HIGH_IMPACT_LABELS = new Set([
  'Security Rules',
  'Policy-Based Forwarding Rules',
]);

// NAT/VPN/admin/zone/interface/network/device-level config -- meaningful but
// not a live traffic-policy change.
const MEDIUM_IMPACT_LABELS = new Set([
  'NAT Rules',
  'VPN Configuration',
  'Admin Accounts',
  'Admin/Management Config',
  'Zones/Interfaces',
  'Network Configuration',
  'Device Configuration',
]);

// impactForDiff() is a DERIVED heuristic, computed fresh on every read from
// the same config_diffs.diff jsonb already persisted -- config_diffs has no
// impact/severity column of its own, and none is being added. The exact
// High/Medium/Low section mapping (rulebase/PBF = High; NAT/VPN/admin/zones/
// network/device config = Medium; objects/SNMP/NTP/DNS/logging/password
// policy/FortiGuard/system info/anything unrecognized = Low) was a
// deliberate product decision, not guessed or inferred from the data --
// reuses classifyDiff()'s already-verified section classification rather
// than re-parsing diff paths a second time. Any non-empty ruleChanges
// (an individually-resolved firewall rule add/remove/modify) is always High.
function impactForDiff(diff) {
  const { ruleChanges, sections } = classifyDiff(diff || {});
  if (ruleChanges.length > 0) return 'high';
  let worst = 'low';
  for (const s of sections) {
    if (HIGH_IMPACT_LABELS.has(s.label)) return 'high';
    if (MEDIUM_IMPACT_LABELS.has(s.label)) worst = 'medium';
  }
  return worst;
}

const IMPACT_BADGE = {
  high: { color: 'danger', label: 'High' },
  medium: { color: 'warning', label: 'Medium' },
  low: { color: 'muted', label: 'Low' },
};

function formatDateTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

const RECENT_LIST_LIMIT = 5;

export default async function OverviewConfigChangesCard({ deviceId, days = 7 }) {
  const [rows, coverage] = await Promise.all([
    getConfigChanges(pool, deviceId, days),
    getConfigCoverage(pool, deviceId),
  ]);

  // ⛔ THE GATE IS NOW THE WINDOWED VERDICT, NOT A LIFETIME COUNT. See
  // getConfigCoverage's note and configChangeEvidence above: `snapshot_count
  // >= 2` answered "has this firewall ever been collected twice", while the
  // sentence it licensed is about the last `days` days.
  const evidence = configChangeEvidence({
    snapshotCount: coverage.snapshot_count,
    lastCollectedAt: coverage.last_collected_at,
    days,
  });

  const totalCount = rows.length;
  const totals = rows.reduce(
    (acc, r) => {
      acc.added += Number(r.added_count) || 0;
      acc.removed += Number(r.removed_count) || 0;
      acc.modified += Number(r.modified_count) || 0;
      return acc;
    },
    { added: 0, removed: 0, modified: 0 }
  );
  const recent = rows.slice(0, RECENT_LIST_LIMIT);
  const changesHref = `/devices/${deviceId}/changes`;

  return (
    <Card>
      <CardBody>
        <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)', marginBottom: 12 }}>
          Configuration changes (last {days} days)
        </div>

        {totalCount === 0 ? (
          <ConfigChangeEvidenceNote evidence={evidence} />
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            {/* ⛔ A NON-EMPTY LIST CAN STILL BE AN INCOMPLETE ONE. A diff is
                written by the same pull that stores the configuration, so a
                stale snapshot normally means an empty list — but where both
                happen, the changes shown are real AND the picture stops at the
                evidence date, and a list that looks complete is the more
                insidious failure. */}
            {!evidence.comparable && <ConfigChangeEvidenceNote evidence={evidence} compact />}
            <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', alignItems: 'flex-end' }}>
              <div>
                <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
                  {totalCount}
                </div>
                <div style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>
                  Change{totalCount === 1 ? '' : 's'}
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'flex-end', fontSize: 'var(--text-xs)' }}>
                <span style={{ color: 'var(--tint-success-fg)', fontWeight: 600 }}>{totals.added} added</span>
                <span style={{ color: 'var(--tint-danger-fg)', fontWeight: 600 }}>{totals.removed} removed</span>
                <span style={{ color: 'var(--tint-warn-fg)', fontWeight: 600 }}>{totals.modified} modified</span>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {recent.map((r) => {
                const impact = IMPACT_BADGE[impactForDiff(r.diff)];
                return (
                <Link
                  key={r.id}
                  href={changesHref}
                  style={{
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 4,
                    // On the spacing scale (was an off-scale 8px/10px pair).
                    padding: 'var(--s2) var(--s3)',
                    borderRadius: 'var(--radius-sm)',
                    border: '1px solid var(--border)',
                    color: 'inherit',
                    textDecoration: 'none',
                  }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                    <span style={{ fontSize: 'var(--text-2xs)', color: 'var(--text-muted)' }}>
                      {formatDateTime(r.detected_at)}
                    </span>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <Badge color={impact.color}>{impact.label}</Badge>
                      {r.acknowledged_at ? (
                        <Badge color="success">Acknowledged</Badge>
                      ) : (
                        <Badge color="muted">Unacknowledged</Badge>
                      )}
                    </div>
                  </div>
                  <span
                    style={{
                      fontSize: 'var(--text-xs)',
                      color: 'var(--text-secondary)',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={r.change_summary || 'Config changed'}
                  >
                    {describeConfigChange(r.diff, r.change_summary) || 'Config changed'}
                  </span>
                </Link>
                );
              })}
            </div>
          </div>
        )}

        <div style={{ marginTop: 12 }}>
          <Link href={changesHref} style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}>
            View all changes →
          </Link>
        </div>
      </CardBody>
    </Card>
  );
}
