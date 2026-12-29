import Link from 'next/link';
import DeviceContextHeader from '../../../../components/devices/DeviceContextHeader';
import { loadDeviceContext } from '../../../../lib/deviceContext';
import { visibleDeviceNav } from '../../../../lib/deviceNav';
import { vendorLabel } from '../../../../components/devices/vendorMeta';
import DeviceTrafficTab from '../../../../components/devices/DeviceTrafficTab';
import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { getServerSession } from 'next-auth/next';
import { loadScopeForSession, canSeeDevice, refusalMessage, SCOPE_STATES } from '../../../../lib/deviceScope';
import { authOptions } from '../../../api/auth/[...nextauth]/route';
import { isAdmin, can, VIEW_LOG_SEARCH } from '../../../../lib/rbac';
import { pool } from '../../../../lib/db';
import Badge from '../../../../components/ui/Badge';
import Button from '../../../../components/ui/Button';
import EmptyState from '../../../../components/ui/EmptyState';
import Modal from '../../../../components/ui/Modal';
import Table from '../../../../components/ui/Table';
import StatCard from '../../../../components/ui/StatCard';
import CVETable from '../../../../components/cve/CVETable';
import CredentialForm from '../../../../components/devices/CredentialForm';
import DeviceActions from '../../../../components/devices/DeviceActions';
import EditDeviceModal from '../../../../components/devices/EditDeviceModal';
import { summarizeAdminAccounts } from '../../../../lib/engines/adminAccountSummary';
import { enqueueJob, getJob, getLiveJobForDevice } from '../../../../lib/engines/backgroundJobs';
import { estimateDeleteImpact, deviceDeleteScopeRefusal } from '../../../../lib/engines/deviceDeletion';
import { detectSnmpConfig, looksConfigured } from '../../../../lib/engines/snmpConfigDetection';
import OverviewCveCard from '../../../../components/devices/OverviewCveCard';
import OverviewExposureCard from '../../../../components/devices/OverviewExposureCard';
import OverviewRuleHygieneCard from '../../../../components/devices/OverviewRuleHygieneCard';
import OverviewConfigChangesCard from '../../../../components/devices/OverviewConfigChangesCard';
import OverviewComplianceCard from '../../../../components/devices/OverviewComplianceCard';
import OverviewHealthCard from '../../../../components/devices/OverviewHealthCard';
import SnmpTrendMini from '../../../../components/snmp/SnmpTrendMini';
import ZoneClassificationPanel from '../../../../components/devices/ZoneClassificationPanel';
import { getDeviceZones } from '../../../../lib/engines/zoneClassification';
import { haStatus } from '../../../../lib/engines/deviceHealth';
// ⛔ The EVIDENCE age of a metric sample. Before this, both per-device SNMP
// reads were unbounded and the latest row was rendered as current whatever its
// age -- measured on production, a 2026-08-07 sample was still 'the latest' on
// 2026-12-29 and drew CPU, memory, sessions and uptime in series colour inside
// solid-bordered tiles.
import TimeAgo from '../../../../components/ui/TimeAgo';
// ⛔ THE SHARED SNMP VERDICT, NOT evidenceAge DIRECTLY. The Overview card
// renders the same four tiles over the same `latest` row as the SNMP tab, and
// the two cadences differ: evidenceAge alone grades against
// CONFIG_PULL_INTERVAL_HOURS (stale at 7 DAYS) while the metric poller runs
// every SNMP_POLL_INTERVAL_MINUTES (stale at 7 HOURS). Deriving it here would
// have put two verdicts on one sample, ~160x apart, one click from each other.
import { snmpSampleFreshness } from '../../../../lib/engines/snmpFreshness';

export const dynamic = 'force-dynamic';

// ────────────────────────────────────────────────────────────────────────
// NOTE on tabs + action buttons:
// Tabs are implemented as a fully server-rendered `?tab=cve|rules|config` query param —
// clicking a tab is a normal navigation, and only the active tab's data is queried
// (arguably more efficient than pre-fetching all three tabs up front).
//
// Collect Now / Test Connectivity used to be 'use server' actions wired to plain
// <form action={...}> elements with an internalFetch() cookie-forwarding helper.
// That had NO client JS in front of it, so the browser did a genuine top-level
// form navigation and sat unresponsive — no spinner, no toast — until the
// underlying adapter call finished, which on an unreachable device can take up
// to ~2 minutes (see lib/adapters' per-vendor REQUEST_TIMEOUT_MS). Replaced with
// DeviceActions.js, a client component using the same fetch+spinner+router.refresh()
// pattern as CredentialForm.js / RunAnalysisButton.js.
//
// ⛔ Delete is still a Server Action, but the sentence that used to be here —
// "it's a single fast DB delete, not a network call to a firewall" — was
// FACTUALLY WRONG and is the reason this comment is being corrected rather than
// deleted. Measured live 2026-09-09: deleting a device with syslog history
// rewrote 3,352,437 `syslog_events` rows across 47 GB of partitions, took four
// minutes, blocked log ingestion the whole time (the collector needs a KEY SHARE
// lock on the very `devices` row the delete holds exclusively), and then FAILED
// with a 23505 unique violation it could never avoid. The action below now only
// ENQUEUES; lib/engines/deviceDeletion.js does the work in the engine worker.
// ────────────────────────────────────────────────────────────────────────

async function enqueueDeleteAction(formData) {
  'use server';
  const session = await getServerSession(authOptions);
  const id = formData.get('deviceId');
  if (!isAdmin(session)) {
    redirect(`/devices/${id}?error=forbidden`);
  }

  // ⛔ THE DEVICE ID COMES FROM THE FORM BODY, SO IT IS NOT TRUSTED. A Server
  // Action is reached by POSTing to the page's own URL — middleware allows
  // that, because this page is classified 'aware' — and the body can name ANY
  // device id. The page's own render re-checks `params.id`; this action never
  // re-checked the body, so a scoped admin could queue the delete of a
  // firewall it was never granted. The same re-check both other delete paths
  // make (app/(dashboard)/devices/page.js and the DELETE route), for the same
  // reason: what does the security work is that the identity comes from the
  // SESSION and the target is re-resolved server-side, never that the form was
  // rendered with the right value.
  const scope = await loadScopeForSession(session, pool);
  if (!canSeeDevice(scope, id)) {
    redirect(`/devices/${id}?error=forbidden`);
  }

  // ⛔ DELETING A FIREWALL CAN SILENTLY WIDEN SOMEBODY ELSE'S ACCESS, and this
  // path had NO check at all — not here, and not in the engine, backgroundJobs
  // or engine-worker downstream, so it was unguarded end to end while the two
  // older delete paths were covered. `user_device_scopes.device_id` is ON
  // DELETE CASCADE and zero rows means UNSCOPED, so removing the last firewall
  // in an account's scope hands that account every remaining firewall.
  //
  // ⛔ ONE SHARED VERDICT, never a third copy of the query or of the sentence:
  // `deviceDeleteScopeRefusal` is the same call the executor makes (see its
  // own comment for why both check). ⛔ IT REFUSES ON A FAILED READ — a delete
  // is irreversible, so "we could not tell" must not proceed — and it never
  // throws, so this cannot land in the framework's generic error boundary.
  //
  // ⛔ ONLY THE EMPTYING CASE IS REFUSED. Shrinking a scope from three
  // firewalls to two is correct and goes through.
  const scopeVerdict = await deviceDeleteScopeRefusal(pool, id);
  if (!scopeVerdict.ok) {
    // Reuses the existing `deleteError` channel, which the Manage tab renders
    // under the heading "Delete not queued" — true of both refusals, and the
    // message already names the accounts to fix.
    redirect(`/devices/${id}?tab=manage&deleteError=${encodeURIComponent(scopeVerdict.message)}`);
  }

  let jobId = null;
  let failure = null;
  try {
    const { job } = await enqueueJob(pool, {
      jobType: 'device_delete',
      deviceId: id,
      requestedBy: (session && session.user && (session.user.name || session.user.email)) || null,
      detail: 'Queued: delete device',
    });
    jobId = job ? job.id : null;
    if (!jobId) failure = 'Could not queue the delete and could not find an existing one.';
  } catch (err) {
    failure =
      err && err.code === '42P01'
        ? 'The background job queue (background_jobs) does not exist on this server yet — run lib/migrate.js. Nothing was deleted.'
        : `Could not queue the delete: ${err.message}`;
  }
  revalidatePath('/devices');
  // ⛔ Redirect BACK to the device, not to /devices. Nothing has been deleted
  // yet, and the job panel on the Manage tab is the only truthful place to
  // watch it. Sending the operator to a list where the device still appears
  // would read as "the delete did nothing".
  if (failure) {
    redirect(`/devices/${id}?tab=manage&deleteError=${encodeURIComponent(failure)}`);
  }
  redirect(`/devices/${id}?tab=manage&deleteJob=${jobId}`);
}

// ── Delete job rendering ─────────────────────────────────────────────────
// Module-top-level plain functions, invoked as {fn(...)} rather than <Fn/>,
// for CLAUDE.md's "NEVER define a React component inside another React
// component" rule, kept safe against a future refactor that starts rendering
// them as JSX tags. (This used to cite tabLink() as the precedent; that helper
// went with the device page's own tab row in v2.219.0, so the rule is now
// stated directly rather than by reference to something that no longer
// exists.)

const LIVE_JOB_STATUSES = ['queued', 'running'];

function formatCount(n) {
  if (n === null || n === undefined) return null;
  const num = Number(n);
  if (!Number.isFinite(num)) return null;
  return num.toLocaleString('en-US');
}

// ⛔ A count we could not take renders as "not counted", never as 0 or a blank
// that reads as zero. Deleting is irreversible; an understated scale is worse
// than an admitted gap. Same rule as hit_count's tri-state.
function countText(n, { approx = false } = {}) {
  const formatted = formatCount(n);
  if (formatted === null) return 'not counted';
  return approx ? `~${formatted}` : formatted;
}

// Loads the delete job the Manage tab should be showing, and says WHY there is
// none when there is none. Never throws: background_jobs may not be migrated
// onto this server yet, and a missing job table must not take the device page
// down (it is the page an operator needs in order to fix anything).
async function loadDeleteJob(deviceId, jobId) {
  try {
    if (jobId) {
      const job = await getJob(pool, jobId);
      // A job id from the URL is only trusted for THIS device — or for a job
      // whose device_id has already been nulled by the delete it just finished,
      // which is the whole reason the id travels in the URL at all.
      if (job && (!job.device_id || !deviceId || job.device_id === deviceId)) {
        return { job, unavailable: false };
      }
    }
    const live = deviceId ? await getLiveJobForDevice(pool, deviceId, 'device_delete') : null;
    return { job: live, unavailable: false };
  } catch (err) {
    return { job: null, unavailable: true, reason: err.message };
  }
}

function jobProgressText(job) {
  const current = formatCount(job.progress_current);
  const total = formatCount(job.progress_total);
  // ⛔ NULL total means the size is NOT KNOWN YET, never zero — rendering it as
  // "0 / 0" or as a full bar would read as finished. Show the count alone.
  if (current !== null && total !== null) return `${current} / ${total}`;
  if (current !== null) return `${current} so far (total not yet known)`;
  return null;
}

function deleteJobPanel(job, deviceId) {
  const live = LIVE_JOB_STATUSES.includes(job.status);
  const progress = jobProgressText(job);
  const tone =
    job.status === 'failed' ? 'danger' : job.status === 'succeeded' ? 'success' : 'info';
  return (
    <div
      className="card"
      style={{
        padding: 20,
        background: `var(--tint-${tone})`,
        color: `var(--tint-${tone}-fg)`,
      }}
    >
      {/* Server-rendered auto-refresh while the job is live. There is no client
          component in this page, and a dead button that never updates is the
          exact complaint this work exists to fix. Only rendered while the job
          is genuinely running, so a finished page stops reloading itself. */}
      {live ? <meta httpEquiv="refresh" content="4" /> : null}
      <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, marginBottom: 8 }}>
        {job.status === 'queued' && 'Delete queued'}
        {job.status === 'running' && 'Delete in progress'}
        {job.status === 'succeeded' && 'Delete finished'}
        {job.status === 'failed' && 'Delete failed'}
        {job.status === 'cancelled' && 'Delete cancelled'}
      </div>
      {job.detail ? (
        <p style={{ fontSize: 'var(--text-base)', marginBottom: 4 }}>{job.detail}</p>
      ) : null}
      {progress ? (
        <p style={{ fontSize: 'var(--text-base)', fontFamily: 'var(--font-mono)', marginBottom: 4 }}>
          {progress}
        </p>
      ) : null}
      {job.error ? (
        <p style={{ fontSize: 'var(--text-base)', marginBottom: 4 }}>{job.error}</p>
      ) : null}
      {job.status === 'queued' ? (
        <p style={{ fontSize: 'var(--text-sm)', marginTop: 8 }}>
          Waiting for the engine worker (SecVault-Engine) to pick it up. If nothing happens, check
          that the service is running.
        </p>
      ) : null}
      {live ? (
        <p style={{ fontSize: 'var(--text-sm)', marginTop: 8 }}>
          This panel refreshes itself every few seconds. Leaving the page does not stop the job — it
          runs in the engine worker, not in this browser tab.
        </p>
      ) : null}
      {job.status === 'failed' ? (
        <p style={{ fontSize: 'var(--text-sm)', marginTop: 8 }}>
          Nothing above is undone by this failure, and nothing is left inconsistent: re-running the
          delete resumes from where it stopped.{' '}
          <Link href={`/devices/${deviceId}?tab=manage&confirmDelete=1`} style={{ textDecoration: 'underline', color: 'inherit' }}>
            Try again
          </Link>
        </p>
      ) : null}
    </div>
  );
}

// The pre-commit scale statement. ⛔ CLAUDE.md: the operator is entitled to know
// how big an irreversible action is BEFORE they take it — one device on this
// fleet carried 3.35M syslog events.
function deleteImpactLines(impact) {
  if (!impact) return null;
  const events = impact.syslogEvents || {};
  const rollups = impact.rollupRows || {};
  return (
    <ul style={{ margin: 0, paddingLeft: 20, fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
      <li style={{ marginBottom: 4 }}>
        <strong style={{ color: 'var(--text-primary)' }}>
          {countText(events.value, { approx: !events.exact })} raw syslog events
        </strong>{' '}
        {events.value === null
          ? '— the count could not be taken, so the real number may be large.'
          : events.exact
            ? '— these are KEPT. Only their link to this device is removed; the log evidence stays searchable.'
            : '— approximate, counted from the hourly rollups (an exact count of the raw partitions takes over 8 seconds). These are KEPT: only their link to this device is removed.'}
      </li>
      <li>
        <strong style={{ color: 'var(--text-primary)' }}>
          {countText(rollups.total === null ? rollups.countedTotal : rollups.total)} derived rollup
          rows
        </strong>{' '}
        — permanently deleted (traffic, rule-hit, talker, threat and VPN aggregates for this device).
        {rollups.partial ? ' At least one rollup table could not be counted, so this is a floor, not a total.' : ''}
      </li>
    </ul>
  );
}

function formatDateTime(value) {
  if (!value) return 'Never';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'Never';
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function joinArray(value) {
  if (!Array.isArray(value) || value.length === 0) return '—';
  return value.join(', ');
}

// ── Wrapped multi-value list cells (mirrors components/compliance/
// RuleEvidenceTable.js). The app's global `td` rule (app/globals.css) forces
// every cell to `white-space:nowrap; overflow:hidden; text-overflow:ellipsis;
// max-width:220px`, so a rule with many zones/services would show only the
// first value + "…" (full list only on hover). Because the shared Table
// enforces `tableLayout:'fixed'` with a <colgroup>, column widths come from the
// colgroup, NOT the td max-width — overriding these td styles to wrap grows the
// row taller within its allocated column width without disturbing the layout.
const WRAP_CELL = {
  whiteSpace: 'normal',
  overflow: 'visible',
  textOverflow: 'clip',
  maxWidth: 'none',
  wordBreak: 'break-word',
  verticalAlign: 'top',
};

// Neutral pill: theme surface/text tokens (which flip in dark mode) + a border,
// never a hardcoded hex, per the design system's adaptive-surface rule.
const PILL = {
  display: 'inline-block',
  padding: '2px 8px',
  background: 'var(--bg-primary)',
  color: 'var(--text-secondary)',
  border: '1px solid var(--border)',
  borderRadius: 'var(--radius-sm)',
  fontSize: 'var(--text-xs)',
  lineHeight: 1.4,
  whiteSpace: 'normal',
  wordBreak: 'break-word',
};

const PILL_WRAP = {
  display: 'flex',
  flexWrap: 'wrap',
  gap: '4px',
};

// Module-top-level (NEVER defined inside DeviceDetailPage — see CLAUDE.md's
// "NEVER define a React component inside another React component" rule).
// Renders a JSONB array field as a wrapped pill set, "—" for empty/null/
// non-array — same fallback as joinArray() above.
function ListPills({ value }) {
  if (!Array.isArray(value) || value.length === 0) {
    return <span style={{ color: 'var(--text-muted)' }}>—</span>;
  }
  return (
    <span style={PILL_WRAP}>
      {value.map((v, i) => (
        <span key={i} style={PILL}>{String(v)}</span>
      ))}
    </span>
  );
}

// Plain functions returning JSX, called imperatively ({twoFactorBadge(...)}),
// same "not a nested component" pattern as deleteJobPanel() above -- 3-state
// rendering (true/false/null → Enabled/Disabled/Unknown), never collapsing
// an unmodeled fact (null) into a confident "Disabled", matching this app's
// tri-state discipline used throughout (see CLAUDE.md's applicability.js
// notes).
function twoFactorBadge(value) {
  if (value === true) return <Badge color="success">Enabled</Badge>;
  if (value === false) return <Badge color="muted">Disabled</Badge>;
  return <Badge color="muted">Unknown</Badge>;
}

function sourceRestrictedBadge(value) {
  if (value === true) return <Badge color="success">Restricted</Badge>;
  if (value === false) return <Badge color="muted">Any Source</Badge>;
  return <Badge color="muted">Unknown</Badge>;
}

// Plain module-level functions (never components -- see the ListPills note
// above), feeding the Device Details HA tile. The verdict itself comes from
// lib/engines/deviceHealth.js's haStatus(); nothing is re-derived here.
// 'unknown' (no row collected at all) renders '—', exactly like Build/Serial,
// and is deliberately NOT flattened into "Standalone" -- enabled=false is a
// fact the device reported, "never asked" is not.
function haTileText(row) {
  const { status } = haStatus(row);
  if (status === 'unknown') return '—';
  if (status === 'standalone') return 'Standalone';
  const parts = [row.mode || 'Enabled'];
  if (row.local_state) parts.push(row.local_state);
  const label = parts.join(' · ');
  return status === 'degraded' ? `${label} (Degraded)` : label;
}

function haTileColor(row) {
  return haStatus(row).status === 'degraded' ? 'var(--red)' : 'var(--text-primary)';
}

function actionBorderColor(action) {
  if (action === 'allow') return 'var(--green)';
  if (action === 'deny' || action === 'drop' || action === 'reject' || action === 'block') return 'var(--red)';
  return 'var(--border)';
}

async function getDevice(dbPool, id) {
  const result = await dbPool.query('SELECT * FROM devices WHERE id = $1', [id]);
  return result.rows[0] || null;
}

async function getLatestVersion(dbPool, id) {
  const result = await dbPool.query(
    `SELECT version_string, model, build, serial, hostname, collected_at
     FROM device_versions
     WHERE device_id = $1
     ORDER BY collected_at DESC
     LIMIT 1`,
    [id]
  );
  return result.rows[0] || null;
}

// HA state for the Device Details tile below. Fetched UNCONDITIONALLY, like
// getLatestVersion above, because that tile grid renders on the page you land
// on rather than inside a tab body. At most one row exists per device
// (device_ha_status.device_id is UNIQUE); null means the device's adapter
// doesn't collect HA state at all, which the tile shows as '—' -- never as
// "Standalone", which is a positively-collected fact (enabled=false), not the
// same thing as never having asked.
async function getHaStatusRow(dbPool, id) {
  const result = await dbPool.query(
    `SELECT enabled, mode, local_state, peer_state, peer_mgmt_ip,
            peer_connection_status, config_sync_state, last_nonfunctional_reason,
            version_compat_ok
     FROM device_ha_status
     WHERE device_id = $1`,
    [id]
  );
  return result.rows[0] || null;
}

async function getCveAssessments(dbPool, id) {
  const result = await dbPool.query(
    `SELECT a.cve_id, a.cvss_score, a.cvss_version, a.cvss_source, dca.kev_listed, dca.priority_band, dca.fixed_in, dca.is_fixed_recommended
     FROM device_cve_assessments dca
     JOIN advisories a ON a.id = dca.advisory_id
     WHERE dca.device_id = $1
     ORDER BY
       CASE dca.priority_band WHEN 'patch_now' THEN 0 WHEN 'scheduled' THEN 1 ELSE 2 END,
       a.cvss_score DESC NULLS LAST`,
    [id]
  );
  return result.rows;
}

// ⛔ THE CAP AND THE TOTAL TRAVEL TOGETHER. This returned 20 rows from a tab
// labelled plainly "Rules" with no total and no cap statement — on the
// reference fleet's IDC firewall that is 20 of 706, so 97% of the ruleset was
// absent from a tab whose name claims to be the ruleset. A reader has no way to
// tell a 20-rule firewall from a 706-rule one.
//
// ⛔ The total comes from `count(*) OVER ()`, NOT a second COUNT(*) query.
// The window function is evaluated over the rows this query already matched,
// after WHERE and before LIMIT, so it rides along on the same device_id index
// scan instead of adding a second pass over a large table on every page load.
// It is NULL-safe by construction: no rows means no row to read it from, and
// the caller falls back to 0, which is then a MEASURED zero (the SELECT
// succeeded and matched nothing), not a failed read.
async function getTopRules(dbPool, id) {
  const result = await dbPool.query(
    `SELECT *, count(*) OVER () AS total_rule_count
     FROM firewall_rules
     WHERE device_id = $1
     ORDER BY sequence_number ASC NULLS LAST
     LIMIT 20`,
    [id]
  );
  return {
    rows: result.rows,
    total: result.rows.length > 0 ? Number(result.rows[0].total_rule_count) : 0,
  };
}

// Latest config_parsed snapshot for this device, or null if none collected
// yet -- same query shape as devices/[id]/vpn/page.js's getLatestConfigParsed
// (mirrored rather than imported/shared, same convention that file's own
// comment documents relative to lib/engines/applicability.js's version).
async function getLatestConfigParsed(dbPool, id) {
  const result = await dbPool.query(
    `SELECT config_parsed FROM device_configs WHERE device_id = $1 ORDER BY collected_at DESC LIMIT 1`,
    [id]
  );
  return result.rows[0] || null;
}

// SNMP summary widget — fetched UNCONDITIONALLY (like getLatestVersion above),
// not gated behind a specific tab, since this renders on the main device page
// itself, not inside a tab body. Direct user feedback: the original SNMP
// entry point (a small link buried at the bottom of the Rules tab, mirroring
// the pre-existing VPN link's placement) was too easy to miss — this widget
// puts the latest polled metrics directly on the page you land on after
// clicking a device, the same page every other at-a-glance device fact
// (version/model/last collected) already lives on.
async function getLatestSnmpSnapshot(dbPool, id) {
  const result = await dbPool.query(
    // ⛔ `source` IS PROJECTED BECAUSE THE CARD IS TITLED "SNMP Monitoring" AND
    // THE DATA IS OFTEN NOT SNMP. The metric poller calls getPerformanceMetrics()
    // over the management transport on every active device and falls back to
    // getSnmpMetrics() only for snmp_enabled ones, so a row here may have come
    // from either. Measured on production 2026-12-29: ALL 102 samples in the
    // preceding two hours, across all 16 devices, carried source = 'metrics' --
    // not one came from SNMP. Rendering the source is the honest fix; renaming
    // the card would be wrong in the other direction, since a real SNMP sample
    // belongs here too.
    `SELECT cpu_percent, memory_percent, session_count, uptime_seconds, sampled_at, source
     FROM snmp_metric_snapshots
     WHERE device_id = $1
     ORDER BY sampled_at DESC
     LIMIT 1`,
    [id]
  );
  return result.rows[0] || null;
}

// Recent history for the Overview tab's compact trend charts (SnmpTrendMini) --
// a bounded window, not the full unlimited history the dedicated
// /devices/[id]/snmp page's SnmpMetricsCharts uses, since this is a
// glanceable summary widget, not the detailed history view. Capped at the
// most recent 30 snapshots (~7.5h of trend at the default 15-minute poll
// interval) via a subquery ordered DESC, then re-ordered ASC in JS to match
// the oldest-to-newest convention every chart component in this app expects.
async function getRecentSnmpHistory(dbPool, id) {
  const result = await dbPool.query(
    // ⛔ `source`/`low_confidence` are selected because provenance is a property
    // of the SAMPLE, not of the device: SnmpTrendMini marks each point with the
    // same ConfidenceDot the full SNMP page uses, and it can only do that if
    // the row carries its provenance. `low_confidence` is TRI-STATE here —
    // false (vendor MIB / management transport), true (generic MIB, real but
    // coarse) and NULL (pre-v2.55.0, never recorded). Do not COALESCE it to
    // false in this query; NULL is a distinct, honestly-rendered state.
    `SELECT cpu_percent, memory_percent, session_count, sampled_at, source, low_confidence
     FROM (
       SELECT cpu_percent, memory_percent, session_count, sampled_at, source, low_confidence
       FROM snmp_metric_snapshots
       WHERE device_id = $1
       ORDER BY sampled_at DESC
       LIMIT 30
     ) recent
     ORDER BY sampled_at ASC`,
    [id]
  );
  return result.rows;
}

async function hasSnmpCredential(dbPool, id) {
  const result = await dbPool.query(
    'SELECT 1 FROM device_credentials WHERE device_id = $1 AND credential_type = $2 LIMIT 1',
    [id, 'snmp']
  );
  return result.rows.length > 0;
}

function formatSnmpUptime(seconds) {
  if (seconds === null || seconds === undefined) return '—';
  const s = Number(seconds);
  if (!Number.isFinite(s) || s < 0) return '—';
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600);
  const mins = Math.floor((s % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h`;
  if (hours > 0) return `${hours}h ${mins}m`;
  return `${mins}m`;
}

// Device Details grid. Extracted from eight identical inline copies so the
// overflow fix below lives in ONE place rather than being reapplied by hand
// the next time a field is added.
//
// ⛔ `minWidth: 0` IS THE FIX, and it is not cosmetic. The grid is
// `repeat(auto-fit, minmax(140px, 1fr))`, and a grid item defaults to
// `min-width: auto`, which refuses to shrink below its own min-content. A
// value with no spaces has a min-content width of the WHOLE STRING, so a
// 28-character hostname (FG200ETK18912640_OkeanosFOOD, reported live by
// OKF(F2)) pushed its track wide and overlapped the VERSION column next to
// it — two device facts rendered on top of each other, which is worse than
// either being cut off. Serials and build strings are the same shape and
// were one rename away from doing it too.
const DETAIL_FIELD = { minWidth: 0 };

const DETAIL_LABEL = {
  fontSize: 'var(--text-xs)',
  textTransform: 'uppercase',
  letterSpacing: '0.06em',
  color: 'var(--text-muted)',
};

// ⛔ `overflowWrap: anywhere` and NOT `text-overflow: ellipsis`. These are
// identifiers an operator copies into a ticket or a vendor support case — a
// truncated serial is useless and, worse, looks complete. Wrapping keeps
// every character on screen; the row simply gets taller.
const DETAIL_VALUE = {
  color: 'var(--text-primary)',
  overflowWrap: 'anywhere',
};

export default async function DeviceDetailPage({ params, searchParams }) {
  // Defense in depth only -- every route these controls call (PUT/DELETE
  // devices/[id], POST devices/[id]/test, POST devices/[id]/collect) already
  // server-side enforces admin-only via lib/rbac.js's isAdmin(). Hiding the
  // controls here just avoids a viewer clicking one and getting a confusing
  // 403 -- same convention as app/(dashboard)/devices/page.js's canWrite.
  const session = await getServerSession(authOptions);
  const canWrite = isAdmin(session);

  // ⛔ SCOPE-AWARE (see lib/deviceScopeCoverage.js). A device outside this
  // account's scope is treated as NOT FOUND, and falls into the existing
  // not-found branch below rather than getting a distinct "forbidden" page.
  //
  // ⛔ THAT SAMENESS IS THE POINT: a page that said "you may not see this
  // firewall" would confirm the firewall EXISTS, so a restricted account could
  // enumerate the rest of the estate by walking ids and reading the difference.
  // What is withheld is the EXISTENCE SIGNAL, so no per-device explanation may
  // be given here — an earlier version of this comment claimed "the refusal
  // reason is still shown", which was both untrue of the code below and the
  // opposite of what the paragraph above it argues for. A comment that
  // certifies a control the file does not implement is worse than no comment.
  //
  // ⛔ THE ONE EXCEPTION IS A FAILED SCOPE READ, and it leaks nothing because
  // it does not depend on the device: `unknown` means we could not determine
  // this account's access at all, which is a FAULT, not a permission. Showing
  // "not found" there sends the operator to request access to a firewall they
  // may already hold, and nobody ever looks at the real problem.
  const deviceScope = await loadScopeForSession(session, pool);
  const scopeUnknown = deviceScope.state === SCOPE_STATES.UNKNOWN;
  const scopeDenied = !canSeeDevice(deviceScope, params.id);
  const device = scopeDenied ? null : await getDevice(pool, params.id);

  if (!device) {
    // ⛔ "Device not found" is the WRONG answer when the operator just deleted
    // it — it reads as a broken link. background_jobs.device_id is ON DELETE SET
    // NULL, so the finished job can no longer be found by device id; it is found
    // by the job id carried in the URL, which is exactly why the enqueue action
    // puts it there.
    const deletedJobId = typeof searchParams?.deleteJob === 'string' ? searchParams.deleteJob : null;
    const { job: finishedJob } = deletedJobId
      ? await loadDeleteJob(null, deletedJobId)
      : { job: null };
    return (
      <div>
        <Link href="/devices" style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}>
          ← Back to firewalls
        </Link>
        {finishedJob ? (
          <div style={{ marginTop: 16, maxWidth: 720 }}>{deleteJobPanel(finishedJob, params.id)}</div>
        ) : scopeUnknown ? (
          <div
            style={{
              marginTop: 16,
              maxWidth: 720,
              padding: '10px 14px',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--tint-warn)',
              color: 'var(--tint-warn-fg)',
              fontSize: 'var(--text-base)',
            }}
          >
            {refusalMessage(deviceScope)}
          </div>
        ) : (
          <p style={{ marginTop: 16, color: 'var(--text-secondary)' }}>Device not found.</p>
        )}
      </div>
    );
  }

  const tab = ['overview', 'cve', 'rules', 'config', 'admins', 'traffic', 'manage'].includes(searchParams?.tab)
    ? searchParams.tab
    : 'overview';
  // ⛔ ONE EXTRA QUERY, SHARED BY SIX ROUTES. loadDeviceContext never throws
  // and returns null on failure; the header falls back to the `device` row
  // this page already has, so a failed aggregate costs the posture strip and
  // not the page.
  const deviceContext = await loadDeviceContext(pool, device.id);
  const deviceNav = visibleDeviceNav({
    deviceId: device.id,
    pathname: `/devices/${device.id}`,
    tab,
    // ⛔ THE SAME PREDICATE THE ROUTE ENFORCES. A nav resolving its own
    // session could disagree with the guard on the action behind it.
    can: (cap) => (cap === 'manage_devices' ? canWrite : false),
  });

  const confirmDelete = searchParams?.confirmDelete === '1';
  const deleteJobId = typeof searchParams?.deleteJob === 'string' ? searchParams.deleteJob : null;
  const deleteError = typeof searchParams?.deleteError === 'string' ? searchParams.deleteError : null;

  // ⛔ The impact query runs ONLY when the confirm dialog is actually open. It
  // counts eleven rollup tables, and no operator should pay for that on every
  // page view of a tab they were not going to use.
  const [deleteJobState, deleteImpact] = await Promise.all([
    canWrite && (tab === 'manage' || deleteJobId)
      ? loadDeleteJob(device.id, deleteJobId)
      : Promise.resolve({ job: null, unavailable: false }),
    canWrite && confirmDelete
      ? estimateDeleteImpact(pool, device.id).catch(() => null)
      : Promise.resolve(null),
  ]);
  const deleteJob = deleteJobState.job;
  const deleteJobLive = deleteJob ? LIVE_JOB_STATUSES.includes(deleteJob.status) : false;

  const [version, haRow, cveRows, ruleSample, configRow, snmpSnapshot, snmpHasCredential, snmpHistory, deviceZones] =
    await Promise.all([
      getLatestVersion(pool, device.id),
      getHaStatusRow(pool, device.id),
      tab === 'cve' ? getCveAssessments(pool, device.id) : Promise.resolve([]),
      tab === 'rules' ? getTopRules(pool, device.id) : Promise.resolve({ rows: [], total: 0 }),
      // Fetched UNCONDITIONALLY now, not just for tab === 'admins' — the new
      // SNMP-detection widget below (always visible, not tab-gated) also
      // needs the latest config_parsed. Same row, two consumers.
      getLatestConfigParsed(pool, device.id),
      getLatestSnmpSnapshot(pool, device.id),
      hasSnmpCredential(pool, device.id),
      // Only needed for the Overview tab's trend charts -- skip the query
      // entirely on every other tab, same conditional-fetch convention as
      // cveRows/rules above.
      tab === 'overview' ? getRecentSnmpHistory(pool, device.id) : Promise.resolve([]),
      // ⛔ Bug fixed 2026-07-23, reported directly by a user right after the
      // Panorama-managed-rules fix landed: ZoneClassificationPanel used to be
      // purely client-fetch-on-mount (see its own now-corrected header
      // comment), so clicking "Collect Now" on the Manage tab and getting a
      // device's first-ever real ruleset never updated the already-mounted
      // panel's zone list — DeviceActions' router.refresh() re-renders this
      // SERVER component with fresh data, but a client component's own
      // useEffect(..., [deviceId]) doesn't re-run just because its parent
      // re-rendered. Fetching it here and passing it down as a prop means a
      // fresh Collect Now naturally flows the new zone list through on the
      // very next render, the same way SnmpConfigForm's `initial` prop
      // already works.
      tab === 'manage' && canWrite ? getDeviceZones(device.id, pool) : Promise.resolve([]),
    ]);

  // ⛔ GRADED, NOT ASSUMED CURRENT. `stale` is true only for a MEASURED old
  // sample: an absent one is `never` and must not arm a staleness warning on a
  // firewall that simply has not been polled yet.
  // ⛔ The cadence caveat that stood here on the first draft is GONE, and the
  // reason is worth recording: this surface originally graded against the
  // CONFIG pull interval (stale at 7 days) and said so, which was honest but
  // wrong -- the SNMP tab, one click away, graded the same row against the
  // metric poll interval (stale at 7 hours). `snmpSampleFreshness` is now the
  // single answer for both.
  const snmpEvidence = snmpSampleFreshness(snmpSnapshot);

  // "Does this device's already-collected config show SNMP enabled?" —
  // presence/status only, never the community string (either never
  // collected, or already redacted before config_parsed exists — see
  // lib/engines/snmpConfigDetection.js's own header comment). Only
  // meaningful when SNMP polling isn't already turned on for this device.
  const snmpDetected =
    !device.snmp_enabled && configRow
      ? detectSnmpConfig(device.vendor, configRow.config_parsed)
      : null;
  const snmpDetectedLooksConfigured = snmpDetected ? looksConfigured(snmpDetected) : false;

  const adminSummary =
    tab === 'admins' ? summarizeAdminAccounts(device.vendor, configRow ? configRow.config_parsed : null) : null;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* ⛔ THE DEVICE'S OWN 7-TAB ROW IS GONE, REPLACED BY THE SHARED NAV.
          It listed overview/cve/rules/config/admins/traffic/manage and knew
          nothing about /rules, /changes, /vpn, /snmp or /analysis — five more
          destinations about this same firewall, each reachable only from a
          link somewhere else. lib/deviceNav.js holds all of them as data.

          ⛔ `?tab=rules` STILL RENDERS AND IS STILL LINKED TO FROM THE
          OVERVIEW TILES, but the nav's Policy entry lands on
          /devices/[id]/rules instead: that route is the same data with
          filters, pagination and sort, and this tab is a ten-row sample of it.
          Nothing was removed — every existing link and bookmark resolves
          exactly as before, and activeDeviceNavKey() maps the sample onto
          Policy so the nav never shows no active entry. */}
      <DeviceContextHeader
        context={deviceContext}
        nav={deviceNav}
        fallback={device}
      />

      {/* ⛔ RENDERED ONLY WHEN SELECTED. Its six rollup queries are cheap
          individually and pointless on every other tab; the page already
          follows this pattern for its own per-tab fetches above. */}
      {tab === 'traffic' && (
        <DeviceTrafficTab
          deviceId={device.id}
          deviceName={device.name}
          /* ⛔ THE LINK IS RENDERED ONLY FOR SOMEONE WHO MAY FOLLOW IT. Log
             search is gated on VIEW_LOG_SEARCH because raw syslog carries
             usernames, internal addresses and visited URLs. Linking regardless
             would hand an operator a row of links that all land on a NoAccess
             panel — a UI that looks broken rather than one that looks bounded. */
          canSearchLogs={can(session, VIEW_LOG_SEARCH)}
        />
      )}

      {tab === 'overview' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          <div className="card" style={{ padding: 20 }}>
            <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)', marginBottom: 16 }}>
              Device Details
            </div>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))',
                gap: 16,
                fontSize: 'var(--text-base)',
              }}
            >
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  {device.vendor === 'forcepoint' ? 'SMC Host' : 'Management IP'}
                </div>
                <div style={DETAIL_VALUE}>
                  {device.vendor === 'forcepoint' ? device.smc_host || '—' : device.mgmt_ip || '—'}
                </div>
              </div>
              {/* Hostname: added 2026-07-23, direct user request after noticing it
                  already flowing through the [PaloAlto SSH Debug] logs. Distinct
                  from `device.name` (whatever the operator typed when adding the
                  device — the two can legitimately differ) -- this is what the
                  device itself reports. Only populated for vendors/transports that
                  parse it (see lib/schema.sql's device_versions.hostname comment);
                  '—' for everything else, same as Build/Serial below. */}
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Hostname
                </div>
                <div style={DETAIL_VALUE}>{version?.hostname || '—'}</div>
              </div>
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Version
                </div>
                <div style={DETAIL_VALUE}>{version?.version_string || '—'}</div>
              </div>
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Model
                </div>
                <div style={DETAIL_VALUE}>{version?.model || '—'}</div>
              </div>
              {/* Build and Serial: fixed 2026-07-19 -- Build was already queried by
                  getLatestVersion() above and never rendered here (pure UI gap);
                  Serial was parsed by the Fortinet/Palo Alto SSH adapters and
                  silently dropped before it ever reached this table (adapter +
                  schema fix, see lib/schema.sql's device_versions.serial comment
                  and lib/adapters/fortinet/ssh.js's getVersion()). Both render as
                  '—' for any device/transport that doesn't supply one, same as
                  every other tile here. */}
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Build
                </div>
                <div style={DETAIL_VALUE}>{version?.build || '—'}</div>
              </div>
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Serial
                </div>
                {/* ⛔ The serial needs the wrap MORE than the others, not less:
                    it is monospace (wider per character) and it is the single
                    value most likely to be copied verbatim into a vendor
                    support case. */}
                <div style={DETAIL_VALUE} className="mono">
                  {version?.serial || '—'}
                </div>
              </div>
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  HA
                </div>
                {/* Spread first so the HA verdict's own colour still wins — it
                    carries the degraded/healthy signal and must not be
                    overwritten by the shared text colour. */}
                <div
                  style={{ ...DETAIL_VALUE, color: haTileColor(haRow) }}
                  title={haStatus(haRow).reasons.join(' ') || undefined}
                >
                  {haTileText(haRow)}
                </div>
              </div>
              <div style={DETAIL_FIELD}>
                <div style={DETAIL_LABEL}>
                  Last Collected
                </div>
                <div style={DETAIL_VALUE}>{formatDateTime(device.last_collected_at)}</div>
              </div>
            </div>
          </div>

          <div className="card" style={{ padding: 20 }}>
            <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between', gap: 12, marginBottom: snmpSnapshot ? 16 : 0 }}>
              <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>SNMP Monitoring</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {/* ⛔ THE BADGE REFLECTS THE CONFIGURATION, NOT THE PRESENCE OF A ROW.
                    It was `device.snmp_enabled || snmpSnapshot`, so ONE sample of
                    any age turned it green. Measured on production 2026-12-29:
                    13 of 17 active firewalls have `snmp_enabled = false` and 12 of
                    them rendered a green "Enabled" badge, several over samples four
                    months old. `snmp_enabled` is written only by the admin PUT;
                    nothing about polling success touches it, so a stored row is
                    evidence that something once polled — not that SNMP is on. */}
                {device.snmp_enabled ? (
                  <Badge color="success">Enabled</Badge>
                ) : snmpDetectedLooksConfigured ? (
                  <Badge color="warning">Detected in config</Badge>
                ) : (
                  <Badge color="muted">Not Configured</Badge>
                )}
                <Link
                  href={`/devices/${device.id}/snmp`}
                  style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}
                >
                  {/* The LINK may still follow the data: history worth reading
                      exists whenever a sample does, however it got there. */}
                  {device.snmp_enabled || snmpSnapshot ? 'Full history & config →' : 'Configure →'}
                </Link>
              </div>
            </div>

            {snmpSnapshot ? (
              <>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: 16 }}>
                  <StatCard
                    label="CPU"
                    value={snmpSnapshot.cpu_percent !== null && snmpSnapshot.cpu_percent !== undefined ? `${snmpSnapshot.cpu_percent}%` : '—'}
                    color="var(--series-2)"
                    unmeasured={snmpEvidence.stale}
                  />
                  <StatCard
                    label="Memory"
                    value={snmpSnapshot.memory_percent !== null && snmpSnapshot.memory_percent !== undefined ? `${snmpSnapshot.memory_percent}%` : '—'}
                    color="var(--series-1)"
                    unmeasured={snmpEvidence.stale}
                  />
                  <StatCard label="Sessions" value={snmpSnapshot.session_count ?? '—'} color="var(--series-3)" unmeasured={snmpEvidence.stale} />
                  <StatCard label="Uptime" value={formatSnmpUptime(snmpSnapshot.uptime_seconds)} color="var(--text-muted)" unmeasured={snmpEvidence.stale} />
                </div>
                <SnmpTrendMini points={snmpHistory} />
                {/* ⛔ The age and the SOURCE, both visible. "Last polled: <date>"
                    alone left the reader to work out whether four months ago was
                    recent, and the card is titled "SNMP Monitoring" while every
                    sample measured on 2026-12-29 came from the management
                    transport (source = 'metrics'), not from SNMP. */}
                <p style={{ marginTop: 12, fontSize: 'var(--text-xs)', color: snmpEvidence.stale ? 'var(--unmeasured)' : 'var(--text-muted)' }}>
                  Last polled {formatDateTime(snmpSnapshot.sampled_at)} (<TimeAgo value={snmpSnapshot.sampled_at} />)
                  {snmpSnapshot.source ? ` · via ${snmpSnapshot.source === 'metrics' ? 'the management API/SSH, not SNMP' : snmpSnapshot.source}` : ''}
                  {snmpEvidence.stale
                    ? ' · These figures are NOT current. They describe the device as it was then.'
                    : ''}
                </p>
              </>
            ) : device.snmp_enabled ? (
              <p style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', margin: 0 }}>
                SNMP polling is enabled but no metrics have been collected yet — the engine worker polls on its
                own interval.{!snmpHasCredential && ' No SNMP credential is stored yet, so polling will keep failing until one is added.'}
              </p>
            ) : snmpDetectedLooksConfigured ? (
              <div
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 12,
                  padding: '10px 12px',
                  background: 'var(--tint-warn)',
                  borderRadius: 'var(--radius-sm)',
                }}
              >
                <p style={{ fontSize: 'var(--text-base)', color: 'var(--tint-warn-fg)', margin: 0 }}>
                  SNMP appears to already be enabled on this device (found in its collected config
                  {snmpDetected.foundAt ? <> at <code className="mono">{snmpDetected.foundAt}</code></> : null}).
                  We can&apos;t read the actual community string or SNMPv3 credentials — those are never
                  collected or are redacted before storage — but you can confirm and add them below.
                </p>
                <Link href={`/devices/${device.id}/snmp`} className="btn btn-primary" style={{ whiteSpace: 'nowrap' }}>
                  Set up monitoring →
                </Link>
              </div>
            ) : (
              <p style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', margin: 0 }}>
                Not configured. Set up an SNMP credential and enable polling to see CPU, memory, session count,
                and uptime here.
              </p>
            )}
          </div>

          {/* ⛔ `align-items: start`, SO A SHORT CARD IS SHORT. A CSS grid
              stretches every item to its row's height by default, so the two
              four-figure cards beside Exposure Risk were padded out with
              several hundred pixels of nothing to match it — which is what
              made the long list look worse than it was. Reported directly:
              "does not look good especially because of the long empty space
              at its neighbouring widget."
              ⛔ A ragged bottom edge is the correct outcome here, not a
              defect to tidy away. These three cards answer unrelated
              questions and have genuinely different amounts to say; equal
              heights were buying visual tidiness with empty space. */
          }
          <div
            className="device-overview-grid"
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))',
              gap: 16,
              alignItems: 'start',
            }}
          >
            <OverviewCveCard deviceId={device.id} />
            <OverviewExposureCard deviceId={device.id} />
            <OverviewHealthCard deviceId={device.id} />
          </div>
          <div className="device-overview-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(380px, 1fr))', gap: 16 }}>
            <OverviewRuleHygieneCard deviceId={device.id} />
            <OverviewConfigChangesCard deviceId={device.id} />
            <OverviewComplianceCard deviceId={device.id} />
          </div>
        </div>
      )}

      {/* ⛔ The empty message distinguishes the three facts "No CVEs found."
          used to collapse into one. CVE matching is SKIPPED outright for a
          device with no device_versions row (versionMatcher.js logs "no
          version row - skipped"), so an empty table there is the absence of an
          attempt, not a clean bill of health.

          ⛔ CORRECTED 2026-09-09. The first version of this said, for any
          device that HAD a version, "This device HAS been assessed." That was
          an unearned claim: a version row is a PRECONDITION for assessment,
          never evidence that one ran. A device collected an hour ago and not
          yet reached by the matcher would have been told it was clean.

          It now reads devices.last_cve_assessed_at (v2.91.0), which persists
          the RUN rather than its output, ORed with the presence of assessment
          rows — the same two signals CveCell uses, and neither is redundant:
          the stamp is NULL until the matcher next runs, and rows can exist for
          a device whose findings are all in the monitor band. */}
      {tab === 'cve' && (
        <CVETable
          rows={cveRows}
          showDeviceColumn={false}
          emptyMessage={
            !version?.version_string
              ? 'No software version has been collected from this device, so CVE matching has never run for it. This is NOT "no vulnerabilities" — nothing has been checked.'
              // ⛔ Only the stamp is consulted here, NOT the row-count signal
              // CveCell also uses. That second signal is meaningless in this
              // branch: emptyMessage renders only when cveRows is empty, so
              // "rows exist" can never be true. Including it would have been a
              // dead condition that read as thoroughness.
              : device.last_cve_assessed_at
                ? `No advisory currently applies to ${version.version_string}. This device has been assessed.`
                : 'A software version is on record but SecVault holds no evidence that a CVE assessment has run for this device yet. This is NOT a clean result — nothing has been compared.'
          }
        />
      )}

      {tab === 'rules' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
          {/* ⛔ SAY WHAT THIS IS A SAMPLE OF. A silently-capped list is
              indistinguishable from a complete one, and this tab is called
              "Rules": showing the first 20 of 706 with no caption told the
              reader they were looking at the whole ruleset. The number is not
              decoration — it is the difference between "this firewall has 20
              rules" and "this firewall has 706 and you have seen 3% of them". */}
          {ruleSample.rows.length > 0 && (
            <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-secondary)', margin: 0 }}>
              {ruleSample.total > ruleSample.rows.length
                ? `First ${ruleSample.rows.length} rules of ${ruleSample.total.toLocaleString()}, in policy order — use "View all rules" below for the rest.`
                : `All ${ruleSample.total.toLocaleString()} rule${ruleSample.total === 1 ? '' : 's'}, in policy order.`}
            </p>
          )}
          <Table>
            <colgroup>
              <col style={{ width: '6%' }} />
              <col style={{ width: '13%' }} />
              <col style={{ width: '7%' }} />
              <col style={{ width: '8%' }} />
              <col style={{ width: '16%' }} />
              <col style={{ width: '16%' }} />
              <col style={{ width: '16%' }} />
              <col style={{ width: '9%' }} />
              <col style={{ width: '9%' }} />
            </colgroup>
            <thead>
              <tr>
                <th scope="col">#</th>
                <th scope="col">Name</th>
                <th scope="col">Enabled</th>
                <th scope="col">Action</th>
                <th scope="col">Src Zones</th>
                <th scope="col">Dst Zones</th>
                <th scope="col">Services</th>
                <th scope="col">Log</th>
                <th scope="col">Hits</th>
              </tr>
            </thead>
            <tbody>
              {ruleSample.rows.map((r) => (
                <tr key={r.id} style={{ borderLeft: `4px solid ${actionBorderColor(r.action)}` }}>
                  <td>{r.sequence_number ?? '—'}</td>
                  <td title={r.rule_name || ''}>{r.rule_name || '—'}</td>
                  <td>{r.enabled ? 'Yes' : 'No'}</td>
                  <td>{r.action || '—'}</td>
                  <td style={WRAP_CELL} title={joinArray(r.src_zones)}>
                    <ListPills value={r.src_zones} />
                  </td>
                  <td style={WRAP_CELL} title={joinArray(r.dst_zones)}>
                    <ListPills value={r.dst_zones} />
                  </td>
                  <td style={WRAP_CELL} title={joinArray(r.services)}>
                    <ListPills value={r.services} />
                  </td>
                  <td>{r.log_enabled ? 'Yes' : 'No'}</td>
                  {/* ⛔ null = not measured, NOT zero hits. See lib/schema.sql. */}
                  <td>{r.hit_count === null || r.hit_count === undefined ? '—' : r.hit_count}</td>
                </tr>
              ))}
              {ruleSample.rows.length === 0 && (
                <tr>
                  <td colSpan={9} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                    No rules collected yet.
                  </td>
                </tr>
              )}
            </tbody>
          </Table>
          <div style={{ display: 'flex', alignItems: 'center', gap: 16 }}>
            <Link
              href={`/devices/${device.id}/rules`}
              style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}
            >
              View all rules →
            </Link>
            <Link
              href={`/devices/${device.id}/analysis`}
              style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}
            >
              Rule hygiene →
            </Link>
            <Link
              href={`/devices/${device.id}/vpn`}
              style={{ fontSize: 'var(--text-base)', color: 'var(--primary)', textDecoration: 'underline' }}
            >
              VPN →
            </Link>
          </div>
        </div>
      )}

      {tab === 'config' && (
        <div className="card" style={{ padding: 20 }}>
          <p style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
            Configuration change tracking, diff history, and backups for this device.
          </p>
          <Link
            href={`/devices/${device.id}/changes`}
            style={{
              marginTop: 8,
              display: 'inline-block',
              fontSize: 'var(--text-base)',
              color: 'var(--primary)',
              textDecoration: 'underline',
            }}
          >
            View config changes &amp; backups →
          </Link>
        </div>
      )}

      {tab === 'admins' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
          {!adminSummary.supported ? (
            <EmptyState message="Admin account data is not yet collected for this vendor." />
          ) : adminSummary.accounts.length === 0 ? (
            <EmptyState message="No admin accounts found in this device's latest collected config (or none collected yet)." />
          ) : (
            <>
              <p style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
                {adminSummary.totalCount} account{adminSummary.totalCount === 1 ? '' : 's'},{' '}
                {adminSummary.superuserCount} with superuser/full-admin privilege
                {adminSummary.error && ' — config was collected but could not be fully parsed'}
              </p>
              <Table>
                <colgroup>
                  <col style={{ width: '34%' }} />
                  <col style={{ width: '22%' }} />
                  <col style={{ width: '22%' }} />
                  <col style={{ width: '22%' }} />
                </colgroup>
                <thead>
                  <tr>
                    <th scope="col">Username</th>
                    <th scope="col">Privilege</th>
                    <th scope="col">2FA</th>
                    <th scope="col">Source Restricted</th>
                  </tr>
                </thead>
                <tbody>
                  {adminSummary.accounts.map((a, i) => (
                    <tr key={`${a.username || 'unknown'}-${i}`}>
                      <td className="mono">{a.username || '—'}</td>
                      <td>{a.privilege || '—'}</td>
                      <td>{twoFactorBadge(a.twoFactorEnabled)}</td>
                      <td>{sourceRestrictedBadge(a.sourceRestricted)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </>
          )}
        </div>
      )}

      {tab === 'manage' && canWrite && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
          {deleteError ? (
            <div
              className="card"
              style={{ padding: 20, background: 'var(--tint-danger)', color: 'var(--tint-danger-fg)' }}
            >
              <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, marginBottom: 8 }}>
                Delete not queued
              </div>
              <p style={{ fontSize: 'var(--text-base)' }}>{deleteError}</p>
            </div>
          ) : null}
          {deleteJob ? deleteJobPanel(deleteJob, device.id) : null}
          {deleteJobState.unavailable ? (
            <div
              className="card"
              style={{ padding: 20, background: 'var(--tint-warn)', color: 'var(--tint-warn-fg)' }}
            >
              <p style={{ fontSize: 'var(--text-base)' }}>
                The background job queue could not be read, so any delete already in progress cannot
                be shown here. This does not mean there is none.
              </p>
            </div>
          ) : null}
          <div className="card" style={{ padding: 20 }}>
            <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)', marginBottom: 16 }}>
              Device Actions
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <DeviceActions deviceId={device.id} />
              <EditDeviceModal device={device} />
              {/* ⛔ No second Delete while one is live. The partial unique index
                  uq_background_jobs_live already refuses a duplicate, but on
                  2026-09-09 an operator double-clicked Delete precisely because
                  the first click looked like it had done nothing — so the button
                  has to stop looking clickable, not just fail quietly. */}
              {deleteJobLive ? (
                <span className="btn btn-danger" aria-disabled="true" style={{ opacity: 0.5, pointerEvents: 'none' }}>
                  Delete in progress…
                </span>
              ) : (
                <Link href={`/devices/${device.id}?tab=manage&confirmDelete=1`} className="btn btn-danger">
                  Delete
                </Link>
              )}
            </div>
          </div>

          <div className="card" style={{ padding: 20 }}>
            <h2 style={{ marginBottom: 8, fontSize: 'var(--text-base)', fontWeight: 500, color: 'var(--text-primary)' }}>
              Rotate Credentials
            </h2>
            {/* mgmt_method comes from the STORED row — the credential shape must follow
                the access method this device was actually saved with, not the vendor's
                default (an ssh fortinet must not be handed an API-token input). */}
            <CredentialForm
              deviceId={device.id}
              vendor={device.vendor}
              mgmtMethod={device.mgmt_method}
            />
          </div>

          <div className="card" style={{ padding: 20 }}>
            <h2 style={{ marginBottom: 8, fontSize: 'var(--text-base)', fontWeight: 500, color: 'var(--text-primary)' }}>
              Zone Classification
            </h2>
            <ZoneClassificationPanel deviceId={device.id} initialZones={deviceZones} />
          </div>
        </div>
      )}

      {canWrite && (
        <Modal open={confirmDelete} title="Delete Device">
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <p style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)' }}>
              Delete <span style={{ fontWeight: 500, color: 'var(--text-primary)' }}>{device.name}</span>? This removes
              all associated versions, rules, credentials, and CVE assessments.
            </p>
            {/* ⛔ The scale, stated before the operator commits. This is
                irreversible and one device on this fleet carried 3.35M syslog
                events; "are you sure?" without a number is not informed consent. */}
            {/* ⛔ THE FALLBACK IS --unmeasured, NOT THE SEVERITY RAMP. That sentence
                says SecVault FAILED TO READ something, and a gap in our evidence is not
                a severity of the customer's — the rule components/ui/NotMeasured.js
                states, broken here on the one screen where a delete cannot be undone.
                It is also more legible, not less: --sev-high measures 3.63:1 on a card
                in the default light theme against --unmeasured's 5.09:1. */}
            {deleteImpact ? (
              deleteImpactLines(deleteImpact)
            ) : (
              <p style={{ fontSize: 'var(--text-base)', color: 'var(--unmeasured)' }}>
                The size of this delete could not be measured. Proceed only if you are sure — it may
                affect a large amount of syslog history.
              </p>
            )}
            <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)' }}>
              The delete runs in the engine worker, not in this page: it is queued immediately and
              you can watch it on this tab. Log ingestion keeps running throughout.
            </p>
            <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
              <form action={enqueueDeleteAction}>
                <input type="hidden" name="deviceId" value={device.id} />
                <Button type="submit" variant="danger">
                  Delete
                </Button>
              </form>
              <Link
                href={`/devices/${device.id}?tab=manage`}
                style={{ fontSize: 'var(--text-base)', color: 'var(--text-secondary)', textDecoration: 'underline' }}
              >
                Cancel
              </Link>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
}
