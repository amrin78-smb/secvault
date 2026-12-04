import Link from 'next/link';
import { vendorLabel } from '../../../components/devices/vendorMeta';
import { pool } from '../../../lib/db';
import PageHeader from '../../../components/ui/PageHeader';
import Table from '../../../components/ui/Table';
import Badge from '../../../components/ui/Badge';
import EmptyState from '../../../components/ui/EmptyState';
import Pagination from '../../../components/ui/Pagination';
import { resolvePage, pageWindow, DEFAULT_PAGE_SIZE } from '../../../lib/pagination';
import { summarizeVpnConfig } from '../../../lib/engines/vpnSummary';
import VpnSyslogActivity from '../../../components/vpn/VpnSyslogActivity';
import TabBar from '../../../components/ui/TabBar';
import { FLEET_VPN_TABS, resolveFleetVpnTab, buildVpnTabHrefs, visibleVpnTabs } from '../../../lib/vpnTabs';
import { getServerSession } from 'next-auth';
import { authOptions } from '../../api/auth/[...nextauth]/route';
import { can, roleOf, VIEW_IDENTITY, VIEW_LOG_SEARCH } from '../../../lib/rbac';
import NoAccess from '../../../components/ui/NoAccess';
import VpnLoginLocations from '../../../components/vpn/VpnLoginLocations';
import VpnUserHeatmap from '../../../components/vpn/VpnUserHeatmap';
import { DEFAULT_WINDOW_DAYS, DEFAULT_TOP_USERS, clampInt } from '../../../lib/syslog/vpnPresence';
import VpnDetections from '../../../components/vpn/VpnDetections';
import {
  getVpnDetections,
  DEFAULT_WINDOW_HOURS as DETECTION_DEFAULT_HOURS,
  MAX_WINDOW_HOURS as DETECTION_MAX_HOURS,
} from '../../../lib/engines/vpnDetections';
import VpnUserTraffic from '../../../components/vpn/VpnUserTraffic';
import VpnTunnelHealth from '../../../components/vpn/VpnTunnelHealth';
import {
  DEFAULT_WINDOW_DAYS as TRAFFIC_DEFAULT_DAYS,
  MAX_WINDOW_DAYS as TRAFFIC_MAX_DAYS,
  DEFAULT_TOP_USERS as TRAFFIC_DEFAULT_TOP,
  MAX_TOP_USERS as TRAFFIC_MAX_TOP,
} from '../../../lib/engines/vpnTrafficAttribution';

export const dynamic = 'force-dynamic';

// Fleet-wide VPN exposure view. ⛔ THREE DIFFERENT VPN ANSWERS live on this
// page and must not be conflated:
//
//   1. CONFIG-derived (the table below, vpnSummary.js) — "is VPN configured
//      and enabled here", from device_configs.config_parsed.
//   2. SESSION counts (vpn_session_snapshots) — "how many are connected right
//      now", Fortinet API only.
//   3. LOG activity (VpnSyslogActivity, added 2026-09-08) — "what actually
//      happened", from syslog. This is the only one that covers Palo Alto.
//
// This comment previously said real usage data "needs syslog ingestion this
// app doesn't have yet". That stopped being true when services/collector.js
// shipped, and a stale caveat is worse than none: it would send the next
// reader looking for data that is now sitting right above the table.
//
// Server component queries the DB directly, same convention as every other
// fleet-wide page in this app (compliance/page.js, alerts/page.js).
//
// ── PAGINATION ────────────────────────────────────────────────────────────
// TWO independently paged lists live on this URL, so they get separate params:
// `?page=` drives the fleet status table below, `?evPage=` drives
// VpnSyslogActivity's event table. Sharing one param would mean paging the
// events silently repaginated the fleet table underneath it — see
// components/ui/Pagination's `paramName` note.
//
// Both use the shared lib/pagination.js helpers + components/ui/Pagination
// (server-rendered links, so a page survives AutoRefresh's router.refresh() and
// is pasteable into a ticket — client state would not be). Here the window is
// applied in SQL, not by slicing an already-fetched array: the two follow-up
// queries below fetch config and session rows PER DEVICE ON THIS PAGE, so
// paging bounds the work done rather than just what is drawn.

const PAGE_SIZE = DEFAULT_PAGE_SIZE;

// ── The fourth tab: per-user activity ─────────────────────────────────────
//
// ⛔ APPENDED HERE RATHER THAN IN lib/vpnTabs.js, ON PURPOSE. The tab MODEL
// lives in that file and normally a new tab is one entry there — but this page
// is being edited by parallel agents under a frozen file contract, and
// vpnTabs.js belongs to another one. Appending a local entry to the imported
// array (never mutating it) keeps the change inside this file. Fold it back
function firstParam(value) {
  return Array.isArray(value) ? value[0] : value;
}

async function countActiveDevices(dbPool) {
  const { rows } = await dbPool.query('SELECT count(*)::int AS total FROM devices WHERE active = true');
  return rows[0] ? rows[0].total : 0;
}

// One row per active device on the requested page: latest config_parsed (for
// the VPN summary) + latest vpn_session_snapshots.active_session_count (if this
// device's adapter supports session polling — currently Fortinet only). Two
// separate DISTINCT ON lookups rather than a single query with window
// functions — clearer to read, and this is a page of rows, not millions.
async function getFleetVpnStatus(dbPool, limit, offset) {
  const { rows: devices } = await dbPool.query(
    `SELECT id AS device_id, name AS device_name, vendor
     FROM devices
     WHERE active = true
     ORDER BY name ASC
     LIMIT $1 OFFSET $2`,
    [limit, offset]
  );

  // A page past the end of the table is possible (a device was deactivated
  // between the count and the fetch); returning [] here is correct — it means
  // "no rows on this page", not "no devices", and the count above is what the
  // pager reports.
  if (devices.length === 0) return [];

  const ids = devices.map((d) => d.device_id);

  const { rows: configRows } = await dbPool.query(
    `SELECT DISTINCT ON (device_id) device_id, config_parsed, collected_at
     FROM device_configs
     WHERE device_id = ANY($1::uuid[])
     ORDER BY device_id, collected_at DESC`,
    [ids]
  );
  const configByDevice = new Map(configRows.map((r) => [r.device_id, r]));

  const { rows: sessionRows } = await dbPool.query(
    `SELECT DISTINCT ON (device_id) device_id, active_session_count, sampled_at
     FROM vpn_session_snapshots
     WHERE device_id = ANY($1::uuid[])
     ORDER BY device_id, sampled_at DESC`,
    [ids]
  );
  const sessionByDevice = new Map(sessionRows.map((r) => [r.device_id, r]));

  return devices.map((d) => {
    const configRow = configByDevice.get(d.device_id);
    const summary = summarizeVpnConfig(d.vendor, configRow ? configRow.config_parsed : null);
    const session = sessionByDevice.get(d.device_id);
    return {
      ...d,
      summary,
      lastConfigAt: configRow ? configRow.collected_at : null,
      activeSessionCount: session ? session.active_session_count : null,
      sessionSampledAt: session ? session.sampled_at : null,
    };
  });
}

function formatDateTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function statusBadge(summary) {
  if (!summary.supported) return <Badge color="muted">Not supported</Badge>;
  if (!summary.hasConfig) return <Badge color="muted">No VPN config</Badge>;
  if (summary.enabled === true) return <Badge color="success">Enabled</Badge>;
  if (summary.enabled === false) return <Badge color="muted">Disabled</Badge>;
  // enabled === null/undefined (Sangfor's tri-state, or a vendor like
  // Fortinet/Palo Alto whose config was found but this module doesn't infer
  // a confident on/off state for — see vpnSummary.js's own comments).
  return <Badge color="warning">Configured (state unknown)</Badge>;
}

export default async function VpnFleetPage({ searchParams }) {
  const sp = searchParams || {};
  const tab = resolveFleetVpnTab(sp.vtab);

  // ⛔ TWO-PART GUARD, and both parts are required. visibleVpnTabs() removes
  // the tab from the bar so it cannot be discovered; this check refuses to
  // RENDER an identity tab body however the URL was arrived at. Doing only the
  // first would leave every identity view one typed ?vtab= away.
  const session = await getServerSession(authOptions);
  const canViewIdentity = can(session, VIEW_IDENTITY);
  // ⛔ A SECOND, SEPARATE CAPABILITY. The detections tab links each finding
  // through to the raw events behind it, and /logs is gated on its own
  // view_log_search rather than on view_identity. They cover the same two
  // roles today; asking the right one anyway means the link disappears
  // rather than leading to a refusal if that ever changes.
  const canSearchLogs = can(session, VIEW_LOG_SEARCH);
  const requestedTab = FLEET_VPN_TABS.find((t) => t.key === tab);
  const identityBlocked = !canViewIdentity && !!(requestedTab && requestedTab.identity);
  const { tabs, activeHref } = buildVpnTabHrefs(
    // `hmDevice`/`hmDays`/`hmTop` are the heatmap's own filter and are dropped
    // when switching tabs, for the same reason the page params are: a filter
    // from a view you are leaving means nothing in the view you are entering.
    '/vpn', visibleVpnTabs(FLEET_VPN_TABS, canViewIdentity), sp, tab, [
      'page', 'evPage', 'hmDevice', 'hmDays', 'hmTop',
      'utDevice', 'utDays', 'utTop', 'utUser', 'thDevice',
    ]
  );

  // ⛔ Only the ACTIVE tab queries. The log-activity view costs ~7s on a
  // COLD cache, and it is always cold: a 26 GB/day ingest evicts those rows
  // from a 4 GB buffer pool long before anyone next opens this page. Running
  // it unconditionally made every visit pay that, even to read the config
  // table. Same reasoning as the dashboard rendering only its active tab.
  const showStatus = tab === 'status';

  // ⛔ CLAMPED ONCE, AND AGAINST THE ENGINE'S OWN BOUNDS. This was computed twice
  // from the same expression with 24 and 192 written out by hand — so the value
  // handed to the engine and the value handed to the filter bar could drift, and
  // the bounds could drift from MAX_WINDOW_HOURS. The filter bar builds its option
  // list from what it is given, so this number is also what the control displays;
  // a second copy of it is a control that can disagree with its own query.
  const detectionHours = clampInt(
    firstParam(sp.dHours), DETECTION_DEFAULT_HOURS, 1, DETECTION_MAX_HOURS
  );

  const total = showStatus ? await countActiveDevices(pool) : 0;
  // pageWindow clamps a past-the-end `?page=` to the LAST page rather than
  // rendering an empty table, which would read as "there are no devices".
  const win = pageWindow(resolvePage(sp.page), PAGE_SIZE, total);
  const devices = showStatus ? await getFleetVpnStatus(pool, win.limit, win.offset) : [];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <PageHeader
        title="VPN &amp; identity"
        subtitle="Fleet-wide VPN/remote-access exposure, derived from each device's latest collected config."
        actions={
          <a href="/api/vpn/fleet?format=csv" className="btn btn-secondary">
            Export CSV
          </a>
        }
      />

      <TabBar tabs={tabs} activeHref={activeHref} ariaLabel="VPN views" />

      {/* ⛔ Rendered INSTEAD of the tab body when an identity tab is reached
          by URL. The four tabs above are gated on canViewIdentity rather than
          on identityBlocked, so removing this block fails CLOSED (a blank
          panel) rather than open. */}
      {identityBlocked && (
        <NoAccess
          role={roleOf(session)}
          what={(requestedTab && requestedTab.label) || 'This view'}
          detail="This view names individual VPN users and ties them to locations, hours and traffic. The Operator role covers fleet VPN status and tunnel health, but not personal identity data."
        />
      )}

      {tab === 'activity' && (
        /* Log-observed activity: the only VPN view that reflects what
           actually happened, and the only one covering Palo Alto. It pages on
           its OWN param (`?evPage=`) so it cannot move in step with the
           config table -- see components/ui/Pagination's paramName note. */
        <VpnSyslogActivity searchParams={sp} page={sp.evPage} />
      )}

      {canViewIdentity && tab === 'presence' && (
        /* Per-user activity heatmap. ⛔ Reads the syslog_vpn_auth_hourly
           ROLLUP, never syslog_events — and it measures HOURS IN WHICH A USER
           AUTHENTICATED, not connected time. See the component's header. */
        <VpnUserHeatmap
          deviceId={firstParam(sp.hmDevice) || null}
          days={clampInt(firstParam(sp.hmDays), DEFAULT_WINDOW_DAYS, 1, 90)}
          topUsers={clampInt(firstParam(sp.hmTop), DEFAULT_TOP_USERS, 1, 100)}
        />
      )}

      {tab === 'tunnels' && (
        /* Site-to-site IPsec tunnel health, computed at READ time from the
           latest vpn_ipsec_tunnels snapshot — no history table exists.
           ⛔ "Down since" is therefore NOT derivable and is never implied.
           ⛔ And a stale snapshot collapses EVERY status to unmeasured,
           including down, so a stale "down" never enters the down list. */
        <VpnTunnelHealth deviceId={firstParam(sp.thDevice) || null} />
      )}

      {canViewIdentity && tab === 'traffic' && (
        /* Traffic attributed to named VPN users by joining vpn_sessions'
           assigned_ip against the syslog_talker_hourly rollup.
           ⛔ An hour counts only if it falls ENTIRELY inside exactly one
           session's tenure on that address. A partial hour, an overlap between
           two sessions, or an hour no known session held are each reported as
           UNATTRIBUTED with their own reason — never handed to the most recent
           holder. Measured live: two-thirds of pool-address traffic in the
           rollup window belongs to no retained session, so "nearest session
           wins" would have misfiled it under a named human being. */
        <VpnUserTraffic
          days={clampInt(firstParam(sp.utDays), TRAFFIC_DEFAULT_DAYS, 1, TRAFFIC_MAX_DAYS)}
          deviceId={firstParam(sp.utDevice) || null}
          username={firstParam(sp.utUser) || null}
          topUsers={clampInt(firstParam(sp.utTop), TRAFFIC_DEFAULT_TOP, 1, TRAFFIC_MAX_TOP)}
        />
      )}

      {canViewIdentity && tab === 'detections' && (
        /* Named VPN threat detections. ⛔ Two of the six are baseline-gated
           and currently report INSUFFICIENT BASELINE rather than "no
           anomaly" — VPN auth history began 2026-09-08 and new-country needs
           7 days, off-hours 14. A hatched, hueless panel says so; it must
           never render as a green all-clear. Computed at read time (~1.0s),
           no table and no cron job: a stored severity would stop matching its
           own evidence the moment a threshold moved. */
        /* ⛔ The window is a URL PARAM now, not a hardcoded 24. The engine has
           always accepted up to MAX_WINDOW_HOURS (192); only this call site
           pinned it. Default stays 24 so every existing bookmark resolves to
           exactly what it used to show.
           ⛔ Filters are applied INSIDE the component, over the findings the
           engine already computed — never by re-querying. A narrowed view must
           not change what was measured, only what is listed, and the counts
           beside each panel say how many of how many are shown. */
        <VpnDetections
          data={await getVpnDetections(pool, { hours: detectionHours })}
          canSearchLogs={canSearchLogs}
          hours={detectionHours}
          filters={{
            q: (firstParam(sp.dq) || '').trim(),
            country: firstParam(sp.dCountry) || '',
            severity: firstParam(sp.dSeverity) || '',
          }}
        />
      )}

      {canViewIdentity && tab === 'locations' && (
        /* Where VPN logins come from, and which are failing. Reads the
           syslog_vpn_auth_hourly rollup, never the raw table -- the equivalent
           raw query was measured at 85.6 SECONDS over a 24h window. */
        <VpnLoginLocations />
      )}

      {showStatus && (total === 0 ? (
        <EmptyState message="No active devices." />
      ) : (
        <>
          <Table>
            <colgroup>
              <col style={{ width: '22%' }} />
              <col style={{ width: '12%' }} />
              <col style={{ width: '22%' }} />
              <col style={{ width: '16%' }} />
              <col style={{ width: '14%' }} />
              <col style={{ width: '14%' }} />
            </colgroup>
            <thead>
              <tr>
                <th scope="col">Device</th>
                <th scope="col">Vendor</th>
                <th scope="col">VPN Status</th>
                <th scope="col">Config as of</th>
                <th scope="col">Active Sessions</th>
                <th scope="col">Sampled</th>
              </tr>
            </thead>
            <tbody>
              {devices.map((d) => (
                <tr key={d.device_id}>
                  <td title={d.device_name}>
                    <Link href={`/devices/${d.device_id}/vpn`} className="link-quiet">
                      {d.device_name}
                    </Link>
                  </td>
                  <td>
                    <Badge color="info" title={vendorLabel(d.vendor)}>{vendorLabel(d.vendor, { short: true })}</Badge>
                  </td>
                  <td>{statusBadge(d.summary)}</td>
                  <td style={{ color: 'var(--text-secondary)' }}>{formatDateTime(d.lastConfigAt)}</td>
                  <td style={{ color: 'var(--text-secondary)' }}>
                    {/* ⛔ null = this vendor/adapter does not poll sessions at
                        all. A 0 would claim nobody is connected. */}
                    {d.activeSessionCount === null ? '—' : d.activeSessionCount}
                  </td>
                  <td style={{ color: 'var(--text-secondary)' }}>{formatDateTime(d.sessionSampledAt)}</td>
                </tr>
              ))}
            </tbody>
          </Table>

          <Pagination
            basePath="/vpn"
            searchParams={sp}
            page={win.page}
            pageSize={win.pageSize}
            total={total}
            label="active devices"
          />
        </>
      ))}
    </div>
  );
}
