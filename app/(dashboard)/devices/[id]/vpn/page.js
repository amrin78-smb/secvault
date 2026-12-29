import Link from 'next/link';
import { pool } from '../../../../../lib/db';
import DeviceContextHeader from '../../../../../components/devices/DeviceContextHeader';
import { loadDeviceContext } from '../../../../../lib/deviceContext';
import { visibleDeviceNav } from '../../../../../lib/deviceNav';
import PageHeader from '../../../../../components/ui/PageHeader';
import Badge from '../../../../../components/ui/Badge';
import Card, { CardBody } from '../../../../../components/ui/Card';
import EmptyState from '../../../../../components/ui/EmptyState';
import VpnSessionTrendChart from '../../../../../components/vpn/VpnSessionTrendChart';
import TabBar from '../../../../../components/ui/TabBar';
import { DEVICE_VPN_TABS, resolveDeviceVpnTab, buildVpnTabHrefs, visibleVpnTabs } from '../../../../../lib/vpnTabs';
import { getServerSession } from 'next-auth';
import { authOptions } from '../../../../api/auth/[...nextauth]/route';
import { can, roleOf, VIEW_IDENTITY } from '../../../../../lib/rbac';
import NoAccess from '../../../../../components/ui/NoAccess';
import ActiveVpnUsersTable from '../../../../../components/vpn/ActiveVpnUsersTable';
import IpsecTunnelsTable from '../../../../../components/vpn/IpsecTunnelsTable';
import { summarizeVpnConfig } from '../../../../../lib/engines/vpnSummary';
import { getVpnSessions } from '../../../../../lib/engines/vpnSessions';
import { getVpnTunnels as getStoredVpnTunnels } from '../../../../../lib/engines/vpnTunnels';
import { isValidUuid } from '../../../../../lib/apiUtils';
import { vendorLabel } from '../../../../../components/devices/vendorMeta';
import { resolvePage } from '../../../../../lib/pagination';

export const dynamic = 'force-dynamic';

// Per-device VPN Summary — the top card is config-derived
// (device_configs.config_parsed); the tables below it are management-plane
// snapshots (vpn_active_sessions / vpn_ipsec_tunnels), and log-observed VPN
// activity lives on the fleet /vpn page. This comment used to say log data
// "needs syslog ingestion" — that stopped being true when
// services/collector.js shipped, and a stale caveat sends the next reader
// looking for data SecVault already has. Mirrors this app's "server component queries the DB
// directly" convention throughout (see compliance/[deviceId]/page.js,
// devices/[id]/analysis/page.js). lib/engines/vpnSummary.js does the actual
// per-vendor interpretation of config_parsed — this page only renders
// whatever it returns.

function formatDateTime(value) {
  if (!value) return 'Never';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'Never';
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

async function getDevice(dbPool, id) {
  const result = await dbPool.query('SELECT id, name, vendor FROM devices WHERE id = $1', [id]);
  return result.rows[0] || null;
}

// Latest config_parsed snapshot for this device, or null if none collected
// yet — same "most recent row by collected_at" query shape used elsewhere
// in this app for device_configs (see lib/engines/applicability.js's
// getLatestConfigParsed, which this mirrors rather than imports, since that
// one is scoped to the Phase 6/7 predicate engines specifically).
async function getLatestConfigParsed(dbPool, deviceId) {
  const result = await dbPool.query(
    `SELECT config_parsed, collected_at
     FROM device_configs
     WHERE device_id = $1
     ORDER BY collected_at DESC
     LIMIT 1`,
    [deviceId]
  );
  return result.rows[0] || null;
}

async function getVpnSessionHistory(dbPool, deviceId) {
  const result = await dbPool.query(
    `SELECT active_session_count, sampled_at
     FROM vpn_session_snapshots
     WHERE device_id = $1
     ORDER BY sampled_at ASC`,
    [deviceId]
  );
  return result.rows;
}

function notFound() {
  return (
    <div>
      <Link href="/devices" style={{ fontSize: 'var(--text-sm)', color: 'var(--primary)' }}>
        ← Back to firewalls
      </Link>
      <p style={{ marginTop: 16, color: 'var(--text-secondary)' }}>Device not found.</p>
    </div>
  );
}

// Plain function returning JSX, not a nested component — same pattern
// as this app's other imperatively-called JSX helpers (CLAUDE.md's
// "NEVER define a React component inside another React component" rule
// only applies to actual component definitions rendered as <Tag/>).
function fieldRow(label, value) {
  if (value === null || value === undefined || value === '') return null;
  return (
    <div key={label} style={{ display: 'flex', justifyContent: 'space-between', gap: 12, padding: '6px 0', borderBottom: '1px solid var(--border)' }}>
      <span style={{ color: 'var(--text-muted)', fontSize: 'var(--text-sm)' }}>{label}</span>
      <span style={{ color: 'var(--text-primary)', fontSize: 'var(--text-sm)', fontWeight: 600 }} className="mono">
        {String(value)}
      </span>
    </div>
  );
}

export default async function DeviceVpnPage({ params, searchParams }) {
  if (!isValidUuid(params.id)) {
    return notFound();
  }

  // Every list on this page keeps its state in the URL, not in component
  // state: this is a server component, and any router.refresh() would silently
  // reset client state, dropping the operator back to page 1 of an unfiltered
  // list mid-read.
  //
  // ⛔ TWO independently paged tables live here, so they use SEPARATE params —
  // `?page=` for Active VPN Users (plus `?vpnq=` for its filter) and
  // `?tunnelPage=` for IPSec Tunnels. One shared param would make paging one
  // table silently repaginate the other; see components/ui/Pagination's
  // `paramName` note.
  const sp = searchParams || {};
  const usersQuery = Array.isArray(sp.vpnq) ? sp.vpnq[0] : sp.vpnq || '';
  const usersPage = resolvePage(sp.page);

  const device = await getDevice(pool, params.id);
  if (!device) {
    return notFound();
  }

  const tab = resolveDeviceVpnTab(sp.vtab);

  // ⛔ TWO-PART IDENTITY GUARD, both halves required — the same one the fleet
  // /vpn page has had since v2.110.0, and which this page was missing
  // ENTIRELY. DEVICE_VPN_TABS marks its "Active Users" tab identity:true
  // because it names the individual people connected to this firewall, and
  // this page imported the raw tab list, never resolved a session and never
  // called can(). An Operator could read it simply by opening the page, or by
  // typing ?vtab=users.
  //
  // A hidden tab whose URL still works is decoration, not a boundary — hence
  // both halves: visibleVpnTabs() stops it being discovered, and
  // identityBlocked stops it being rendered however the URL was arrived at.
  const session = await getServerSession(authOptions);
  const canViewIdentity = can(session, VIEW_IDENTITY);
  const requestedTab = DEVICE_VPN_TABS.find((t) => t.key === tab);
  const identityBlocked = !canViewIdentity && !!(requestedTab && requestedTab.identity);

  const { tabs, activeHref } = buildVpnTabHrefs(
    `/devices/${device.id}/vpn`,
    visibleVpnTabs(DEVICE_VPN_TABS, canViewIdentity),
    sp, tab, ['page', 'tunnelPage', 'vpnq']
  );

  // ⛔ Only the ACTIVE tab queries. getVpnSessions() and getStoredVpnTunnels()
  // both reach the DEVICE over its management API/SSH, and getVpnSessionHistory
  // reads the full snapshot series -- running all of them to render any one of
  // them made every visit pay for all three. Same reasoning as the dashboard
  // rendering only its active tab.
  const isOverview = tab === 'overview';
  // ⛔ `&& canViewIdentity`, AND THE PLACEMENT IS THE WHOLE FIX. This flag drives
  // BOTH the `getVpnSessions` read below and the Active Users render further
  // down, so gating it here means an operator who reaches `?tab=users` by URL
  // neither fetches nor renders the named sessions. Gating only the render
  // would still have queried the device's live session list for somebody not
  // entitled to see it.
  //
  // ⛔ `lib/vpnTabs.js` states the contract this restores: an `identity: true`
  // tab "NAMES INDIVIDUAL PEOPLE", and the page "must ALSO refuse to render an
  // identity tab body" — `visibleVpnTabs()` hiding it from the strip is only
  // half, because "a hidden tab whose URL still works is decoration, not a
  // boundary". `identityBlocked` was computed here and used NOWHERE, and
  // `NoAccess` was imported and never rendered, while the comment above
  // asserted both halves were live. The fleet `/vpn` page has always done this
  // correctly — this was one of two call sites.
  const isUsers = tab === 'users' && canViewIdentity;
  const isTunnels = tab === 'tunnels';

  const [configRow, sessionHistory, activeSessions, ipsecTunnels] = await Promise.all([
    // The config summary heads every tab (it is the page's subject), so it is
    // always fetched -- it is one indexed row, not a device round-trip.
    getLatestConfigParsed(pool, device.id),
    isOverview ? getVpnSessionHistory(pool, device.id) : Promise.resolve([]),
    isUsers ? getVpnSessions(device.id, pool) : Promise.resolve([]),
    isTunnels ? getStoredVpnTunnels(device.id, pool) : Promise.resolve([]),
  ]);

  const summary = summarizeVpnConfig(device.vendor, configRow ? configRow.config_parsed : null);

  // ⛔ THE SAME HEADER AS EVERY OTHER PER-DEVICE PAGE. This route used to
  // open with a "← Back to <name>" link and a title ending in the device
  // name, which was the only thing tying the content to an asset — and it
  // offered no way to reach any of this firewall's other pages.
  const deviceContext = await loadDeviceContext(pool, device.id);
  const deviceNav = visibleDeviceNav({
    deviceId: device.id,
    pathname: `/devices/${device.id}/vpn`,
    // ⛔ Manage is HIDDEN rather than shown-and-refused: this route does not
    // resolve write capability, and a nav looser than the route behind it is
    // the one direction this product refuses. visibleDeviceNav() hides a
    // gated entry when no predicate is supplied, so omitting `can` is the
    // safe default rather than an oversight.
  });

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <DeviceContextHeader
        context={deviceContext}
        nav={deviceNav}
        fallback={device}
      />

      <PageHeader
        /* the firewall name is this page's h1 — see PageHeader's own note */
        titleAs="h2"
        title="VPN"
        subtitle={
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Badge color="info" title={device.vendor}>{vendorLabel(device.vendor)}</Badge>
            <span>Config as of: {formatDateTime(configRow ? configRow.collected_at : null)}</span>
          </span>
        }
        actions={
          // ⛔ Only offered on the tab that actually loaded the history. On the
          // other tabs sessionHistory is deliberately empty because it was not
          // fetched, and an export button there would look like "no data to
          // export" rather than "not loaded on this tab".
          isOverview && sessionHistory.length > 0 && (
            <a href={`/api/devices/${device.id}/vpn?format=csv`} className="btn btn-secondary">
              Export Session History CSV
            </a>
          )
        }
      />

      <TabBar tabs={tabs} activeHref={activeHref} ariaLabel="VPN sections" />

      {/* ⛔ Rendered INSTEAD of the tab body when an identity tab is reached by
          URL. `isUsers` above is gated on canViewIdentity rather than on
          identityBlocked, so removing this block fails CLOSED (a blank panel)
          rather than open — the same arrangement the fleet /vpn page uses, and
          the reason this page must not gate the body on identityBlocked. */}
      {identityBlocked && (
        <NoAccess
          role={roleOf(session)}
          what={(requestedTab && requestedTab.label) || 'This view'}
          detail="This view names individual VPN users who are currently connected. The Operator role covers this firewall's VPN configuration and tunnel health, but not personal identity data."
        />
      )}

      {!summary.supported ? (
        <EmptyState
          message={`VPN config collection is not yet implemented for ${
            vendorLabel(device.vendor) || 'this vendor'
          } devices.`}
        />
      ) : !summary.hasConfig ? (
        <EmptyState message="No VPN configuration found on this device's latest collected config (or none collected yet)." />
      ) : (
        <Card>
          <CardBody>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
              <span style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)' }}>
                SSL-VPN / Remote Access
              </span>
              {summary.enabled === true && <Badge color="success">Enabled</Badge>}
              {summary.enabled === false && <Badge color="muted">Disabled</Badge>}
              {/* enabled === null/undefined (Sangfor's tri-state, or a vendor like
                  Fortinet/Palo Alto whose config was found but this module doesn't
                  infer a confident on/off state for — see vpnSummary.js's own
                  comments, and the identical fallback in the fleet vpn/page.js). */}
              {(summary.enabled === null || summary.enabled === undefined) && (
                <Badge color="warning">Configured (state unknown)</Badge>
              )}
              {summary.lowConfidence && (
                <Badge color="warning">Low confidence — doc-derived, unverified for this vendor</Badge>
              )}
            </div>

            {summary.foundAt && (
              <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginBottom: 12 }}>
                Found in config at: <span className="mono">{summary.foundAt}</span>
              </p>
            )}

            <div>
              {fieldRow(
                'GlobalProtect gateways',
                Array.isArray(summary.gateways) && summary.gateways.length > 0
                  ? `${summary.gateways.length} — ${summary.gateways.join(', ')}`
                  : null
              )}
              {fieldRow(
                'GlobalProtect portals',
                Array.isArray(summary.portals) && summary.portals.length > 0
                  ? `${summary.portals.length} — ${summary.portals.join(', ')}`
                  : null
              )}
              {fieldRow('Source interface', summary.sourceInterface)}
              {fieldRow('Port', summary.port)}
              {fieldRow('Idle timeout', summary.idleTimeout)}
              {fieldRow('Minimum TLS version', summary.minTlsVersion)}
              {Object.keys(summary.fields || {}).length === 0 &&
                !summary.sourceInterface &&
                !summary.port && (
                  <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', paddingTop: 8 }}>
                    VPN block found but carries no directly-modeled fields — see raw config for detail.
                  </p>
                )}
            </div>
          </CardBody>
        </Card>
      )}

      {isUsers && (
        <ActiveVpnUsersTable
          sessions={activeSessions}
          basePath={`/devices/${device.id}/vpn`}
          searchParams={sp}
          page={usersPage}
          query={usersQuery}
        />
      )}

      {isTunnels && (
        <IpsecTunnelsTable
          tunnels={ipsecTunnels}
          basePath={`/devices/${device.id}/vpn`}
          searchParams={sp}
          page={resolvePage(sp.tunnelPage)}
        />
      )}

      {isOverview && (sessionHistory.length > 0 ? (
        <VpnSessionTrendChart points={sessionHistory} />
      ) : (
        <EmptyState message="No VPN session-count polling data yet. Session polling covers Fortinet, Palo Alto (GlobalProtect) and Cisco ASA; other vendors are not yet supported." />
      ))}
    </div>
  );
}
