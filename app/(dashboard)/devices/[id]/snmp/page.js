import Link from 'next/link';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../../../api/auth/[...nextauth]/route';
import { isAdmin } from '../../../../../lib/rbac';
import { pool } from '../../../../../lib/db';
import DeviceContextHeader from '../../../../../components/devices/DeviceContextHeader';
import { loadDeviceContext } from '../../../../../lib/deviceContext';
import { visibleDeviceNav } from '../../../../../lib/deviceNav';
import PageHeader from '../../../../../components/ui/PageHeader';
import Badge from '../../../../../components/ui/Badge';
import Card, { CardBody } from '../../../../../components/ui/Card';
import StatCard from '../../../../../components/ui/StatCard';
import EmptyState from '../../../../../components/ui/EmptyState';
import SnmpMetricsCharts from '../../../../../components/snmp/SnmpMetricsCharts';
import SnmpConfigForm from '../../../../../components/devices/SnmpConfigForm';
import { isValidUuid } from '../../../../../lib/apiUtils';
import { vendorLabel } from '../../../../../components/devices/vendorMeta';
import { detectSnmpConfig, looksConfigured } from '../../../../../lib/engines/snmpConfigDetection';

export const dynamic = 'force-dynamic';

// Per-device SNMP monitoring page — config form + polled metric trend.
// Mirrors devices/[id]/vpn/page.js's shape exactly (server component
// queries the DB directly; the API route exists for CSV export and the
// client-side config form's own PUT).

// ⛔ The vendor hardcode that used to live here (paloalto/forcepoint/sangfor)
// was wrong from the moment a vendor gained a better data source. Palo Alto's
// getPerformanceMetrics() reads the management transport and is explicitly NOT
// low-confidence, but 'paloalto' was on the list, so every reading was
// captioned as unreliable no matter where it came from. Confidence is a
// property of the SAMPLE, not the vendor — the adapter states it per reading
// and v2.55.0 persists it (snmp_metric_snapshots.source / .low_confidence).
// Older rows have NULL for both; those fall back to the cautious reading.
function latestSampleConfidence(latest) {
  if (!latest) return { lowConfidence: false, source: null, known: false };
  if (typeof latest.low_confidence === 'boolean') {
    return { lowConfidence: latest.low_confidence, source: latest.source || null, known: true };
  }
  // Pre-v2.55.0 sample: provenance genuinely unknown. Say so rather than
  // guess — an unqualified number is the thing this caption exists to prevent.
  return { lowConfidence: true, source: null, known: false };
}

function formatDateTime(value) {
  if (!value) return 'Never';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'Never';
  return d.toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
}

function formatUptime(seconds) {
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

async function getDevice(dbPool, id) {
  const result = await dbPool.query(
    `SELECT id, name, vendor, mgmt_ip, snmp_enabled, snmp_host, snmp_port
     FROM devices WHERE id = $1`,
    [id]
  );
  return result.rows[0] || null;
}

async function hasSnmpCredential(dbPool, id) {
  const result = await dbPool.query(
    'SELECT 1 FROM device_credentials WHERE device_id = $1 AND credential_type = $2 LIMIT 1',
    [id, 'snmp']
  );
  return result.rows.length > 0;
}

async function getSnmpHistory(dbPool, deviceId) {
  const result = await dbPool.query(
    `SELECT cpu_percent, memory_percent, session_count, uptime_seconds, sampled_at, source, low_confidence
     FROM snmp_metric_snapshots
     WHERE device_id = $1
     ORDER BY sampled_at ASC`,
    [deviceId]
  );
  return result.rows;
}

async function getLatestConfigParsed(dbPool, deviceId) {
  const result = await dbPool.query(
    `SELECT config_parsed FROM device_configs WHERE device_id = $1 ORDER BY collected_at DESC LIMIT 1`,
    [deviceId]
  );
  return result.rows[0] || null;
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

export default async function DeviceSnmpPage({ params }) {
  if (!isValidUuid(params.id)) {
    return notFound();
  }

  const device = await getDevice(pool, params.id);
  if (!device) {
    return notFound();
  }

  // Server-side enforces admin-only via lib/rbac.js's isAdmin() on the
  // PUT/test routes below. Hiding the write form for a viewer is UI
  // consistency, not the real gate -- same convention as
  // devices/[id]/page.js's canWrite / changes/page.js's canWrite.
  const session = await getServerSession(authOptions);
  const canWrite = isAdmin(session);

  const [history, hasCredential, configRow] = await Promise.all([
    getSnmpHistory(pool, device.id),
    hasSnmpCredential(pool, device.id),
    device.snmp_enabled ? Promise.resolve(null) : getLatestConfigParsed(pool, device.id),
  ]);

  const latest = history.length > 0 ? history[history.length - 1] : null;
  const confidence = latestSampleConfidence(latest);
  const lowConfidence = confidence.lowConfidence;
  const snmpDetected = configRow ? detectSnmpConfig(device.vendor, configRow.config_parsed) : null;
  const snmpDetectedLooksConfigured = snmpDetected ? looksConfigured(snmpDetected) : false;

  // ⛔ THE SAME HEADER AS EVERY OTHER PER-DEVICE PAGE. This route used to
  // open with a "← Back to <name>" link and a title ending in the device
  // name, which was the only thing tying the content to an asset — and it
  // offered no way to reach any of this firewall's other pages.
  const deviceContext = await loadDeviceContext(pool, device.id);
  const deviceNav = visibleDeviceNav({
    deviceId: device.id,
    pathname: `/devices/${device.id}/snmp`,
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
        title="Metrics"
        subtitle={
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Badge color="info" title={device.vendor}>{vendorLabel(device.vendor)}</Badge>
            {device.snmp_enabled ? <Badge color="success">SNMP Enabled</Badge> : <Badge color="muted">SNMP Disabled</Badge>}
            {/* Source of the LATEST sample. A device can be polled over the
                management transport with SNMP switched off entirely, so the
                badge above no longer implies whether metrics are arriving. */}
            {confidence.source === 'metrics' && <Badge color="success">Management transport</Badge>}
            {confidence.source === 'snmp' && <Badge color="info">SNMP</Badge>}
            {lowConfidence && (
              <Badge color="warning">
                {confidence.known
                  ? 'Low confidence — generic MIB, no vendor-specific source'
                  : 'Confidence unknown — sample predates provenance tracking'}
              </Badge>
            )}
          </span>
        }
        actions={
          history.length > 0 && (
            <a href={`/api/devices/${device.id}/snmp?format=csv`} className="btn btn-secondary">
              Export Metrics CSV
            </a>
          )
        }
      />

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 16 }}>
        {/* ⛔ --series-*, matching SnmpMetricsCharts' lines below. CPU was
            var(--red) here too, so the figure itself printed through
            StatCard's TEXT_SAFE_VALUE as danger ink on a healthy reading. */}
        <StatCard label="CPU" value={latest?.cpu_percent !== null && latest?.cpu_percent !== undefined ? `${latest.cpu_percent}%` : '—'} color="var(--series-2)" />
        <StatCard label="Memory" value={latest?.memory_percent !== null && latest?.memory_percent !== undefined ? `${latest.memory_percent}%` : '—'} color="var(--series-1)" />
        <StatCard label="Sessions" value={latest?.session_count ?? '—'} color="var(--series-3)" />
        <StatCard label="Uptime" value={formatUptime(latest?.uptime_seconds)} color="var(--text-muted)" />
      </div>
      {latest && (
        <p style={{ fontSize: 'var(--text-xs)', color: 'var(--text-muted)', margin: 0 }}>
          Last polled: {formatDateTime(latest.sampled_at)}
        </p>
      )}

      {history.length > 0 ? (
        <SnmpMetricsCharts points={history} />
      ) : (
        <EmptyState
          message={
            device.snmp_enabled
              ? 'No metrics polled yet — the engine worker polls on its own interval (SNMP_POLL_INTERVAL_MINUTES).'
              : 'No metrics polled yet. Devices whose adapter can read metrics over the management transport are polled automatically; otherwise enable SNMP below and add a credential.'
          }
        />
      )}

      <Card>
        <CardBody>
          <div style={{ fontSize: 'var(--text-lg)', fontWeight: 700, color: 'var(--text-primary)', marginBottom: 4 }}>
            Configuration
          </div>
          <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', marginBottom: 16 }}>
            {hasCredential
              ? 'An SNMP credential is stored for this device.'
              : 'No SNMP credential stored yet — add one below to enable polling.'}
          </p>
          {snmpDetectedLooksConfigured && (
            <div
              style={{
                marginBottom: 16,
                padding: '10px 12px',
                background: 'var(--tint-warn)',
                borderRadius: 'var(--radius-sm)',
              }}
            >
              <p style={{ fontSize: 'var(--text-sm)', color: 'var(--tint-warn-fg)', margin: 0 }}>
                SNMP appears to already be enabled on this device (found in its collected config
                {snmpDetected.foundAt ? <> at <code className="mono">{snmpDetected.foundAt}</code></> : null}).
                We can&apos;t read the actual community string or SNMPv3 credentials — those are never
                collected, or are redacted before storage. Confirm the version and enter the credential
                below to start polling.
              </p>
            </div>
          )}
          {canWrite ? (
            <SnmpConfigForm
              deviceId={device.id}
              vendor={device.vendor}
              initial={{
                snmpEnabled: device.snmp_enabled,
                snmpHost: device.snmp_host,
                snmpPort: device.snmp_port,
                hasCredential,
              }}
              detected={snmpDetectedLooksConfigured}
            />
          ) : (
            <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', margin: 0 }}>
              Host: <code className="mono">{device.snmp_host || '—'}{device.snmp_port ? `:${device.snmp_port}` : ''}</code>
              {' · '}Contact an administrator to change SNMP configuration.
            </p>
          )}
        </CardBody>
      </Card>
    </div>
  );
}
