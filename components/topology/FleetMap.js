import { pool } from '../../lib/db';
import { vendorLabel } from '../devices/vendorMeta';
import EmptyState from '../ui/EmptyState';
import FleetMapCanvas from './FleetMapCanvas';

const { buildFleetTopologyGraph } = require('../../lib/engines/topology');
const { parseCidrOrIp } = require('../../lib/engines/cidrUtils');
const { getDevicePollHealth, pollHealthBand } = require('../../lib/engines/connectivityHistory');
const { isMonitoringOnly, MONITORING_ONLY_CLAIM } = require('../../lib/monitoringOnly');
const { bandFor, bandMeta } = require('./fleetMapScale');

// Fleet-wide visual map — every active device as a node, every inferred
// device-to-device link as a line. TWO independent edge kinds, per
// lib/engines/topology.js's buildFleetTopologyGraph(): 'subnet' (shared subnet
// between two devices' collected interfaces, buildAdjacencyGraph()) and 'vpn'
// (a device's IPsec tunnel peer gateway IP matching another device's own
// interface IP, buildVpnEdges() — added 2026-08-03 after several Fortinet
// branches showed no lines at all; their site-to-site tunnels use UNNUMBERED
// interfaces with no subnet to match on, so the VPN peer-IP signal is the only
// way those real links become visible).
//
// ⛔ THIS FILE IS STILL A SERVER COMPONENT AND STILL OWNS EVERY QUERY. Zoom, pan
// and search are state, so the SVG moved to FleetMapCanvas.js ('use client') —
// and ONLY PLAIN DATA crosses that boundary. Every `title` sentence is composed
// into a STRING here; nothing is passed as a function. CLAUDE.md records
// v2.120.0, where one function handed from a server component to a client one
// shipped `/reports` blank past 2,399 passing tests and a clean build, with a
// production build withholding the reason.
//
// ⛔ WHAT CHANGED IN ROADMAP 89g, AND WHY THE OLD ENCODING WAS WORTH REPLACING:
// node COLOUR was the VENDOR. Vendor is the least diagnostic attribute on this
// diagram — it changes nothing an operator does next — and it spent the only
// pre-attentive channel the picture has. Colour is now COLLECTION HEALTH and
// vendor is a SHAPE plus a WORD. The reasoning, the measurement behind it and
// the refusal of the per-device risk score are in fleetMapScale.js's header.
//
// ⛔ AND THE OLD VENDOR PALETTE HAD SILENTLY GONE STALE, which is its own
// argument. `VENDOR_COLOR` and `VENDOR_LABEL` here were hardcoded six-vendor
// tables, so `sophos` (v2.233.0), `juniper` and `sonicwall` (v2.236.0) had no
// colour and no label from the day they shipped: a Sophos firewall drew in
// `--text-muted` with the raw slug `sophos` under it. Both are gone — the label
// is `vendorLabel(slug, {short: true})`, the same call the fleet table makes, and
// the shape table is keyed on `VENDOR_SLUGS` with a test deriving the expected
// key set from that registry.

async function getFleetGraph(dbPool) {
  const devicesResult = await dbPool.query(
    'SELECT id, name, vendor, mgmt_method FROM devices WHERE active = true'
  );
  const devices = devicesResult.rows;
  if (devices.length === 0) {
    return { nodes: [], edges: [], interfacesByDevice: new Map(), devices: [] };
  }

  const deviceIds = devices.map((d) => d.id);
  const interfacesResult = await dbPool.query(
    `SELECT device_id, interface_name, ip_address, enabled
     FROM device_interfaces WHERE device_id = ANY($1::uuid[])`,
    [deviceIds]
  );
  const interfacesByDevice = new Map();
  for (const row of interfacesResult.rows) {
    if (!interfacesByDevice.has(row.device_id)) interfacesByDevice.set(row.device_id, []);
    interfacesByDevice.get(row.device_id).push(row);
  }

  const tunnelsResult = await dbPool.query(
    `SELECT device_id, name, peer, status
     FROM vpn_ipsec_tunnels WHERE device_id = ANY($1::uuid[])`,
    [deviceIds]
  );
  const vpnTunnelsByDevice = new Map();
  for (const row of tunnelsResult.rows) {
    if (!vpnTunnelsByDevice.has(row.device_id)) vpnTunnelsByDevice.set(row.device_id, []);
    vpnTunnelsByDevice.get(row.device_id).push(row);
  }

  const graph = buildFleetTopologyGraph(devices, interfacesByDevice, vpnTunnelsByDevice);
  return { ...graph, interfacesByDevice, devices };
}

/**
 * Collection health per device.
 *
 * ⛔ `getDevicePollHealth` + `pollHealthBand`, THE FUNCTIONS `/devices` AND ALL
 * SIX PER-DEVICE PAGES ALREADY USE — a success RATE over a 3-day window, per
 * source, worst-source-wins. NOT `devices.last_connectivity_ok`, which is a
 * single latest boolean and showed TSR_EKC green while every one of its polls
 * had failed for 19 days. Two surfaces answering "is SecVault reaching this
 * firewall" two different ways is the `scoreColor` defect v2.228.12 records.
 *
 * ⛔ A FAILED READ IS `read_failed`, NEVER AN EMPTY MAP. An empty Map makes
 * every band `unknown`, whose word is "Not observed" — a confident fleet-wide
 * claim that SecVault recorded no polls, off a query that never answered.
 */
async function loadCollectionHealth(dbPool) {
  try {
    return { ok: true, byDevice: await getDevicePollHealth(dbPool, { days: 3 }) };
  } catch {
    return { ok: false, byDevice: new Map() };
  }
}

// First interface (sorted by name, matching the diagram's own node-sort
// convention) whose ip_address parses as a real IPv4/CIDR — the bare IP (prefix
// stripped) becomes the pre-filled Path Query source. Returns null if the device
// has no interfaces or none parse (never guesses).
function representativeIp(interfaces) {
  if (!Array.isArray(interfaces) || interfaces.length === 0) return null;
  const sorted = interfaces.slice().sort((a, b) => a.interface_name.localeCompare(b.interface_name));
  for (const iface of sorted) {
    const parsed = parseCidrOrIp(iface.ip_address);
    if (parsed === null) continue;
    return iface.ip_address.split('/')[0];
  }
  return null;
}

/**
 * Per-source poll detail, in the SAME form `PollHealthDot`'s own `title` uses
 * (`collect: 0/14 · metrics: 14/14`) — raw source keys, because that hover
 * already reads that way on `/devices` and a second wording for one fact is how
 * two surfaces start describing it differently.
 */
function healthDetail(health) {
  if (!health || !health.sources) return null;
  const parts = Object.entries(health.sources).map(([k, v]) => `${k}: ${v.ok}/${v.total}`);
  return parts.length > 0 ? parts.join(' · ') : null;
}

/**
 * ⛔ THE NODE'S WHOLE SENTENCE, COMPOSED ON THE SERVER AS ONE STRING. It is the
 * `<title>` the pointer reveals AND the text of that node's row in the
 * screen-reader list, so the two cannot describe one firewall differently.
 */
function nodeTitle({ name, vendorText, band, detail, hasInterfaceData, srcIp, monitoringOnly }) {
  const parts = [`${name} — ${vendorText}.`];
  if (band === 'read_failed') {
    parts.push('Collection health could not be read for this fleet, so this is not a measurement.');
  } else if (band === 'by_design') {
    parts.push(`Logs only: ${MONITORING_ONLY_CLAIM}`);
  } else {
    parts.push(`Polling ${bandMeta(band).label}${detail ? ` — ${detail}` : ' — no polls recorded in the last 3 days'}.`);
  }
  parts.push(
    hasInterfaceData
      ? 'Interface data collected, so links from it can be inferred.'
      : 'No interface data collected, so no link to or from it can be inferred — SecVault has not looked, which is not evidence that it is unconnected.'
  );
  if (srcIp) parts.push(`Click to query a path from ${srcIp}.`);
  return parts.join(' ');
}

export default async function FleetMap({ find = '' } = {}) {
  const [{ nodes, edges, interfacesByDevice, devices }, health] = await Promise.all([
    getFleetGraph(pool),
    loadCollectionHealth(pool),
  ]);

  if (nodes.length === 0) {
    return (
      <EmptyState message="No active devices in the inventory, so there is nothing to map. This is an empty inventory, not a measured absence of network links." />
    );
  }

  const deviceById = new Map(devices.map((d) => [d.id, d]));

  const mapped = nodes.map((node) => {
    const row = deviceById.get(node.id) || {};
    const monitoringOnly = isMonitoringOnly(row);
    const h = health.byDevice.get(node.id) || null;
    const band = bandFor({
      pollBand: health.ok ? pollHealthBand(h) : 'read_failed',
      monitoringOnly,
    });
    const meta = bandMeta(band);
    const vendorText = vendorLabel(node.vendor, { short: true }) || node.vendor;
    const srcIp = node.hasInterfaceData ? representativeIp(interfacesByDevice.get(node.id)) : null;
    const detail = healthDetail(h);
    return {
      id: node.id,
      name: node.name,
      vendor: node.vendor,
      vendorLabel: vendorText,
      hasInterfaceData: node.hasInterfaceData,
      srcIp,
      band,
      bandLabel: meta.label,
      // ⛔ THE SECOND LABEL LINE: the vendor as a WORD always, and the
      // collection state as a WORD only when there is one to say — `say` is
      // false for healthy and mostly-healthy, which is exactly what
      // PollHealthNote does on /devices ("shown only when there IS something to
      // say, so a healthy fleet stays visually quiet").
      sublabel: meta.say ? `${vendorText} · ${meta.label}` : vendorText,
      title: nodeTitle({
        name: node.name,
        vendorText,
        band,
        detail,
        hasInterfaceData: node.hasInterfaceData,
        srcIp,
        monitoringOnly,
      }),
    };
  });

  const plainEdges = edges
    .map((edge) => {
      const a = nodes.find((n) => n.id === edge.sourceDeviceId);
      const b = nodes.find((n) => n.id === edge.targetDeviceId);
      if (!a || !b) return null;
      return {
        a: edge.sourceDeviceId,
        b: edge.targetDeviceId,
        type: edge.type,
        title:
          edge.type === 'vpn'
            ? `${a.name} VPN: "${edge.tunnelName}" (${edge.status}) <-> ${b.name}`
            : `${a.name} (${edge.sourceInterface}) <-> ${b.name} (${edge.targetInterface})`,
      };
    })
    .filter(Boolean);

  const uncollectedCount = mapped.filter((n) => !n.hasInterfaceData).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s4)' }}>
      <p style={{ fontSize: 'var(--text-sm)', color: 'var(--text-muted)', margin: 0 }}>
        Every active firewall, plus every inferred link between them. Node colour is how well SecVault is
        reaching each one; node shape is its vendor, repeated as a word under its name. Click a firewall to
        query a path starting there.
      </p>

      {/* ⛔ A FAILED HEALTH READ IS SAID OUT LOUD, because the colour axis is
          the thing that failed. Without this the fleet draws entirely hueless
          and reads as "SecVault has never polled any of these firewalls" —
          which is a measurement, and not one anybody took. */}
      {!health.ok ? (
        <p style={{ fontSize: 'var(--text-sm)', color: 'var(--tint-warn-fg)', margin: 0 }}>
          Collection health could not be read, so every firewall below is drawn hueless. That is a failed
          read on SecVault&rsquo;s side, not a measurement that these firewalls are unreachable — the links and
          the interface-coverage note beside them are unaffected.
        </p>
      ) : null}

      {/* ⛔ A map of nodes and NO lines is the strongest wrong statement this
          diagram can make: it looks like a measured finding that nothing in the
          fleet is connected. It is almost always the opposite — interface and
          route collection is implemented for Palo Alto and Fortinet only, so a
          fleet of other vendors can be fully meshed and draw nothing. */}
      {plainEdges.length === 0 && mapped.length > 1 ? (
        <p style={{ fontSize: 'var(--text-sm)', color: 'var(--unmeasured)', margin: 0 }}>
          No links could be inferred between these {mapped.length} firewalls. Links are derived from
          collected interface subnets and IPsec tunnel peers; where that data is missing, no line can be
          drawn. An empty map is not evidence that the fleet is unconnected.
        </p>
      ) : null}

      {/* ⛔ ABSENCE OF A LINE IS NOT ABSENCE OF A LINK. Every edge on this map is
          INFERRED from collected interface/tunnel data, so a device with none
          draws no edges at all — and an empty region of the map reads as "this
          firewall is isolated", which is a claim SecVault has not measured. The
          node stays visible, hatched and dashed (never silently omitted), and
          this line states the coverage in words, under the picture that depends
          on it. */}
      {uncollectedCount > 0 ? (
        <p
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 'var(--s2)',
            fontSize: 'var(--text-sm)',
            color: 'var(--text-muted)',
            margin: 0,
          }}
        >
          <span
            aria-hidden="true"
            style={{
              width: 14,
              height: 8,
              flex: 'none',
              borderRadius: 'var(--radius-bar)',
              border: '1px solid var(--border)',
              background: 'var(--hatch)',
              backgroundColor: 'var(--surface-subtle)',
            }}
          />
          {uncollectedCount} of {mapped.length} firewalls have no collected interface data. They are drawn
          hatched and dashed, and no link to or from them can be inferred — their missing lines mean
          SecVault has not looked, not that they are unconnected.
        </p>
      ) : null}

      <FleetMapCanvas nodes={mapped} edges={plainEdges} total={mapped.length} initialQuery={typeof find === 'string' ? find : ''} />
    </div>
  );
}
