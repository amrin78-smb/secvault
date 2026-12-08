import Link from 'next/link';
import { pool } from '../../../lib/db';
import PageHeader from '../../../components/ui/PageHeader';
import PathQueryTab from '../../../components/topology/PathQueryTab';
import FleetMap from '../../../components/topology/FleetMap';

const { parseCidrOrIp } = require('../../../lib/engines/cidrUtils');

// Fleet-wide multi-hop path simulation. The "map" view's FleetMap is a server
// component with its own pool query; the "query" view's PathQueryTab is a
// CLIENT component and still owns the fetch to /api/topology/path-query.
//
// ⛔ THIS FILE NOW TOUCHES THE DATABASE ITSELF, so it carries
// `dynamic = 'force-dynamic'`. The comment that used to sit here said the
// opposite -- "no DB query of its own there ... so this file still needs no
// `dynamic = 'force-dynamic'`" -- which was true until the query view gained
// its example starters and the interface-coverage note below. Left corrected in
// place rather than deleted: a wrong comment outlives the code it describes,
// and without the export a force-dynamic-less page with a pool query crashes
// `npm run build`'s prerender step.
//
// Two views via ?view=, same toggle pattern as /compliance's ?view=cards|table
// -- "query" stays the default so any existing bookmark/link to plain /topology
// keeps behaving exactly as it did before this view was added.
export const dynamic = 'force-dynamic';

// Plain function returning JSX (not a nested component — CLAUDE.md's
// critical React rule), same "helper called imperatively" pattern as
// compliance/page.js's viewToggle().
function viewToggle(active) {
  const tabStyle = (key) => ({
    padding: '6px 14px',
    fontSize: 'var(--text-sm)',
    fontWeight: 600,
    borderRadius: 'var(--radius-sm)',
    textDecoration: 'none',
    // ⛔ --btn-primary-fg, NOT '#fff'. White on the dark theme's --primary
    // (#22C1D6) measures 2.17:1; this token flips to #06222B there, 7.60:1.
    // Found by tests/brandInkContrast.test.js, which caught this FIFTH site
    // after a hand-compiled list had found four.
    color: active === key ? 'var(--btn-primary-fg)' : 'var(--text-secondary)',
    background: active === key ? 'var(--primary)' : 'transparent',
  });
  return (
    <div
      style={{
        display: 'inline-flex',
        gap: 4,
        padding: 4,
        background: 'var(--bg-primary)',
        borderRadius: 'var(--radius)',
        border: '1px solid var(--border)',
      }}
    >
      <Link href="/topology?view=query" style={tabStyle('query')}>
        Path Query
      </Link>
      <Link href="/topology?view=map" style={tabStyle('map')}>
        Fleet Map
      </Link>
    </div>
  );
}

// ─────────────────────────────────────────────────────────────────────────────
// Example path queries, and the interface-coverage note beside them.
//
// ⛔ EVERY ADDRESS AN EXAMPLE OFFERS IS A REAL ADDRESS ON THIS INSTALLATION'S
// OWN FIREWALLS, read out of `device_interfaces`. There is no placeholder
// fallback and there must never be one: an example naming an invented RFC1918
// address returns "no hops resolved" on every fleet it is shown to, which
// teaches the operator the feature is broken on the one click they were most
// likely to try. Where the fleet cannot supply a real pair, NO example is
// rendered and the reason is stated in words -- the same call FleetMap makes
// when it has no interface data to draw a line from.
//
// ⛔ The address picked per firewall is its FIRST interface (sorted by name)
// whose ip_address parses cleanly, prefix stripped -- byte-for-byte the rule
// FleetMap's own representativeIp() uses for its node click-through, so the map
// and this list cannot offer two different "starting address" for one device.
const MAX_EXAMPLES = 3;
const MAX_UNCOLLECTED_NAMED = 8;

// Fortinet's unnumbered IPsec tunnel interfaces are stored as 0.0.0.0 (verified
// live -- see FleetMap's buildVpnEdges note, which excludes the same value from
// peer matching). It parses as an IPv4 literal, so the parser cannot reject it:
// it is a placeholder the VENDOR wrote, not an address on the network, and
// offering it as an example source would be offering an invented address with
// extra steps.
const UNNUMBERED = '0.0.0.0';

// The bare address of one interface, or null. ⛔ Returns null rather than
// guessing: a disabled interface's address is not a live address, an
// unparseable one was never an address, and both must simply yield no example.
function usableAddress(iface) {
  if (!iface || iface.enabled === false) return null;
  const raw = typeof iface.ip_address === 'string' ? iface.ip_address.trim() : '';
  if (!raw) return null;
  if (parseCidrOrIp(raw) === null) return null;
  const bare = raw.split('/')[0];
  return bare === UNNUMBERED ? null : bare;
}

// Up to `limit` distinct usable addresses on one firewall, interfaces in name
// order (the same sort FleetMap applies, for the same determinism reason).
function usableAddresses(device, limit) {
  const sorted = device.interfaces
    .slice()
    .sort((a, b) => String(a.interface_name).localeCompare(String(b.interface_name)));
  const out = [];
  const seen = new Set();
  for (const iface of sorted) {
    if (out.length >= limit) break;
    const ip = usableAddress(iface);
    if (!ip || seen.has(ip)) continue;
    seen.add(ip);
    out.push({ deviceName: device.name, interfaceName: iface.interface_name, ip });
  }
  return out;
}

// ⛔ PAIRED AS A RING -- (A->B), (B->C), (C->A) -- not as "everything out of the
// first firewall". A path query is DIRECTIONAL and the three examples are worth
// more when they involve different firewalls, since a pair that shares no
// collected subnet is exactly the case that ends early. Deterministic: the
// device order is the name order, so the same fleet always offers the same
// three.
function pairEndpoints(endpoints) {
  const out = [];
  const n = endpoints.length;
  for (let i = 0; i < n && out.length < MAX_EXAMPLES; i++) {
    const from = endpoints[i];
    const to = endpoints[(i + 1) % n];
    // n === 1 makes `to` the same endpoint; a query from an address to itself
    // is not an example of anything.
    if (from.ip === to.ip) continue;
    out.push({ from, to });
  }
  return out;
}

function buildStarters(rows) {
  const devices = new Map();
  for (const row of rows) {
    if (!devices.has(row.device_id)) {
      devices.set(row.device_id, { name: row.device_name, interfaces: [] });
    }
    // LEFT JOIN: a firewall with no collected interfaces arrives as one row of
    // nulls, which is the coverage fact this page needs, not a row to parse.
    if (row.interface_name !== null && row.interface_name !== undefined) {
      devices.get(row.device_id).interfaces.push(row);
    }
  }

  const all = [...devices.values()].sort((a, b) => a.name.localeCompare(b.name));
  const totalDevices = all.length;
  // ⛔ "no collected interface rows at all" -- the SAME definition
  // buildFleetTopologyGraph() uses for hasInterfaceData, so this note and the
  // Fleet Map cannot disagree about which firewalls are uncollected. A device
  // whose rows exist but yield no usable address is NOT counted here: it has
  // been collected, it just offers no example, and conflating the two would
  // report a collection gap that is not there.
  const uncollected = all.filter((d) => d.interfaces.length === 0).map((d) => d.name);

  const endpoints = [];
  for (const d of all) {
    const [first] = usableAddresses(d, 1);
    if (first) endpoints.push(first);
  }

  let examples = pairEndpoints(endpoints);
  if (examples.length === 0 && endpoints.length === 1) {
    // A single-firewall install: two of that firewall's OWN interface
    // addresses is still a real, answerable question about a real rulebase.
    const pair = usableAddresses(all.find((d) => d.name === endpoints[0].deviceName), 2);
    if (pair.length === 2) examples = [{ from: pair[0], to: pair[1] }];
  }

  // ⛔ FIVE DISTINCT REASONS, NEVER ONE "no examples available". Each sends the
  // operator somewhere different: add a firewall, collect from one, accept that
  // this vendor has no getInterfaces(), or add a second firewall for a pair to
  // exist at all.
  let reason = null;
  if (examples.length === 0) {
    if (totalDevices === 0) reason = 'no_devices';
    else if (uncollected.length === totalDevices) reason = 'no_interface_data';
    else if (endpoints.length === 0) reason = 'no_usable_address';
    else reason = 'single_endpoint';
  }

  return {
    ok: true,
    totalDevices,
    uncollectedCount: uncollected.length,
    uncollectedNames: uncollected.slice(0, MAX_UNCOLLECTED_NAMED),
    uncollectedUnnamed: Math.max(0, uncollected.length - MAX_UNCOLLECTED_NAMED),
    examples,
    // ⛔ THE CAP TRAVELS WITH THE LIST. PathQueryTab says "N examples are
    // offered because that is as many as this fleet supports" whenever fewer
    // than the cap came back, and a literal 3 on the client side would be a
    // second copy of this number across a serialisation boundary — silently
    // wrong the day the cap moves, in the direction of claiming the fleet is
    // short of data when it is not.
    maxExamples: MAX_EXAMPLES,
    reason,
  };
}

// ⛔ A FAILED READ IS `ok: false`, NEVER AN EMPTY FLEET. Returning
// `{examples: [], uncollectedCount: 0}` here would render "every firewall has
// collected interface data" off a query that never answered -- this codebase's
// signature bug, on the one line of this page that claims coverage. The caveats
// beside it do not depend on this read and still render.
async function loadQueryStarters(dbPool) {
  try {
    const res = await dbPool.query(
      `SELECT d.id AS device_id, d.name AS device_name,
              i.interface_name, i.ip_address, i.enabled
         FROM devices d
         LEFT JOIN device_interfaces i ON i.device_id = d.id
        WHERE d.active = true`
    );
    return buildStarters(res.rows);
  } catch {
    return {
      ok: false,
      totalDevices: null,
      uncollectedCount: null,
      uncollectedNames: [],
      uncollectedUnnamed: 0,
      examples: [],
      maxExamples: MAX_EXAMPLES,
      reason: 'read_failed',
    };
  }
}

export default async function TopologyPage({ searchParams }) {
  const view = searchParams?.view === 'map' ? 'map' : 'query';
  // Only the query view needs the starters, and the map view already pays for
  // its own fleet read — so this is not loaded for it.
  const starters = view === 'map' ? null : await loadQueryStarters(pool);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <PageHeader
        title="Topology &amp; paths"
        subtitle="Multi-hop path simulation across your managed firewall fleet."
        actions={viewToggle(view)}
      />
      {view === 'map' ? (
        /* ⛔ `?find=` SEEDS THE MAP'S SEARCH BOX, so a narrowed map is a URL
           somebody can paste into a ticket — the same instinct the column
           chooser follows in putting a table's own column selection in the
           query string rather than localStorage. It is a plain STRING across
           the server→client boundary (see FleetMapCanvas.js's header on
           v2.120.0) and it NARROWS NOTHING: the map dims non-matching
           firewalls and never removes one. */
        <FleetMap find={typeof searchParams?.find === 'string' ? searchParams.find : ''} />
      ) : (
        <PathQueryTab initialSrcIp={searchParams?.srcIp || ''} starters={starters} />
      )}
    </div>
  );
}
