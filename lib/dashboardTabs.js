// lib/dashboardTabs.js
//
// The dashboard's tab model. Pure, dependency-free CommonJS — no DB, no React
// — so it can be unit-tested (tests/dashboardTabs.test.js) and imported by the
// Server Component alike.
//
// WHY THIS FILE EXISTS AT ALL, rather than an inline array in page.js:
// `app/(dashboard)/page.js`, `/vulnerability`, `/compliance` and
// `/devices/[id]/analysis` each grew their own copy of "whitelist the
// ?tab= value, fall back to a default". That is the exact shape of bug this
// codebase keeps finding — an unvalidated value flowing into a render
// decision — so the dashboard's version is written once, here, and tested.
//
// ── ADDING A TAB ──────────────────────────────────────────────────────────
// Add one entry to DASHBOARD_TABS and render it in page.js's switch. That is
// the whole change; the tab bar, the URL whitelist and the default all derive
// from this array.
//
// The Traffic tab was deliberately absent until there was something real to
// show; `services/collector.js` shipped on 2026-09-08 and now ingests ~1,400
// events/sec, so it was added. Its widgets read the ROLLUP tables, never raw
// syslog_events -- see lib/syslog/trafficStats.js for why that distinction is
// load-bearing at this volume.
//
// ⛔ `key` is a URL value. Changing one breaks any bookmark or dashboard link
// pointing at it, so treat these as a public contract: add and deprecate,
// don't rename in place.

const DASHBOARD_TABS = [
  {
    key: 'overview',
    label: 'Overview',
    // What needs attention right now, across every domain. Deliberately
    // duplicates widgets that also live on a specialised tab — a landing page
    // that makes you go hunting has failed at being a landing page.
    description: 'Fleet posture and what needs attention now',
  },
  {
    key: 'security',
    label: 'Security',
    description: 'CVE exposure, observed attacks, threats and critical alerts',
  },
  {
    key: 'rules',
    // ⛔ 'Ruleset', NOT 'Rules' (v2.244.14, roadmap 89d). The review's finding
    // was that this section "duplicates Risk -> Rule hygiene", and the label
    // was the whole of the duplication: a reader meeting 'Rules' here and
    // 'Rule hygiene' in the sidebar has no way to tell a fleet-wide SUMMARY
    // from the per-device analysis engine. 'Ruleset' is this section's own
    // description, one word up, and matches no nav label.
    // ⛔ The KEY did not move — this file's own contract three comments up is
    // that a key is a URL value, so ?tab=rules still resolves.
    label: 'Ruleset',
    description: 'Ruleset composition and hygiene findings',
  },
  {
    key: 'compliance',
    label: 'Compliance',
    description: 'Scores against PCI DSS, ISO 27001, CIS v8, NIST and SANS',
  },
  {
    key: 'traffic',
    label: 'Traffic',
    description: 'Traffic volume, hosts, applications, geography, users and collector health',
  },
  {
    key: 'fleet',
    // ⛔ 'Fleet', NOT 'Fleet Health' (v2.244.14, roadmap 89d) — the second of
    // the two labels the review named as direct duplicates, this one of
    // Assets -> 'Lifecycle & health'. Every near-miss was worse: 'Fleet health'
    // (sentence case) still reads as the same thing as 'Lifecycle & health',
    // and 'Device health' collides with 'Data health' (/coverage), which is
    // about SecVault's COLLECTION rather than the firewalls — one word apart is
    // how someone reads our gap as their fault, which is the same trap the
    // 'Server'/'System' comment below records. 'Fleet' matches no nav label and
    // is what the section is: the whole estate at a glance.
    // ⛔ It was also the one title-case label in this array (roadmap 89j).
    label: 'Fleet',
    description: 'Reachability, vendors, device system health, licences and change history',
  },
  {
    // ⛔ 'Server', NOT 'System'. The tab above is about the FIREWALLS' health
    // and its description used to say "system health" too — one word apart is
    // how someone reads a firewall's CPU as the server's. This one is the box
    // SecVault runs on: disk, database, retention, ingest and services.
    key: 'server',
    label: 'Server',
    description: 'Disk, database size, syslog retention, ingest throughput and service liveness',
  },
];

const DEFAULT_DASHBOARD_TAB = 'overview';

/**
 * Resolve a raw `?tab=` value to a real tab key.
 *
 * ⛔ Always returns a VALID key — never the caller's input, and never
 * undefined. An unknown, missing, array-valued (`?tab=a&tab=b` parses to an
 * array in Next.js) or otherwise junk value falls back to the default rather
 * than rendering an empty page, because a URL is user-supplied input and a
 * blank dashboard is indistinguishable from an outage.
 *
 * @param {unknown} raw
 * @returns {string} a key guaranteed to be present in DASHBOARD_TABS
 */
function resolveDashboardTab(raw) {
  // Next.js gives an array when a param repeats. Take the first entry rather
  // than stringifying the array into "a,b" and failing the lookup.
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (typeof value !== 'string') return DEFAULT_DASHBOARD_TAB;
  const match = DASHBOARD_TABS.find((t) => t.key === value.trim().toLowerCase());
  return match ? match.key : DEFAULT_DASHBOARD_TAB;
}

/**
 * @param {string} key
 * @returns {{key: string, label: string, description: string}|null}
 */
function dashboardTabByKey(key) {
  return DASHBOARD_TABS.find((t) => t.key === key) || null;
}

module.exports = {
  DASHBOARD_TABS,
  DEFAULT_DASHBOARD_TAB,
  resolveDashboardTab,
  dashboardTabByKey,
};
