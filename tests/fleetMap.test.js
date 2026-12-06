// tests/fleetMap.test.js
//
// The Fleet Map (`/topology?view=map`) after roadmap 89g: node COLOUR is
// collection health, node SHAPE plus a WORD is the vendor, and the map has
// zoom, pan, search and non-colliding labels.
//
// ⛔ WHY THESE RENDER AND CALL RATHER THAN SCAN SOURCE. Every property worth
// pinning here is a fact about what reaches the screen — two firewalls of one
// vendor drawn in different colours, a firewall that stays drawn while a search
// dims it, a label that does not sit on top of its neighbour. None of those is
// visible in one line of source, and this repo has twice watched a source-shape
// assertion pass over an inverted guard (`getThreatCoverage` awaited into a
// variable nobody read; the MFA field shipped with `hidden=""` and fully
// visible). So the component is mounted with a stub pool and the markup is
// read, and the geometry is CALLED.
//
// The two places a scan is unavoidable are the parity checks against
// `components/devices/DevicePostureCells.js` and `components/ui/StatusDot.js`,
// whose tables are module-local and not exported. Both strip comments first
// (`tests/stripComments.js`), because this repo's prose almost always contains
// the pattern its rules forbid.
//
// JSX is compiled with the swc transform `tests/jsxSyntax.test.js` already
// loads out of `next` — package.json deliberately has no devDependencies.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

const { stripComments } = require('./stripComments');

function installRenderHooks() {
  const swc = require('next/dist/build/swc');
  const origExt = Module._extensions['.js'];
  Module._extensions['.js'] = function (mod, filename) {
    if (filename.split(path.sep).join('/').includes('/node_modules/')) {
      return origExt(mod, filename);
    }
    const out = swc.transformSync(fs.readFileSync(filename, 'utf8'), {
      filename,
      jsc: {
        parser: { syntax: 'ecmascript', jsx: true },
        target: 'es2020',
        transform: { react: { runtime: 'automatic' } },
      },
      module: { type: 'commonjs' },
    });
    return mod._compile(out.code, filename);
  };
}

const repoRoot = path.join(__dirname, '..');
const read = (rel) => fs.readFileSync(path.join(repoRoot, rel), 'utf8');

// ── the modules under test ────────────────────────────────────────────────
const scale = require('../components/topology/fleetMapScale');
const layout = require('../components/topology/fleetMapLayout');
const { VENDOR_SLUGS } = (() => {
  // vendorMeta.js is an ES module; the require hook below compiles it.
  installRenderHooks();
  return require('../components/devices/vendorMeta');
})();

let React = null;
let renderToStaticMarkup = null;
let FleetMap = null;
let FleetMapCanvas = null;
let loadError = null;

// ⛔ THE SINGLETON POOL IS REPLACED IN `require.cache` BEFORE FleetMap IS
// LOADED. `lib/db` exports one Pool built from DATABASE_URL and FleetMap
// imports it directly, so there is no argument to inject — and a test that
// could not reach the server component would have to assert its decisions
// against its source text, which is the shape of guard this file exists to
// avoid.
let seenSql = [];
let stubRows = null;

function installStubPool() {
  const dbPath = require.resolve('../lib/db');
  const stub = {
    query: async (sql, params) => {
      seenSql.push(String(sql));
      return stubRows(String(sql), params);
    },
  };
  require.cache[dbPath] = {
    id: dbPath,
    filename: dbPath,
    loaded: true,
    children: [],
    paths: [],
    exports: { pool: stub },
  };
}

try {
  installRenderHooks();
  installStubPool();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  FleetMap = require('../components/topology/FleetMap').default;
  FleetMapCanvas = require('../components/topology/FleetMapCanvas').default;
} catch (err) {
  // Reported as a failure rather than skipped: a suite that quietly stops
  // checking is the same shape of problem as the bugs it covers.
  loadError = err;
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture: a fleet shaped like the production measurement behind this change.
// TSR-TL is the case the hollow ring could never catch — every poll failing
// while 8 collected interfaces still draw real edges.
// ─────────────────────────────────────────────────────────────────────────────
const FLEET = [
  { id: 'd1', name: 'TSR-TL', vendor: 'fortinet', mgmt_method: 'ssh', ifaces: 8, poll: { collect: [0, 14] } },
  { id: 'd2', name: 'OKF', vendor: 'fortinet', mgmt_method: 'ssh', ifaces: 7, poll: { collect: [14, 14] } },
  { id: 'd3', name: 'HRIS', vendor: 'paloalto', mgmt_method: 'api', ifaces: 8, poll: { collect: [14, 14] } },
  { id: 'd4', name: 'TUG', vendor: 'paloalto', mgmt_method: 'ssh', ifaces: 10, poll: { vpn: [74, 100], metrics: [100, 100] } },
  { id: 'd5', name: 'StarUnion', vendor: 'paloalto', mgmt_method: 'syslog', ifaces: 0, poll: null },
  { id: 'd6', name: 'TSR_EKC', vendor: 'fortinet', mgmt_method: 'ssh', ifaces: 0, poll: { collect: [0, 9] } },
  { id: 'd7', name: 'Mystery', vendor: 'brandnew', mgmt_method: 'api', ifaces: 2, poll: { collect: [14, 14] } },
];

function rowsFor(fleet, { healthThrows = false } = {}) {
  return (sql) => {
    if (/FROM devices/.test(sql)) {
      return { rows: fleet.map((d) => ({ id: d.id, name: d.name, vendor: d.vendor, mgmt_method: d.mgmt_method })) };
    }
    if (/FROM device_interfaces/.test(sql)) {
      const rows = [];
      for (const d of fleet) {
        for (let i = 0; i < d.ifaces; i++) {
          rows.push({
            device_id: d.id,
            interface_name: `port${i + 1}`,
            // d1/d2 share 10.9.0.0/24 so at least one real subnet edge is drawn.
            ip_address: i === 0 && (d.id === 'd1' || d.id === 'd2') ? `10.9.0.${d.id === 'd1' ? 1 : 2}/24` : `10.${d.id.slice(1)}.${i}.1/30`,
            enabled: true,
          });
        }
      }
      return { rows };
    }
    if (/FROM vpn_ipsec_tunnels/.test(sql)) {
      // d1's tunnel peers at d2's own interface address, so the fixture
      // exercises BOTH edge kinds — the shared-subnet one and the VPN one that
      // exists because unnumbered IPsec interfaces have no subnet to match on.
      const has = fleet.some((d) => d.id === 'd1') && fleet.some((d) => d.id === 'd2');
      return { rows: has ? [{ device_id: 'd1', name: 'to-OKF', peer: '10.9.0.2', status: 'up' }] : [] };
    }
    if (/device_connectivity_history/.test(sql)) {
      if (healthThrows) throw new Error('relation "device_connectivity_history" does not exist');
      const rows = [];
      for (const d of fleet) {
        if (!d.poll) continue;
        for (const [source, [ok, total]] of Object.entries(d.poll)) {
          rows.push({ device_id: d.id, source, total, ok, last_ok: null, last_error: null });
        }
      }
      return { rows };
    }
    throw new Error(`unexpected query in fixture: ${sql.slice(0, 80)}`);
  };
}

async function renderMap(opts = {}) {
  assert.ok(FleetMap, `could not load FleetMap: ${loadError ? loadError.stack : 'unknown'}`);
  seenSql = [];
  stubRows = rowsFor(opts.fleet || FLEET, opts);
  const element = await FleetMap({ find: opts.find || '' });
  return renderToStaticMarkup(element);
}

/**
 * Every node MARK in the markup, keyed by the device name its own `<title>`
 * sentence starts with. A legend swatch carries no `<title>`, so this cannot
 * pick one up by mistake.
 */
function marksByDevice(html) {
  const out = new Map();
  const re = /<(polygon|circle|rect)\b([^>]*)><title>([^<]*)<\/title>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[2];
    const title = m[3];
    const attr = (name) => {
      const a = new RegExp(`${name}="([^"]*)"`).exec(attrs);
      return a ? a[1] : null;
    };
    out.set(title.split(' — ')[0], {
      element: m[1],
      fill: attr('fill'),
      stroke: attr('stroke'),
      dash: attr('stroke-dasharray'),
      opacity: attr('opacity'),
      points: attr('points'),
      title,
    });
  }
  return out;
}

const plain = (html) => html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();

/**
 * The text a reader gets WITHOUT touching the picture — everything outside the
 * <svg>.
 *
 * ⛔ IT EXISTS BECAUSE TWO ASSERTIONS WERE MEASURED INERT WITHOUT IT. Both the
 * failed-read banner and the interface-coverage paragraph were asserted against
 * the whole document, and every phrase they use also appears inside a node's
 * `<title>` — so deleting either paragraph outright left this suite GREEN
 * (mutants M38 and M41). A sentence reachable only by hovering a dot is not a
 * sentence on screen, which is the lesson v2.244.0 records: a caveat nobody
 * reaches carries nothing.
 */
const pageText = (html) => plain(html.replace(/<svg[\s\S]*?<\/svg>/g, ' '));

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — the band table may not drift from /devices', () => {
  it('matches DevicePostureCells POLL_TONE exactly, in both directions', () => {
    const src = stripComments(read('components/devices/DevicePostureCells.js'));
    const i = src.indexOf('const POLL_TONE');
    assert.ok(i > -1, 'POLL_TONE not found — if it was renamed, this parity check must follow it');
    const block = src.slice(i, src.indexOf('};', i));
    const tone = {};
    const re = /(\w+):\s*\{\s*color:\s*'([^']+)',\s*label:\s*'([^']+)'\s*\}/g;
    let m;
    while ((m = re.exec(block)) !== null) tone[m[1]] = { color: m[2], label: m[3] };

    assert.ok(Object.keys(tone).length >= 5, `parsed too few POLL_TONE entries (${Object.keys(tone).length})`);
    // ⛔ BOTH DIRECTIONS. A band added to POLL_TONE and not here would be drawn
    // `unknown` on the map while /devices reported it properly; a band here
    // that POLL_TONE does not have is a second vocabulary for one fact.
    assert.deepEqual(scale.POLL_BAND_KEYS.slice().sort(), Object.keys(tone).sort());
    for (const key of scale.POLL_BAND_KEYS) {
      assert.equal(scale.COLLECTION_BANDS[key].dotKey, tone[key].color, `dotKey drift on ${key}`);
      assert.equal(scale.COLLECTION_BANDS[key].label, tone[key].label, `label drift on ${key}`);
    }
  });

  it('paints each band the hue StatusDot resolves for its own key — except the one named divergence', () => {
    const src = stripComments(read('components/ui/StatusDot.js'));
    const i = src.indexOf('const STATUS_COLOR');
    assert.ok(i > -1, 'STATUS_COLOR not found');
    const block = src.slice(i, src.indexOf('};', i));
    const colour = {};
    const re = /(\w+):\s*'([^']+)'/g;
    let m;
    while ((m = re.exec(block)) !== null) colour[m[1]] = m[2];
    assert.ok(Object.keys(colour).length >= 4, 'parsed too few STATUS_COLOR entries');

    for (const key of scale.POLL_BAND_KEYS) {
      const band = scale.COLLECTION_BANDS[key];
      if (key === 'unknown') {
        // ⛔ THE ONE DELIBERATE DIFFERENCE, asserted so it can neither revert to
        // StatusDot's grey (four hex digits from --text-muted, which reads as
        // "measured and unremarkable") nor quietly become a hue.
        assert.equal(band.token, 'var(--unmeasured)');
        assert.notEqual(band.token, colour[band.dotKey]);
        continue;
      }
      assert.equal(band.token, colour[band.dotKey], `${key} must paint StatusDot's own hue for '${band.dotKey}'`);
    }
  });

  it('keeps the three hueless states hueless and apart', () => {
    for (const key of ['unknown', 'by_design', 'read_failed']) {
      assert.equal(scale.bandMeta(key).token, 'var(--unmeasured)', `${key} must carry no hue`);
    }
    const labels = ['unknown', 'by_design', 'read_failed'].map((k) => scale.bandMeta(k).label);
    assert.equal(new Set(labels).size, 3, `three ways of not knowing need three words, got ${labels.join(' / ')}`);
  });

  it('resolves an uninterpretable band to unknown, never to healthy', () => {
    assert.equal(scale.bandFor({ pollBand: 'sparkling' }), 'unknown');
    assert.equal(scale.bandFor({}), 'unknown');
    assert.equal(scale.bandFor(null), 'unknown');
    assert.equal(scale.bandMeta('sparkling').label, scale.COLLECTION_BANDS.unknown.label);
  });

  it('separates "never polled" from "never going to poll", and lets a failed read outrank both', () => {
    assert.equal(scale.bandFor({ pollBand: 'unknown', monitoringOnly: true }), 'by_design');
    assert.equal(scale.bandFor({ pollBand: 'unknown', monitoringOnly: false }), 'unknown');
    assert.equal(scale.bandFor({ pollBand: 'read_failed', monitoringOnly: true }), 'read_failed');
    // A real measurement still outranks the declaration.
    assert.equal(scale.bandFor({ pollBand: 'failing', monitoringOnly: true }), 'failing');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — vendor is a shape and a word, never the colour', () => {
  it('gives every registered vendor slug its own distinct shape', () => {
    assert.ok(VENDOR_SLUGS.length >= 9, `expected the real vendor registry, got ${VENDOR_SLUGS.length}`);
    // ⛔ DERIVED FROM THE REGISTRY, not from a list in this test. The map this
    // replaced hardcoded six vendors and silently omitted sophos, juniper and
    // sonicwall from the day each shipped.
    assert.deepEqual(Object.keys(scale.VENDOR_SHAPE).slice().sort(), VENDOR_SLUGS.slice().sort());
    const shapes = VENDOR_SLUGS.map((s) => scale.shapeFor(s));
    assert.equal(new Set(shapes).size, shapes.length, `two vendors share a silhouette: ${shapes.join(',')}`);
    assert.ok(!shapes.includes(scale.UNKNOWN_VENDOR_SHAPE),
      'the unknown-vendor shape must not be any registered vendor’s shape');
    assert.equal(scale.shapeFor('not_a_vendor'), scale.UNKNOWN_VENDOR_SHAPE);

    // ⛔ DISTINCT KEYS ARE NOT DISTINCT MARKS, and asserting only the keys
    // left this inert: measured, rewriting `diamond` to the square's own
    // vertices drew two vendors identically and this suite stayed GREEN. What
    // the reader sees is the GEOMETRY, so that is what has to differ.
    const drawn = [...shapes, scale.UNKNOWN_VENDOR_SHAPE]
      .map((sh) => JSON.stringify(scale.shapeGeometry(sh, 0, 0, 11)));
    assert.equal(new Set(drawn).size, drawn.length,
      'two vendor shapes resolve to identical geometry, so they draw the same mark');
  });

  it('draws two vendors in the same collection band with the SAME colour and DIFFERENT geometry', async () => {
    const html = await renderMap();
    const marks = marksByDevice(html);
    const okf = marks.get('OKF');       // fortinet, healthy
    const hris = marks.get('HRIS');     // paloalto, healthy
    assert.ok(okf && hris, `missing nodes: ${[...marks.keys()].join(',')}`);
    assert.equal(okf.fill, hris.fill, 'colour must not vary with vendor');
    assert.equal(okf.fill, 'var(--green)');
    // Shape carries the vendor instead.
    assert.notEqual(`${okf.element}:${okf.points}`, `${hris.element}:${hris.points}`,
      'two vendors must not draw the same silhouette');
  });

  it('repeats the vendor as a word under every firewall, including an unregistered slug', async () => {
    const html = await renderMap();
    const text = plain(html);
    for (const expected of ['FortiGate', 'Palo Alto']) {
      assert.ok(text.includes(expected), `vendor word missing from the map: ${expected}`);
    }
    // ⛔ An unregistered slug is shown AS ITSELF. `vendorLabel` falls back to
    // the slug rather than guessing, and a vendor in the database but not in
    // VENDOR_META is a real signal.
    assert.ok(text.includes('brandnew'), 'an unregistered vendor slug must still be named');
    assert.ok(marksByDevice(html).get('Mystery'), 'an unregistered vendor must still be drawn');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — colour is collection health, measured as a rate', () => {
  it('draws a failing firewall differently from a healthy one of the SAME vendor', async () => {
    const html = await renderMap();
    const marks = marksByDevice(html);
    const failing = marks.get('TSR-TL');   // fortinet, collect 0/14
    const healthy = marks.get('OKF');      // fortinet, collect 14/14
    assert.ok(failing && healthy);
    assert.notEqual(failing.fill, healthy.fill,
      'the fleet map must distinguish a firewall whose polls all fail from a healthy one');
    assert.equal(failing.fill, 'var(--red)');
    assert.equal(healthy.fill, 'var(--green)');
  });

  it('reads the connectivity HISTORY and never devices.last_connectivity_ok', async () => {
    await renderMap();
    assert.ok(seenSql.length >= 4, `expected the map's own reads, saw ${seenSql.length}`);
    // ⛔ THE COLUMN THAT SHOWED TSR_EKC GREEN WHILE EVERY POLL HAD FAILED FOR
    // 19 DAYS. It is a single latest boolean; this axis needs a rate.
    for (const sql of seenSql) {
      assert.ok(!/last_connectivity_ok/.test(sql),
        `the fleet map must not consult last_connectivity_ok: ${sql.slice(0, 120)}`);
    }
    assert.ok(seenSql.some((s) => /device_connectivity_history/.test(s)),
      'collection health must come from the append-only history');
  });

  it('says the band in WORDS where there is one to say, and stays quiet where /devices is quiet', async () => {
    const text = plain(await renderMap());
    // WCAG 1.4.1 — the band may not be carried by the fill alone.
    assert.ok(text.includes('Failing'), 'a failing firewall must be named as one, not only coloured');
    assert.ok(text.includes('Degraded'), 'a degraded firewall must be named as one');
    // ⛔ Healthy and mostly-healthy print nothing beside the vendor, exactly as
    // PollHealthNote returns null for both on /devices. A map that annotated
    // every healthy firewall would be louder than the table it must agree with.
    assert.ok(!/Palo Alto · Healthy/.test(text), 'a healthy firewall needs no band word');
    assert.ok(!/FortiGate · Mostly healthy/.test(text), 'a mostly-healthy firewall needs no band word');
    assert.ok(/FortiGate · Failing/.test(text), 'the band word rides on the vendor line');
  });

  it('states the colour axis in words and claims nothing about security posture', async () => {
    const text = pageText(await renderMap());
    assert.ok(text.includes('polls that succeeded'), 'the legend must say what the colour measures');
    assert.ok(/says nothing about/i.test(text), 'the legend must disclaim the posture reading');
    for (const forbidden of ['security score', 'risk score', 'secure', 'all clear']) {
      assert.ok(!new RegExp(forbidden, 'i').test(scale.COLOUR_AXIS_CLAIM),
        `the colour-axis claim may not say "${forbidden}"`);
    }
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — the three ways of not knowing, on screen', () => {
  it('reports a failed health read as a failed read, hueless, and never as "Not observed"', async () => {
    const html = await renderMap({ healthThrows: true });
    const marks = marksByDevice(html);
    assert.equal(marks.size, FLEET.length, 'every firewall must still be drawn');
    for (const [name, mark] of marks) {
      assert.equal(mark.fill.includes('--unmeasured') || mark.fill.includes('fm-hatch-read_failed'), true,
        `${name} must be drawn hueless when health could not be read, got ${mark.fill}`);
    }
    const text = plain(html);
    const page = pageText(html);
    assert.ok(/drawn hueless/.test(page) && /failed read on SecVault/.test(page),
      `a failed read must be stated on the page, not only in a node tooltip: ${page.slice(0, 300)}`);
    // ⛔ THE WHOLE POINT. An empty health map would make every band `unknown`,
    // whose word is "Not observed" — a confident fleet-wide claim that SecVault
    // recorded no polls, off a query that never answered.
    assert.ok(!/Not observed/.test(text),
      'a failed read must not be reported as a measured absence of polls');
    assert.ok(!/Logs only/.test(text),
      'a failed read must not let a declaration speak for an unread query');
  });

  it('counts a logs-only firewall apart from an unpolled one and never sums them', async () => {
    const html = await renderMap();
    const text = pageText(html);
    assert.ok(/Logs only \(1\)/.test(text), `logs-only must be counted on its own: ${text.slice(0, 400)}`);
    const starunion = marksByDevice(html).get('StarUnion');
    assert.ok(starunion, 'a logs-only firewall must still be drawn');
    assert.ok(/reads this firewall’s logs and does not connect to it/.test(starunion.title),
      `the logs-only firewall must carry the shared claim: ${starunion.title}`);
    // Never a merged "not collected" figure.
    assert.ok(!/Not collected \(\d/.test(text));
  });

  it('keeps BOTH facts on a firewall with no interface data: its band hue, hatched, and dashed', async () => {
    const html = await renderMap();
    const marks = marksByDevice(html);
    const ekc = marks.get('TSR_EKC');   // failing AND zero interfaces
    assert.ok(ekc, 'a firewall with no interface data must stay on the map');
    // ⛔ A HOLLOW NODE WOULD HAVE LOST THE BAND. The hatch is a real SVG paint
    // server in the band's OWN hue, so one mark carries both facts.
    assert.equal(ekc.fill, 'url(#fm-hatch-failing)',
      `the coverage gap must not erase the collection-health reading: ${ekc.fill}`);
    assert.equal(ekc.stroke, 'var(--unmeasured)');
    assert.ok(ekc.dash, 'the no-interface-data node must stay dashed');
    assert.ok(/No interface data collected/.test(ekc.title));
    assert.ok(/firewalls have no collected interface data/.test(pageText(html)),
      'the interface-coverage count must stay under the picture, not only in a node tooltip');
    assert.ok(/has not looked/.test(pageText(html)), 'and it must say SecVault has not looked');
    // The pattern it points at has to exist.
    assert.ok(html.includes('id="fm-hatch-failing"'), 'the hatch paint server must be defined');
  });

  it('draws an interface-bearing node solid in its band hue', async () => {
    const marks = marksByDevice(await renderMap());
    assert.equal(marks.get('TSR-TL').dash, null, 'a collected firewall must not be dashed');
    assert.ok(!marks.get('TSR-TL').fill.includes('hatch'));
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — search dims and never removes', () => {
  it('leaves every firewall drawn, dims the rest, and says so', async () => {
    const html = await renderMap({ find: 'tsr' });
    const marks = marksByDevice(html);
    assert.equal(marks.size, FLEET.length,
      'a search must not remove a firewall from a topology map — a missing node reads as one with no links');
    for (const d of FLEET) assert.ok(marks.has(d.name), `${d.name} disappeared under a search`);
    assert.equal(marks.get('TSR-TL').opacity, '1');
    assert.equal(marks.get('HRIS').opacity, '0.16');
    const text = pageText(html);
    assert.ok(/2 of 7 firewalls match/.test(text), `match sentence missing: ${text.slice(0, 300)}`);
    assert.ok(/dimmed, not removed/.test(text));
  });

  it('still draws the whole fleet when nothing matches, and never implies an empty one', async () => {
    const html = await renderMap({ find: 'zzzzz' });
    assert.equal(marksByDevice(html).size, FLEET.length);
    const text = pageText(html);
    assert.ok(/All 7 are still drawn/.test(text), `zero-match sentence missing: ${text.slice(0, 300)}`);
    for (const forbidden of ['no firewalls', 'nothing to map', 'none found']) {
      assert.ok(!new RegExp(forbidden, 'i').test(text), `a zero-match search may not say "${forbidden}"`);
    }
  });

  it('keeps its live region mounted when nothing is searched, so the first search announces', async () => {
    // ⛔ A region created BY the first search is a new node, and a new node
    // announces nothing. CLAUDE.md records this exact defect for FilterBar's
    // own count. It must exist before the search and change after it.
    const quiet = await renderMap();
    const searched = await renderMap({ find: 'tsr' });
    for (const [label, html] of [['idle', quiet], ['searching', searched]]) {
      assert.ok(/aria-live="polite"/.test(html), `the live region must be mounted while ${label}`);
    }
    const idleRegion = /<p aria-live="polite"[^>]*>([\s\S]*?)<\/p>/.exec(quiet);
    const busyRegion = /<p aria-live="polite"[^>]*>([\s\S]*?)<\/p>/.exec(searched);
    assert.ok(idleRegion && busyRegion);
    assert.equal(plain(idleRegion[1]), '', 'an idle region must say nothing rather than nothing-at-all');
    assert.ok(plain(busyRegion[1]).length > 0, 'the searched region must carry the sentence');
  });

  it('returns matching IDS, never a filtered node list', () => {
    const nodes = [{ id: 'a', name: 'TSR-TL' }, { id: 'b', name: 'HRIS' }];
    const v = layout.searchVerdict(nodes, 'hris');
    assert.ok(v.matched instanceof Set, 'searchVerdict must hand back a Set of ids');
    assert.equal(v.total, 2);
    assert.equal(v.count, 1);
    assert.ok(!Array.isArray(v.nodes), 'a filtered node list would let the renderer draw a smaller fleet');
    const empty = layout.searchVerdict(nodes, '');
    assert.equal(empty.searching, false);
    assert.equal(empty.sentence, null);
    assert.equal(empty.matched.size, 2);
  });

  it('matches the words the map prints — name, vendor word, raw slug and band', () => {
    const node = { name: 'TSR-TL', vendor: 'cisco_asa', vendorLabel: 'Cisco ASA', bandLabel: 'Failing' };
    for (const q of ['tsr', 'cisco asa', 'cisco_asa', 'failing', 'TSR-TL']) {
      assert.equal(layout.matchesQuery(node, q), true, `should match ${q}`);
    }
    assert.equal(layout.matchesQuery(node, 'fortinet'), false);
    assert.equal(layout.matchesQuery(node, '   '), true, 'a blank query matches everything');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — labels do not collide, at any fleet size', () => {
  const overlap = (a, b) =>
    a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;

  // Label text extends away from its anchor, so the box is bounded on the
  // anchored side and generous on the other.
  const boxOf = (l) => ({
    top: l.top,
    bottom: l.bottom,
    left: l.anchor === 'end' ? l.x - 300 : l.x,
    right: l.anchor === 'end' ? l.x : l.x + 300,
  });

  for (const n of [1, 2, 3, 5, 9, 17, 30, 45, 60]) {
    it(`places ${n} labels with no overlap and drops none`, () => {
      const nodes = Array.from({ length: n }, (_, i) => ({ id: `d${i}`, name: `FW-${String(i).padStart(2, '0')}` }));
      const placed = layout.layoutNodes(nodes);
      assert.equal(placed.length, n);
      const { labels, height } = layout.placeLabels(placed);
      assert.equal(labels.length, n, 'every firewall must be labelled');
      assert.equal(new Set(labels.map((l) => l.id)).size, n, 'one label per firewall');
      const boxes = labels.map(boxOf);
      for (let i = 0; i < boxes.length; i++) {
        for (let j = i + 1; j < boxes.length; j++) {
          assert.ok(!overlap(boxes[i], boxes[j]),
            `labels ${labels[i].id} and ${labels[j].id} overlap at n=${n}`);
        }
      }
      // ⛔ THE VIEWBOX GROWS RATHER THAN DROPPING A LABEL. A map that silently
      // stopped labelling firewalls past some count would be a shorter list
      // that looks complete.
      const needed = Math.max(...labels.map((l) => l.bottom));
      assert.ok(height >= needed, `viewBox height ${height} must cover the labels (${needed})`);
      for (const l of labels) assert.ok(l.top >= 0, 'no label may be pushed off the top');
    });
  }

  it('keeps the two label columns in disjoint x ranges, which is what makes the guarantee hold', () => {
    const nodes = Array.from({ length: 24 }, (_, i) => ({ id: `d${i}`, name: `FW-${i}` }));
    const { labels } = layout.placeLabels(layout.layoutNodes(nodes));
    const left = labels.filter((l) => l.side === 'left');
    const right = labels.filter((l) => l.side === 'right');
    assert.ok(left.length > 0 && right.length > 0, 'both gutters should be used');
    assert.ok(Math.max(...left.map((l) => l.x)) < Math.min(...right.map((l) => l.x)));
    for (const l of left) assert.equal(l.anchor, 'end');
    for (const l of right) assert.equal(l.anchor, 'start');
  });

  it('renders a leader line per firewall so a gutter label stays tied to its node', async () => {
    const html = await renderMap();
    const leaders = (html.match(/stroke="var\(--border\)"/g) || []).length;
    assert.ok(leaders >= FLEET.length, `expected one leader per firewall, found ${leaders}`);
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — zoom and pan', () => {
  it('holds the focus point still while zooming', () => {
    const start = { scale: 1, tx: 0, ty: 0 };
    const zoomed = layout.zoomTo(start, 2, 450, 380);
    // The map point under (450,380) before must still be under it after.
    const before = { x: (450 - start.tx) / start.scale, y: (380 - start.ty) / start.scale };
    const after = { x: (450 - zoomed.tx) / zoomed.scale, y: (380 - zoomed.ty) / zoomed.scale };
    assert.ok(Math.abs(before.x - after.x) < 0.001, `focus x drifted ${before.x} -> ${after.x}`);
    assert.ok(Math.abs(before.y - after.y) < 0.001, `focus y drifted ${before.y} -> ${after.y}`);
    assert.ok(zoomed.scale > start.scale);
  });

  it('clamps the scale both ways and survives nonsense', () => {
    assert.equal(layout.zoomTo({ scale: 1, tx: 0, ty: 0 }, 99).scale, layout.MAX_SCALE);
    assert.equal(layout.zoomTo({ scale: 1, tx: 0, ty: 0 }, 0.001).scale, layout.MIN_SCALE);
    assert.equal(layout.clampScale(NaN), 1);
    assert.equal(layout.clampScale(undefined), 1);
    const v = layout.zoomTo(null, NaN);
    assert.ok(Number.isFinite(v.scale) && Number.isFinite(v.tx) && Number.isFinite(v.ty));
  });

  it('never lets a pan take the fleet off its own viewport', () => {
    for (const s of [0.6, 1, 2, 4]) {
      for (const [tx, ty] of [[1e6, 1e6], [-1e6, -1e6], [NaN, NaN]]) {
        const p = layout.clampPan(tx, ty, s);
        // Content occupies [tx, tx + W*s] x [ty, ty + H*s]; it must overlap the
        // viewport [0,W] x [0,H].
        assert.ok(p.tx < layout.VIEW_W && p.tx + layout.VIEW_W * s > 0, `x lost at scale ${s}: ${p.tx}`);
        assert.ok(p.ty < layout.VIEW_H && p.ty + layout.VIEW_H * s > 0, `y lost at scale ${s}: ${p.ty}`);
      }
    }
  });

  it('offers zoom, reset and pan as real controls a keyboard can reach', async () => {
    const html = await renderMap();
    for (const label of ['Zoom in', 'Zoom out', 'Reset view']) {
      assert.ok(new RegExp(`<button[^>]*>\\s*${label}`).test(html) || html.includes(`aria-label="${label}"`),
        `${label} must be a real button, not a wheel-only gesture`);
    }
    assert.ok(/tabindex="0"/.test(html), 'the map itself must be focusable for arrow-key panning');
    assert.ok(/arrow keys/i.test(pageText(html)), 'the keyboard affordance must be stated, not hidden');
  });
});

// ═══════════════════════════════════════════════════════════════════════════
describe('fleet map — what must still be true after 89g', () => {
  it('still draws every active firewall, linked or not', async () => {
    const marks = marksByDevice(await renderMap());
    assert.equal(marks.size, FLEET.length);
  });

  it('still draws both inferred edge kinds, each with its own stroke and sentence', async () => {
    const html = await renderMap();
    // ⛔ ENTITY-DECODED FIRST. The edge sentence contains `<->` and `"`, which
    // React escapes, so a raw match against the markup fails on correct code —
    // which is exactly how this assertion failed on its first run.
    const unescape = (t) => t
      .replace(/&lt;/g, '<').replace(/&gt;/g, '>')
      .replace(/&quot;/g, '"').replace(/&amp;/g, '&');
    const edges = [...html.matchAll(/<line\b([^>]*)><title>([^<]*)<\/title>/g)].map((m) => ({
      attrs: m[1],
      title: unescape(m[2]),
    }));
    const subnet = edges.find((e) => /\(port1\) <-> /.test(e.title) && !/VPN/.test(e.title));
    const vpn = edges.find((e) => /VPN: /.test(e.title));
    assert.ok(subnet, `no shared-subnet edge drawn: ${edges.map((e) => e.title).join(' / ')}`);
    assert.ok(vpn, 'no VPN-peer edge drawn — unnumbered IPsec links are invisible without it');
    assert.ok(/stroke="var\(--text-muted\)"/.test(subnet.attrs), 'subnet edges keep the neutral stroke');
    assert.ok(/stroke="var\(--primary\)"/.test(vpn.attrs), 'VPN edges keep the brand stroke');
    assert.ok(/stroke-dasharray/.test(vpn.attrs) && !/stroke-dasharray/.test(subnet.attrs),
      'the two edge kinds must stay visually distinct without relying on colour');
    assert.ok(/to-OKF/.test(vpn.title) && /up/.test(vpn.title), 'the VPN edge must name its tunnel and state');
  });

  it('dims an edge only when NEITHER end matches the search', async () => {
    const html = await renderMap({ find: 'tsr' });
    const edges = [...html.matchAll(/<line\b([^>]*)><title>([^<]*)<\/title>/g)];
    assert.ok(edges.length >= 2, 'edges must survive a search');
    for (const [, attrs, title] of edges) {
      // Both fixture edges touch TSR-TL, so both stay lit.
      const op = /opacity="([0-9.]+)"/.exec(attrs);
      assert.ok(op, `edge has no opacity: ${title}`);
      assert.ok(Number(op[1]) > 0.5, `an edge touching a matched firewall must stay lit: ${title} @ ${op[1]}`);
    }
  });

  it('still refuses to let an unlinked fleet read as a measured absence of links', async () => {
    const lonely = [{ id: 'x1', name: 'A', vendor: 'paloalto', mgmt_method: 'api', ifaces: 0, poll: { collect: [1, 1] } },
      { id: 'x2', name: 'B', vendor: 'paloalto', mgmt_method: 'api', ifaces: 0, poll: { collect: [1, 1] } }];
    const text = pageText(await renderMap({ fleet: lonely }));
    assert.ok(/No links could be inferred/.test(text));
    assert.ok(/not evidence that the fleet is unconnected/.test(text));
  });

  it('still says "nothing to map" only for an empty inventory, and says which', async () => {
    const text = pageText(await renderMap({ fleet: [] }));
    assert.ok(/empty inventory, not a measured absence/.test(text));
  });

  it('still makes a collected firewall a path-query link and leaves an uncollected one alone', async () => {
    const html = await renderMap();
    assert.ok(/href="\/topology\?view=query&amp;srcIp=10\./.test(html), 'click-through lost');
    const starunion = marksByDevice(html).get('StarUnion');
    assert.ok(!/click to query/i.test(starunion.title), 'a firewall with no address must not offer a path query');
  });

  it('lists every firewall in text for a reader who cannot see an SVG', async () => {
    const html = await renderMap();
    const m = /<ul class="sr-only">([\s\S]*?)<\/ul>/.exec(html);
    assert.ok(m, 'the map needs a text equivalent; an aria-label on an SVG is not one');
    const items = m[1].match(/<li>/g) || [];
    assert.equal(items.length, FLEET.length, 'every firewall on the map must be in the text list');
    for (const d of FLEET) assert.ok(m[1].includes(d.name), `${d.name} missing from the text list`);
  });

  it('carries exactly one text node in every SVG <title>', async () => {
    // react-dom's server renderer renders a multi-child <title> EMPTY and then
    // mismatches on hydration (React #418).
    const html = await renderMap();
    const titles = html.match(/<title>([\s\S]*?)<\/title>/g) || [];
    assert.ok(titles.length >= FLEET.length, `expected a title per node, found ${titles.length}`);
    for (const t of titles) {
      assert.ok(!/<!--|<\/?[a-z]/.test(t.replace(/^<title>|<\/title>$/g, '')),
        `a <title> must be one plain string: ${t.slice(0, 80)}`);
      assert.ok(t.length > '<title></title>'.length, 'an empty <title> is the React #418 symptom');
    }
  });

  it('uses design tokens, not literals, for every colour the map paints', () => {
    const src = stripComments(read('components/topology/FleetMapCanvas.js'))
      + stripComments(read('components/topology/fleetMapScale.js'))
      + stripComments(read('components/topology/FleetMap.js'));
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(src), 'no hardcoded hex may reach the fleet map');
    // ⛔ A RAW RAMP TOKEN ON A CSS `color:` IS TEXT AND FAILS WCAG 1.4.3
    // (measured ~3.3-3.6:1). The ramp is fine on fill/stroke, which is all the
    // nodes use; the one coloured SENTENCE on this surface is the failed-read
    // banner, and it must use the paired -fg form.
    const colourProps = src.match(/color:\s*'var\(--[a-z0-9-]+\)'/g) || [];
    for (const decl of colourProps) {
      assert.ok(!/--(red|orange|yellow|sev-crit|sev-high|sev-med)\)/.test(decl),
        `raw ramp token on a text colour: ${decl}`);
    }
  });
});
