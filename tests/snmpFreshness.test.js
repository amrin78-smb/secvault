// tests/snmpFreshness.test.js
//
// ⛔ WHY THIS EXISTS — THE PER-DEVICE METRICS PAGE RENDERED AN AUGUST CPU
// READING AS THE CURRENT ONE, FOR 144 DAYS, IN A SOLID-BORDERED TILE.
// `snmp_metric_snapshots` has no `recorded_at`; the column is `sampled_at`, and
// `getSnmpHistory` read it with NO window at all, then took the last row in JS.
// So "the latest sample" is the newest row that exists, however old — and the
// four tiles printed its cpu/memory/session/uptime values in `--series-*` ink
// with nothing on screen grading their age.
//
// Measured on production 2026-12-29:
//   TSR_EKC  samples stop 2026-08-07 09:16, resume 2026-12-29 15:22 (144 days)
//   TSR-TL   samples stop 2026-09-12 13:15                          (108 days)
//
// Through that window every tile claimed a current reading. The only qualifier
// was an `--text-xs`/`--text-muted` line BELOW the sparkline reading
// "Last polled: 2026-08-07 09:16 UTC" — an absolute UTC string a reader has to
// decode against a UTC+7 fleet, which is exactly what components/ui/TimeAgo.js
// exists to replace, and which no `StatCard` consulted.
//
// ⛔ AND NO SNMP TILE PASSED `StatCard`'s `unmeasured` PROP, so the legacy
// colour inference (`color === 'var(--unmeasured)'`, StatCard.js) never armed
// `data-unmeasured` and the dashed border never appeared. CLAUDE.md records
// that exact shape under "WAS THIS MEASURED IS NOT WHAT COLOUR IS THE NUMBER"
// (v2.228.12): the fact was encoded in a colour string, so a caller that stated
// it any other way — or did not state it at all — got a tile that looked
// measured.
//
// ⛔ RENDERED, NEVER SOURCE-SCANNED. Project memory
// (feedback_verify_outcome_not_mechanism) records that a source scan and an
// attribute check shipped three broken features here in one day. The three
// things under test — "is the value withheld", "is the tile dashed", "is the
// age relative" — are all properties of the MARKUP, and two of them arrive
// through variables a scan cannot follow. Same swc-on-require harness as
// tests/devicePostureScoreCell.test.js, plus a module-load hook that stubs the
// page's session, pool and client children so the REAL StatCard still renders.
// No devDependency.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

// ── swc-on-require: JSX + ESM -> CommonJS, repo files only. ─────────────────
function installCompileHook() {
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

installCompileHook();

// Required BEFORE the module-load hook so they resolve normally.
const React = require('react');
const { renderToStaticMarkup } = require('react-dom/server');

// ⛔ REQUIRED BEFORE THE MODULE-LOAD HOOK BELOW, WHICH STUBS THIS VERY PATH.
// The page test does not want recharts; the chart test does. recharts renders
// an empty `recharts-wrapper` div on the server (CLAUDE.md, Charts), which is
// exactly why this can be rendered here at all — there is no layout to measure,
// and the two notes under test are plain DOM siblings of that wrapper.
const SnmpMetricsCharts = require('../components/snmp/SnmpMetricsCharts').default;

const PAGE = '../app/(dashboard)/devices/[id]/snmp/page.js';
const DEVICE_ID = '11111111-2222-3333-4444-555555555555';

// The stub pool answers on SQL fragments. `history` is swapped per case.
let HISTORY = [];

function stubComponent(mark) {
  // eslint-disable-next-line react/display-name
  const C = () => React.createElement('div', { 'data-stub': mark });
  return { __esModule: true, default: C };
}

const STUB_POOL = {
  async query(text) {
    if (/FROM devices/.test(text)) {
      return {
        rows: [{
          id: DEVICE_ID,
          name: 'TSR_EKC',
          vendor: 'fortinet',
          mgmt_ip: '10.0.0.1',
          snmp_enabled: true,
          snmp_host: '10.0.0.1',
          snmp_port: 161,
        }],
      };
    }
    if (/FROM device_credentials/.test(text)) return { rows: [{ '?column?': 1 }] };
    if (/FROM snmp_metric_snapshots/.test(text)) return { rows: HISTORY };
    if (/FROM device_configs/.test(text)) return { rows: [] };
    return { rows: [] };
  },
};

function installLoadHook() {
  const origLoad = Module._load;
  Module._load = function (request, parent, isMain) {
    if (request === 'next/link') {
      return {
        __esModule: true,
        default: ({ href, children, style }) => React.createElement('a', { href, style }, children),
      };
    }
    if (request === 'next-auth/next') {
      return { getServerSession: async () => ({ user: { id: 'u1', role: 'super_admin', provider: 'local' } }) };
    }
    if (request.includes('[...nextauth]/route')) return { authOptions: {} };
    if (/\/lib\/db$/.test(request)) return { pool: STUB_POOL };
    if (request.includes('lib/deviceContext')) {
      return { loadDeviceContext: async () => ({ device: { id: DEVICE_ID, name: 'TSR_EKC' } }) };
    }
    if (request.includes('DeviceContextHeader')) return stubComponent('device-context-header');
    if (request.includes('SnmpMetricsCharts')) return stubComponent('snmp-charts');
    if (request.includes('SnmpConfigForm')) return stubComponent('snmp-config-form');
    return origLoad.apply(this, arguments);
  };
}

installLoadHook();

const DeviceSnmpPage = require(PAGE).default;

const MINUTE = 60 * 1000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

function sample(agoMs, over = {}) {
  return {
    cpu_percent: 42,
    memory_percent: 61,
    session_count: 1234,
    uptime_seconds: 987654,
    sampled_at: new Date(Date.now() - agoMs).toISOString(),
    source: 'snmp',
    low_confidence: false,
    ...over,
  };
}

async function render(history) {
  HISTORY = history;
  const el = await DeviceSnmpPage({ params: { id: DEVICE_ID } });
  return renderToStaticMarkup(el);
}

// Every tile the page draws from the latest sample. Each is a VALUE that goes
// out of date — a 144-day-old uptime is not merely old, it is wrong.
const TILE_LABELS = ['CPU', 'Memory', 'Sessions', 'Uptime'];

function countUnmeasuredTiles(html) {
  return (html.match(/data-unmeasured=""/g) || []).length;
}

// ⛔ TEXT NODES ONLY — attributes stripped with the tags they sit on. Every
// `reason` on this page is ALSO handed to NotMeasured, which puts it in a
// `title` and an `aria-label`, so searching the raw markup for a sentence is
// satisfied by a hover-only tooltip. A claim behind a hover is a claim most
// readers never meet, which is the rule this file's own subject matter rests
// on; it is also the mutation that survived the first round here (hiding the
// paragraph behind `latest &&` again left the tile tooltips, and every
// assertion still passed). Same split as tests/deltaBadge.test.js's
// visibleText/assistiveText.
function bodyText(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ');
}

// The stale reading's own digits, as the tiles would print them.
const STALE_DIGITS = ['42%', '61%', '1234', '11d 10h'];

describe('a stale SNMP sample is UNMEASURED, not a current reading', () => {
  it('withholds every tile value when the latest sample is 144 days old', async () => {
    const html = await render([sample(144 * DAY)]);

    for (const label of TILE_LABELS) {
      assert.ok(html.includes(label), `the ${label} tile should still be rendered`);
    }
    // ⛔ The measured production case. None of the four readings may appear as
    // a value: the page would be asserting August's CPU as today's.
    for (const digits of STALE_DIGITS) {
      assert.ok(
        !html.includes(`>${digits}<`),
        `a stale reading (${digits}) must not be printed as a current value`
      );
    }
    assert.equal(
      countUnmeasuredTiles(html), 4,
      'all four latest-sample tiles must carry data-unmeasured so the border dashes'
    );
  });

  it('says WHY, in words, and never as a severity hue', async () => {
    const html = await render([sample(144 * DAY)]);
    assert.ok(
      /describes the device as it was/i.test(bodyText(html)),
      'the page must state IN TEXT that the last sample is too old to read as current'
    );
    assert.ok(
      /poll interval/i.test(bodyText(html)),
      'it must say what cadence the sample is late against'
    );
    // Our failed read is not the customer's risk.
    assert.ok(!/var\(--sev-|var\(--red\)|var\(--orange\)|var\(--yellow\)/.test(html),
      'a collection gap must not be toned on the severity ramp');
  });
});

describe('never sampled is NOT stale', () => {
  it('distinguishes a device with no samples at all', async () => {
    const html = await render([]);
    assert.equal(
      countUnmeasuredTiles(html), 4,
      'tiles over no sample at all must be marked unmeasured, not merely dashed by colour'
    );
    assert.ok(
      /never been sampled/i.test(bodyText(html)),
      'a device that has never been sampled needs its own sentence, in text'
    );
    assert.ok(
      !/describes the device as it was/i.test(bodyText(html)),
      '"never sampled" must not borrow the stale wording — there is no sample to be old'
    );
  });
});

describe('an unreadable sample time is UNKNOWN, never fresh', () => {
  it('refuses to grade a sample whose timestamp will not parse', async () => {
    const html = await render([sample(0, { sampled_at: 'not-a-date' })]);
    assert.equal(countUnmeasuredTiles(html), 4, 'an ungradeable age must not render as a measurement');
    assert.ok(
      /could not be read/i.test(bodyText(html)),
      'the page must say, in text, that the age could not be read'
    );
  });

  it('refuses a sample stamped in the future (clock disagreement)', async () => {
    const html = await render([sample(-2 * HOUR)]);
    assert.equal(countUnmeasuredTiles(html), 4, 'a future sample is a clock fault, not freshness');
  });
});

describe('a fresh sample still reads as a measurement', () => {
  it('prints the values and dashes nothing when the poll is current', async () => {
    const html = await render([sample(10 * MINUTE)]);
    assert.ok(html.includes('>42%<'), 'a fresh CPU reading must still be printed');
    assert.ok(html.includes('>61%<'), 'a fresh memory reading must still be printed');
    assert.ok(html.includes('>1234<'), 'a fresh session count must still be printed');
    assert.equal(
      countUnmeasuredTiles(html), 0,
      'a fresh sample must not be dashed — this is the no-regression half'
    );
  });

  it('passes `unmeasured` explicitly rather than relying on the colour inference', async () => {
    // ⛔ The fresh tiles are toned --series-*, which is NOT 'var(--unmeasured)',
    // so the legacy inference happens to give the right answer here. That it
    // agrees is luck; what this asserts is that the stale case above is driven
    // by the PROP, which the inference could never have produced from a
    // --series-* tile. Both arms together are the contract.
    const stale = await render([sample(200 * DAY)]);
    assert.ok(stale.includes('data-unmeasured=""'), 'stale tiles are marked by the prop');
    assert.ok(/var\(--unmeasured\)/.test(stale), 'the withheld value is toned hueless');
  });
});

describe('the cadence is SNMP\'s own, not the config pull\'s', () => {
  // ⛔ THE ASSERTION THAT KEEPS THE CADENCE INJECTION FROM BEING DELETED AS
  // DECORATION. `evidenceAge` defaults to CONFIG_PULL_INTERVAL_HOURS (24h), so
  // without the injection a sample is only stale past SEVEN DAYS. SNMP polls
  // every SNMP_POLL_INTERVAL_MINUTES (5..59, default 15), so ten hours is ~40
  // missed polls — and under the config-pull cadence the same row is 0.42 of
  // ONE interval, i.e. FRESH, and these tiles would print a ten-hour-old CPU
  // percentage as the firewall's current state.
  it('calls a 10-hour-old sample stale', async () => {
    const html = await render([sample(10 * HOUR)]);
    assert.equal(
      countUnmeasuredTiles(html), 4,
      'ten hours is tens of missed polls — graded on the config-pull cadence it would read fresh'
    );
  });

  it('falls back to the default interval rather than switching the grading off', async () => {
    // ⛔ The SESSION_IDLE_MINUTES rule: a typo must never silently disable a
    // control. An unparseable interval must not propagate as NaN, which
    // `pullIntervalHours` would reject and replace with its own 24-hour default
    // — silently restoring the seven-day threshold this page must not use.
    const prev = process.env.SNMP_POLL_INTERVAL_MINUTES;
    process.env.SNMP_POLL_INTERVAL_MINUTES = 'banana';
    try {
      const html = await render([sample(10 * HOUR)]);
      assert.equal(countUnmeasuredTiles(html), 4, 'a junk interval must not disable the grading');
    } finally {
      if (prev === undefined) delete process.env.SNMP_POLL_INTERVAL_MINUTES;
      else process.env.SNMP_POLL_INTERVAL_MINUTES = prev;
    }
  });

  it('still shows an AGEING sample, with its lateness stated', async () => {
    // ⛔ Three hours is late but not withheld — the same call the compliance
    // page makes on an ageing score. Dashing the tiles at the first missed
    // couple of polls is how a page comes to be ignored, which is what let the
    // 144-day case survive. The age and the cadence are both on screen instead.
    const html = await render([sample(3 * HOUR)]);
    assert.equal(countUnmeasuredTiles(html), 0, 'an ageing sample is still a reading');
    assert.ok(html.includes('>42%<'), 'its CPU figure is still printed');
    assert.ok(
      /later than the 15-minute poll interval/.test(bodyText(html)),
      'the page must say the sample arrived later than the poll interval'
    );
  });
});

describe('the sample age is RELATIVE, via TimeAgo', () => {
  it('renders "Nd ago" and keeps the absolute UTC time in a title', async () => {
    const html = await render([sample(144 * DAY)]);
    assert.ok(/\b14[0-9]d ago\b/.test(html), 'the age must be rendered relatively, e.g. "144d ago"');
    // The absolute form is evidence, not the thing a reader decodes: it belongs
    // in `title`. A bare "2026-08-07 09:16 UTC" in body text is what TimeAgo
    // replaced across 27 sites.
    assert.ok(
      !/\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC/.test(bodyText(html)),
      'the absolute UTC string must not be body text'
    );
    assert.ok(/title="[^"]*\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC"/.test(html),
      'the absolute UTC time must survive, on the title attribute');
  });
});

describe('the charts state their caveats ONCE', () => {
  // 15-minute cadence with one 6-hour hole, so withPollingGaps' data-derived
  // threshold (2.5x the median interval) actually fires, and one sample with no
  // recorded provenance so ConfidenceKey has something to say. Both notes
  // self-suppress at zero, so a fixture that produced neither would make this
  // test pass over a component that rendered them four times.
  function series(over) {
    const now = Date.now();
    const at = (minsAgo) => new Date(now - minsAgo * MINUTE).toISOString();
    const row = (minsAgo, extra) => ({
      cpu_percent: 10, memory_percent: 20, session_count: 5, uptime_seconds: 100,
      sampled_at: at(minsAgo), source: 'snmp', low_confidence: false, ...extra, ...over,
    });
    return [row(405), row(390), row(375), row(30), row(15), row(0, { source: null, low_confidence: null })];
  }

  it('renders ConfidenceKey and PollingGapNote exactly once from one dataset', () => {
    const html = renderToStaticMarkup(React.createElement(SnmpMetricsCharts, { points: series() }));

    // Both claims are present...
    const keys = (html.match(/no recorded provenance/g) || []).length;
    const gaps = (html.match(/Line broken at/g) || []).length;
    assert.ok(keys > 0, 'the confidence key must still be rendered');
    assert.ok(gaps > 0, 'the polling-gap note must still be rendered');
    // ...and each exactly once. They were rendered inside BOTH <Card> bodies
    // from one set of counts, so four identical honesty sentences were printed
    // about the same N, a card apart.
    assert.equal(keys, 1, `ConfidenceKey rendered ${keys} times from one set of counts`);
    assert.equal(gaps, 1, `PollingGapNote rendered ${gaps} times from one set of counts`);
  });

  it('says nothing when neither chart drew a line to explain', () => {
    // Every metric null: both cards render ChartEmpty, so there is no dot to key
    // and no line to have been broken. The counts are unchanged — what is absent
    // is the thing they would be about.
    const html = renderToStaticMarkup(React.createElement(SnmpMetricsCharts, {
      points: series({ cpu_percent: null, memory_percent: null, session_count: null }),
    }));
    assert.ok(html.includes('Not measured'), 'both charts should report themselves unmeasured');
    assert.equal(
      (html.match(/no recorded provenance/g) || []).length, 0,
      'a key for marks that were never drawn explains nothing'
    );
    assert.equal((html.match(/Line broken at/g) || []).length, 0, 'no line was drawn to be broken');
  });
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ ONE VERDICT FOR ONE SAMPLE, ACROSS BOTH SURFACES (added on integration,
// 2026-12-29).
//
// The Overview card on `devices/[id]/page.js` renders the SAME FOUR TILES over
// the SAME `latest` row as the SNMP tab. On the first draft each derived its
// own freshness and the two cadences differ by ~160x: `evidenceAge` alone
// grades against CONFIG_PULL_INTERVAL_HOURS (stale at 7 DAYS) while the metric
// poller runs every SNMP_POLL_INTERVAL_MINUTES (stale at 7 HOURS). So one
// sample two days old would have been withheld on one page and printed as
// current on the other, one click apart.
//
// `SnmpMetricsCharts.js`'s own header tells this story about `sampleConfidence`
// — "two copies that could drift apart about the same sample". This pins that
// it cannot happen again.
describe('⛔ both SNMP surfaces read ONE freshness definition', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const REPO = path.join(__dirname, '..');

  // Line pass before block pass — tests/stripOrder.test.js.
  const strip = (src) =>
    src.replace(/\/\/[^\n]*/g, ' ').replace(/\{\/\*[\s\S]*?\*\/\}/g, ' ').replace(/\/\*[\s\S]*?\*\//g, ' ');

  const SURFACES = [
    'app/(dashboard)/devices/[id]/page.js',
    'app/(dashboard)/devices/[id]/snmp/page.js',
  ];

  for (const rel of SURFACES) {
    it(`${rel} imports the shared verdict`, () => {
      const code = strip(fs.readFileSync(path.join(REPO, rel), 'utf8'));
      assert.match(
        code,
        /from\s+'[^']*lib\/engines\/snmpFreshness'/,
        `${rel} must import lib/engines/snmpFreshness`
      );
      assert.match(code, /snmpSampleFreshness\s*\(/, `${rel} must CALL it, not merely import it`);
    });

    it(`${rel} does not grade an SNMP sample from evidenceAge directly`, () => {
      // ⛔ The specific regression: calling evidenceAge() on a sampled_at here
      // applies the CONFIG cadence to an SNMP sample. snmpFreshness is the only
      // thing licensed to inject the SNMP cadence.
      const code = strip(fs.readFileSync(path.join(REPO, rel), 'utf8'));
      assert.ok(
        !/evidenceAge\s*\([^)]*sampled_at/.test(code),
        `${rel} must not call evidenceAge() on a sampled_at — use snmpSampleFreshness`
      );
    });
  }

  it('the shared module is the only place that injects the SNMP cadence', () => {
    const code = fs.readFileSync(path.join(REPO, 'lib/engines/snmpFreshness.js'), 'utf8');
    assert.match(code, /CONFIG_PULL_INTERVAL_HOURS/, 'it injects the cadence through env');
    // And it must still delegate rather than re-cut the scale.
    assert.match(code, /require\('\.\/evidenceAge'\)/, 'it must delegate to evidenceAge');
  });
});
