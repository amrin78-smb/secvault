// tests/deviceHeaderEvidence.test.js
//
// ⛔ A RUN TIME MUST NOT BE RENDERED AS CURRENCY OVER STALE EVIDENCE.
//
// Measured on production 2026-12-29 and live at the time of writing: TSR_EKC's
// CVE match ran at 12:03:54 that day against a `device_versions` row collected
// 2026-08-07 — 144 days earlier — and produced two KEV-listed `patch_now` rows
// whose 7.4 branch ranges end at 7.4.9 and 7.4.11 on a firewall running 7.4.12.
// Both were false positives.
//
// The strip rendered "⚠ Collected 144 days ago", whose own hover reads
// "Everything derived from it is that old too", DIRECTLY BESIDE
// "Assessed 3h ago" — which is one of the things derived from it. Two chips on
// one strip contradicting each other.
//
// ⛔ THIS RENDERS THE REAL COMPONENT. It does not scan its source. CLAUDE.md
// records three features shipping broken in one day behind source scans and
// attribute checks, and this repo's own rule is "verify the outcome, not the
// mechanism". The harness is `tests/indicatorCharts.test.js`'s, reused.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const Module = require('node:module');

// ── harness (same shape as tests/indicatorCharts.test.js) ────────────────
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

let React = null;
let renderToStaticMarkup = null;
let DeviceContextHeader = null;
let loadError = null;

try {
  installCompileHook();
  React = require('react');
  ({ renderToStaticMarkup } = require('react-dom/server'));
  DeviceContextHeader = require('../components/devices/DeviceContextHeader');
  DeviceContextHeader = DeviceContextHeader.default || DeviceContextHeader;
} catch (err) {
  // ⛔ CAPTURED AND FAILED, NEVER SKIPPED. A guard that skips when it cannot
  // load is the guard-that-cannot-fire pattern this file exists to prevent.
  loadError = err;
}

const { deviceContextFacts } = require('../lib/deviceContext');

const NOW = new Date('2026-12-29T15:30:00+07:00');

// The production row, reduced to the columns deviceContextFacts reads.
function ekcRow(over = {}) {
  return {
    id: 'dev-1',
    name: 'FW-UNDER-TEST',
    vendor: 'fortinet',
    mgmt_method: 'ssh',
    mgmt_ip: '10.0.0.1',
    last_collected_at: '2026-08-25T11:41:43+07:00',
    last_cve_assessed_at: '2026-12-29T12:03:54+07:00',
    version_collected_at: '2026-08-07T00:09:49+07:00',
    last_rules_collected_at: null,
    version_string: 'v7.4.9,build2829',
    assessment_count: 24,
    rule_count: 30,
    ...over,
  };
}

// Strip tags; what is left is what a reader sees. A `title=` cannot satisfy it.
function visibleText(html) {
  return html.replace(/<[^>]*>/g, ' ').replace(/&[a-z]+;/g, ' ').replace(/\s+/g, ' ').trim();
}

function renderHeader(row) {
  const ctx = deviceContextFacts(row, NOW);
  return renderToStaticMarkup(
    React.createElement(DeviceContextHeader, {
      device: { id: row.id, name: row.name, vendor: row.vendor },
      context: ctx,
      active: 'overview',
    })
  );
}

test('the harness loaded — a load failure is a FAILURE, not a skip', () => {
  assert.equal(loadError, null, loadError ? `component failed to load: ${loadError.stack}` : '');
  assert.equal(typeof DeviceContextHeader, 'function');
});

test('⛔ a fresh assessment over 144-day-old evidence SHOWS the evidence date', () => {
  // The regression. Mutation-verified: removing the `overstated` fragment from
  // Freshness, or the `evidence` prop from the Assessed call site, turns this
  // red.
  const html = renderHeader(ekcRow());
  const text = visibleText(html);

  assert.match(text, /Assessed/, 'the run chip still renders');
  assert.match(
    text,
    /collected 2026-08-07/,
    'the EVIDENCE date must be VISIBLE text, not only a title — ' +
      `got: ${JSON.stringify(text.slice(0, 400))}`
  );
});

test('⛔ the evidence date is outside every title attribute', () => {
  // Belt and braces for the rule that a caveat may not live only in a hover.
  // Strips all attributes, then re-asserts.
  const html = renderHeader(ekcRow());
  const withoutAttrs = html.replace(/\s\w+(-\w+)*="[^"]*"/g, '');
  assert.match(
    visibleText(withoutAttrs),
    /collected 2026-08-07/,
    'the date must survive attribute stripping'
  );
});

test('⛔ a fresh assessment over FRESH evidence adds nothing', () => {
  // The other direction: the fragment must not appear when it is not warranted,
  // or every healthy firewall grows a caveat it does not need.
  const html = renderHeader(
    ekcRow({
      version_collected_at: '2026-12-29T11:00:00+07:00',
      last_collected_at: '2026-12-29T11:00:00+07:00',
    })
  );
  const text = visibleText(html);
  assert.match(text, /Assessed/);
  assert.ok(!/from the version collected/.test(text), `unexpected caveat: ${text.slice(0, 300)}`);
});

test('⛔ NEVER-collected evidence does not produce a fabricated date', () => {
  // `measured` is false for both NEVER and UNKNOWN, so there is no date to
  // print and none may be invented.
  const html = renderHeader(ekcRow({ version_collected_at: null }));
  const text = visibleText(html);
  assert.ok(
    !/collected (undefined|null|NaN|Invalid)/i.test(text),
    `fabricated date: ${text.slice(0, 300)}`
  );
  assert.ok(!/from the version collected \d/.test(text), 'no date exists, so none may be shown');
});

test('⛔ an UNREADABLE evidence timestamp does not produce a date either', () => {
  for (const bad of ['not-a-date', '2099-01-01T00:00:00+07:00']) {
    const text = visibleText(renderHeader(ekcRow({ version_collected_at: bad })));
    assert.ok(
      !/from the version collected \d/.test(text),
      `an unreadable timestamp (${bad}) must not yield a date: ${text.slice(0, 200)}`
    );
  }
});

test('the two chips can no longer contradict each other on one strip', () => {
  // The whole point, stated as a property: if "Collected" is shown as stale,
  // "Assessed" may not be shown as recent with nothing qualifying it.
  const ctx = deviceContextFacts(ekcRow(), NOW);
  assert.equal(ctx.collected.state, 'stale');
  assert.equal(ctx.assessed.state, 'fresh');
  assert.equal(ctx.assessedOverstated, true, 'the contradiction must be detected');

  const text = visibleText(renderHeader(ekcRow()));
  assert.match(text, /collected 2026-08-07/, 'and rendered');
});

// ─────────────────────────────────────────────────────────────────────────────
// ⛔ "FAILING SINCE WHEN" MUST BE ON SCREEN (item 5, v2.244.26).
//
// Measured on production 2026-12-29: `lastError` reached exactly ONE renderer in
// the whole product — inside a `title=` on a non-focusable span, so keyboard and
// touch never reached it — while the visible component carried only the band and
// a percentage computed over 3 days. On a 108-day outage that percentage said
// "every poll in the last 3 days failed": true, and useless for learning when
// collection stopped. The row holding the answer sat in a table with no
// retention job holding 146 days of history.

test('⛔ a failing collection states SINCE WHEN, visibly', () => {
  const row = ekcRow();
  row.collectFailure = {
    firstFailureAt: '2026-09-12T23:07:23+07:00',
    failuresSince: 258,
    lastErrorClass: 'timeout_unknown_phase',
    lastTcpConnected: null,
  };
  const html = renderHeader(row);
  const text = visibleText(html);

  assert.match(text, /Collection failing since/i);
  assert.match(text, /2026-09-12/, 'the date must be visible');
  assert.match(text, /258 consecutive attempts/, 'and the count');
  assert.match(text, /timeout_unknown_phase/, 'and the classified cause');

  // ⛔ Outside every attribute — the original defect was hover-only.
  const withoutAttrs = html.replace(/\s\w+(-\w+)*="[^"]*"/g, '');
  assert.match(visibleText(withoutAttrs), /2026-09-12/, 'must survive attribute stripping');
});

test('⛔ an UNCLASSIFIED failure says so rather than reporting "unknown"', () => {
  const row = ekcRow();
  row.collectFailure = {
    firstFailureAt: '2026-09-12T23:07:23+07:00',
    failuresSince: 258,
    lastErrorClass: null,
    lastTcpConnected: null,
  };
  const text = visibleText(renderHeader(row));
  assert.match(text, /before failures were classified/i);
  assert.ok(!/classified as unknown/i.test(text));
});

test('⛔ a healthy device renders NOTHING — no empty failure note', () => {
  // `collectFailure` is null both when nothing has failed and when the read
  // failed. Neither may produce a note, and an empty object is never built.
  for (const failure of [null, undefined, { firstFailureAt: null, failuresSince: 0 }]) {
    const row = ekcRow();
    row.collectFailure = failure;
    const text = visibleText(renderHeader(row));
    assert.ok(
      !/Collection failing since/i.test(text),
      `${JSON.stringify(failure)} must render no note`
    );
  }
});

test('an unparseable failure date renders nothing rather than an invented one', () => {
  const row = ekcRow();
  row.collectFailure = { firstFailureAt: 'not-a-date', failuresSince: 9, lastErrorClass: null };
  const text = visibleText(renderHeader(row));
  assert.ok(!/Collection failing since/i.test(text));
  assert.ok(!/NaN|Invalid/i.test(text));
});
