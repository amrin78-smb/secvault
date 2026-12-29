// tests/emptyFleetReports.test.js
//
// ⛔ ON A FRESH INSTALL, TWO REPORTS TOLD THE CUSTOMER SECVAULT HAD FAILED.
//
// `buildRuleHygieneData` and `buildFleetLifecycleData` returned `null` when
// `deviceRows.length === 0`. That is `.ai-codex/roadmap.md` row 90, and the row
// correctly refused to call it a crash without measuring it. Measured
// 2026-12-29 against a migrated, zero-device database, BOTH consequences:
//
//   1. **The custom report renders a RED failure.** `gatherDatasets` turns the
//      null into `{ok: false, error: 'Rule hygiene analysis returned nothing.'}`
//      and the renderer draws `datasetRefusal` — *"Rule hygiene findings by type
//      could not be gathered… Nothing in this section is a measurement of your
//      estate."* The copy is RIGHT for a failed read and WRONG for this input.
//   2. **The catalogue download answers HTTP 404.** `generateRuleHygienePdf`
//      returns `null`, and `app/api/reports/[id]/pdf/route.js` renders that as
//      `{error: 'That record does not exist.'}` — a sentence written for an
//      ENTITY-scoped report whose record was deleted, on a FLEET-scoped report
//      where no record is involved. **Row 90 recorded only the first; this one
//      is worse and was not written down.**
//
// ⛔ THE DEFECT IS THIS CODEBASE'S SIGNATURE BUG RUN BACKWARDS. Everywhere else
// the rule is "never record a failed read as a fact"; here a FACT (this
// installation has no firewalls) is recorded as a FAILED READ. Both directions
// destroy the same distinction, and a fresh install is the one day every
// customer meets this one.
//
// ⛔ AND A COMMENT ASSERTING IT COULD NOT HAPPEN IS WHAT KEPT IT ALIVE.
// `gatherDatasets` says "Every builder returns null only when a NAMED DEVICE
// does not exist. A custom report is fleet-scoped, so this should be
// unreachable." The first sentence is false for these two builders, and the
// conclusion drawn from it is what made the red branch look safe.
//
// ⛔ `null` IS NOT WIDENED, IT IS RETIRED FOR THIS CASE. An empty fleet now
// returns the ORDINARY SHAPE with `fleetEmpty: true` and empty collections, so
// every consumer keeps working unchanged and `null` goes back to meaning only
// what it says. Row 90's requirement stands: the `nullable` spec in
// scripts/dbCheck.js stays OFF, because declaring it there would turn the
// entry into a guard that cannot fire.
//
// ⛔ AN EMPTY SHAPE MUST NOT READ AS A CLEAN ONE. `datasetRefusal`'s own words:
// "an empty section here would read as 'there was nothing to find', which is a
// different claim entirely." So the payload says no firewalls have been added,
// and the tests below reject every all-clear wording.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const { buildRuleHygieneData, generateRuleHygienePdf } = require('../lib/reports/ruleHygiene');
const { buildFleetLifecycleData, generateFleetLifecyclePdf } = require('../lib/reports/fleetLifecycle');
const { gatherDatasets } = require('../lib/reports/customReportData');
const { stripComments } = require('./stripComments');

const NOW = new Date('2026-12-29T12:00:00Z');

// A pool for a migrated database holding NO devices. Every builder asks for
// the device list first and returns before touching anything else, so this is
// the whole fixture — and if a builder ever stops returning early, the throw
// below names the statement that escaped.
function emptyFleetPool() {
  const seen = [];
  return {
    seen,
    async query(text, params) {
      seen.push({ text, params });
      if (/FROM devices/.test(text)) return { rows: [] };
      if (/FROM syslog_rollup_hourly/.test(text)) return { rows: [] };
      if (/FROM rule_analysis_results/.test(text)) return { rows: [] };
      return { rows: [] };
    },
  };
}

function throwingPool(message) {
  return { async query() { throw new Error(message); } };
}

// ── the builders ──────────────────────────────────────────────────────────

describe('⛔ an empty fleet is a FACT, not a failed read', () => {
  for (const [label, build] of [
    ['buildRuleHygieneData', buildRuleHygieneData],
    ['buildFleetLifecycleData', buildFleetLifecycleData],
  ]) {
    it(`${label} returns a shaped payload, never null`, async () => {
      const data = await build(emptyFleetPool(), { now: NOW });
      assert.notEqual(data, null, 'null is indistinguishable from a failed read — that is the defect');
      assert.equal(typeof data, 'object');
    });

    it(`${label} marks the empty fleet explicitly`, async () => {
      const data = await build(emptyFleetPool(), { now: NOW });
      assert.equal(data.fleetEmpty, true, 'a consumer must be able to tell this apart from a populated fleet');
    });

    it(`${label} still carries the keys its renderer reads`, async () => {
      // ⛔ THE REAL RISK OF HAND-BUILDING AN EMPTY SHAPE is omitting a key the
      // renderer dereferences, which turns a misleading message into a crash.
      // Pinned here so that is a build failure rather than a runtime one.
      const data = await build(emptyFleetPool(), { now: NOW });
      for (const key of ['scope', 'generatedAt', 'devices', 'sectionErrors']) {
        assert.ok(key in data, `${label} dropped "${key}" from the empty-fleet shape`);
      }
      assert.ok(Array.isArray(data.devices), 'devices must be an array, not null');
      assert.equal(data.devices.length, 0);
      assert.ok(Array.isArray(data.sectionErrors), 'sectionErrors must be an array');
    });

    it(`${label} reports NO section error — nothing failed`, async () => {
      const data = await build(emptyFleetPool(), { now: NOW });
      assert.deepEqual(data.sectionErrors, [], 'an empty fleet is not an error condition');
    });

    it(`${label} still THROWS on a genuine read failure`, async () => {
      // The whole point is that the two cases stay apart. If an empty fleet
      // became indistinguishable from a broken database in the OTHER
      // direction, nothing would have been gained.
      await assert.rejects(
        () => build(throwingPool('connection terminated unexpectedly'), { now: NOW }),
        /connection terminated/
      );
    });
  }
});

// ── the two consumers that turned the null into a failure ─────────────────

describe('⛔ the catalogue download no longer answers 404 on a fresh install', () => {
  for (const [label, generate] of [
    ['generateRuleHygienePdf', generateRuleHygienePdf],
    ['generateFleetLifecyclePdf', generateFleetLifecyclePdf],
  ]) {
    it(`${label} produces a real PDF for an empty fleet`, async () => {
      // `app/api/reports/[id]/pdf/route.js` renders a falsy buffer as
      // HTTP 404 "That record does not exist." — on a FLEET-scoped report,
      // where there is no record to be missing.
      const buf = await generate(emptyFleetPool(), { now: NOW });
      assert.ok(buf, 'a null buffer becomes a 404 that blames a missing record');
      assert.ok(buf.length > 500, `the PDF is implausibly small: ${buf && buf.length} bytes`);
      assert.equal(buf.slice(0, 4).toString('latin1'), '%PDF', 'not a PDF');
    });
  }
});

describe('⛔ the custom report section renders rather than refusing', () => {
  it('an empty fleet gathers OK for both datasets', async () => {
    const out = await gatherDatasets(emptyFleetPool(), ['rule-hygiene', 'lifecycle-renewals'], { now: NOW });
    for (const [key, result] of Object.entries(out)) {
      assert.equal(result.ok, true, `${key} reported a failure for an empty fleet: ${result.error}`);
      assert.equal(result.error, null);
      assert.notEqual(result.value, null);
    }
  });

  it('a genuinely failed dataset is STILL reported as a failure', async () => {
    const out = await gatherDatasets(throwingPool('relation "devices" does not exist'), ['rule-hygiene'], { now: NOW });
    const result = Object.values(out)[0];
    assert.equal(result.ok, false, 'a real failure must not be laundered into a clean section');
    assert.match(result.error, /does not exist/);
  });

  // ⛔ THERE IS DELIBERATELY NO ASSERTION ON `gatherDatasets`' COMMENT HERE, AND
  // THE FIRST DRAFT OF THIS FILE HAD ONE. It read "Every builder returns null
  // only when a NAMED DEVICE does not exist. A custom report is fleet-scoped,
  // so this should be unreachable" — whose CONCLUSION was always right and
  // whose PREMISE was false until the builders were fixed above. Once they
  // were, the whole comment became true, so asserting it had been deleted
  // would have demanded the removal of an accurate note. It is corrected in
  // place instead, naming what it now rests on.
  //
  // ⛔ And a comment cannot be checked, which is this repo's own rule: the two
  // behavioural tests above — an empty fleet gathers OK, a real failure is
  // still reported — are what actually hold the distinction, and they would
  // both have failed before the fix.
});

// ── the wording ───────────────────────────────────────────────────────────

describe('⛔ an empty fleet may not read as a clean one, or as a fault', () => {
  it('the empty-fleet claim names the absence of firewalls', async () => {
    for (const build of [buildRuleHygieneData, buildFleetLifecycleData]) {
      const data = await build(emptyFleetPool(), { now: NOW });
      assert.equal(typeof data.fleetEmptyNote, 'string', 'the payload must carry its own sentence');
      const note = data.fleetEmptyNote.toLowerCase();
      assert.ok(/firewall|device/.test(note), `the note does not name firewalls: ${data.fleetEmptyNote}`);
      assert.ok(/added|collect|inventory/.test(note), `the note does not say what is missing: ${data.fleetEmptyNote}`);
    }
  });

  it('it never reads as an all-clear', async () => {
    for (const build of [buildRuleHygieneData, buildFleetLifecycleData]) {
      const data = await build(emptyFleetPool(), { now: NOW });
      const text = `${data.fleetEmptyNote} ${data.headline || ''}`.toLowerCase();
      for (const banned of ['no findings', 'all clear', 'clean', 'no issues', 'nothing to report',
        'compliant', 'healthy', 'secure', 'no problems']) {
        assert.ok(!text.includes(banned), `an empty fleet reads as an all-clear: "${banned}" in "${text}"`);
      }
    }
  });

  it('it never claims SecVault failed', async () => {
    for (const build of [buildRuleHygieneData, buildFleetLifecycleData]) {
      const data = await build(emptyFleetPool(), { now: NOW });
      const text = `${data.fleetEmptyNote} ${data.headline || ''}`.toLowerCase();
      for (const banned of ['could not be gathered', 'returned nothing', 'does not exist',
        'failed', 'error']) {
        assert.ok(!text.includes(banned), `an empty fleet blames SecVault: "${banned}"`);
      }
    }
  });
});

// ── row 90's standing requirement ─────────────────────────────────────────

describe('⛔ the dbcheck spec must not be silenced', () => {
  it('neither entry declares `nullable`', () => {
    // scripts/dbCheck.js's own comment: adding `nullable` to quieten a red run
    // turns the entry into a guard that cannot fire. The fix belongs in the
    // code, and this asserts nobody took the other route later.
    const src = stripComments(fs.readFileSync(path.join(__dirname, '..', 'scripts', 'dbCheck.js'), 'utf8'));
    for (const fn of ['buildRuleHygieneData', 'buildFleetLifecycleData']) {
      const line = src.split('\n').find((l) => l.includes(`fn: '${fn}'`));
      assert.ok(line, `${fn} is no longer registered in dbcheck`);
      assert.ok(
        !/nullable/.test(line),
        `${fn}'s dbcheck entry declares nullable — that silences row 90 instead of fixing it`
      );
    }
  });
});
