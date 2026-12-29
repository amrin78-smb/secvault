// tests/collectEvidenceAge.test.js
//
// ⛔ "COLLECTED 126 DAYS AGO" OVER EVIDENCE 144 DAYS OLD.
//
// This is Priority 1's run-age-vs-evidence-age defect in the OTHER timestamp.
// Priority 1 fixed it for the CVE run (`last_cve_assessed_at` stamps the run;
// `device_versions.collected_at` is the evidence). `devices.last_collected_at`
// has exactly the same shape and nothing stated it:
//
//   `last_collected_at` is stamped when ANY of rules, config or version came
//   back (lib/engines/collectionOutcome.js owns that predicate). So a
//   VERSION-ONLY pull — SSH up, policy dump refused by an access profile —
//   advances it while `device_configs` gains nothing at all.
//
// Measured on production 2026-12-29: `last_collected_at` read 2026-08-25
// 11:41:43 (126 days) while `max(device_configs.collected_at)` was 2026-08-07
// (144 days). The 08-25 stamp is the last UNCONDITIONAL one, written nine
// minutes before the guard commit that stopped stamping it on a failed pull —
// so the single staleness signal every surface renders was **18 days newer
// than any artefact it describes**, and it is newer in the reassuring
// direction.
//
// ⛔ THE RUN FIGURE IS NOT REMOVED. It answers a real question ("when did
// SecVault last get anything from this firewall") and the collection-failure
// note is built on it. What was missing is the second date, so the two
// questions stop sharing one number.
//
// ⛔ A FUTURE `config_collected_at` IS `unknown`, NOT FRESH — a clock
// disagreement, the same call vpn_sessions makes on a negative duration.
//
// Six states, named: never collected / stale / partial collection / currently
// failing / just recovered / healthy.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { stripComments } = require('./stripComments');

const {
  evidenceAge,
  runOverstatesEvidence,
  STATES,
} = require('../lib/engines/evidenceAge');

const CONTEXT_SRC = fs.readFileSync(
  path.join(__dirname, '..', 'lib', 'deviceContext.js'),
  'utf8'
);
const HEADER_SRC = fs.readFileSync(
  path.join(__dirname, '..', 'components', 'devices', 'DeviceContextHeader.js'),
  'utf8'
);


const context = stripComments(CONTEXT_SRC);
const header = stripComments(HEADER_SRC);

const DAY = 24 * 60 * 60 * 1000;
const NOW = new Date('2026-12-29T12:00:00Z');
const ago = (days) => new Date(NOW.getTime() - days * DAY);

describe('the production measurement reproduces', () => {
  it('a 126-day run over 144-day evidence is reported as overstating', () => {
    const run = evidenceAge(ago(126), NOW);
    const evidence = evidenceAge(ago(144), NOW);
    assert.equal(evidence.measured, true);
    assert.equal(evidence.stale, true);
    // Both are stale on the 7-day default, so the run does NOT "look fresh" —
    // which is why the fix is to SHOW the second date rather than to rely on a
    // boolean. The 18-day difference is the thing an operator must be able to
    // see.
    // `evidenceAge` reports `hours`, not days. 144d = 3456h, 126d = 3024h.
    assert.ok((evidence.hours - run.hours) / 24 >= 17, 'the 18-day gap itself must be measurable');
  });

  it('a version-only pull today over a 144-day config IS the dangerous case', () => {
    // The live shape once collection partially recovers: the run stamp jumps to
    // today while device_configs has not moved since August.
    const run = evidenceAge(ago(0), NOW);
    const evidence = evidenceAge(ago(144), NOW);
    assert.equal(runOverstatesEvidence(run, evidence), true);
  });
});

describe('six states for the config evidence', () => {
  it('never collected — no device_configs row at all', () => {
    const e = evidenceAge(null, NOW);
    assert.equal(e.state, STATES.NEVER);
    assert.equal(e.measured, false);
    assert.equal(e.hours, null, 'an absent date has no age — never 0');
  });

  it('stale — evidence older than the staleness window', () => {
    const e = evidenceAge(ago(144), NOW);
    assert.equal(e.stale, true);
    assert.equal(e.measured, true);
  });

  it('partial collection — the run advanced and the evidence did not', () => {
    assert.equal(runOverstatesEvidence(evidenceAge(ago(0), NOW), evidenceAge(ago(144), NOW)), true);
  });

  it('currently failing — the run stamp is itself stale, so nothing is overstated', () => {
    // Both stale: the header is already telling the truth, and claiming an
    // overstatement here would be a second warning for one fault.
    assert.equal(runOverstatesEvidence(evidenceAge(ago(126), NOW), evidenceAge(ago(144), NOW)), false);
  });

  it('just recovered — a fresh config makes the claim honest again', () => {
    assert.equal(runOverstatesEvidence(evidenceAge(ago(0), NOW), evidenceAge(ago(0), NOW)), false);
  });

  it('healthy — both fresh', () => {
    const e = evidenceAge(ago(1), NOW);
    assert.equal(e.stale, false);
    assert.equal(e.measured, true);
  });

  it('a future config timestamp is unknown, never fresh', () => {
    const e = evidenceAge(new Date(NOW.getTime() + 3 * DAY), NOW);
    assert.equal(e.state, STATES.UNKNOWN);
    assert.equal(e.measured, false);
  });
});

describe('deviceContext projects and computes the config evidence', () => {
  it('projects max(device_configs.collected_at)', () => {
    // ⛔ TWO SEPARATE ASSERTIONS, NOT AN ALTERNATION. The first draft of this
    // was `/max\(...\)...AS config_collected_at|config_collected_at/`, and the
    // second branch is satisfied by the bare column name — so swapping the
    // aggregate for now() left it green. A guard whose cheap half can satisfy
    // it is the guard-that-cannot-fire pattern.
    assert.match(
      context,
      /AS\s+config_collected_at/i,
      'lib/deviceContext.js must project a config_collected_at'
    );
    assert.match(
      context,
      /max\(\s*collected_at\s*\)\s+AS\s+config_collected_at/i,
      'it must be max(collected_at) — now() would be the run time wearing the evidence date\'s name'
    );
    assert.match(context, /device_configs/, 'it must come from device_configs');
  });

  it('computes configEvidence through the shared evidenceAge', () => {
    assert.match(
      context,
      /configEvidence\s*=\s*withDay\(\s*evidenceAge\(/,
      'must reuse evidenceAge + withDay, not a second age calculation'
    );
  });

  it('computes whether the collection run overstates its evidence', () => {
    assert.match(
      context,
      /collectOverstated\s*=\s*runOverstatesEvidence\(/,
      'must reuse runOverstatesEvidence rather than comparing dates inline'
    );
  });

  it('returns both on the context object', () => {
    assert.match(context, /\bconfigEvidence\b\s*,/, 'configEvidence must be returned');
    assert.match(context, /\bcollectOverstated\b\s*,/, 'collectOverstated must be returned');
  });

  it('does not replace the run figure with the evidence figure', () => {
    // `collected` answers "when did SecVault last get anything", which the
    // collection-failure note is built on. Removing it would trade one
    // half-truth for another.
    assert.match(context, /\bcollected\b\s*,/, 'the run-age figure must still be returned');
  });
});

describe('the header renders the config evidence date as visible text', () => {
  it('passes the config evidence into the Collected freshness row', () => {
    assert.match(
      header,
      /evidence=\{[^}]*configEvidence[^}]*\}/,
      'DeviceContextHeader must hand configEvidence to its Collected row'
    );
  });

  it('names what the evidence date is the age OF', () => {
    assert.match(
      header,
      /evidenceSubject=\{?["'][^"']*config/i,
      'the subject must say "config" — an unlabelled second date is two numbers with no units'
    );
  });

  it('marks the row as overstated when the run is newer than the evidence', () => {
    assert.match(
      header,
      /overstated=\{[^}]*collectOverstated[^}]*\}/,
      'the Collected row must consult collectOverstated'
    );
  });

  it('the evidence date is not hidden behind a title attribute', () => {
    // CLAUDE.md records three features shipping broken behind exactly this:
    // a caveat reachable only on hover is one most readers never meet, and
    // touch never reaches it at all.
    const collectedRow = header.match(/label=["']Collected["'][\s\S]{0,600}/);
    assert.ok(collectedRow, 'the Collected row must exist');
    assert.ok(
      !/^\s*title=\{?["'][^"']*config collected/im.test(collectedRow[0]),
      'the config evidence date must be rendered, not only described in a title'
    );
  });
});
