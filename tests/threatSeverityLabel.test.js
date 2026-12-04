// tests/threatSeverityLabel.test.js
//
// ⛔ WHY THIS EXISTS — A DISCLOSURE THAT READ AS A BUG. The Threats-by-severity
// panel shows SecVault's level name and, beside it, the vendor words that landed
// on that level, so a merged level is visibly a merge rather than a silent
// relabelling. That is a real honesty property and it must not be removed. But
// Palo Alto's own word for critical IS "critical", so the row rendered
// "Critical critical", and an external review of the live console on 2026-12-04
// read it as "a label field and a raw source value both being rendered" —
// i.e. as a rendering fault. A reader who believes a panel is broken discounts
// everything else on it, which is what the cost actually was. Roadmap row 89f.
//
// ⛔ THE RISK IN FIXING IT IS OVER-FIXING IT. Hiding the vendor words whenever
// there is only one entry, or whenever they "look redundant", removes the
// disclosure exactly where it carries information: "Medium error, medium" must
// stay "Medium error", because the vendor said "error" and SecVault merged it
// into Medium, and that is the case the whole feature exists for. So the
// assertions below pin BOTH directions — the echo is dropped AND the
// informative word survives — and the second matters more.

'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { informativeVendorWords } = require('../lib/syslog/threatStats');

describe('informativeVendorWords — the merge disclosure, minus the echo', () => {
  it('⛔ drops a vendor word that is only an echo of the level name', () => {
    assert.deepEqual(informativeVendorWords('Critical', ['critical']), []);
    assert.deepEqual(informativeVendorWords('Informational', ['informational']), []);
    // Case is irrelevant on both sides: "Critical" and "critical" are one word
    // to a reader, and the panel printed the pair.
    assert.deepEqual(informativeVendorWords('Critical', ['Critical']), []);
  });

  it('⛔ KEEPS the word that carries information — this is the case the feature is for', () => {
    // The vendor said "error"; SecVault merged it into Medium. Dropping this
    // would hide a relabelling, which is strictly worse than the duplicate.
    assert.deepEqual(informativeVendorWords('Medium', ['error', 'medium']), ['error']);
    assert.deepEqual(informativeVendorWords('Critical', ['critical', 'emergency']), ['emergency']);
    assert.deepEqual(informativeVendorWords('High', ['alert', 'warning']), ['alert', 'warning']);
  });

  it('de-duplicates case-insensitively, because two vendors are one reader', () => {
    assert.deepEqual(
      informativeVendorWords('Critical', ['Critical', 'critical', 'emergency', 'EMERGENCY']),
      ['emergency']
    );
  });

  it('⛔ an unrecognised level name suppresses NOTHING', () => {
    // `label` falls back to `Level N` for a rank with no name. Nothing echoes
    // that, so every vendor word must survive — a level SecVault cannot name is
    // the one where the vendor's own words are the only information available.
    assert.deepEqual(informativeVendorWords('Level 7', ['critical', 'odd']), ['critical', 'odd']);
    assert.deepEqual(informativeVendorWords(null, ['critical']), ['critical']);
    assert.deepEqual(informativeVendorWords(undefined, ['critical']), ['critical']);
  });

  it('a missing or malformed word list is empty, never a crash and never a fabricated word', () => {
    assert.deepEqual(informativeVendorWords('Critical', undefined), []);
    assert.deepEqual(informativeVendorWords('Critical', null), []);
    assert.deepEqual(informativeVendorWords('Critical', 'critical'), [], 'a string is not a word list');
    assert.deepEqual(informativeVendorWords('Critical', [null, 42, '', '   ']), []);
  });

  it('preserves the order it was given, which is the engine\'s sort', () => {
    assert.deepEqual(informativeVendorWords('High', ['alpha', 'beta', 'gamma']), ['alpha', 'beta', 'gamma']);
  });
});
