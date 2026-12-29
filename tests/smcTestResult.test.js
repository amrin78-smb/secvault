// tests/smcTestResult.test.js
//
// The SMC connectivity verdict. The regression this exists for is the one
// CLAUDE.md names most often: DeviceForm.js rendered `engineCount ?? 0` as a
// GREEN "Connected — 0 engines found" when the route had deliberately returned
// `engineCount: null` to mean "the SMC answered but its engine list could not be
// read". A failed read presented as a measured zero, on the screen an operator
// uses to decide whether their SMC credentials work.

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const { describeSmcTest } = require('../lib/smcTestResult');

// ── the regression ──────────────────────────────────────────────────────

test('an unreadable engine list is unmeasured — never ok, never a zero count', () => {
  const v = describeSmcTest({
    ok: true,
    message: 'Connected — SMC reachable, engine list could not be read',
    engineCount: null,
    engineNames: null,
  });

  assert.equal(v.ok, true, 'the connection genuinely succeeded');
  assert.equal(v.tone, 'unmeasured', 'must not be tinted as a success');
  assert.notEqual(v.tone, 'ok');
  // The whole bug in one assertion: null must not become 0.
  assert.equal(v.names, null, 'null, never [] — an empty list reads as "no engines"');
  assert.equal(v.unnamedCount, null);
  assert.equal(v.allUnnamed, false, 'nothing is claimed about naming when nothing was read');
});

test('an SMC that genuinely manages no engines is a MEASURED zero, distinct from the above', () => {
  const v = describeSmcTest({
    ok: true,
    message: 'Connected — SMC reachable, 0 engines found',
    engineCount: 0,
    engineNames: [],
  });

  assert.equal(v.tone, 'ok', 'this one really was measured');
  assert.deepEqual(v.names, [], 'an empty list is the right answer here');
  assert.equal(v.allUnnamed, false, '0 engines is not "engines with no names"');
  // The two cases above must not be collapsible.
  const unreadable = describeSmcTest({ ok: true, engineCount: null, engineNames: null });
  assert.notEqual(v.tone, unreadable.tone, 'measured-zero and unreadable must differ');
});

// ── the names, which are the point of the feature ───────────────────────

test('engine names are returned trimmed, so they can be matched by name', () => {
  const v = describeSmcTest({
    ok: true,
    message: 'Connected — SMC reachable, 3 engines found',
    engineCount: 3,
    engineNames: ['NGFW2 node 1', '  FW-BKK-01  ', 'FW-HQ-Cluster'],
  });

  assert.equal(v.tone, 'ok');
  assert.deepEqual(v.names, ['NGFW2 node 1', 'FW-BKK-01', 'FW-HQ-Cluster']);
  assert.equal(v.unnamedCount, null, 'every engine reported a name');
  assert.equal(v.allUnnamed, false);
});

test('a name containing spaces survives intact', () => {
  // Real Forcepoint CEF carries `deviceExternalId=NGFW2 node 1` — three tokens,
  // one value. A device named after it has to match the whole thing.
  const v = describeSmcTest({ ok: true, engineCount: 1, engineNames: ['NGFW2 node 1'] });
  assert.deepEqual(v.names, ['NGFW2 node 1']);
});

test('counted engines that reported no name are REPORTED, not silently dropped', () => {
  const v = describeSmcTest({
    ok: true,
    message: 'Connected — SMC reachable, 5 engines found',
    engineCount: 5,
    engineNames: ['FW-A', 'FW-B'],
  });

  assert.deepEqual(v.names, ['FW-A', 'FW-B']);
  assert.equal(v.unnamedCount, 3, 'a short list that looks complete is the worse failure');
  assert.equal(v.allUnnamed, false);
});

test('engines exist but none is nameable — its own state', () => {
  const v = describeSmcTest({ ok: true, engineCount: 4, engineNames: [] });

  assert.equal(v.allUnnamed, true);
  assert.equal(v.unnamedCount, 4);
  assert.deepEqual(v.names, []);
});

test('blank and non-string names are excluded from the list but stay in the count', () => {
  const v = describeSmcTest({
    ok: true,
    engineCount: 4,
    engineNames: ['FW-A', '', '   ', null],
  });

  assert.deepEqual(v.names, ['FW-A'], 'a blank name cannot be matched, so it is not offered');
  assert.equal(v.unnamedCount, 3);
});

// ── failure and malformed input ─────────────────────────────────────────

test('a failed test is bad, and carries the server reason', () => {
  const v = describeSmcTest({ ok: false, message: 'Authentication failed (401)' });

  assert.equal(v.ok, false);
  assert.equal(v.tone, 'bad');
  assert.equal(v.message, 'Authentication failed (401)');
  assert.equal(v.names, null, 'no engine list is claimed from a failed connection');
});

test('a failed test with no message still says something', () => {
  const v = describeSmcTest({ ok: false });
  assert.equal(v.tone, 'bad');
  assert.ok(v.message.length > 0);
});

test('an older server that does not send engineNames yields null, not an empty list', () => {
  // Forward/backward compatibility: the field was added after the route shipped.
  // `undefined` must not be read as "no engines have names".
  const v = describeSmcTest({ ok: true, message: 'Connected', engineCount: 7 });

  assert.equal(v.names, null);
  assert.equal(v.allUnnamed, false);
  assert.equal(v.unnamedCount, null);
  assert.equal(v.tone, 'ok', 'the count was still measured');
});

test('garbage input never throws and never reads as a success', () => {
  for (const input of [null, undefined, 0, '', 'nope', [], { ok: 'yes-ish' }]) {
    const v = describeSmcTest(input);
    assert.equal(v.tone, 'bad', `${JSON.stringify(input)} must not be ok`);
    assert.equal(v.names, null);
  }
});

test('a non-numeric engineCount is not a count', () => {
  // `Number(null)` is 0 and 0 is finite — the maxDevices trap. Anything that is
  // not already a finite number means NOT MEASURED.
  for (const bad of ['3', true, NaN, Infinity, {}, []]) {
    const v = describeSmcTest({ ok: true, engineCount: bad, engineNames: ['FW-A'] });
    assert.equal(v.tone, 'unmeasured', `engineCount ${String(bad)} must not count`);
    assert.equal(v.unnamedCount, null);
  }
});

test('the names still come back when the count could not be read', () => {
  // Partial knowledge is still useful: if we somehow have names but no count,
  // offer the names and leave the count unclaimed.
  const v = describeSmcTest({ ok: true, engineCount: null, engineNames: ['FW-A', 'FW-B'] });

  assert.equal(v.tone, 'unmeasured');
  assert.deepEqual(v.names, ['FW-A', 'FW-B']);
  assert.equal(v.unnamedCount, null, 'no count means no shortfall can be computed');
});

// ── the form must consume the verdict, not re-derive it ─────────────────

test('DeviceForm renders the shared verdict and no longer coerces a null count', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const src = fs.readFileSync(
    path.join(__dirname, '..', 'components', 'devices', 'DeviceForm.js'),
    'utf8'
  );
  // Comments are stripped first: this repo has twice had a source scan satisfied
  // by a sentence in a comment explaining the very thing it forbids.
  // ⛔ LINE PASS BEFORE BLOCK PASS — see tests/stripOrder.test.js. The reverse
  // order lets a `/*` inside a `//` comment open a phantom block that eats real
  // code to the next `*/`, so the scan judges a mutilated fraction of the file.
  const code = src.replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');

  // ⛔ THE CALL, NOT THE MENTION. `code.includes('describeSmcTest')` is satisfied
  // by the IMPORT LINE, so replacing `describeSmcTest(testResult)` with a bare
  // `testResult` left this test GREEN (verified by mutation) — the same defect
  // CLAUDE.md records for the `useFocusTrap` and `hasFixedVersionsSql` guards.
  assert.match(code, /describeSmcTest\s*\(/, 'must CALL the shared verdict, not merely import it');
  assert.match(code, /import\s*\{[^}]*describeSmcTest[^}]*\}/, 'and import it');
  assert.ok(
    !/engineCount\s*\?\?\s*0/.test(code),
    'the `engineCount ?? 0` coercion must never come back'
  );
  // The gate and the sentence must read the same verdict.
  assert.match(
    code,
    /saveBlocked\s*=[^;]*testVerdict\?\.ok/,
    'the save gate must read the shared verdict, not re-derive ok from the raw body'
  );
});
