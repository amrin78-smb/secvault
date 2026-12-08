'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');

// ⛔ WHY THIS FILE EXISTS. app/api/system/update/route.js used to DELETE and
// re-CREATE the SYSTEM scheduled task `SecVaultUpdate` on every single deploy,
// which was two defects wearing one line:
//
//   1. A SYSTEM task registered, run and then discarded is the signature of
//      lateral movement. The reference deployment's SOC raised exactly that on
//      2026-12-04 (INC-390775). Registered ONCE by the installers, the
//      recurring event is a task RUN, which a SOC can allowlist by name.
//   2. The delete also reset a task that was still Running, so a second press
//      started a CONCURRENT Update-SecVault.ps1 over the first -- two git
//      pulls, two npm ci's and two npm run builds against one tree, and
//      concurrent builds corrupt .next.
//
// Neither property is visible to any other gate in this repo: `npm test` never
// calls a route, `scripts/apiSweep.js` refuses every verb outside its
// two-entry allow-list (so it will never POST this one), and the PowerShell
// parse gate SKIPS off Windows. Source assertions are all that is available,
// which is why the comment-stripping below is not optional.

const repoRoot = path.join(__dirname, '..');
const routePath = path.join(repoRoot, 'app', 'api', 'system', 'update', 'route.js');
const route = fs.readFileSync(routePath, 'utf8');
const install = fs.readFileSync(path.join(repoRoot, 'installer', 'Install-SecVault.ps1'), 'utf8');
const update = fs.readFileSync(path.join(repoRoot, 'installer', 'Update-SecVault.ps1'), 'utf8');
const uninstall = fs.readFileSync(path.join(repoRoot, 'installer', 'Uninstall-SecVault.ps1'), 'utf8');

const { parseTaskState } = require(path.join(repoRoot, 'lib', 'scheduledTaskState.js'));
const fixture = require(path.join(repoRoot, 'tests', 'fixtures', 'schtasksQuery.js'));

// ⛔ COMMENTS ARE STRIPPED BEFORE ANY NEGATIVE ASSERTION, because the comments
// in these very files EXPLAIN the removed delete step, and this repo has
// watched that exact trap fire three times: the device-scope check read
// notificationChannels.js's prose as evidence, the EmptyState guard read a
// component's own comment as the thing it forbids, and the useFocusTrap check
// was satisfied by an import line. A guard that reads prose as code reports a
// defect that is not there, gets waived, and then the check stops happening.
//
// Full-line comments only, which is sufficient because every comment in these
// files is full-line -- and `asserts the scan is not vacuous` below proves the
// stripper actually removed something rather than silently matching nothing.
// If a trailing `// ...` is ever added beside a schtasks call, move it to its
// own line rather than weakening this.
function stripJsComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .split('\n')
    .filter((line) => !/^\s*(\/\/|\*)/.test(line))
    .join('\n');
}

function stripPsComments(src) {
  return src
    .replace(/<#[\s\S]*?#>/g, '')
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');
}

const routeCode = stripJsComments(route);
const installCode = stripPsComments(install);
const updateCode = stripPsComments(update);

// The line that performs the registration, in each installer. Asserting
// against the LINE rather than a sliced window keeps the trigger assertions
// precise: a window wide enough to hold the comment block is also wide enough
// to pick up the neighbouring SecVaultBackup call, which IS `/sc daily`.
function registrationLine(code) {
  return code
    .split('\n')
    .find((line) => /schtasks\s+\/create/.test(line) && /SecVaultUpdate/.test(line));
}

// ⛔ THE REGRESSION THESE EXIST FOR. v2.244.17 decided "is this task running"
// with /\bRunning\b/ over the whole `schtasks /query /v` blob. That output
// always carries a field NAMED `Repeat: Stop If Still Running`, so an IDLE task
// read as running and the route answered a false 409 to EVERY press of
// Settings -> Update -- permanently, on the only deploy path production may
// use. The tests that were here could not see it: they asserted that the
// strings `alreadyRunning` and `status: 409` appeared somewhere, which is true
// of a route that refuses ALWAYS just as much as one that refuses correctly.
// Mechanism, not outcome -- the trap this repo keeps re-learning.
describe('⛔ task state is read from the Status FIELD, not from the blob', () => {
  it('an IDLE task is not reported as running — the shipped defect', () => {
    assert.equal(parseTaskState(fixture.READY), 'present');
    assert.notEqual(parseTaskState(fixture.READY), 'running');
  });

  it('a RUNNING task is reported as running', () => {
    assert.equal(parseTaskState(fixture.RUNNING), 'running');
  });

  it('⛔ the fixture is a real trap, and must stay one', () => {
    // If someone replaces the captured output with a tidied sample that lacks
    // the `Repeat: Stop If Still Running` line, the test above stops proving
    // anything while still passing. Pin the trap itself.
    assert.match(fixture.READY, /Repeat: Stop If Still Running/);
    assert.match(fixture.READY, /\bRunning\b/,
      'the READY fixture must contain the word Running, or it cannot catch a blob scan');
    assert.match(fixture.READY, /^[ \t]*Status:[ \t]*Ready[ \t]*$/mi);
  });

  it('fails to unknown, never to a guess', () => {
    for (const bad of ['', '   ', null, undefined, 42, {}]) {
      assert.equal(parseTaskState(bad), 'unknown');
    }
    // A localised Windows localises the field NAME, so nothing matches.
    assert.equal(parseTaskState('Nom: X\nEtat: Pret\nRepeat: Stop If Still Running: Disabled'), 'unknown');
  });

  it('an unanticipated status is unknown, not assumed idle', () => {
    assert.equal(parseTaskState('Status:    Rebooting'), 'unknown');
  });
});

describe('⛔ the update route RUNS a permanent task and never re-registers one', () => {
  it('asserts the scan is not vacuous', () => {
    // Both halves: the stripper must have removed something, and it must have
    // left the code behind. Either failing makes every negative assertion in
    // this file pass over anything at all.
    assert.ok(routeCode.length < route.length, 'nothing was stripped -- the comment filter is broken');
    assert.match(routeCode, /execSync/, 'the stripper ate the code');
    assert.ok(installCode.length < install.length);
    assert.ok(updateCode.length < update.length);
    assert.ok(stripPsComments(uninstall).length < uninstall.length);
  });

  it('runs the task', () => {
    assert.match(routeCode, /schtasks \/run \/tn/);
  });

  it('⛔ never deletes the task -- the regression this file exists for', () => {
    assert.doesNotMatch(
      routeCode,
      /schtasks\s+\/delete/i,
      'the route must not delete SecVaultUpdate: /create /f already overwrites, and deleting also '
        + 'resets a RUNNING task, which starts a concurrent Update-SecVault.ps1 and corrupts .next',
    );
    assert.doesNotMatch(routeCode, /\/delete\s+\/tn/i);
  });

  it('⛔ the 409 is CONDITIONAL on the state read, not unconditional', () => {
    // The old version of this test asserted only that `alreadyRunning` and
    // `status: 409` appeared somewhere, so a route that refused EVERY press
    // passed it — which is precisely what shipped. Pin the guard instead.
    assert.match(routeCode, /if\s*\(\s*queryTaskState\(\)\s*===\s*'running'\s*\)/,
      'the 409 must be gated on the task actually being running');
    assert.match(routeCode, /alreadyRunning/);
    assert.match(routeCode, /status:\s*409/);
    // And the decision itself must come from the pure, tested parser.
    assert.match(routeCode, /parseTaskState/);
  });

  it('still self-heals when the task is absent, or existing servers cannot deploy', () => {
    // Registering only in the installers reaches fresh installs only -- the
    // CREATE TABLE IF NOT EXISTS trap -- and the reference deployment upgrades
    // and never reinstalls. Removing this branch strands every deployed server.
    //
    // ⛔ This used to assert /absent/ and /schtasks \/create \/tn/, both of
    // which match OTHER code (the `return 'absent'` in the state read, and
    // createTaskCommand itself), so deleting the whole branch left it green.
    // Pin the branch.
    assert.match(
      routeCode,
      /if\s*\(\s*queryTaskState\(\)\s*===\s*'absent'\s*\)\s*\{[\s\S]{0,400}?execSync\(\s*createTaskCommand\(/,
      'the absent -> register self-heal branch must exist, or an existing server cannot deploy',
    );
  });
});

describe('⛔ BOTH installer paths register the on-demand update task', () => {
  for (const [name, code] of [['Install-SecVault.ps1', installCode], ['Update-SecVault.ps1', updateCode]]) {
    it(`${name} registers SecVaultUpdate`, () => {
      const line = registrationLine(code);
      assert.ok(line, `${name} does not register SecVaultUpdate`);
      assert.match(line, /\/ru SYSTEM/);
      assert.match(line, /\/f\b/, 'schtasks needs /f to overwrite on every run');
    });

    it(`⛔ ${name} gives it NO recurring trigger -- that would be an unattended deploy`, () => {
      // `/sc once /st 00:00` is a SPENT trigger (measured on production
      // 2026-12-04 at 11:33: NextRunTime empty), so the task sits Ready and
      // fires nothing. A real schedule here restarts all three services and
      // loses every syslog datagram while the collector is down -- they are
      // not queued.
      const line = registrationLine(code);
      assert.match(line, /\/sc once/i);
      assert.doesNotMatch(
        line,
        /\/sc\s+(daily|hourly|minute|weekly|monthly|onstart|onlogon|onidle|onevent)/i,
        'SecVaultUpdate must stay an on-demand entry point, never a schedule',
      );
    });

    it(`⛔ ${name} routes it through Invoke-Native with 2>&1`, () => {
      // The spent /st prints its warning on STDERR, and a bare native call
      // writing stderr under these scripts' $ErrorActionPreference = 'Stop'
      // raises a NativeCommandError -- which would report "could not register"
      // about a task that HAD just been registered.
      const line = registrationLine(code);
      assert.match(line, /Invoke-Native/);
      assert.match(line, /2>&1/);
    });

    it(`${name} warns rather than failing when registration fails`, () => {
      // ⛔ The warning must NAME SecVaultUpdate. A window-based match here used
      // to be satisfied by a NEIGHBOURING block's warning — the backup step's
      // in the installer, the TLS step's in the updater — so deleting every
      // [WARN] from the update block left this green.
      assert.match(code, /\[WARN\][^\n]*SecVaultUpdate/,
        'a failure to register SecVaultUpdate must warn, by name, and never be fatal');
    });
  }
});

describe('the uninstall still removes both tasks', () => {
  it('names SecVaultUpdate', () => {
    // It has no trigger so it fires nothing on its own, but it is a registered
    // SYSTEM entry point pointing at a path that no longer exists.
    assert.match(stripPsComments(uninstall), /SecVaultUpdate/);
  });
});
