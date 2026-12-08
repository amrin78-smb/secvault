'use strict';

/**
 * Read a Windows scheduled task's state out of `schtasks /query ... /fo LIST /v`.
 *
 * ⛔ THIS EXISTS BECAUSE SCANNING THE WHOLE BLOB FOR "Running" IS WRONG, AND IT
 * SHIPPED. The verbose listing always contains a FIELD NAMED
 * `Repeat: Stop If Still Running`, on every task, in every state. v2.244.17
 * tested /\bRunning\b/ against the whole output, so an IDLE task reported as
 * running: `app/api/system/update/route.js` then answered HTTP 409 "An update is
 * already running" to every press of Settings -> Update, for ever, with no way
 * to clear it short of deleting the task on the box. That is the ONLY deploy
 * path production is permitted to use, so it was a one-way door.
 *
 * ⛔ THE FIELD, NEVER THE BLOB. `tests/fixtures/schtasksQuery.js` holds REAL
 * captured output for both states; the READY one contains the word "Running"
 * and is the case the old code got wrong.
 *
 * ⛔ IT FAILS TO `unknown`, AND THE CALLER MUST KEEP TREATING THAT AS "GO
 * AHEAD". On a non-English Windows the field NAME is localised, so no line
 * matches and the answer is `unknown`. That is safe only because the caller
 * proceeds to `schtasks /run`, which against an already-running task is a
 * documented SILENT NO-OP (.ai-codex/gotchas.md) rather than a second
 * concurrent deploy. Never make this guard load-bearing without replacing the
 * parse with something locale-independent, such as the State enum from
 * `Get-ScheduledTask`.
 *
 * Pure: a string in, one of four strings out. No imports, so a test can require
 * it without dragging in next-auth, and so it can never acquire a dependency
 * that stops it being trivially testable.
 */

const RUNNING = 'running';
const PRESENT = 'present';
const ABSENT = 'absent';
const UNKNOWN = 'unknown';

// Anchored to the start of a line and to the field name, so
// `Repeat: Stop If Still Running:` cannot match: that line's field name does
// not BEGIN with "Status:".
const STATUS_FIELD = /^[ \t]*Status:[ \t]*(\S.*?)[ \t]*$/mi;

/**
 * @param {string} stdout raw `schtasks /query /tn <name> /fo LIST /v` output
 * @returns {'running'|'present'|'unknown'}
 */
function parseTaskState(stdout) {
  if (typeof stdout !== 'string' || stdout.trim() === '') return UNKNOWN;

  const m = stdout.match(STATUS_FIELD);
  if (!m) return UNKNOWN;

  const status = m[1].trim();
  if (/^Running$/i.test(status)) return RUNNING;
  // Ready / Disabled / Queued are all "registered and not running". They are
  // listed explicitly rather than treated as a default, so a status nobody
  // anticipated answers `unknown` instead of being asserted to be idle.
  if (/^(Ready|Disabled|Queued)$/i.test(status)) return PRESENT;
  return UNKNOWN;
}

module.exports = { parseTaskState, RUNNING, PRESENT, ABSENT, UNKNOWN };
