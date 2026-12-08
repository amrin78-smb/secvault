import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import { can, RUN_UPDATE, forbiddenResponse } from '../../../../lib/rbac';
import { execSync } from 'child_process';
import path from 'path';
import { pool } from '../../../../lib/db';
import { logActivity } from '../../../../lib/activityLog';
import { findGitRoot } from '../../../../lib/updateCheck';
import { parseTaskState } from '../../../../lib/scheduledTaskState';

export const dynamic = 'force-dynamic';

// POST /api/system/update
// Starts installer/Update-SecVault.ps1 through the SYSTEM scheduled task
// `SecVaultUpdate` and returns { started: true } without waiting for the update
// to finish (the script stops this app's own service partway through).
//
// ⛔ THE TASK IS REGISTERED ONCE, BY THE INSTALLERS, AND THIS ROUTE ONLY RUNS
// IT. It used to remove and re-create the task on every single deploy, so a
// SYSTEM task creation was the normal, recurring shape of a SecVault update --
// which is also the signature of lateral movement. The SOC on the reference
// deployment raised exactly that on 2026-12-04 (INC-390775) and was right to:
// remote encoded PowerShell registering, running and then discarding a SYSTEM
// task is the pattern, and nothing about ours distinguished it from an
// intrusion. Registration now lives in Install-SecVault.ps1 AND
// Update-SecVault.ps1 -- the same both-paths rule SecVaultBackup follows, for
// the same reason -- so the recurring event is a task RUN, which a SOC can
// allowlist by name.
//
// ⛔ AND THE REMOVAL STEP WAS NOT MERELY REDUNDANT, IT WAS HARMFUL.
// `schtasks /create /f` already overwrites, so it bought nothing for the
// REGISTRATION. What it also did was reset a task that was still Running, so a
// second press started a CONCURRENT Update-SecVault.ps1 over the first: two
// `git pull`s, two `npm ci`s and two `npm run build`s against one tree, and
// concurrent builds corrupt .next. The documented alternative -- "`schtasks
// /run` on an already-running task is a SILENT NO-OP" (.ai-codex/gotchas.md) --
// is strictly the safer of the two outcomes.
//
// Auth: gated on RUN_UPDATE via lib/rbac.js, which super_admin and admin hold
// and `operator` does not. Triggering a full application update and service
// restart is exactly the kind of write-adjacent action an operator must not be
// able to do. (This comment used to describe an `admin`|`viewer` split; viewer
// was retired in v2.110.0.)
const TASK_NAME = 'SecVaultUpdate';

// ⛔ `/sc once /st 00:00` IS A SPENT TRIGGER, NOT A PENDING ONE, AND THAT IS
// MEASURED RATHER THAN ASSUMED -- probed on production 2026-12-04 at 11:33
// (see CLAUDE.md's In-App Updater section): schtasks warns that /ST is earlier
// than the current time and creates the task with NextRunTime EMPTY, so only an
// explicit /run ever executes it. That is precisely what makes a PERMANENTLY
// registered copy safe: it sits Ready and fires nothing. ⛔ The one unmeasured
// window is a registration made inside the 00:00 minute itself, where the
// trigger may still be pending for that minute; the cost there is one deploy
// during a maintenance window that is already deploying.
function createTaskCommand(scriptPath) {
  // Update-SecVault.ps1 takes NO -ServerIp (or any other) parameter -- unlike
  // netvault's equivalent script, it reads everything it needs from the
  // already-deployed .env.local and its own hardcoded $InstallRoot =
  // 'C:\Apps\SecVault'. SERVER_IP is still required to be set (checked below,
  // per CLAUDE.md's documented required .env.local vars) but is not passed on
  // the command line.
  return (
    `schtasks /create /tn "${TASK_NAME}" ` +
    `/tr "powershell.exe -NonInteractive -ExecutionPolicy Bypass ` +
    `-File \\"${scriptPath}\\"" ` +
    `/sc once /st 00:00 /f /ru SYSTEM`
  );
}

// 'running' | 'present' | 'absent' | 'unknown'
//
// ⛔ THE PARSE LIVES IN lib/scheduledTaskState.js AND IS NOT INLINE HERE,
// because the first version of it was wrong in a way no test in this repo could
// see: it scanned the whole `schtasks /query /v` blob for /\bRunning\b/, which
// matches the FIELD NAME `Repeat: Stop If Still Running` present on every task
// in every state. An idle task read as running and this route answered a false
// 409 to every press, permanently. A route cannot be required by a test without
// dragging in next-auth, so the decision could only be asserted as source text
// -- which is exactly the shape this codebase has repeatedly watched pass over
// an inverted guard. It is pure, exported and exercised against REAL captured
// output in tests/fixtures/schtasksQuery.js.
//
// ⛔ 'absent' IS THIS FUNCTION'S ANSWER, NOT THE PARSER'S: only a thrown
// execSync can tell us the task is not registered, and that is an exit code,
// not text.
function queryTaskState() {
  let out;
  try {
    out = execSync(`schtasks /query /tn "${TASK_NAME}" /fo LIST /v`, {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch (_e) {
    // A non-zero exit is how schtasks reports a task that is not registered --
    // the same signal Uninstall-SecVault.ps1 reads, and it notes there that the
    // exit code alone cannot separate "not there" from "access denied". So the
    // caller treats this as "try to register", never as a fact about the host.
    return 'absent';
  }
  return parseTaskState(out);
}

export async function POST() {
  const session = await getServerSession(authOptions);
  if (!can(session, RUN_UPDATE)) {
    return forbiddenResponse(RUN_UPDATE);
  }

  const serverIp = process.env.SERVER_IP || '';
  if (!serverIp) {
    return Response.json({ error: 'SERVER_IP not configured in .env.local' }, { status: 400 });
  }

  const repoRoot = findGitRoot(process.cwd());
  const scriptPath = path.join(repoRoot, 'installer', 'Update-SecVault.ps1').replace(/\//g, '\\');

  if (queryTaskState() === 'running') {
    // ⛔ A NAMED REFUSAL RATHER THAN A SILENT NO-OP. Without it the route
    // answers { started: true }, the progress UI waits for a restart that has
    // already happened, and the operator reads "verify failed" about an update
    // that is running perfectly.
    return Response.json(
      {
        error: 'An update is already running on this server. Wait for it to finish, then try again.',
        alreadyRunning: true,
      },
      { status: 409 },
    );
  }

  try {
    let registered = false;
    if (queryTaskState() === 'absent') {
      // Self-heal, and the ONLY path here that creates anything. Every server
      // deployed before the installers began registering the task takes this
      // branch exactly once: the update it starts registers the permanent task,
      // and every press after that is a bare /run.
      execSync(createTaskCommand(scriptPath), { stdio: 'pipe' });
      registered = true;
      console.log(`[Update] ${TASK_NAME} was not registered -- created it for this run`);
    }

    try {
      execSync(`schtasks /run /tn "${TASK_NAME}"`, { stdio: 'pipe' });
    } catch (runErr) {
      // A registered-but-unrunnable task -- a stale /tr after the install root
      // moved, say -- used to be masked by the unconditional re-create. Rebuild
      // the registration once and retry, so that keeps working.
      if (registered) throw runErr;
      execSync(createTaskCommand(scriptPath), { stdio: 'pipe' });
      execSync(`schtasks /run /tn "${TASK_NAME}"`, { stdio: 'pipe' });
      console.log(`[Update] ${TASK_NAME} would not run -- re-registered and retried`);
    }

    console.log('[Update] Update started under SYSTEM');
  } catch (err) {
    console.error('[Update] schtasks error:', err.message);
    return Response.json({ error: 'Failed to start update: ' + err.message }, { status: 500 });
  }

  // Audit logging is best-effort and must never turn a successful schedule
  // into a reported failure to the client -- same pattern as every other
  // logActivity call-site in this app (see e.g.
  // app/api/devices/[id]/acknowledgements/route.js).
  try {
    const actor = (session.user && session.user.name) || 'unknown';
    await logActivity(pool, {
      actor,
      action: 'trigger_update',
      deviceId: null,
      detail: 'Update scheduled via SYSTEM task',
    });
  } catch (auditErr) {
    console.warn(`[update route] Failed to record activity log: ${auditErr.message}`);
  }

  return Response.json({ started: true });
}
