import { pool } from '../../../../lib/db';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import { logActivity } from '../../../../lib/activityLog';
import { can, OPERATE, forbiddenResponse } from '../../../../lib/rbac';
import {
  setWorkItemState,
  WorkOwnershipError,
} from '../../../../lib/engines/workOwnershipData';

export const dynamic = 'force-dynamic';

// PUT /api/work/ownership — set or clear the owner, due date and snooze on one
// or many work-queue items (roadmap 89e).
//
// ── ⛔ WHY `OPERATE` ────────────────────────────────────────────────────────
//
// The same call app/api/compliance/[deviceId]/exceptions/route.js makes, for
// the same reason, and that route's header spells out the test: `operate`
// already means "acknowledge findings/alerts/diffs, run analyses and
// collections, raise and verify rule change requests". Assigning a queue item
// is that act one table over — it changes no device, no rule, no assessment
// and NO SCORE.
//
// ⛔ THE LAST CLAUSE IS WHAT MAKES `operate` SAFE HERE, exactly as it is for
// an exception. The authority that would justify escalating is "can make a
// number move", and nothing this route writes can: an overdue due date does
// not promote an item into `act_now`, and a snooze does not remove it from the
// queue, the band counts or the outbound alerting. If that EVER changes, this
// gate must be revisited in the same commit — the identical warning
// compliance_exceptions carries.
//
// ── ⛔ WHAT COMES FROM THE SESSION AND WHAT MAY COME FROM THE BODY ─────────
//
// `owner` is a genuine assignment to somebody else, so it HAS to come from the
// body — a session-derived owner would only ever let a person assign work to
// themselves. `assigned_by` is the opposite: it is the audit answer to "who
// did this", so it comes from the session and never from the request, which is
// the rule the config-diff ack route already states ("never trust a
// client-supplied 'who did this' value now that it feeds the audit trail").
export async function PUT(request) {
  try {
    // ⛔ RESOLVED DEFENSIVELY, BUT THE GATE STILL FAILS CLOSED. The resolved
    // actor feeds the PRIMARY write here (`assigned_by`), not just the audit
    // trail, so a getServerSession hiccup must degrade the LABEL rather than
    // abort — the same exception app/api/devices/[id]/diffs/[diffId] documents.
    // The capability check below runs on the session object itself, so a
    // failure to resolve one still denies: `can(null, OPERATE)` is false.
    let session = null;
    let actor = 'unknown';
    try {
      session = await getServerSession(authOptions);
      actor = (session && session.user && session.user.name) || 'unknown';
    } catch (sessionErr) {
      console.warn(`[work ownership] failed to resolve session actor: ${sessionErr.message}`);
    }

    if (!can(session, OPERATE)) {
      return forbiddenResponse(OPERATE);
    }

    const body = await request.json().catch(() => ({}));
    const keys = Array.isArray(body?.keys)
      ? body.keys
      : (typeof body?.key === 'string' ? [body.key] : []);

    // ⛔ THE PATCH IS BUILT BY PRESENCE, NOT BY VALUE, because absent and null
    // are different instructions: absent means leave it alone, null means
    // clear it. A `body.owner || null` here would make "set a due date" wipe
    // whatever owner somebody else had set — a bulk action quietly destroying
    // work on the screen used to decide what to do next.
    const patch = {};
    if ('owner' in (body || {})) patch.owner = body.owner;
    if ('dueOn' in (body || {})) patch.dueOn = body.dueOn;
    if ('snoozeUntil' in (body || {})) patch.snoozeUntil = body.snoozeUntil;
    if ('snoozeReason' in (body || {})) patch.snoozeReason = body.snoozeReason;

    const result = await setWorkItemState(pool, keys, patch, actor);

    // ⛔ NO `deviceId` ON THE AUDIT ROW. A bulk assignment spans firewalls and
    // frequently spans items that name none at all (a fleet-wide CVE item
    // deliberately carries no device, per the queue's one-device-or-none
    // rule), so naming one would invent an attribution the action does not
    // have — the call fetchOpenIngestDrop already makes for the same reason.
    await logActivity(pool, {
      actor,
      action: 'set_work_item_state',
      deviceId: null,
      detail:
        `${result.changed} work item(s): `
        + Object.keys(patch).map((k) => `${k}=${JSON.stringify(body[k])}`).join(', '),
    });

    return Response.json({
      changed: result.changed,
      items: result.rows,
      // ⛔ Reported rather than silent: a row whose owner, due date and snooze
      // were all cleared is DELETED, and a client holding state needs to know
      // the item is back to having none rather than assume its patch applied.
      cleared: result.clearedKeys,
    });
  } catch (err) {
    if (err instanceof WorkOwnershipError) {
      // ⛔ The engine's refusals are the OPERATOR's to read — a snooze with no
      // reason, a date that is not a date, a key no source emits — so they
      // come back with their own sentence and a 400, never as a bare 500.
      return Response.json({ error: err.message }, { status: err.status || 400 });
    }
    return Response.json({ error: err.message }, { status: 500 });
  }
}
