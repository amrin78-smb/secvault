import { pool } from '../../../../lib/db';
import { getServerSession } from 'next-auth/next';
import { authOptions } from '../../auth/[...nextauth]/route';
import { logActivity } from '../../../../lib/activityLog';
import { can, OPERATE, forbiddenResponse } from '../../../../lib/rbac';
import { isValidUuid } from '../../../../lib/apiUtils';
import { acknowledgeConfigDiffs } from '../../../../lib/engines/configDiffAck';
import { ackSupport } from '../../../../lib/engines/workOwnership';
import { isValidItemKey } from '../../../../lib/engines/workOwnershipData';

export const dynamic = 'force-dynamic';

// POST /api/work/acknowledge — bulk-acknowledge work-queue items (roadmap 89e).
//
// ⛔ ═══ THIS IS NOT A "MARK AS DONE", AND THE NARROWNESS IS THE FEATURE ═══
//
// CLAUDE.md's /work section: "Every item states how SecVault will
// independently observe that it is done — a re-assessed version, a
// re-collected ruleset, a re-evaluated check. There is no 'mark as done' (the
// unreviewed config diff is the one exception, where acknowledgement IS the
// action)." The external review asked for bulk acknowledge across the queue.
// Granting that literally would let an operator tick away a live patch_now CVE
// with nothing having changed on the firewall — replacing evidence with an
// assertion, on the loop this product's whole pitch rests on.
//
// So `config_diff` is the ONLY type this route accepts, `ackSupport()` is the
// single definition of that, and the UI renders the control DISABLED with the
// reason for every other type rather than hiding it (the Approve-button
// precedent: a control that silently is not there teaches nothing).
//
// ⛔ ANY UNSUPPORTED TYPE IN THE SELECTION REFUSES THE WHOLE REQUEST (400)
// rather than quietly acknowledging the config diffs and dropping the rest. A
// partial success reported as a success is how an operator comes to believe a
// CVE was signed off. The refusal names the offending keys.
//
// ⛔ IT ACKNOWLEDGES THROUGH `lib/engines/configDiffAck.js`, the same function
// app/api/devices/[id]/diffs/[diffId] uses. A second UPDATE here would be two
// implementations of "is this change signed off" free to drift.
export async function POST(request) {
  try {
    let session = null;
    let actor = 'unknown';
    try {
      session = await getServerSession(authOptions);
      actor = (session && session.user && session.user.name) || 'unknown';
    } catch (sessionErr) {
      console.warn(`[work acknowledge] failed to resolve session actor: ${sessionErr.message}`);
    }

    if (!can(session, OPERATE)) {
      return forbiddenResponse(OPERATE);
    }

    const body = await request.json().catch(() => ({}));
    const items = Array.isArray(body?.items) ? body.items : [];
    if (items.length === 0) {
      return Response.json({ error: 'No items selected' }, { status: 400 });
    }
    if (items.length > 500) {
      return Response.json({ error: 'At most 500 items in one request' }, { status: 400 });
    }

    const note = typeof body?.note === 'string' && body.note.trim() ? body.note.trim() : null;

    // Validate the shape of every item BEFORE writing anything.
    const bad = [];
    const unsupported = [];
    const pairs = [];
    for (const it of items) {
      const key = it && typeof it.key === 'string' ? it.key : null;
      const type = it && typeof it.type === 'string' ? it.type : null;
      const deviceId = it && typeof it.deviceId === 'string' ? it.deviceId : null;
      if (!key || !isValidItemKey(key) || !type) { bad.push(String(key)); continue; }
      if (!ackSupport(type).supported) { unsupported.push(key); continue; }
      // `config_diff` keys are `diff:<config_diffs.id>` and the item carries
      // its one device. Both are re-validated here: a uuid from a client is
      // still a client-supplied id, and the acknowledger's (diff, device)
      // predicate is what stops one firewall's id clearing another's change.
      const diffId = key.slice('diff:'.length);
      if (!isValidUuid(diffId) || !isValidUuid(deviceId)) { bad.push(key); continue; }
      pairs.push({ deviceId, diffId });
    }

    if (unsupported.length) {
      return Response.json({
        error:
          'Only an unreviewed config change can be acknowledged. '
          + `${unsupported.length} selected item(s) are confirmed by SecVault re-measuring them, `
          + 'not by a tick box.',
        unsupported,
      }, { status: 400 });
    }
    if (bad.length) {
      return Response.json(
        { error: `Not an acknowledgeable work item: ${bad.slice(0, 3).join(', ')}` },
        { status: 400 },
      );
    }

    const { acknowledged, notFound } = await acknowledgeConfigDiffs(pool, pairs, actor, note);

    await logActivity(pool, {
      actor,
      action: 'acknowledge_config_diff',
      // ⛔ One device or none, the queue's own rule: a bulk ack over several
      // firewalls names none rather than picking the first.
      deviceId: pairs.length === 1 ? pairs[0].deviceId : null,
      detail:
        `${acknowledged.length} config diff(s) acknowledged from the work queue`
        // ⛔ "could not be matched", NOT "no longer pending". The first draft
        // said the latter, which asserts an `acknowledged_at IS NULL` predicate
        // that configDiffAck deliberately does NOT carry — so the sentence
        // described a behaviour the SQL does not have. A miss here means the
        // (diff, device) pair matched no row: wrong firewall, or deleted.
        + (notFound.length ? `, ${notFound.length} could not be matched` : '')
        + (note ? ` — ${note}` : ''),
    });

    // ⛔ `notFound` IS REPORTED, NEVER FOLDED INTO THE SUCCESS COUNT. An id
    // that matched nothing was already acknowledged, or belongs to another
    // firewall, or has been deleted — and telling an operator fifteen changes
    // were signed off when twelve were is the failed-read-as-a-fact bug with a
    // signature attached.
    return Response.json({
      acknowledged: acknowledged.length,
      notFound: notFound.length,
      requested: pairs.length,
    });
  } catch (err) {
    return Response.json({ error: err.message }, { status: 500 });
  }
}
