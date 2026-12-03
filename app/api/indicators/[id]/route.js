// app/api/indicators/[id]/route.js
//
// One indicator: PATCH to enable, disable or edit it; DELETE to remove it — or
// to be refused, by name, because its evidence is permanent.
//
// ── ⛔ THE DELETE IS WHY THIS FILE IS CAREFUL ───────────────────────────────
//
// `indicator_hits.indicator_id` is `ON DELETE RESTRICT`, chosen deliberately:
// CASCADE would destroy what an indicator found the moment somebody tidies the
// list, and nothing could rebuild it — `syslog_events` ages out with its
// partitions, so a hit row is eventually the ONLY record that this indicator
// was ever seen on this fleet. So a delete against an indicator with hits
// raises 23503, and a bare 23503 reaches the operator as a foreign-key error
// naming an internal table. That is what this route exists to replace:
//
//   ⛔ 409, naming the evidence, offering `is_enabled = false` instead — which
//      is the alternative the schema itself names, and which the collector
//      honours at load time, so disabling stops the matching and keeps the
//      findings.
//
// ⛔ AND IT MUST NOT 500. The refusal is produced by CATCHING the named
// constraint, never by counting hits first: the collector flushes every two
// seconds, so a pre-check is check-then-act and a hit landing in the window
// would deliver exactly the raw error the check was meant to prevent.
//
// ── ⛔ RBAC ─────────────────────────────────────────────────────────────────
//
// `MANAGE_DEVICES` via `can()` on both verbs, matching the collection route and
// the curation precedent at `/api/advisories/[cveId]/conditions`. RBAC FIRST,
// licence second: authorisation fails closed, billing fails open.
//
// ⛔ THE LICENCE GUARD COVERS DELETE AS WELL AS PATCH, which is the documented
// shape — an expired subscription withholds growth and administration — and it
// is survivable precisely because it fails open on an unreadable licence state.

import { getServerSession } from 'next-auth/next';
import { pool } from '../../../../lib/db';
import { authOptions } from '../../auth/[...nextauth]/route';
import { can, MANAGE_DEVICES, forbiddenResponse } from '../../../../lib/rbac';
import { licenceBlockForWrite } from '../../../../lib/productLicenseData';
import { isValidUuid } from '../../../../lib/apiUtils';
import { logActivity } from '../../../../lib/activityLog';
import { updateIndicator, deleteIndicator, PATCHABLE } from '../../../../lib/engines/indicatorWatchlistData';

export const dynamic = 'force-dynamic';

/** ⛔ Session only, never the body — see the collection route's header. */
function actorOf(session) {
  const name = session && session.user && session.user.name;
  return typeof name === 'string' && name.trim() ? name.trim() : null;
}

const PATCHABLE_FIELDS = Object.keys(PATCHABLE);

export async function PATCH(request, { params }) {
  const session = await getServerSession(authOptions);
  if (!can(session, MANAGE_DEVICES)) return forbiddenResponse(MANAGE_DEVICES);

  const licenceBlock = await licenceBlockForWrite(pool);
  if (licenceBlock) return Response.json(licenceBlock.body, { status: licenceBlock.status });

  const { id } = params || {};
  if (!isValidUuid(id)) {
    return Response.json({ error: 'Invalid indicator id' }, { status: 400 });
  }

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return Response.json({ error: 'a JSON object body is required' }, { status: 400 });
  }

  // ⛔ `who` IS PASSED AND IS DELIBERATELY NOT STORED. `threat_indicators` has
  // no `updated_by` column and this phase adds none, and `created_by` records
  // who ADDED the indicator — overwriting it with the editor would destroy the
  // original attribution with no error anywhere. The editor is recorded below,
  // in `activity_log`, which is where every other operator action in this
  // product goes.
  const result = await updateIndicator(pool, id, body, actorOf(session));

  if (result.notFound) return Response.json({ error: 'Indicator not found' }, { status: 404 });
  if (result.conflict) {
    return Response.json({ error: result.error, conflict: true }, { status: 409 });
  }
  if (!result.ok) {
    // An unknown field, an empty patch or an unacceptable VALUE is the caller's
    // input; a database failure is ours. `changed` is empty in all of those, so
    // the two classes are told apart by what the data layer reported.
    //
    // ⛔ `result.errors` IS TESTED FIRST, AND IT EXISTS BECAUSE THIS BRANCH USED
    // TO SNIFF SUBSTRINGS OUT OF AN ERROR SENTENCE. The old test looked only for
    // 'cannot be changed' / 'no changeable field', so a value the create path
    // refuses by name — `{"expiresAt":"next tuesday"}` — reached a `::timestamptz`
    // bind, PostgreSQL raised 22007, and this returned **500** carrying the
    // driver's own message to the operator. A per-field object cannot drift the
    // way a sentence can.
    if (result.errors) {
      return Response.json(
        { error: result.error, errors: result.errors, patchable: PATCHABLE_FIELDS },
        { status: 400 }
      );
    }
    const isInput = typeof result.error === 'string'
      && (result.error.includes('cannot be changed') || result.error.includes('no changeable field'));
    return Response.json(
      { error: result.error, patchable: isInput ? PATCHABLE_FIELDS : undefined },
      { status: isInput ? 400 : 500 }
    );
  }

  await logActivity(pool, {
    actor: actorOf(session) || 'unknown',
    action: 'indicator_updated',
    detail: `${result.row ? result.row.type : 'indicator'} ${result.row ? result.row.value : id}`
      + ` — changed: ${result.changed.join(', ')}`,
  });

  return Response.json({ ok: true, indicator: result.row, changed: result.changed });
}

export async function DELETE(_request, { params }) {
  const session = await getServerSession(authOptions);
  if (!can(session, MANAGE_DEVICES)) return forbiddenResponse(MANAGE_DEVICES);

  const licenceBlock = await licenceBlockForWrite(pool);
  if (licenceBlock) return Response.json(licenceBlock.body, { status: licenceBlock.status });

  const { id } = params || {};
  if (!isValidUuid(id)) {
    return Response.json({ error: 'Invalid indicator id' }, { status: 400 });
  }

  const result = await deleteIndicator(pool, id);

  if (result.notFound) return Response.json({ error: 'Indicator not found' }, { status: 404 });

  if (result.restricted) {
    // ⛔ 409 AND NEVER 500. The database refused for a reason the operator can
    // act on, and `offer` names the action that achieves what they wanted
    // without destroying the evidence. `hitRows` may be `null` — the count is
    // read only AFTER the refusal and may itself fail — and a null there must
    // render as "we could not count them", never as 0, which would claim no
    // evidence exists inside the refusal raised because it does.
    await logActivity(pool, {
      actor: actorOf(session) || 'unknown',
      action: 'indicator_delete_refused',
      // ⛔ THE AUDIT LINE MAY NOT ASSERT EVIDENCE THE COUNT NEVER CONFIRMED. It
    // used to read "holds recorded matches (count unavailable)" — claiming the
    // indicator holds matches while saying in the same breath that nothing was
    // counted, on the branch where `countHitsFor` FAILED and the indicator may
    // hold none. `deleteIndicator` fails closed on an unreadable count and the
    // sentence it returns to the operator is correctly worded as a fault; only
    // the permanent record was a failed read written down as a fact.
    detail: result.hitRows === null
      ? `${id} — refused: the recorded-match count could not be read, so the`
        + ' delete was not attempted; disable offered instead'
      : `${id} — holds ${result.hitRows} row(s) of recorded evidence`
        + `${result.hitCount === null ? '' : ` (${result.hitCount} match(es))`}; disable offered instead`,
    });
    return Response.json(
      {
        error: result.error,
        restricted: true,
        offer: result.offer,
        hitRows: result.hitRows,
      },
      { status: 409 }
    );
  }

  if (!result.ok) {
    return Response.json({ error: result.error }, { status: 500 });
  }

  await logActivity(pool, {
    actor: actorOf(session) || 'unknown',
    action: 'indicator_deleted',
    detail: `${id} — held no recorded matches`,
  });

  return Response.json({ ok: true });
}
