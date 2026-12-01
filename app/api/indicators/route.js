// app/api/indicators/route.js
//
// The indicator (IOC) watchlist's collection endpoint: the whole `/indicators`
// payload on GET, and adding one indicator on POST.
//
// ── ⛔ RBAC ─────────────────────────────────────────────────────────────────
//
// ⛔ THE GET IS GATED, which is the THIRD documented exception to this
// product's "GET routes are never gated" rule and belongs to the same family as
// the first one. `indicator_hits` carries `src_user`, `src_ip`, `dst_ip` and
// `observed_value` — a URL — so reading this list discloses who inside the
// organisation requested what. That is the identical disclosure `/api/logs/search`
// is gated for, and `lib/schema-grants.sql` says so about these columns in
// terms. `VIEW_LOG_SEARCH`, therefore: an operator may run analyses and
// acknowledge findings, and may not read a colleague's browsing.
//
// ⛔ THE WRITES ARE `MANAGE_DEVICES` via `can()`. The closest existing
// curation surface is `/api/advisories/[cveId]/conditions`, which gates on
// `isAdmin` — the legacy alias for exactly this capability — and an indicator is
// the same kind of thing: curated data that changes what the engine looks for.
// `can()` rather than the alias because CLAUDE.md asks for it in new code.
//
// ⛔ RBAC FIRST, LICENCE SECOND, and the order is deliberate: "you may not do
// this" outranks "this costs more". RBAC fails CLOSED and the licence guard
// fails OPEN, so a database blip can never let anyone past the authorisation
// check and can never lock a paying customer out of their own platform.
//
// ── ⛔ WHAT THE GET MUST NOT DO ─────────────────────────────────────────────
//
// ⛔ AN UNRECOGNISED FILTER VALUE IS REFUSED, NEVER DROPPED. A dropped filter
// returns the WHOLE list looking as though it had been narrowed — the operator
// reads a full page as "all of these matched my indicator". That is the rule
// `/work`'s filters follow, and here it is worse: the unfiltered list is the
// whole fleet's matched traffic.
//
// ⛔ A FAILED READ IS CARRIED, NEVER SWALLOWED. Each of the four reads reports
// its own `ok`/`error`, because zero hits is the ordinary healthy state of this
// feature: an empty list and an unreadable one would otherwise render the same
// screen, and the one that reads as an all-clear is the unreadable one.
//
// ⛔ NOTHING HERE DECIDES WHAT A HIT MEANS. The claim sentences, the armed
// state, the hit summary and the coverage note all come from
// lib/engines/indicatorWatchlist.js, so the API, the page and the engine's own
// tests cannot disagree about what this feature is allowed to say.

import { getServerSession } from 'next-auth/next';
import { pool } from '../../../lib/db';
import { authOptions } from '../auth/[...nextauth]/route';
import {
  can,
  MANAGE_DEVICES,
  VIEW_LOG_SEARCH,
  forbiddenResponse,
} from '../../../lib/rbac';
import { licenceBlockForWrite } from '../../../lib/productLicenseData';
import { isValidUuid } from '../../../lib/apiUtils';
import { logActivity } from '../../../lib/activityLog';
import {
  listIndicators,
  listRecentHits,
  getIndicatorCounts,
  getHitCoverage,
  createIndicator,
  MAX_HIT_LIMIT,
} from '../../../lib/engines/indicatorWatchlistData';
import {
  INDICATOR_TYPE_META,
  SEVERITIES,
  WATCHLIST_CLAIM,
  ABSENCE_CLAIM,
  describeArmedState,
  summariseHits,
  coverageNote,
} from '../../../lib/engines/indicatorWatchlist';

export const dynamic = 'force-dynamic';

/**
 * ⛔ THE ONLY SOURCE OF `created_by`, and it is the SESSION. Never the request
 * body — the rule saved views follow for `user_id` and compliance exceptions
 * follow for `accepted_by`. A body-supplied author would let any caller
 * attribute a watchlist entry to a colleague, and on a curation table the
 * author is the one column an auditor reads.
 */
function actorOf(session) {
  const name = session && session.user && session.user.name;
  return typeof name === 'string' && name.trim() ? name.trim() : null;
}

const KNOWN_TYPES = Array.isArray(INDICATOR_TYPE_META)
  ? INDICATOR_TYPE_META.map((m) => m && m.type).filter(Boolean)
  : [];

export async function GET(request) {
  const session = await getServerSession(authOptions);
  if (!session) return Response.json({ error: 'Unauthorized' }, { status: 401 });
  if (!can(session, VIEW_LOG_SEARCH)) return forbiddenResponse(VIEW_LOG_SEARCH);

  const url = new URL(request.url);
  const indicatorId = url.searchParams.get('indicatorId');
  const deviceId = url.searchParams.get('deviceId');
  const type = url.searchParams.get('type');
  const limitRaw = url.searchParams.get('limit');

  // ⛔ Each of these is REFUSED BY NAME rather than ignored. An id that is not a
  // uuid would reach a uuid-typed column and raise a raw 22P02; worse, dropping
  // it would widen the query from one indicator to the whole fleet's hits with
  // nothing on screen saying so.
  if (indicatorId !== null && !isValidUuid(indicatorId)) {
    return Response.json({ error: 'indicatorId must be a UUID' }, { status: 400 });
  }
  if (deviceId !== null && !isValidUuid(deviceId)) {
    return Response.json({ error: 'deviceId must be a UUID' }, { status: 400 });
  }
  if (type !== null && !KNOWN_TYPES.includes(type)) {
    return Response.json(
      { error: `type must be one of: ${KNOWN_TYPES.join(', ')}`, received: type },
      { status: 400 }
    );
  }
  let limit;
  if (limitRaw !== null) {
    const n = Number(limitRaw);
    // ⛔ A LIMIT THAT CANNOT BE READ IS REFUSED, not quietly replaced with the
    // default. Silently serving a different page size than was asked for means
    // the caller cannot tell a short page from a narrow one.
    if (!Number.isFinite(n) || !Number.isInteger(n) || n < 1 || n > MAX_HIT_LIMIT) {
      return Response.json(
        { error: `limit must be a whole number between 1 and ${MAX_HIT_LIMIT}`, received: limitRaw },
        { status: 400 }
      );
    }
    limit = n;
  }

  // ⛔ ONE CLOCK FOR THE WHOLE PAYLOAD. Resolving `now` per read would let the
  // counts and the per-row expiry flags disagree across a second boundary, so an
  // indicator could render as armed in the table and lapsed in the summary.
  const now = new Date();

  const [indicators, hits, counts, coverage] = await Promise.all([
    listIndicators(pool, { type: type || undefined, now }),
    listRecentHits(pool, {
      indicatorId: indicatorId || undefined,
      deviceId: deviceId || undefined,
      limit,
    }),
    getIndicatorCounts(pool, { now }),
    getHitCoverage(pool, { indicatorId: indicatorId || undefined }),
  ]);

  const armed = describeArmedState({
    total: counts.total,
    enabled: counts.enabled,
    expired: counts.expired,
    now,
  });

  // ⛔ NO SUMMARY OVER AN UNREADABLE LIST. `summariseHits([])` would answer with
  // zeros, and a zero here is the claim "nothing matched" — the exact
  // substitution of a failed read for a measurement this feature cannot afford,
  // because zero hits is also its ordinary healthy state.
  let hitSummary = null;
  if (hits.ok) {
    // ⛔ THE WHOLE RESULT, NOT JUST THE ROWS. `summariseHits` reads a
    // `truncated` boolean off an object it is handed, so passing the rows alone
    // would withhold the one fact only this route knows — that the list was
    // cut — and leave the engine reporting `truncated: null` beside a summary
    // computed from a partial list.
    const base = summariseHits(hits);
    hitSummary = {
      ...base,
      // ⛔ TRUNCATION IS THE **OR**, never the engine's view alone. The engine
      // sees only the rows it was handed; this route is what knows the list was
      // cut. Monotone toward disclosure: a summary can say a complete list was
      // truncated and cost a sentence, and can never say a truncated list was
      // complete, which costs the operator the belief that they have finished.
      truncated: base && base.truncated === true ? true : hits.truncated === true,
    };
  }

  return Response.json({
    // the vocabulary and the two sentences, from the engine
    types: INDICATOR_TYPE_META,
    severities: SEVERITIES,
    claim: WATCHLIST_CLAIM,
    absence: ABSENCE_CLAIM,
    // the reads, each carrying its own failure
    indicators,
    hits,
    counts,
    coverage,
    // the derived statements
    armed,
    hitSummary,
    coverageNote: coverageNote({
      hostnameDevices: coverage.hostnameDevices,
      ipDevices: coverage.ipDevices,
      totalDevices: coverage.totalDevices,
    }),
    filters: {
      indicatorId: indicatorId || null,
      deviceId: deviceId || null,
      type: type || null,
      limit: limit === undefined ? null : limit,
    },
  });
}

export async function POST(request) {
  const session = await getServerSession(authOptions);
  // ⛔ RBAC FIRST. See the header: authorisation outranks billing, and this
  // guard fails closed where the one below it fails open.
  if (!can(session, MANAGE_DEVICES)) return forbiddenResponse(MANAGE_DEVICES);

  const licenceBlock = await licenceBlockForWrite(pool);
  if (licenceBlock) return Response.json(licenceBlock.body, { status: licenceBlock.status });

  const body = await request.json().catch(() => null);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return Response.json({ error: 'a JSON object body is required' }, { status: 400 });
  }

  // ⛔ `actorOf(session)` IS THE ONLY AUTHOR. `body.created_by`/`body.createdBy`
  // are never read, here or in the data layer.
  const result = await createIndicator(pool, body, actorOf(session));

  if (result.conflict) {
    // ⛔ 409, NOT 500. A duplicate value is a fact about the watchlist, not a
    // fault, and the message names the row that already holds it because the
    // collision is on the NORMALISED value — two different spellings of one
    // indicator land here, so quoting the operator's own text back would read
    // as a bug.
    return Response.json(
      { error: result.error, conflict: true, existing: result.existing || null },
      { status: 409 }
    );
  }
  if (!result.ok) {
    // A validation refusal is the caller's input; anything else is ours.
    const status = result.errors ? 400 : 500;
    return Response.json({ error: result.error, errors: result.errors || null }, { status });
  }

  // ⛔ AFTER the write, and it never changes the outcome: `logActivity` is
  // documented never to throw, and a failure to record an audit line must not
  // undo an indicator that is already on the watchlist.
  await logActivity(pool, {
    actor: actorOf(session) || 'unknown',
    action: 'indicator_created',
    detail: `${body.type || 'indicator'} ${body.value || ''}`.trim(),
  });

  return Response.json({ ok: true, id: result.id }, { status: 201 });
}
