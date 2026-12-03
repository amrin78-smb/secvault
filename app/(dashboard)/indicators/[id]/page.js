import Link from 'next/link';
import { getServerSession } from 'next-auth';
import { authOptions } from '../../../api/auth/[...nextauth]/route';
import { pool } from '../../../../lib/db';
import { can, roleOf, VIEW_LOG_SEARCH, MANAGE_DEVICES } from '../../../../lib/rbac';
import NoAccess from '../../../../components/ui/NoAccess';
import PageHeader from '../../../../components/ui/PageHeader';
import EmptyState from '../../../../components/ui/EmptyState';
import IndicatorDetail from '../../../../components/indicators/IndicatorDetail';
import IndicatorCoverageNote, {
  coverageErrors,
} from '../../../../components/indicators/IndicatorCoverageNote';
import {
  indicatorExpiry,
  HITS_UNREADABLE_REASON,
} from '../../../../components/indicators/indicatorRows';
import {
  WATCHLIST_CLAIM,
  ABSENCE_CLAIM,
  MATCH_SERIES_DEFAULT_DAYS,
  buildMatchSeries,
  summariseMatchAxis,
  summariseHits,
  coverageNote,
  deleteRefusal,
} from '../../../../lib/engines/indicatorWatchlist';
import {
  getIndicatorById,
  getMatchSeries,
  getArmedCounts,
  getMatchesByFirewall,
  getMatchesByField,
  getObservedValues,
  listRecentHits,
  getHitCoverage,
} from '../../../../lib/engines/indicatorWatchlistData';

export const dynamic = 'force-dynamic';

// /indicators/[id] — ONE indicator: what it is, what it has found, where, on
// which matching axis, and the two things an operator can do about it.
//
// ⛔ WHY THIS ROUTE EXISTS. v2.241.0 gave the watchlist a surface and v2.242.0
// made that surface honest at fleet scale — and neither let anybody look at a
// single indicator. The user's words were "We also need better visualization of
// the indicators and match and capability to drill down … Now i cant really see
// anything": on production that list is 1,266 rows of which FIVE have ever
// matched, so the only screen that existed was 1,261 rows of noise around the
// five that mattered, with no way into any of them.
//
// ⛔ VISUALISATION WAS NEVER IN ANY PHASE OF THE PROPOSAL, AND THAT IS RECORDED
// RATHER THAN DRESSED UP AS A DEFERRAL. Phase 4 is the retro sweep, Phase 5 is
// the free feeds, and Phase 3's own "deliberately did NOT do" list names a
// work-queue source, an outbound alert type and the sweep — and says nothing
// about charts or a detail page. See `.ai-codex/roadmap.md` row 83.
//
// ── ⛔ RBAC ────────────────────────────────────────────────────────────────
//
// ⛔ THE GUARD IS FIRST AND FAILS CLOSED, AND NOTHING IS READ ABOVE IT — not
// `params`, not the database. `indicator_hits` carries `src_user`, `src_ip`,
// `dst_ip` and the hostname that was contacted, and this page renders MORE of
// it than the list does: every distinct value this indicator matched, and every
// firewall that saw it. Read is `view_log_search`, write is `manage_devices`,
// and the refusal copy is the list page's own, word for word, because an
// operator refused on one and not the other would read the difference as a bug.
//
// ⛔ AND IT IS CLASSIFIED `blocked` IN `lib/deviceScopeCoverage.js`, with its
// parent page and both API routes. That is the default-deny ANSWER and not a
// TODO: a hit whose `device_id` is NULL is a real grain member (an unmanaged
// sender), so a scoped account may not be shown unattributed hits either —
// the sender may be a firewall outside its scope.
//
// ── ⛔ THE TWO ANSWERS AN ID CAN GIVE, AND THEY ARE NOT THE SAME FACT ───────
//
// `getIndicatorById` answers `{ok: true, row: null}` for a WELL-FORMED id that
// is not on the watchlist, and `{ok: false, error}` when it could not look —
// which includes a MALFORMED id, because `$2::uuid` raises 22P02 and that lands
// in the catch. The data layer states why it refuses to pre-judge uuid shape in
// JS: it does not manufacture verdicts it did not measure.
//
// So this page words them apart:
//   · `ok: true, row: null` -> an EmptyState saying the indicator is not on the
//     watchlist. The precedent is `/compliance/controls/[slug]`: a curated list
//     legitimately loses entries while links to them survive, and a 404 or a
//     crash would make a removed indicator indistinguishable from a broken
//     product. It is NOT a 404 and NOT a throw.
//   · `ok: false`           -> a read-failure panel. Telling an operator an
//     indicator had been removed because a query timed out is this codebase's
//     signature bug with a URL attached.
//
// ── ⛔ WHAT THE PAGE READS, AND WHY EACH READ IS SEPARATE ──────────────────
//
// ⛔ NO READ IS DERIVED FROM ANOTHER. The series, the two breakdowns, the
// observed values and the hit list each answer a different question at a
// different grain, each reports its own failure, and each failure is rendered
// as that read's own gap rather than as a page-wide error. A page that
// collapsed them would render one broken query as five em-dashes, which passes
// every gate in this repository.
//
// ⛔ AND EVERY ONE OF THEM IS HANDED TO THE ENGINE AS THE WHOLE READ RESULT,
// NEVER AS `.rows`. `{ok: false, rows: []}` is what a failed read looks like
// here, so `buildMatchSeries({rows: read.rows, …})` over a window that WAS
// watched yields a run of `watched: 0` cells — fabricated measured zeros, drawn
// as columns standing on the axis — where the whole object yields `unreadable`.
// Measured by the engine's own suite; the identical rule already governs
// `summariseHits` and `summariseSources` on the list page.

const SUBTITLE =
  'One indicator: what it is, what it has matched, which firewall saw it, and on which '
  + 'matching axis. The raw logs behind a match expire; the record of it does not.';

const BREADCRUMB_STYLE = { fontSize: 'var(--text-sm)' };

const NOTE_STYLE = {
  margin: 0,
  fontSize: 'var(--text-sm)',
  lineHeight: 1.5,
  maxWidth: '82ch',
};

/**
 * The refusal, identical to the list page's.
 *
 * ⛔ A plain function called imperatively, never a component defined inside a
 * component (CLAUDE.md's first React Critical Rule).
 */
function refusal(session) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <PageHeader title="Indicator" />
      <NoAccess
        role={roleOf(session)}
        what="Indicators"
        detail={
          'A recorded indicator match carries the source address, the user the '
          + 'firewall reported and the hostname or address that was contacted. '
          + 'That is the same unredacted log data as Log search, so it is '
          + 'limited to Admin and Super Admin.'
        }
      />
    </div>
  );
}

export default async function IndicatorDetailPage({ params } = {}) {
  // ⛔ RBAC FIRST. No session, an unknown role and a legacy role all resolve to
  // no capabilities, so all three land here — and `params` is not read above
  // this line, so a refused render issues ZERO reads and discloses nothing,
  // not even whether the id exists.
  const session = await getServerSession(authOptions);
  if (!can(session, VIEW_LOG_SEARCH)) return refusal(session);

  const canWrite = can(session, MANAGE_DEVICES);
  // ⛔ ONE `now` FOR THE WHOLE RENDER, so the expiry verdict, the armed state
  // and the series window cannot disagree with each other.
  const now = new Date();

  const id = typeof params?.id === 'string' ? decodeURIComponent(params.id) : '';

  // ⛔ THE LOOKUP RUNS ALONE AND FIRST. Everything below it is keyed on this
  // indicator, so firing those reads before knowing the id resolves would spend
  // six aggregates to render "not on the watchlist".
  const found = await getIndicatorById(pool, id, { now });

  if (found && found.ok === false) {
    // ⛔ A FAILED LOOK IS NEVER "NOT ON THE WATCHLIST". A malformed id arrives
    // here too (22P02 from the `::uuid` cast), which is why the sentence names
    // BOTH causes rather than guessing which one applies: the next step differs
    // — check the link, or check the database.
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
        <PageHeader
          eyebrow={<Link href="/indicators" style={BREADCRUMB_STYLE}>Indicators</Link>}
          title="This indicator could not be read"
          subtitle={SUBTITLE}
        />
        <EmptyState
          title="SecVault could not look this indicator up"
          message={
            (found.error ? `${found.error}. ` : '')
            + 'This is a fault to investigate, not a statement that the indicator is not on '
            + 'the watchlist. Either the lookup failed, or the identifier in this link is not '
            + 'a valid one — both come back the same way, because SecVault asks the database '
            + 'rather than judging the identifier itself.'
          }
        />
        <p style={NOTE_STYLE}>
          <Link href="/indicators">Back to the watchlist</Link>
        </p>
      </div>
    );
  }

  if (!found || found.row === null || found.row === undefined) {
    // ⛔ A MEASURED ABSENCE. The statement ran against a primary key and matched
    // nothing, which is a fact about the ID rather than about the database — and
    // an indicator can legitimately be deleted while a link to it survives.
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
        <PageHeader
          eyebrow={<Link href="/indicators" style={BREADCRUMB_STYLE}>Indicators</Link>}
          title="Not on the watchlist"
          subtitle={SUBTITLE}
        />
        <EmptyState
          title="No indicator with this identifier is on the watchlist"
          message={
            'The lookup succeeded and matched nothing, so this identifier names no indicator '
            + 'SecVault currently watches. An indicator can be removed while links to it '
            + 'survive, so a link that worked before can legitimately land here. This says '
            + 'nothing about what reached the fleet — it is a statement about the watchlist.'
          }
        />
        <p style={NOTE_STYLE}>
          <Link href="/indicators">Back to the watchlist</Link>
        </p>
      </div>
    );
  }

  const row = found.row;

  // ⛔ THE WINDOW IS THE ENGINE'S DEFAULT AND IS NOT A URL PARAMETER. A window
  // control is worth having and is deliberately not in this release: the
  // caption states the window it drew, so a fixed 30 days cannot be mistaken
  // for all of history, and `MATCH_SERIES_MAX_DAYS` (365, the retention window)
  // is the ceiling a future control would clamp to. Tracked as a follow-up
  // rather than half-built.
  const days = MATCH_SERIES_DEFAULT_DAYS;

  const [seriesRead, armedRead, byFirewallRead, byFieldRead, observed, hitRead, coverageRead] =
    await Promise.all([
      getMatchSeries(pool, { days, indicatorId: row.id, now }),
      // ⛔ THE FLEET RAMP, ON A PER-INDICATOR PAGE, DELIBERATELY. The sentence
      // it feeds is explicitly about "today's watchlist placed back on the
      // calendar", which is a fleet fact and true here. Omitting it would make
      // `watchlistSentence` report that the figure COULD NOT BE PLACED — a
      // claim of inability where the real answer is simply a fleet-level one.
      getArmedCounts(pool, { days, now }),
      getMatchesByFirewall(pool, { indicatorId: row.id }),
      getMatchesByField(pool, { indicatorId: row.id }),
      getObservedValues(pool, { indicatorId: row.id }),
      listRecentHits(pool, { indicatorId: row.id }),
      getHitCoverage(pool, {}),
    ]);

  // ⛔ EVERY FAILED READ IS BANNERED, NEVER SWALLOWED. Each panel below also
  // renders its own gap, which is the honest local statement; this line is what
  // stops a reader having to notice five separate em-dashes to learn that
  // something is broken.
  const errors = [];
  if (seriesRead && seriesRead.ok === false) {
    errors.push(seriesRead.error || 'The daily match history could not be read.');
  }
  if (armedRead && armedRead.ok === false) {
    errors.push(armedRead.error || 'How many indicators were on the watchlist could not be read.');
  }
  if (byFirewallRead && byFirewallRead.ok === false) {
    errors.push(byFirewallRead.error || 'The by-firewall breakdown could not be read.');
  }
  if (byFieldRead && byFieldRead.ok === false) {
    errors.push(byFieldRead.error || 'The by-field breakdown could not be read.');
  }
  if (observed && observed.ok === false) {
    errors.push(observed.error || 'The values this indicator matched could not be read.');
  }
  if (hitRead && hitRead.ok === false) {
    errors.push(hitRead.error || HITS_UNREADABLE_REASON);
  }
  // ⛔ THE COVERAGE READ WAS THE ONE READ ON THIS PAGE NOBODY BANNERED, AND IT
  // IS THE READ THAT BOUNDS EVERY OTHER FIGURE ON IT. Every test above is `ok
  // === false`; `getHitCoverage` has no `ok` and no `error` — it returns null
  // figures and pushes the cause into an `errors` ARRAY — so the comment above
  // claiming "EVERY FAILED READ IS BANNERED" was false for exactly the one
  // whose failure matters most here: this is the screen where an operator reads
  // "no match recorded" about ONE indicator, and the coverage figures are the
  // only thing standing between that and an all-clear. A failed coverage query
  // rendered as two em-dashes inside the panel and nothing else.
  // ⛔ ONE DEFINITION, SHARED WITH THE LIST PAGE. `coverageErrors()` lives in
  // the panel that owns the caveat, so the two pages cannot describe one fault
  // in two ways to an operator who clicked from one to the other.
  errors.push(...coverageErrors(coverageRead));

  // ⛔ `watchedSince` IS THIS INDICATOR'S OWN `created_at`, NOT THE FLEET'S
  // EARLIEST. The boundary is per-series by contract: an indicator added
  // yesterday was not being matched a week ago however long the watchlist has
  // existed, and borrowing the fleet boundary would mark twenty-nine days as
  // measured zeros it never measured.
  // ⛔ AN ABSENT `createdAt` LEAVES IT NULL, which the engine turns into
  // `unreadable` days rather than into "always watched" — the honest direction,
  // because with no boundary nothing makes an empty day a measured zero.
  const series = buildMatchSeries({
    // ⛔ THE WHOLE READ, NEVER `seriesRead.rows`. See the header.
    rows: seriesRead,
    armedCounts: armedRead,
    watchedSince: row.createdAt,
    days,
    now,
  });

  const byFirewall = summariseMatchAxis(byFirewallRead, { axis: 'firewall' });
  const byField = summariseMatchAxis(byFieldRead, { axis: 'field' });

  const hits = hitRead && hitRead.ok ? hitRead.rows : null;
  // ⛔ A FAILED READ GETS NO SUMMARY. `summariseHits([])` is a MEASURED
  // "nothing recorded"; handing it the rows of a read that failed manufactures
  // exactly that. The WHOLE read object goes in, because `truncated` is
  // measured by the data layer and is read off the result.
  const hitSummary = hits === null ? null : summariseHits(hitRead);

  const coverage = coverageNote({
    hostnameDevices: coverageRead ? coverageRead.hostnameDevices : null,
    ipDevices: coverageRead ? coverageRead.ipDevices : null,
    totalDevices: coverageRead ? coverageRead.totalDevices : null,
  });

  // ⛔ THE SAME TWO VERDICTS THE LIST PAGE RESOLVES, AGAINST THE SAME SINGLE
  // `now`, so the detail page and the table can never show one indicator in two
  // different states. The delete verdict is the ENGINE'S, so the button and the
  // API cannot disagree about why.
  // ⛔ BOTH COUNTS, FOR THE REASON THE LIST PAGE RECORDS IN FULL. `hitRows` is
  // the grain-row count the `ON DELETE RESTRICT` foreign key fires on; `hitCount`
  // is the SUM of matches. `deleteRefusal` takes `hitCount` as a legacy ALIAS for
  // `hitRows`, so passing the sum alone printed it as a row count — measured on
  // production 2026-12-02, 9 rows carrying 5,511 matches read as "5511 rows of
  // recorded evidence" (re-measured 2026-12-03: 10 rows / 17 matches, so the
  // magnitude is dated and the defect is not — see the list page's note).
  // The gate was always right and only the figure was wrong, which is
  // why no assertion about `allowed` could see it.
  // ⛔ `hitCount` IS STILL PASSED so an absent `hitRows` degrades to the previous
  // behaviour rather than to a permitted delete.
  const indicator = {
    ...row,
    expiry: indicatorExpiry(row.expiresAt, now),
    deleteVerdict: deleteRefusal({
      hitRows: row.hitRows,
      hitMatches: row.hitCount,
      hitCount: row.hitCount,
    }),
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      {/* ⛔ THE BREADCRUMB IS `PageHeader`'s EXISTING `eyebrow`, not headings.
          It renders above the h1, so "exactly one h1 per page" is untouched —
          a breadcrumb built out of headings would break the document outline
          it exists to clarify. */}
      <PageHeader
        eyebrow={<Link href="/indicators" style={BREADCRUMB_STYLE}>Indicators</Link>}
        title={row.value || 'Indicator'}
        subtitle={SUBTITLE}
      />

      {errors.length > 0 && (
        <div className="notice-row" style={{ color: 'var(--tint-warn-fg)' }}>
          {errors.join(' · ')}
        </div>
      )}

      {/* ⛔ THE COVERAGE CAVEAT IS ON THIS PAGE TOO, AND IT IS NOT DUPLICATION
          FOR ITS OWN SAKE. This is the screen where an operator reads "no match
          recorded" about ONE indicator, which is the single most misreadable
          figure in the feature: only some firewalls forward hostname-bearing
          logs, and Palo Alto records no URL row for a plain-allowed request.
          The two axes are stated separately and never averaged —
          `coverageNote().blended` is permanently null and a test pins it. */}
      <IndicatorCoverageNote coverage={coverage} claim={WATCHLIST_CLAIM} />

      <IndicatorDetail
        indicator={indicator}
        series={series}
        byFirewall={byFirewall}
        byField={byField}
        observed={observed}
        hits={hits}
        hitSummary={hitSummary}
        absenceClaim={ABSENCE_CLAIM}
        canWrite={canWrite}
      />
    </div>
  );
}
