import { getServerSession } from 'next-auth';
import { authOptions } from '../../api/auth/[...nextauth]/route';
import { pool } from '../../../lib/db';
import { can, roleOf, VIEW_LOG_SEARCH, MANAGE_DEVICES } from '../../../lib/rbac';
import NoAccess from '../../../components/ui/NoAccess';
import PageHeader from '../../../components/ui/PageHeader';
import KpiRow from '../../../components/ui/KpiRow';
import StatCard from '../../../components/ui/StatCard';
import NotMeasured from '../../../components/ui/NotMeasured';
import IndicatorTable from '../../../components/indicators/IndicatorTable';
import IndicatorHitList from '../../../components/indicators/IndicatorHitList';
import IndicatorCoverageNote from '../../../components/indicators/IndicatorCoverageNote';
import IndicatorSources from '../../../components/indicators/IndicatorSources';
import IndicatorFilters from '../../../components/indicators/IndicatorFilters';
import {
  normaliseIndicatorRow,
  indicatorExpiry,
  armedStateColor,
  HITS_UNREADABLE_REASON,
} from '../../../components/indicators/indicatorRows';
import {
  INDICATOR_TYPE_META,
  SEVERITIES,
  WATCHLIST_CLAIM,
  ABSENCE_CLAIM,
  INDICATOR_STATES,
  MATCHED_FILTERS,
  NO_SOURCE,
  INDICATOR_PAGE_SIZES,
  describeArmedState,
  summariseHits,
  summariseSources,
  resolveIndicatorQuery,
  coverageNote,
  deleteRefusal,
} from '../../../lib/engines/indicatorWatchlist';
import {
  listIndicators,
  listIndicatorSources,
  listRecentHits,
  getIndicatorCounts,
  getHitTotals,
  getHitCoverage,
} from '../../../lib/engines/indicatorWatchlistData';
import { resolveIndicatorWindow, describeStalePage } from '../../../lib/engines/indicatorWindow';

export const dynamic = 'force-dynamic';

// /indicators — the indicator watchlist, matched at INGEST.
//
// ⛔ WHY THIS ROUTE EXISTS. The matcher has been shipped and verified on
// production since v2.238.0 and NO OPERATOR COULD USE IT: nothing under app/ or
// components/ touched `threat_indicators` or `indicator_hits`, so an indicator
// could only be added by hand-written SQL and a recorded match could only be
// read by hand-written SQL. A capability nobody can reach is not a capability.
//
// ⛔ WHAT IT IS FOR, MEASURED. Asked "has anything on this fleet contacted
// <domain>", SecVault's only answer was a sweep of `syslog_events.url_hostname`,
// which has no index and no rollup: 4m15s to 10m+ PER DAY of history, abandoned
// after 2 of 51 days on 2026-11-27. And the question becomes permanently
// unanswerable, because `url_hostname` dies with its partition. A recorded match
// is ~150 bytes and permanent, so history accumulates from the day the list
// exists.
//
// ⛔ THE PAGE REFUSES ON ITS OWN, NOT ONLY IN THE SIDEBAR. `indicator_hits`
// carries `src_user`, `src_ip`, `dst_ip` and `observed_value` — usernames,
// internal addresses and visited URLs, which is the most personally identifying
// data SecVault holds and the same reason /logs is gated. Hiding the nav entry
// stops discovery; it does nothing about a bookmark, a pasted link, or a URL
// typed from memory, and a hidden entry whose URL still works is decoration
// rather than a boundary.
//
// ⛔ READ IS `view_log_search`; WRITE IS `manage_devices`. The write capability
// follows the closest curation surface in the product — the CVE advisory
// conditions editor — rather than inventing a tenth capability for one table.
// The RBAC guard is FIRST and fails closed. There is no licence guard on this
// page: monitoring runs in every licence state, and a watchlist is monitoring.
//
// ── ⛔ THE TWO DEFECTS v2.242.0 FIXED, BOTH MEASURED ON PRODUCTION ──────────
//
// ⛔ 1. THE TABLE WAS SILENTLY TRUNCATED AT 500 ROWS, MEASURED AGAINST 1,267.
// `listIndicators` has always MEASURED `truncated` — it selects `limit + 1` and
// reports whether the limit bit — and this page never read it, so a reader met
// 500 rows of a 1,267-row watchlist with 767 invisible and nothing on screen
// saying so. CLAUDE.md names that as the more insidious half of the pair: "a
// truncated list looks COMPLETE … the operator works to the bottom and believes
// they are finished." It is now PAGINATED with an EXACT total from
// `count(*) OVER ()`, and the range and the truncation flag are both handed to
// the shared `Pagination` control. ⛔ STILL LIVE: the defect is keyed on the
// list exceeding 500, and the watchlist is 1,266 rows today.
//
// ⛔ 2. THREE HEADLINE TILES WERE WHOLE-TABLE QUESTIONS ANSWERED FROM A SAMPLE.
// "Indicators that matched", "Firewalls with a match" and "Matches recorded"
// came from `summariseHits(hitRead)` — the newest 200 rows of a 405-row
// `indicator_hits` table, measured 2026-12-02 — and were printed as totals,
// where the true figures were 6 indicators / 9 firewalls / 5,512 matches. They
// now come from `getHitTotals`, ONE aggregate over the whole table: no LIMIT
// and no sample.
// ⛔ THE SAMPLE NO LONGER BITES ON THIS FLEET AND THAT DOES NOT RETIRE THE FIX.
// The Phase 3 verification plant (396 of those 405 rows) was deleted from
// production later the same day, leaving 9 hit rows — below the 200 limit — so
// the defect is now LATENT rather than live. It returns the moment recorded
// matches accumulate past 200 rows again, which on a 1,265-entry Tor exit feed
// is a matter of time. It only ever UNDER-reports, which on this surface is the
// direction that reads as an all-clear.
//
// ⛔ THE SUMMARY FIGURES ARE COMPUTED OVER THE UNFILTERED SET, ALWAYS.
// `getIndicatorCounts`, `getHitTotals`, `getHitCoverage` and
// `listIndicatorSources` take no filter at all, so no filter applied to the
// table beneath them can narrow them — and the table says so in words when it
// is filtered to nothing. A filter that silently moved the headline would be a
// filter becoming an all-clear, which is the rule /work already states.

const SECTION_HEADING = {
  margin: 0,
  fontSize: 'var(--text-lg)',
  fontWeight: 600,
  color: 'var(--text-primary)',
};

const SUBTITLE =
  'Addresses and hostnames matched against every event as it arrives, with each '
  + 'match recorded permanently. The raw logs behind a match expire; the record '
  + 'of it does not.';

const FOOTNOTE = {
  margin: 0,
  fontSize: 'var(--text-sm)',
  lineHeight: 1.5,
};

/**
 * A headline figure, or the em-dash that says it was not measured.
 *
 * ⛔ A plain function called imperatively — never a component defined inside a
 * component (CLAUDE.md's first Critical Rule). And `null` is the ONLY input that
 * produces an em-dash: a real `0` is a real, earned zero and prints as one.
 */
function figure(n, reason) {
  if (n === null || n === undefined) return <NotMeasured reason={reason} />;
  return n;
}

/**
 * ⛔ "ARMED" IS NOT "ENABLED", AND THE FIRST DRAFT OF THIS TILE CONFLATED THEM.
 * `getIndicatorCounts` reports `enabled` (the `is_enabled` flag), `expired`
 * (expired AMONG the enabled) and `armed` (enabled and not expired) separately.
 * A tile labelled "Armed" showing `enabled` over-reports by exactly the number
 * of indicators that are switched on and past their expiry — and the sentence
 * directly beneath it, which comes from `describeArmedState`, would correctly
 * say none of them is being matched. Two figures disagreeing on one screen,
 * which is the defect this product spends most of its guards on.
 *
 * ⛔ IT IS NEVER DERIVED HERE. `enabled - expired` is the engine's own
 * definition of armed and re-deriving it would be a second opinion that drifts.
 * An absent `armed` is NOT MEASURED — the honest answer, since `enabled` is a
 * different fact and printing it under this label is the over-report above.
 */
function armedCount(counts) {
  const n = counts.armed;
  return n === null || n === undefined ? null : n;
}

/** `N enabled of M on the list · K expired`, each absent figure named rather than skipped. */
function armedSub(counts) {
  const say = (v) => (v === null || v === undefined ? 'an unreadable number' : v);
  return `${say(counts.enabled)} enabled of ${say(counts.total)} on the list `
    + `· ${say(counts.expired)} enabled but expired`;
}

/**
 * ⛔ WHY THE HIT TOTALS ARE READ OFF `getHitTotals` AND NOT OFF ITS `error`.
 * That read answers with every figure `null` and an `error` string rather than
 * throwing, so a caller testing `if (totals)` would sail straight past a failed
 * read into four confident zeros. Each tile therefore tests its OWN figure for
 * null — the discipline `figure()` already enforces — and the error is
 * bannered separately.
 */
function hitFigure(totals, key) {
  if (!totals) return null;
  const v = totals[key];
  return v === null || v === undefined ? null : v;
}

// ⛔ THE PROPS OBJECT IS DEFAULTED, AND THAT IS NOT DEFENSIVE NOISE. Next always
// passes one, but a bare `{ searchParams }` destructure THROWS on `undefined` —
// which is how the page's own surface harness calls it, and a page that cannot
// be rendered without a query string cannot be rendered by anything that does
// not know it needs one. `resolveIndicatorQuery` already treats every absent
// parameter as absent, so no-arguments is a legitimate first page.
export default async function IndicatorsPage({ searchParams } = {}) {
  // ⛔ RBAC FIRST, AND IT FAILS CLOSED. No session, an unknown role and a legacy
  // role all resolve to no capabilities, so all three land here. ⛔ NOTHING IS
  // READ ABOVE THIS LINE — not the query string and not the database — which is
  // the property tests/indicatorSurface.test.js asserts from the other side: a
  // refused render must issue ZERO reads.
  const session = await getServerSession(authOptions);
  if (!can(session, VIEW_LOG_SEARCH)) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
        <PageHeader title="Indicators" />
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

  const canWrite = can(session, MANAGE_DEVICES);
  // ⛔ ONE `now` FOR THE WHOLE RENDER. Every row's expiry and the armed-state
  // sentence are evaluated against the same instant, so the sentence cannot
  // disagree with the table it sits above.
  const now = new Date();

  // ⛔ EVERY PARAMETER IS NAMED HERE RATHER THAN THE WHOLE `searchParams` OBJECT
  // BEING FORWARDED, AND THAT IS A GUARD RATHER THAN A STYLE. `resolveIndicatorQuery`
  // reads its keys off whatever object it is handed, so handing it this one
  // directly would leave the page's source carrying NO `searchParams?.x` read at
  // all — and tests/urlFilters.test.js walks exactly those, requiring each to be
  // one of IndicatorFilters' own filter defs or a declared non-filter. A page
  // that reads its parameters through a helper is invisible to that guard, which
  // is the "a page which forgets to join it is covered by NOTHING" case one step
  // further on. Listing them makes the set this page honours checkable.
  const query = resolveIndicatorQuery({
    q: searchParams?.q,
    type: searchParams?.type,
    state: searchParams?.state,
    source: searchParams?.source,
    matched: searchParams?.matched,
    page: searchParams?.page,
    limit: searchParams?.limit,
  });

  const [window, hitRead, counts, hitTotals, coverageRead, sourcesRead] = await Promise.all([
    // ⛔ THE WINDOW RESOLVER OWNS THE STALE-PAGE CASE AND IS HANDED THE READ
    // RATHER THAN THE POOL — see lib/engines/indicatorWindow.js. An exact total
    // comes from `count(*) OVER ()`, which rides on a ROW, so a bookmarked
    // `?page=40` past the end returns `{rows: [], total: null}` and would have
    // rendered "No indicator has been added" over 1,267 armed indicators.
    resolveIndicatorWindow({
      read: (opts) => listIndicators(pool, opts),
      query,
      now,
    }),
    listRecentHits(pool, {}),
    getIndicatorCounts(pool, { now }),
    getHitTotals(pool),
    getHitCoverage(pool, {}),
    listIndicatorSources(pool, { now }),
  ]);

  const indicatorRead = window.read;

  // ⛔ A FAILED READ IS BANNERED, NEVER SWALLOWED, AND NEVER RENDERED AS AN
  // EMPTY LIST. "Nobody has added an indicator" and "the watchlist could not be
  // read" are opposite facts; collapsing them is this codebase's signature bug
  // aimed at the one output the feature has. ⛔ EVERY READ ON THE PAGE IS IN
  // HERE, including the two v2.242.0 added: a read whose failure is invisible
  // renders as an em-dash and passes every gate in the repo.
  const errors = [];
  if (indicatorRead && indicatorRead.ok === false) {
    errors.push(indicatorRead.error || 'The watchlist could not be read.');
  }
  if (hitRead && hitRead.ok === false) {
    errors.push(hitRead.error || HITS_UNREADABLE_REASON);
  }
  if (sourcesRead && sourcesRead.ok === false) {
    errors.push(sourcesRead.error || 'The watchlist could not be grouped by source.');
  }
  if (hitTotals && hitTotals.error) {
    errors.push(hitTotals.error);
  }

  const rawIndicators = window.rows;
  const hits = hitRead && hitRead.ok ? hitRead.rows : null;

  // ⛔ THE WHOLE READ RESULT IS HANDED TO `summariseHits`, NOT JUST ITS ROWS,
  // AND THAT IS NOT TIDINESS. `truncated` is MEASURED by the data layer — it
  // selects `limit + 1` rows and reports whether the limit bit — and the engine
  // reads it off the result object. Passing the bare array threw that
  // measurement away, so `truncated` came back `null` on every load and the hit
  // list permanently reported "completeness not measured" over a list whose
  // completeness had in fact been measured. Caught by rendering the page with
  // real data rather than by reading the call.
  //
  // ⛔ A FAILED READ STILL GETS NO SUMMARY. `summariseHits([])` is a MEASURED
  // "nothing recorded"; handing it the rows of a read that failed would
  // manufacture exactly that, which is why the branch stays.
  //
  // ⛔ AND SINCE v2.242.0 THIS SUMMARY DESCRIBES THE LISTED ROWS ONLY. It is
  // handed to `IndicatorHitList` and to nothing else; the tiles above take
  // `getHitTotals`, which is exact. Two figures for one label on one screen is
  // the defect this product spends most of its guards on, so the panel's own
  // wording is explicitly about the rows below it.
  const summary = hits === null ? null : summariseHits(hitRead);

  // ⛔ THE WHOLE `listIndicatorSources` RESULT, NEVER `.rows`. The engine
  // honours `ok: false`; handing it the rows of a failed read passes `[]`, which
  // summarises as a confident "no indicator has a source" — and the panel then
  // renders an empty table where it should render the sentence saying the
  // grouping could not be read.
  const sources = summariseSources(sourcesRead);

  const coverage = coverageNote({
    hostnameDevices: coverageRead ? coverageRead.hostnameDevices : null,
    ipDevices: coverageRead ? coverageRead.ipDevices : null,
    totalDevices: coverageRead ? coverageRead.totalDevices : null,
  });

  const armed = describeArmedState({
    total: counts ? counts.total : null,
    enabled: counts ? counts.enabled : null,
    expired: counts ? counts.expired : null,
    now,
  });

  // Each row carries the two verdicts the table must not re-derive: whether its
  // expiry has passed (against the single `now` above) and whether deleting it
  // is refused. ⛔ The delete verdict is the ENGINE'S, so the button and the API
  // cannot disagree about why; and where no verdict can be formed the button
  // stays enabled and the API remains the boundary, because a missing verdict
  // must not remove a capability.
  const indicators = rawIndicators === null ? null : rawIndicators.map((raw) => {
    const row = normaliseIndicatorRow(raw);
    return {
      ...raw,
      expiry: indicatorExpiry(row.expiresAt, now),
      deleteVerdict: deleteRefusal({ hitCount: row.hitCount }),
    };
  });

  // ⛔ `armed` IS CARRIED TOO, and it is the figure the tile prints — see
  // armedCount. The frozen contract names three figures; the data layer reports
  // a fourth, and an absent one degrades to NOT MEASURED rather than silently
  // falling back to `enabled`, which would over-report.
  const countsSafe = counts || { total: null, enabled: null, expired: null, armed: null };

  // ⛔ THE SENTENCE FOR A PAGE NUMBER THAT NO LONGER EXISTS, and it is rendered
  // ABOVE the table rather than inside it: the table's three empty states
  // describe the SET (unreadable / nothing added / filtered to nothing) and this
  // describes the REQUEST. Folding one into the other is how "page 40 is past
  // the end" became "the watchlist is empty".
  const staleNote = window.stale ? describeStalePage(window.stale) : null;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <PageHeader title="Indicators" subtitle={SUBTITLE} />

      {errors.length > 0 && (
        <div className="notice-row" style={{ color: 'var(--tint-warn-fg)' }}>
          {errors.join(' · ')}
        </div>
      )}

      <KpiRow cols={4}>
        <StatCard
          label="Armed"
          value={figure(
            armedCount(countsSafe),
            'SecVault could not read how many indicators are armed. It is not '
            + 'zero, and the enabled count beside it is a different figure.'
          )}
          unmeasured={armedCount(countsSafe) === null}
          sub={armedSub(countsSafe)}
        />
        {/* ⛔ ALL THREE OF THESE TILES READ `getHitTotals`, WHICH IS ONE
            AGGREGATE OVER THE WHOLE `indicator_hits` TABLE. Until v2.242.0 they
            were computed from `summariseHits` over the newest 200 rows and
            printed as totals — a whole-table question answered from a sample,
            under-reporting by construction. The sub-lines say what each figure
            counts so no reader has to assume the scope. */}
        <StatCard
          label="Indicators that matched"
          value={figure(hitFigure(hitTotals, 'distinctIndicators'), HITS_UNREADABLE_REASON)}
          unmeasured={hitFigure(hitTotals, 'distinctIndicators') === null}
          sub="have at least one recorded match, counted over every match ever recorded"
        />
        <StatCard
          label="Firewalls with a match"
          value={figure(hitFigure(hitTotals, 'distinctFirewalls'), HITS_UNREADABLE_REASON)}
          unmeasured={hitFigure(hitTotals, 'distinctFirewalls') === null}
          // ⛔ `count(DISTINCT device_id)` EXCLUDES NULL in PostgreSQL, which is
          // correct and is why the unattributed count is reported BESIDE it
          // rather than folded in: a match SecVault cannot attribute to a
          // managed firewall is not a firewall.
          sub={
            hitFigure(hitTotals, 'unattributed') === null
              ? 'reported this match; matches with no firewall are counted separately'
              : `reported a match · ${hitTotals.unattributed} match row(s) could not be `
                + 'attributed to a managed firewall'
          }
        />
        <StatCard
          label="Matches recorded"
          value={figure(hitFigure(hitTotals, 'totalMatches'), HITS_UNREADABLE_REASON)}
          unmeasured={hitFigure(hitTotals, 'totalMatches') === null}
          // ⛔ A RECORDED MATCH IS MEASURED EVIDENCE, so a non-zero figure is
          // allowed the risk vocabulary — in its contrast-safe form, because the
          // value is TEXT. ⛔ A ZERO IS NEVER GREEN: it is bounded by the
          // coverage caveat below and may not read as an all-clear.
          textColor={
            hitFigure(hitTotals, 'totalMatches') > 0 ? 'var(--tint-danger-fg)' : undefined
          }
          sub="events matching an indicator, since the list was armed"
        />
      </KpiRow>

      {/* ⛔ THE ARMED-STATE SENTENCE IS THE ENGINE'S, and its COLOUR is keyed on
          the engine's STATE rather than on how many indicators there are — a
          count that could not be read must say so and must be hueless, never
          read as "none". */}
      <p style={{ margin: 0, fontSize: 'var(--text-sm)', color: armedStateColor(armed && armed.state) }}>
        {armed && armed.sentence
          ? armed.sentence
          : 'The state of the watchlist could not be described. Read the figures '
            + 'above as covering an unknown part of the list.'}
      </p>

      {/* ⛔ THE COVERAGE CAVEAT, ON SCREEN AND IN WORDS. The proposal's own
          heading for it is "the caveat that must ship ON SCREEN, not in a
          comment". The two axes are stated separately and never averaged. */}
      <IndicatorCoverageNote coverage={coverage} claim={WATCHLIST_CLAIM} />

      {/* ⛔ THE SOURCES PANEL SITS ABOVE THE TABLE AND THAT IS THE WHOLE POINT.
          1,267 indicators in THREE sources is what an operator actually decides
          about — nobody manages 1,265 Tor exit nodes individually — so this is
          the collapse, at the grain curation happens at. It is a different VIEW
          of the same rows and never a filter over them: each row LINKS into the
          full list narrowed to that source, and nothing is hidden. */}
      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING}>Where these indicators came from</h2>
        <IndicatorSources summary={sources} claim={WATCHLIST_CLAIM} />
      </section>

      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING}>The watchlist</h2>

        {/* ⛔ THE SOURCE OPTIONS COME FROM THE READ, so the control cannot offer
            a source no indicator carries — and `summary.sources` is handed over,
            never the raw read, because a failed grouping must leave the select
            empty rather than claiming there are no sources. */}
        <IndicatorFilters
          types={INDICATOR_TYPE_META}
          states={INDICATOR_STATES}
          matchedFilters={MATCHED_FILTERS}
          sources={sources.unreadable ? null : sources.sources}
          noSource={NO_SOURCE}
          unrecognised={query.unrecognised}
        />

        {staleNote && (
          <p style={{ ...FOOTNOTE, color: 'var(--tint-warn-fg)' }}>{staleNote}</p>
        )}

        {/* ⛔ SAID ON SCREEN WHEN A FILTER IS NARROWING THE TABLE BENEATH
            FIGURES THAT ARE NOT NARROWED. Every figure above this section is
            computed over the UNFILTERED watchlist; without this line a reader
            comparing "1,267 indicators" with a four-row table concludes one of
            them is wrong. */}
        {query.filtered && (
          <p style={{ ...FOOTNOTE, color: 'var(--text-muted)' }}>
            {query.appliedCount} filter(s) are narrowing this table. Every figure
            above it is computed over the whole watchlist and is not affected by
            anything here.
          </p>
        )}

        <IndicatorTable
          indicators={indicators}
          types={INDICATOR_TYPE_META}
          severities={SEVERITIES}
          canWrite={canWrite}
          total={window.total}
          page={window.page}
          pageSize={window.pageSize}
          pageSizes={INDICATOR_PAGE_SIZES}
          searchParams={searchParams}
          filtered={query.filtered}
          truncated={window.truncated}
        />
      </section>

      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING}>Recorded matches</h2>
        <IndicatorHitList hits={hits} summary={summary} absenceClaim={ABSENCE_CLAIM} />
      </section>
    </div>
  );
}
