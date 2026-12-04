import Link from 'next/link';
import { getServerSession } from 'next-auth';
import { authOptions } from '../../api/auth/[...nextauth]/route';
import { pool } from '../../../lib/db';
import { can, roleOf, VIEW_LOG_SEARCH, MANAGE_DEVICES } from '../../../lib/rbac';
import NoAccess from '../../../components/ui/NoAccess';
import PageHeader from '../../../components/ui/PageHeader';
import KpiRow from '../../../components/ui/KpiRow';
import StatCard from '../../../components/ui/StatCard';
import NotMeasured from '../../../components/ui/NotMeasured';
import EmptyState from '../../../components/ui/EmptyState';
import Table from '../../../components/ui/Table';
import TabBar from '../../../components/ui/TabBar';
import TimeAgo from '../../../components/ui/TimeAgo';
import { WRAP_CELL } from '../../../components/ui/tableStyles';
import IndicatorTable from '../../../components/indicators/IndicatorTable';
import IndicatorHitList from '../../../components/indicators/IndicatorHitList';
import IndicatorCoverageNote, {
  coverageErrors,
} from '../../../components/indicators/IndicatorCoverageNote';
import IndicatorSources from '../../../components/indicators/IndicatorSources';
import IndicatorFilters from '../../../components/indicators/IndicatorFilters';
import IndicatorMatchTrend from '../../../components/indicators/IndicatorMatchTrend';
import IndicatorMatchBreakdown from '../../../components/indicators/IndicatorMatchBreakdown';
import {
  normaliseIndicatorRow,
  indicatorExpiry,
  armedStateColor,
  COUNT_UNREADABLE_REASON,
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
  MATCH_SERIES_DEFAULT_DAYS,
  describeArmedState,
  summariseHits,
  summariseSources,
  resolveIndicatorQuery,
  coverageNote,
  deleteRefusal,
  buildMatchSeries,
  summariseMatchAxis,
  INGEST_STATES,
  indicatorIngestVerdict,
} from '../../../lib/engines/indicatorWatchlist';
import {
  listIndicators,
  listIndicatorSources,
  listRecentHits,
  getIndicatorCounts,
  getHitTotals,
  getHitCoverage,
  getMatchSeries,
  getArmedCounts,
  getMatchesByFirewall,
  getMatchesByField,
  getIndicatorIngestState,
} from '../../../lib/engines/indicatorWatchlistData';
import { resolveIndicatorWindow, describeStalePage } from '../../../lib/engines/indicatorWindow';
import { indicatorTabStrip, describeUnrecognisedTab } from '../../../lib/indicatorTabs';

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
//
// ── ⛔ THREE TABS, AND WHAT IS DELIBERATELY NOT TAB-LOCAL ───────────────────
//
// ⛔ MEASURED BEFORE: 6,167px — 6.9 screens at 900px — of ten stacked sections
// and 21 paragraphs, 75% of the text prose, on the real markup against the real
// globals.css at a 1200px container with production-shaped fixtures. The page is
// called "Indicators" and the list of indicators began on SCREEN FOUR; the
// sources panel, which exists to make 1,266 rows readable, sat 2,349px down. The
// sections were each defensible; there were simply ten of them answering three
// different questions. `lib/indicatorTabs.js` holds the split as DATA.
//
// ⛔ THE HEADER, THE ERROR BANNER, THE FOUR TILES AND THE ARMED SENTENCE RENDER
// ABOVE THE STRIP ON EVERY TAB, AND ALL ELEVEN READS RUN ON EVERY TAB. That is
// the one new hazard tabs create and the whole reason this is written down. A
// banner rendered only on the tab owning the broken widget is a failure
// invisible from the other two — this codebase's signature bug wearing a tab.
// And reading per-tab would make it structurally impossible to report: a read
// that never ran cannot fail, so "the watchlist could not be read" would stop
// being said to anybody looking at Overview, and the page would look its most
// reassuring exactly when it was least trustworthy.
//
// ⛔ SO THERE IS NO READ SAVING HERE AND THAT IS NOT AN OVERSIGHT. The eleven
// reads are the cost this page already paid on a single render before the tabs
// existed, so splitting the LAYOUT costs nothing; `lib/vpnTabs.js` defers its
// reads because ~7s of cold VPN log queries were being paid by everyone, and
// nothing here is in that class. If a read ever becomes expensive enough to want
// deferring, defer the WIDGET and never the ERROR.
//
// ⛔ EVERY FIGURE ABOVE THE STRIP IS STILL COMPUTED OVER THE UNFILTERED SET, on
// every tab, and the watchlist tab still says so in words when a filter is
// narrowing the table beneath them.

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

/* ── the fleet boundary, and the two ways it can be absent ────────────────── */

/**
 * The first day of the window on which ANY indicator was on the watchlist.
 *
 * ⛔ THERE IS NO `min(created_at)` READ, SO THE BOUNDARY IS READ OFF THE ARMED
 * RAMP — which is not a second opinion but the same measurement at a coarser
 * grain. `getArmedCounts` already emits one row per day of the window carrying
 * how many indicators existed that day, and the first non-zero day IS the day
 * fleet-wide watching began, to the resolution the chart draws at. Deriving a
 * second answer from a second query is how two figures on one screen come to
 * disagree.
 *
 * ⛔ THREE OUTCOMES, AND ONLY ONE OF THEM IS A BOUNDARY, because the other two
 * send a reader somewhere different:
 *   · `{kind: 'ok', day: Date}`     — watching began here (or earlier, if the
 *     first day of the window is already non-zero, which `boundaryBeforeWindow`
 *     then correctly reports as inside the window: the whole window was
 *     watched).
 *   · `{kind: 'never'}`             — the ramp WAS read and nothing was on the
 *     watchlist on any day of it. Not a boundary and not a failure: no day of
 *     this window is a measurement, and the page says so instead of drawing a
 *     chart whose every cell would be `unreadable`.
 *   · `{kind: 'unreadable'}`        — the ramp could not be read, so nothing
 *     distinguishes a day with no matches from a day nobody was watching. The
 *     engine's own answer to a null boundary is `unreadable` days, which is
 *     exactly right here and is why this case passes `null` through rather than
 *     inventing one.
 *
 * ⛔ THE DATE IS BUILT FROM LOCAL PARTS, NEVER PARSED FROM THE KEY. `new
 * Date('2026-12-01')` is UTC midnight, and `buildMatchSeries` re-derives the
 * day with `isoDay`, which reads LOCAL parts — so on any negative-offset
 * deployment the boundary would come back as the PREVIOUS day and a watched day
 * would render `not_watched`. That is the compliance-trend defect CLAUDE.md
 * records costing every date on that chart a day, reached from the other side.
 *
 * ⛔ ═══ AN UNREADABLE ARMED COUNT IS NOT A MEASURED ZERO (fixed) ════════════
 *
 * The first draft skipped any row whose `armed` was not a `number` and then
 * fell out of the loop into `{kind: 'never'}` — so a ramp SecVault could not
 * read rendered the page's loudest absence claim: "Nothing was on the watchlist
 * on any day of this window … This is not a quiet window: SecVault was not
 * looking." Over 1,266 armed indicators.
 *
 * ⛔ IT IS NOT A HYPOTHETICAL ROW SHAPE, IT IS THE NORMAL ONE FOR A PARTIAL
 * FAILURE. `buildArmedSeries` sets `broken` the moment ONE creation day's count
 * is unreadable and then emits `armed: null` for EVERY day of the grid, with
 * `ok: true` — so one bad aggregate value produces a fully "successful" read in
 * which no day is a number. The failure needed no unusual condition at all.
 *
 * ⛔ AND THE TYPE TEST DISAGREED WITH THE ENGINE THAT CONSUMES THE SAME ROWS.
 * `buildMatchSeries` reads each day's figure through `countOrNull`, which
 * ACCEPTS a digit string because `pg` hands `BIGINT` back as one. So a ramp of
 * `'1266'` would have been "never" here and 1,266 armed there: two readers of
 * one measurement, on one screen, disagreeing. `armedOnDay` below mirrors
 * `countOrNull`'s contract for exactly that reason.
 *
 * ⛔ `never` NOW REQUIRES A COMPLETE READ: at least one day, and every day a
 * readable zero. One unreadable day anywhere before the first armed day also
 * forfeits the BOUNDARY — not just the `never` verdict — because an earlier day
 * we could not read may itself have been armed, and a boundary set too late
 * marks genuinely watched days `not_watched`. Degrading to `unreadable` claims
 * nothing in either direction, which is the only honest answer available.
 *
 * ⛔ `rows: []` WITH `ok: true` IS `unreadable`, NOT `never`. The data layer
 * emits one row per day of the grid, so an empty array is a successful read that
 * delivered no evidence — and "nothing was ever on the watchlist" cannot be
 * concluded from zero days of it. `Number([])` is 0 and finite, which is the
 * coercion this file must never be rebuilt on.
 */
function armedOnDay(row) {
  if (row === null || row === undefined || typeof row !== 'object') return null;
  let v;
  try {
    v = row.armed;
  } catch {
    return null;
  }
  if (typeof v === 'number') return Number.isSafeInteger(v) && v >= 0 ? v : null;
  if (typeof v === 'bigint') {
    if (v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    return Number(v);
  }
  if (typeof v === 'string') {
    // Digits only: no sign, no exponent, no decimal point, no whitespace —
    // `countOrNull`'s own test, so this reader and the engine's cannot diverge.
    if (!/^\d+$/.test(v)) return null;
    const n = Number(v);
    return Number.isSafeInteger(n) ? n : null;
  }
  return null;
}

function fleetBoundary(armedRead) {
  if (!armedRead || armedRead.ok !== true || !Array.isArray(armedRead.rows)) {
    return { kind: 'unreadable', day: null };
  }
  let unreadableDays = 0;
  let readableDays = 0;
  for (const r of armedRead.rows) {
    const n = armedOnDay(r);
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String((r && r.day) || ''));
    if (n === null || m === null) {
      // ⛔ COUNTED, NEVER SKIPPED PAST. A day whose armed count or whose date
      // could not be read is not a day on which nothing was armed.
      unreadableDays += 1;
      continue;
    }
    readableDays += 1;
    if (n > 0) {
      // ⛔ A BOUNDARY IS ONLY TRUSTWORTHY IF EVERY EARLIER DAY WAS READABLE.
      if (unreadableDays > 0) return { kind: 'unreadable', day: null };
      return { kind: 'ok', day: new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])) };
    }
  }
  // ⛔ "NOTHING WAS EVER ON THE WATCHLIST" IS A MEASUREMENT AND NEEDS EVIDENCE:
  // a non-empty ramp in which every single day read as a real zero.
  if (unreadableDays > 0 || readableDays === 0) return { kind: 'unreadable', day: null };
  return { kind: 'never', day: null };
}

/**
 * The drill-down list's three states, so none of them can be confused with
 * another.
 *
 * ⛔ IT IS NOT A SAMPLE OF A WIDER SET. The read is `listIndicators` with the
 * `matched` filter applied, so the rows ARE the indicators that have matched —
 * bounded, with `truncated` MEASURED by the data layer (it selects `limit + 1`)
 * and disclosed on screen. That is the distinction v2.242.0 had to fix for the
 * headline tiles, which answered a whole-table question from the newest 200 hit
 * rows and printed it as a total.
 */
const MATCHED_DRILLDOWN_LIMIT = 25;

const DRILLDOWN_NUM = { fontVariantNumeric: 'tabular-nums' };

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

  // ⛔ `searchParams?.tab` IS READ HERE, EXPLICITLY AND BY NAME, FOR THE REASON
  // THE COMMENT ABOVE GIVES ABOUT EVERY OTHER PARAMETER. `tests/urlFilters.test.js`
  // walks exactly the `searchParams?.x` reads it can see in this file and
  // requires each to be one of IndicatorFilters' own filter defs or a declared
  // non-filter; handing the whole object to `indicatorTabStrip` would leave that
  // walk unable to see this one. ⛔ `tab` IS ALREADY IN `NON_FILTER_PARAMS` and
  // must NOT be given a filter def: it narrows no result set, so a removable
  // "tab: overview ×" chip would be meaningless and "Clear filters" must not
  // drop it and navigate the reader somewhere else.
  //
  // ⛔ THE WHOLE `searchParams` OBJECT IS PASSED AS THE SECOND ARGUMENT, AND
  // THAT IS THE MERGE RATHER THAN A SHORTCUT. Each tab's href is the current
  // query with `tab` changed and nothing else touched, so a reader's search
  // term, type filter, page number and rows-per-page all survive a tab click —
  // the rule `lib/urlFilters.js` exists to stop every page getting wrong
  // separately.
  const strip = indicatorTabStrip(searchParams?.tab, searchParams);
  const tab = strip.active;
  const unknownTabNote = describeUnrecognisedTab(strip);

  // ⛔ THE TREND WINDOW IS THE ENGINE'S DEFAULT AND IS NOT A URL PARAMETER. A
  // window control is worth having and is deliberately not in this release:
  // every parameter this page reads has to be a declared filter or a declared
  // non-filter (tests/urlFilters.test.js walks exactly those), and a `days`
  // that narrows nothing in the table beneath it is neither. The caption states
  // the window it drew, so a fixed 30 days cannot be mistaken for all of
  // history. Tracked as a follow-up rather than half-built.
  const trendDays = MATCH_SERIES_DEFAULT_DAYS;

  const [
    window, hitRead, counts, hitTotals, coverageRead, sourcesRead,
    // ⛔ POSITIONAL. This name sits where getIndicatorIngestState sits in the
    // Promise.all below, NOT at the end of the list — appending it there (the
    // obvious edit) silently hands the ingest state to seriesRead and the last
    // visualisation read to this, which renders plausible wrong output on both.
    ingestStateRead,
    seriesRead, armedRead, byFirewallRead, byFieldRead, matchedRead,
  ] = await Promise.all([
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
    // ⛔ IS ANY OF THIS ACTUALLY ARMED AT INGEST? (roadmap row 86c) Every other
    // read here counts what is IN the watchlist; this one asks whether the
    // collector ever managed to READ it. They come apart exactly when it
    // matters, and until this landed the page could only report the first.
    getIndicatorIngestState(pool),
    // ── the four visualisation reads (v2.243.0) ───────────────────────────
    // ⛔ UNSCOPED, DELIBERATELY: these are the FLEET answers. The identical
    // reads take an `indicatorId` on /indicators/[id], which is what keeps the
    // two surfaces arithmetically identical rather than two implementations of
    // one question.
    getMatchSeries(pool, { days: trendDays, now }),
    getArmedCounts(pool, { days: trendDays, now }),
    getMatchesByFirewall(pool, {}),
    getMatchesByField(pool, {}),
    // ⛔ THE DRILL-DOWN LIST, AND IT IS THE ONLY WAY INTO /indicators/[id].
    // `IndicatorTable`'s rows do not link — that component is not touched in
    // this release — so without this section the detail page would be a
    // capability nobody can reach, which is the exact sentence this page's own
    // header uses about the matcher before v2.241.0. Tracked as a follow-up:
    // the row's value cell is where this link eventually belongs.
    // ⛔ IT IS THE `matched` FILTER, NOT A SLICE OF THE WHOLE LIST. On
    // production that is 5 rows of 1,266, which is the point: the list page
    // cannot otherwise show you the five indicators that have found something.
    listIndicators(pool, { matched: 'matched', limit: MATCHED_DRILLDOWN_LIMIT, now }),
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
  // ⛔ THE COVERAGE READ REPORTS IN AN `errors` ARRAY, WHICH IS WHY IT WAS THE
  // ONE READ ON THIS PAGE NOBODY BANNERED. Every other test above is `ok ===
  // false` or `.error`; `getHitCoverage` has neither — it returns null figures
  // and pushes the cause into `errors` — so the comment two blocks up claiming
  // "EVERY READ ON THE PAGE IS IN HERE" was false for the read that bounds every
  // other figure on the screen. A failed coverage query rendered as two
  // "coverage not measured" em-dashes in a panel at the bottom of one tab, with
  // nothing saying a read had failed: the exact shape this page's own header
  // names ("a read whose failure is invisible renders as an em-dash and passes
  // every gate in the repo").
  errors.push(...coverageErrors(coverageRead));
  // ⛔ THE FOUR VISUALISATION READS BANNER TOO. Each widget below also renders
  // its own gap — which is the honest local statement — but a chart whose only
  // symptom is a hueless hatched strip is a failure an operator can scroll
  // past, and these four were added to a page whose header already records that
  // "a read whose failure is invisible renders as an em-dash and passes every
  // gate in the repo".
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
  if (matchedRead && matchedRead.ok === false) {
    errors.push(matchedRead.error
      || 'The indicators that have matched could not be listed.');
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

  // ⛔ WHETHER ANY OF THIS IS ARMED AT INGEST (roadmap row 86c). The read
  // fails to `{ok:false}` rather than to a null row, because an unreadable
  // state table and an absent one are different facts: the second is `unknown`
  // (a collector that has not written one yet), the first is our own failure.
  const ingest = ingestStateRead && ingestStateRead.ok
    ? indicatorIngestVerdict(ingestStateRead.row, { now })
    : null;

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
  // ⛔ BOTH COUNTS GO INTO THE REFUSAL, AND PASSING ONE WAS A THREE-ORDERS-OF-
  // MAGNITUDE WRONG FIGURE IN THE ONE SENTENCE WRITTEN TO PERSUADE AN OPERATOR
  // NOT TO DESTROY EVIDENCE.
  //
  // The data layer carries TWO counts on purpose and its own docblock says why:
  // `hitRows` is the number of grain rows and is what `ON DELETE RESTRICT`
  // fires on; `hitCount` is the SUM of `hit_count`, i.e. total matches.
  // `normaliseIndicatorRow` reads only the second, and `deleteRefusal` accepts
  // `hitCount` as a legacy ALIAS FOR `hitRows` — so the match sum was being
  // printed as a row count. Measured on production 2026-12-02: 9 rows carrying
  // 5,511 matches rendered as "This indicator has 5511 rows of recorded
  // evidence". ⛔ THAT 5,511 EXPIRED THE SAME DAY -- the verification plant
  // holding almost all of it was deleted, and re-measured 2026-12-03 the fleet
  // holds 10 rows / 17 matches, so today the sentence would overstate the rows
  // by 7 rather than by a thousandfold. The DEFECT is unchanged and the ratio
  // returns as matches accumulate per row; the figure is dated because an
  // undated one reads as current and this one already went stale once.
  // `deleteRefusal`'s own header records the INVERSE of this error (a row count
  // printed while naming matches) and the page reintroduced it from the other
  // side, in the one sentence that stands between an operator and unrebuildable
  // evidence.
  //
  // ⛔ THE GATE WAS NEVER WRONG, ONLY THE FIGURE, and that is why nothing caught
  // it: a non-zero match sum implies non-zero rows, and an unreadable sum over
  // real rows still refuses with the could-not-count reason. So the defect was
  // invisible to every assertion about `allowed`.
  //
  // ⛔ `hitCount` IS STILL PASSED, so an absent `hitRows` (a projection that
  // dropped it) degrades to exactly the previous behaviour rather than to a
  // permitted delete. `deleteRefusal` prefers `hitRows` and falls back.
  const indicators = rawIndicators === null ? null : rawIndicators.map((raw) => {
    const row = normaliseIndicatorRow(raw);
    return {
      ...raw,
      expiry: indicatorExpiry(row.expiresAt, now),
      deleteVerdict: deleteRefusal({
        hitRows: raw ? raw.hitRows : null,
        hitMatches: row.hitCount,
        hitCount: row.hitCount,
      }),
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

  // ── the fleet trend, the two breakdowns, and the drill-down ─────────────
  //
  // ⛔ THE WHOLE READ OBJECT GOES INTO EVERY ENGINE CALL, NEVER `.rows`. Over a
  // window that WAS watched, `{rows: seriesRead.rows}` after a failed read
  // yields a run of `watched: 0` cells — fabricated measured zeros, drawn as
  // columns standing on the axis — where the whole object yields `unreadable`.
  // Measured by the engine's own suite, and the identical rule already governs
  // `summariseHits` and `summariseSources` twenty lines above.
  const boundary = fleetBoundary(armedRead);
  const series = buildMatchSeries({
    rows: seriesRead,
    armedCounts: armedRead,
    watchedSince: boundary.day,
    days: trendDays,
    now,
  });
  const byFirewall = summariseMatchAxis(byFirewallRead, { axis: 'firewall' });
  const byField = summariseMatchAxis(byFieldRead, { axis: 'field' });

  const matchedRows = matchedRead && matchedRead.ok ? matchedRead.rows : null;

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

      {/* ⛔ THE CLAIM THIS SITS UNDER IS "N INDICATORS ARMED", AND UNTIL
          v2.244.4 NOTHING ON THIS PAGE COULD CONTRADICT IT. The collector skips
          its whole per-event hook while its index is empty, so a collector that
          started against an unreachable database matches nothing while the
          sentence above reports every row as armed — the watchlist inert with
          every surface green. It is placed HERE, directly beneath that
          sentence, because that is the claim it qualifies.

          ⛔ THE TONE RANKS BY WHAT IS AT RISK, NOT BY HOW ALARMING IT SOUNDS.
          `never_loaded` is danger (nothing is matched at all); `refresh_failed`
          and `stale` are warn (matching continues, only CURRENCY is at risk);
          `unknown` is HUELESS, because a gap in OUR knowledge is not a severity
          of the customer's — the rule components/ui/NotMeasured.js states. */}
      {ingest && ingest.state !== INGEST_STATES.MATCHING && (
        <div
          style={{
            padding: '10px 14px',
            borderRadius: 'var(--radius-sm)',
            fontSize: 'var(--text-base)',
            ...(ingest.state === INGEST_STATES.NEVER_LOADED
              ? { background: 'var(--tint-danger)', color: 'var(--tint-danger-fg)' }
              : ingest.state === INGEST_STATES.UNKNOWN
                ? { background: 'var(--surface-subtle)', color: 'var(--unmeasured)' }
                : { background: 'var(--tint-warn)', color: 'var(--tint-warn-fg)' }),
          }}
        >
          {ingest.message}
        </div>
      )}

      {/* ⛔ OUR OWN FAILED READ IS ITS OWN SENTENCE, never folded into
          `unknown` above: that one says the collector has not told us, this one
          says we could not ask. They send a reader to different places. */}
      {ingestStateRead && ingestStateRead.ok === false && (
        <div
          style={{
            padding: '10px 14px',
            borderRadius: 'var(--radius-sm)',
            fontSize: 'var(--text-base)',
            background: 'var(--tint-warn)',
            color: 'var(--tint-warn-fg)',
          }}
        >
          SecVault could not read whether the collector has loaded this watchlist, so the figures
          above may describe indicators that are listed but not being matched at ingest.
        </div>
      )}

      {/* ⛔ THE SENTENCE FOR A `?tab=` VALUE THIS PRODUCT DOES NOT HAVE, and it
          sits ABOVE the strip because it is about the REQUEST rather than about
          the data — the same split `staleNote` keeps from the table's three
          empty states. ⛔ IT IS NAMED, NEVER SILENT: `lib/analysisTabs.js`
          records what the alternative cost on /devices/[id]/analysis, where a
          tab list maintained in two places meant "forgetting the second fell
          through to `summary` silently", and a reader whose bookmark quietly
          shows something else concludes the product moved their data. */}
      {unknownTabNote && (
        <p style={{ ...FOOTNOTE, color: 'var(--tint-warn-fg)' }}>{unknownTabNote}</p>
      )}

      {/* ⛔ A REAL <Link> PER TAB, SERVER-DRIVEN, NEVER `useState`. That is what
          makes a tab bookmarkable, shareable, openable in a new tab and — on a
          console that polls itself every 60 seconds — survivable across an
          AutoRefresh. See components/ui/TabBar.js, which says so in its own
          header. */}
      <TabBar tabs={strip.tabs} activeHref={strip.activeHref} ariaLabel="Indicator views" />

      {/* ── ⛔ OVERVIEW: HAS ANYTHING MATCHED, WHEN, AND WHERE? ──────────────
          The default, because it is the question an operator arrives with. A
          bookmark to plain /indicators must not land on a 1,266-row list of what
          we are looking FOR before saying whether anything was found. */}
      {tab === 'overview' && (
        <>
          {/* ── ⛔ WHEN ──────────────────────────────────────────────────────────
              The chart is placed HERE, above the collapse and the list, because the
              reported complaint was "Now i cant really see anything" about a screen
              that opened with four numbers and 1,266 rows. A chart below the table
              is one more thing to scroll past.
              ⛔ IT IS DRAWN OVER A FIXED 30 DAYS AND SAYS SO IN ITS OWN CAPTION. */}
          <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
            <h2 style={SECTION_HEADING}>Matches per day</h2>
            {boundary.kind === 'never' ? (
              // ⛔ ITS OWN SENTENCE, NOT A CHART, AND NOT AN ALL-CLEAR. The ramp was
              // read and nothing was on the watchlist on any day of the window, so
              // no day of it is a measurement — drawing the chart would make every
              // cell `unreadable`, which claims SecVault FAILED to read thirty days
              // when the truth is that there was nothing to match against.
              <EmptyState
                title="Nothing was on the watchlist on any day of this window"
                message={
                  `No indicator existed on any of the last ${trendDays} days, so no match could `
                  + 'have been recorded however much traffic there was. This is not a quiet '
                  + 'window: SecVault was not looking. Add an indicator and the history starts '
                  + 'from that day onward — there is no retrospective sweep.'
                }
              />
            ) : (
              <IndicatorMatchTrend series={series} />
            )}
          </section>

          {/* ── ⛔ WHERE, AND ON WHICH AXIS ───────────────────────────────────────
              ⛔ THE BY-FIELD BREAKDOWN IS THE MOST VALUABLE VIEW ON THIS PAGE AND
              THE REASON IS HONESTY RATHER THAN CURIOSITY. Only 7 of 17 firewalls
              send hostname-bearing logs and Palo Alto records no URL row for a
              plain-allowed request, so a watchlist full of domains over this fleet
              produces a silence that looks like an answer. This says which axis
              produced evidence at all. Measured on production 2026-12-02: src_ip
              14 matches, url_hostname 1, dst_ip a hard ZERO. */}
          <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
            <h2 style={SECTION_HEADING}>Where these matches were recorded</h2>
            <IndicatorMatchBreakdown byField={byField} byFirewall={byFirewall} />
          </section>

          {/* ── ⛔ THE DRILL-DOWN ────────────────────────────────────────────────
              ⛔ THIS IS THE ONLY ROUTE INTO /indicators/[id]. `IndicatorTable`'s
              rows do not link, so without this section the detail page would be a
              capability nobody can reach — the exact sentence this file's own
              header uses about the matcher before v2.241.0. The value cell of the
              table is where the link eventually belongs; that component is not
              touched in this release and the follow-up is recorded.
              ⛔ IT IS THE `matched` FILTER, NOT A SLICE: these ARE the indicators
              that have found something, bounded and with the bound disclosed. */}
          <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
            <h2 style={SECTION_HEADING}>Indicators that have matched</h2>
            {matchedRows === null ? (
              // ⛔ A FAILED READ IS NOT AN EMPTY LIST. "Nothing has matched" is the
              // reassuring reading and the one an operator acts on by doing nothing.
              <EmptyState
                title="The indicators that have matched could not be listed"
                message={
                  (matchedRead && matchedRead.error ? `${matchedRead.error}. ` : '')
                  + 'This is a fault to investigate rather than a statement that nothing has '
                  + 'matched. The figures above come from separate reads and may still be sound.'
                }
              />
            ) : matchedRows.length === 0 ? (
              <EmptyState
                title="No indicator on the watchlist has recorded a match"
                message={ABSENCE_CLAIM}
              />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s2)' }}>
                <Table>
                  <colgroup>
                    <col style={{ width: '40%' }} />
                    <col style={{ width: '14%' }} />
                    <col style={{ width: '13%' }} />
                    <col style={{ width: '13%' }} />
                    <col style={{ width: '20%' }} />
                  </colgroup>
                  <thead>
                    <tr>
                      <th scope="col">Indicator</th>
                      <th scope="col">Type</th>
                      <th scope="col">Matches</th>
                      <th scope="col">Firewalls</th>
                      <th scope="col">Last match</th>
                    </tr>
                  </thead>
                  <tbody>
                    {matchedRows.map((r) => (
                      <tr key={r.id}>
                        <td style={WRAP_CELL}>
                          {/* ⛔ AN ANCHOR, NOT A DIV WITH AN onClick. A link brings
                              keyboard activation, a focus ring, the announced role,
                              the href in the status bar and open-in-new-tab with
                              nothing to maintain — the call CLAUDE.md records
                              NotificationBell getting wrong on all 30 dashboard
                              pages. */}
                          <Link
                            href={`/indicators/${encodeURIComponent(r.id)}`}
                            style={{ fontFamily: 'var(--font-mono)', fontSize: 'var(--text-sm)' }}
                          >
                            {r.value || r.id}
                          </Link>
                          {r.label ? (
                            <span
                              style={{
                                display: 'block',
                                fontSize: 'var(--text-xs)',
                                color: 'var(--text-muted)',
                              }}
                            >
                              {r.label}
                            </span>
                          ) : null}
                        </td>
                        <td style={WRAP_CELL}>
                          {r.type || <NotMeasured reason="This indicator carries no type." />}
                        </td>
                        <td style={DRILLDOWN_NUM}>
                          {/* ⛔ TRI-STATE. An unreadable count is an em-dash with a
                              reason; a real 0 cannot appear in this list at all,
                              because the `matched` filter already requires one. */}
                          {r.hitCount === null || r.hitCount === undefined
                            ? <NotMeasured reason={COUNT_UNREADABLE_REASON} />
                            : r.hitCount}
                        </td>
                        <td style={DRILLDOWN_NUM}>
                          {r.distinctFirewalls === null || r.distinctFirewalls === undefined
                            ? (
                              <NotMeasured
                                reason={
                                  'How many firewalls saw this indicator could not be read. It is '
                                  + 'not zero.'
                                }
                              />
                            )
                            : r.distinctFirewalls}
                          {r.unattributedRows === null || r.unattributedRows === undefined
                            || r.unattributedRows === 0
                            ? null
                            : (
                              <span
                                style={{
                                  display: 'block',
                                  fontSize: 'var(--text-xs)',
                                  color: 'var(--unmeasured)',
                                }}
                                title={
                                  'Recorded against a firewall that is not in the inventory, so it '
                                  + 'cannot be counted as a firewall. The sender is listed under '
                                  + 'Firewalls → Discovered.'
                                }
                              >
                                + {r.unattributedRows} not in the inventory
                              </span>
                            )}
                        </td>
                        <td><TimeAgo value={r.lastSeenAt} empty="No match" /></td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                {/* ⛔ THE BOUND IS DISCLOSED. A truncated list looks COMPLETE,
                    which is the more insidious failure: the operator works to the
                    bottom and believes they are finished. */}
                {matchedRead.truncated === true ? (
                  <p style={{ ...FOOTNOTE, color: 'var(--tint-warn-fg)' }}>
                    ⚠ More indicators have matched than are listed here. The first
                    {' '}{MATCHED_DRILLDOWN_LIMIT} are shown; the figure above this section counts
                    every one of them. Use the watchlist below, filtered to “Has matched”, for the
                    full list.
                  </p>
                ) : null}
              </div>
            )}
          </section>

        </>
      )}

      {/* ── ⛔ WATCHLIST: WHAT ARE WE LOOKING FOR? ───────────────────────────
          The 1,266 rows and the controls over them. ⛔ EVERY FIGURE ABOVE THE
          STRIP IS STILL COMPUTED OVER THE UNFILTERED SET, and the note below
          still says so on screen whenever a filter is narrowing this table —
          the tabs changed where the table sits, not what the headline counts. */}
      {tab === 'watchlist' && (
        <>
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
        </>
      )}

      {/* ── ⛔ MATCHES: WHAT EXACTLY WAS OBSERVED? ───────────────────────────
          The evidence itself, row by row: the observed value, the source
          address and the user the firewall reported. ⛔ ITS ABSENCE PANEL AND
          ITS "could not be read" PANEL ARE DIFFERENT PANELS and neither is
          reachable from the other two tabs, which is why the banner above the
          strip reports this read's failure on all three. */}
      {tab === 'matches' && (
        <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
          <h2 style={SECTION_HEADING}>Recorded matches</h2>
          <IndicatorHitList hits={hits} summary={summary} absenceClaim={ABSENCE_CLAIM} />
        </section>
      )}

      {/* ── ⛔ THE COVERAGE CAVEAT, AND IT IS ON EVERY TAB ───────────────────
          ⛔ IT WENT TAB-LOCAL IN v2.244.0 AND THAT BROKE A PROMISE THE ENGINE'S
          OWN WORDING MAKES. `ABSENCE_CLAIM` ends "Read the hostname and address
          coverage figures BESIDE THIS before reading anything more into it" —
          and it renders on the Matches tab, where there were none beside it, and
          on the Overview drill-down. `IndicatorSources`' no-match chip pointed at
          "the coverage figures above" from the Watchlist tab, where there were
          none either. Two dangling pointers at a caveat one click away, on the
          one surface whose central honesty problem is that silence looks like an
          answer.
          ⛔ THE CLAIM STRING IS NOT REWORDED, AND THAT IS THE RIGHT HALF TO
          FIX. The sentence is correct and is the engine's single definition of
          what an absence means; what changed was the PAGE, which stopped keeping
          its promise. Making the pointer TRUE costs one panel per tab; making
          the sentence vague would cost every reader the figures that bound it.
          ⛔ THE TWO FIGURES ARE STATED SEPARATELY AND NEVER AVERAGED — measured
          on production 2026-11-30, the hostname plant reached 1 firewall and the
          IP plant 3 in the SAME window, so one blended number would cover a 3x
          difference inside one result. `coverageNote().blended` is permanently
          null and a test pins it.
          ⛔ NO NEW PROSE ANYWHERE. This is the SAME panel that was already here,
          moved out of the Overview gate — Overview renders byte for byte what it
          rendered before, still last, still below the figures it qualifies. The
          v2.244.0 lesson is that density is itself a failure, so the fix is to
          put the FIGURES where the claim is rather than add a paragraph.
          ⛔ AND IT IS NOT WRAPPED IN A PAGE-LEVEL DISCLOSURE, WHICH IS A REFUSAL
          RATHER THAN AN OMISSION.
          components/ui/Disclosure.js states the test in its own header: a
          sentence a reader who never opens the block would draw a WRONG
          CONCLUSION from is load-bearing and must stay outside it. The two
          coverage figures are exactly that — they bound every figure above the
          strip on every tab — and CLAUDE.md's own rule is that "a coverage
          caveat behind a hover is one most readers never meet". So the
          compression happens INSIDE the panel, where the two figures and every
          "could not be measured" sentence stay visible and only the MECHANISM
          goes behind a <details>; wrapping the whole panel here would hide the
          visible half too.
          ⛔ IT SITS BELOW THE FIGURES IT QUALIFIES, the same call the Overview's
          trust run makes against PageHeader's `meta`: the answer-first position
          is already taken by the armed sentence above the strip, and this is the
          DETAIL behind it. One position on all three tabs, so no tab has to be
          reasoned about separately.
          ⛔ ON SCREEN AND IN WORDS, as the proposal's own heading for it demands
          — "the caveat that must ship ON SCREEN, not in a comment". */}
      <IndicatorCoverageNote
        coverage={coverage}
        // ⛔ THE CLAIM IS WITHHELD ON THE WATCHLIST TAB, AND THAT IS NOT A
        // WEAKENING. `IndicatorSources` already renders `WATCHLIST_CLAIM`
        // VERBATIM in its own disclosure on that tab, so passing it here too
        // would print the identical sentence twice on one screen, in two
        // collapsed blocks with different summaries. That is the v2.244.0
        // failure in miniature: stacking the same qualification until nobody
        // reads either copy. The sentence renders exactly ONCE per tab and a
        // test counts it.
        // ⛔ IT IS THE CLAIM THAT MOVES, NEVER THE FIGURES. The two coverage
        // figures and the never-averaged line are on every tab unconditionally,
        // because those are what `ABSENCE_CLAIM` points at.
        claim={tab === 'watchlist' ? null : WATCHLIST_CLAIM}
      />
    </div>
  );
}
