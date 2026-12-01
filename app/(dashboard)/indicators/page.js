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
  describeArmedState,
  summariseHits,
  coverageNote,
  deleteRefusal,
} from '../../../lib/engines/indicatorWatchlist';
import {
  listIndicators,
  listRecentHits,
  getIndicatorCounts,
  getHitCoverage,
} from '../../../lib/engines/indicatorWatchlistData';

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

export default async function IndicatorsPage() {
  // ⛔ RBAC FIRST, AND IT FAILS CLOSED. No session, an unknown role and a legacy
  // role all resolve to no capabilities, so all three land here.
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

  const [indicatorRead, hitRead, counts, coverageRead] = await Promise.all([
    listIndicators(pool, {}),
    listRecentHits(pool, {}),
    getIndicatorCounts(pool),
    getHitCoverage(pool, {}),
  ]);

  // ⛔ A FAILED READ IS BANNERED, NEVER SWALLOWED, AND NEVER RENDERED AS AN
  // EMPTY LIST. "Nobody has added an indicator" and "the watchlist could not be
  // read" are opposite facts; collapsing them is this codebase's signature bug
  // aimed at the one output the feature has.
  const errors = [];
  if (indicatorRead && indicatorRead.ok === false) {
    errors.push(indicatorRead.error || 'The watchlist could not be read.');
  }
  if (hitRead && hitRead.ok === false) {
    errors.push(hitRead.error || HITS_UNREADABLE_REASON);
  }

  const rawIndicators = indicatorRead && indicatorRead.ok ? indicatorRead.rows : null;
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
  const summary = hits === null ? null : summariseHits(hitRead);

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
        <StatCard
          label="Indicators that matched"
          value={figure(summary ? summary.distinctIndicators : null, HITS_UNREADABLE_REASON)}
          unmeasured={!summary || summary.distinctIndicators === null}
          sub="have at least one recorded match"
        />
        <StatCard
          label="Firewalls with a match"
          value={figure(summary ? summary.distinctFirewalls : null, HITS_UNREADABLE_REASON)}
          unmeasured={!summary || summary.distinctFirewalls === null}
          sub="counted from the matches below, not from the fleet"
        />
        <StatCard
          label="Matches recorded"
          value={figure(summary ? summary.totalMatches : null, HITS_UNREADABLE_REASON)}
          unmeasured={!summary || summary.totalMatches === null}
          // ⛔ A RECORDED MATCH IS MEASURED EVIDENCE, so a non-zero figure is
          // allowed the risk vocabulary — in its contrast-safe form, because the
          // value is TEXT. ⛔ A ZERO IS NEVER GREEN: it is bounded by the
          // coverage caveat below and may not read as an all-clear.
          textColor={
            summary && summary.totalMatches > 0 ? 'var(--tint-danger-fg)' : undefined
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

      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING}>The watchlist</h2>
        <IndicatorTable
          indicators={indicators}
          types={INDICATOR_TYPE_META}
          severities={SEVERITIES}
          canWrite={canWrite}
        />
      </section>

      <section style={{ display: 'flex', flexDirection: 'column', gap: 'var(--s3)' }}>
        <h2 style={SECTION_HEADING}>Recorded matches</h2>
        <IndicatorHitList hits={hits} summary={summary} absenceClaim={ABSENCE_CLAIM} />
      </section>
    </div>
  );
}
