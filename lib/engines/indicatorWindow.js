'use strict';

// lib/engines/indicatorWindow.js
//
// WHICH PAGE OF THE WATCHLIST `/indicators` RENDERS, AND WHAT IT SAYS WHEN THE
// PAGE THAT WAS ASKED FOR NO LONGER EXISTS.
//
// ── ⛔ WHY THIS EXISTS AT ALL ───────────────────────────────────────────────
//
// `listIndicators` reports an EXACT `total` from `count(*) OVER ()` on the same
// statement as the rows, which is what lets the pager say "1–25 of 1,267"
// rather than implying twenty-five rows are the whole watchlist. ⛔ BUT THAT
// COUNT RIDES ON A ROW. A page past the end of the set returns no rows, so it
// can carry no count, and `resolveWindowTotal` correctly answers `null` there
// rather than 0 — "the list is empty" and "this page is past the end" produce
// the identical empty result set and only one of them is a measurement.
//
// Measured against production on 2026-12-02 over a 1,267-row watchlist:
//
//     listIndicators(pool, {limit: 25, offset: 10000})
//       -> { rows: [], total: null, truncated: false }
//
// Wired naively, a bookmarked or stale `?page=40` therefore renders an EMPTY
// TABLE with no total and `truncated: false` — and `IndicatorTable`'s third
// empty state reads *"No indicator has been added … the watchlist is empty, so
// nothing is being matched at ingest."* over a list of 1,267 armed indicators.
// A confident, plausible, wrong answer produced by a failed inference, on the
// one surface whose entire output is whether something is being watched.
//
// ⛔ `pageWindow` IN `lib/pagination.js` IS THE CLAMP AND IT CANNOT BE REACHED
// FIRST. It turns a bookmarked page past the end into the LAST page — exactly
// what is wanted — but it needs a `total`, and the total only arrives attached
// to a row. That is the chicken-and-egg this module resolves EXPLICITLY rather
// than leaving to a caller: run the window that was asked for; if it came back
// empty from a non-zero offset, re-read at offset 0 to learn the real total,
// clamp, and read the page that does exist — saying on screen which page was
// asked for and which is shown.
//
// ⛔ AT MOST THREE READS, AND ONLY FOR A STALE PAGE NUMBER. The ordinary render
// is ONE read: a page carrying rows needs no count it does not already have.
// Resolving the total first on every load would cost a second aggregate on
// every page view to serve a case that arises from a bookmark.
//
// ⛔ IT TAKES ITS READER AS AN ARGUMENT, AND `pool` NEVER REACHES THIS FILE.
// The page owns which read it performs — that is what keeps the page the only
// place `listIndicators` is called from, so the surface's own test harness
// (which substitutes that module) still sees every read this page makes. It
// also lets the decision be exercised against the REAL statement through a stub
// pool, so what is tested is `count(*) OVER ()`'s actual behaviour at an offset
// past the end rather than a second opinion about it.
//
// ⛔ IT NEVER INVENTS A TOTAL AND NEVER DOWNGRADES ONE. An unreadable count
// stays `null` and the table's own warning ("how many indicators are on the
// watchlist could not be counted") is what discloses it. Degrading toward "we
// do not know" is the safe direction here; degrading toward 0 is the bug above.

const { pageWindow } = require('../pagination');
// ⛔ THE CEILING IS IMPORTED, NEVER RESTATED. It is a property of the `::int`
// bind in `indicatorWatchlistData.js`, and a second literal here would drift
// from it the day that bind changes — silently, in the direction that turns a
// stale bookmark back into a fault banner.
const { OFFSET_CEILING } = require('./indicatorWatchlistData');

/**
 * The offset the operator ASKED for.
 *
 * ⛔ NOT `pageWindow`, AND THAT IS NOT AN OVERSIGHT. `pageWindow(page, size,
 * null)` resolves `totalPages(null, size)` to 1 and so clamps EVERY page to the
 * first one — which, before any count is known, would silently serve page 1 to
 * a reader who asked for page 3 and label it page 1. The clamp is correct only
 * once a total exists, which is why it is applied in `resolveIndicatorWindow`
 * after the re-read and not here.
 */
function requestedOffset(page, pageSize) {
  const p = Math.max(1, Math.floor(Number(page) || 1));
  const s = Math.max(1, Math.floor(Number(pageSize) || 1));
  // ⛔ BOUNDED BY THE SQL BIND'S OWN CEILING, so an absurd `?page=` lands in
  // the clamp-and-re-read path below instead of failing the first read. It used
  // to be unbounded: `(p - 1) * s` for `?page=99999999999999999999` is 2.5e21,
  // which reaches `OFFSET $n::int` and raises 22003 — so the page reported
  // "the watchlist could not be read" over a healthy 1,266-row watchlist, with
  // no stale-page note, because `emptyPage()` requires `ok === true` and the
  // read never succeeded. This module's own header promises "run the window
  // that was asked for; if it came back empty … clamp"; at the ceiling that
  // promise is kept, since an offset of int4's maximum is certainly past the
  // end of any real watchlist and comes back empty rather than broken.
  const want = (p - 1) * s;
  return want > OFFSET_CEILING ? OFFSET_CEILING : want;
}

/**
 * What to say about a page number that no longer exists.
 *
 * ⛔ IT IS ABOUT THE PAGE NUMBER AND NOTHING ELSE. Whether the watchlist is
 * empty, whether a filter matched nothing and whether a read failed are three
 * other facts with three other sentences, all of them `IndicatorTable`'s. A
 * sentence here that also tried to describe the SET would be a second opinion
 * about it, rendered directly above the panel that holds the first one.
 *
 * ⛔ IT MAY NOT READ AS AN ALL-CLEAR, which is the banned vocabulary this
 * feature already enforces on every other sentence it emits: no `clean`, `no
 * threats`, `all clear`, `secure`, `none found`, `not present` or `safe`. A
 * reader meeting this line has asked for a page of a watchlist and must not be
 * told anything about what the estate did.
 *
 * ⛔ AND IT SAYS NOTHING WAS DELETED. The operator's own bookmark going stale
 * is the ordinary cause (a filter was applied, or the list shrank); implying
 * removal would send somebody looking for an audit trail that does not exist.
 *
 * @param {{requestedPage: number, shownPage: number, total: number|null}} stale
 * @returns {string}
 */
function describeStalePage(stale) {
  if (!stale || typeof stale !== 'object') return '';
  const asked = Number(stale.requestedPage) || 0;
  const shown = Number(stale.shownPage) || 1;
  const total = stale.total;

  if (total === 0) {
    return `⚠ Page ${asked} was requested and there is no page ${asked}: nothing `
      + 'in this table has rows to page through. Read the panel below for what '
      + 'the table is reporting — this line is only about the page number.';
  }
  if (total === null || total === undefined) {
    return `⚠ Page ${asked} was requested and came back with no rows, and how many `
      + 'rows this table holds could not be counted — so which page is the last '
      + `one is unknown. Page ${shown} is shown instead. Nothing has been removed `
      + 'from the watchlist by this.';
  }
  // ⛔ THE PAGE COUNT IS NOT RECOMPUTED HERE, and a second derivation of it is
  // exactly what this module is avoiding: `shownPage` already IS the last page,
  // clamped by `pageWindow` against the total that was actually read, so it is
  // reported as one rather than re-divided from a size this function does not
  // hold.
  return `⚠ Page ${asked} was requested and there is no page ${asked}. `
    + `Page ${shown} is the last page and is shown instead. Nothing has been `
    + 'removed from the watchlist by this.';
}

/**
 * Read the window `query` asks for, and resolve a page past the end of the set.
 *
 * @param {object}   args
 * @param {Function} args.read   `(opts) => Promise<listIndicators result>`
 * @param {object}   args.query  `resolveIndicatorQuery`'s result
 * @param {Date}     [args.now]  the render's single clock, threaded into the read
 * @returns {Promise<{read: object, rows: object[]|null, page: number,
 *   pageSize: number, total: number|null, truncated: boolean,
 *   stale: {requestedPage: number, shownPage: number, total: number|null}|null,
 *   reads: number}>}
 */
async function resolveIndicatorWindow({ read, query, now }) {
  if (typeof read !== 'function') {
    throw new TypeError('resolveIndicatorWindow needs a read function');
  }
  const q = query || {};
  const pageSize = Math.max(1, Math.floor(Number(q.pageSize) || 1));
  const requestedPage = Math.max(1, Math.floor(Number(q.page) || 1));

  // ⛔ ONE FILTER SET FOR EVERY READ IN THIS RESOLUTION. The re-read exists to
  // learn the size of the SAME set, so a filter that differed between the two
  // would clamp the operator to the last page of a different list — an answer
  // that looks exact and is about something else.
  const filters = {
    now,
    type: q.type === null ? undefined : q.type,
    q: q.q === null ? undefined : q.q,
    state: q.state === null ? undefined : q.state,
    source: q.source === null ? undefined : q.source,
    matched: q.matched === null ? undefined : q.matched,
    limit: pageSize,
  };

  const offset = requestedOffset(requestedPage, pageSize);
  let reads = 1;
  let result = await read({ ...filters, offset });

  const emptyPage = (r) => r && r.ok === true && Array.isArray(r.rows) && r.rows.length === 0;

  // ⛔ THE ONLY BRANCH THAT COSTS A SECOND READ, and both of its conditions are
  // load-bearing. `ok === true` keeps a FAILED read off this path: an error
  // already yields no rows, and re-reading it would replace a named failure
  // with a second one. `offset > 0` is what makes an empty FIRST page a
  // MEASURED empty set rather than a question — there is no page before it to
  // be past the end of.
  if (emptyPage(result) && offset > 0) {
    reads += 1;
    const probe = await read({ ...filters, offset: 0 });

    if (probe && probe.ok === true) {
      const total = probe.total === undefined ? null : probe.total;
      const window = total === null || total <= 0
        ? { page: 1, offset: 0 }
        : pageWindow(requestedPage, pageSize, total);

      // ⛔ THE STALE NOTE IS RAISED HERE, BEFORE THE LAST READ IS EVEN
      // ATTEMPTED, so no later failure can lose it. Reaching this point is
      // itself the proof: the requested page returned nothing from a non-zero
      // offset over a set we have since read successfully from the start.
      const stale = { requestedPage, shownPage: window.page, total };

      if (window.offset === 0) {
        // Already in hand — the last page IS the first one (or the set is
        // empty, or its size could not be read). A third read would re-ask a
        // question just answered.
        return shape(probe, window.page, pageSize, stale, reads);
      }
      reads += 1;
      const last = await read({ ...filters, offset: window.offset });
      // ⛔ A FAILED THIRD READ KEEPS THE PROBE'S ROWS AND ITS OWN STALE NOTE
      // rather than returning the empty page we started with. The probe is page
      // 1 of a set we measured; the alternative is rendering nothing and
      // claiming the list is empty, which is the defect this file exists for.
      if (!last || last.ok !== true) {
        return shape(probe, 1, pageSize, { ...stale, shownPage: 1 }, reads);
      }
      return shape(last, window.page, pageSize, stale, reads);
    }

    // The re-read failed. We now know nothing about the size of the set, so
    // nothing is claimed about it: the failure is returned and the page banners
    // it, and the table renders its "could not be read" panel — which is a
    // different sentence from either empty state.
    return shape(probe, 1, pageSize, null, reads);
  }

  return shape(result, requestedPage, pageSize, null, reads);
}

/**
 * ⛔ `rows` IS `null` ON A FAILED READ, NEVER `[]`. `IndicatorTable` keys its
 * "could not be read" panel on exactly that, and `[]` is the fabricated
 * emptiness every guard in this feature is pointed at.
 */
function shape(result, page, pageSize, stale, reads) {
  const ok = !!(result && result.ok === true);
  return {
    read: result || null,
    rows: ok && Array.isArray(result.rows) ? result.rows : null,
    page,
    pageSize,
    total: ok && result.total !== undefined ? result.total : null,
    truncated: ok ? result.truncated === true : false,
    stale: stale || null,
    reads,
  };
}

module.exports = {
  resolveIndicatorWindow,
  describeStalePage,
  requestedOffset,
};
