'use strict';

// lib/indicatorTabs.js
//
// THE INDICATOR WATCHLIST'S TAB STRUCTURE — three questions over eleven reads.
//
// DATA, like lib/analysisTabs.js, lib/vpnTabs.js and lib/navRegistry.js. Pure,
// dependency-free CommonJS so `node:test` can require it with no transform and a
// Server Component can import it, which is the same shape and the same reasoning
// as the two tab registries that came before it.
//
// ⛔ ═══ WHAT WAS WRONG ═══════════════════════════════════════════════════════
// Measured on the real markup against the real globals.css, at a 1200px
// container with production-shaped fixtures (1,266 indicators, 5 matched, 15
// recorded matches): /indicators was **6,167px — 6.9 screens at 900px** — of ten
// stacked sections, 21 paragraphs, 75% of all its text prose. The page is called
// "Indicators" and the list of indicators began on SCREEN FOUR. The sources
// panel, which exists to make 1,266 rows readable, sat 2,349px down.
//
// The reported complaint was "too much text, too much scrolling down". The
// sections were each defensible; there were simply ten of them answering three
// different questions.
//
// ⛔ ═══ THE THREE QUESTIONS ═══════════════════════════════════════════════════
//   overview   — has anything matched, when, and where?
//   watchlist  — what are we looking FOR?       (the 1,266-row list and its filters)
//   matches    — what exactly was observed?     (the recorded-match evidence)
//
// ⛔ ═══ WHAT IS NOT TAB-LOCAL, AND THIS IS THE ONE NEW HAZARD TABS CREATE ════
// The page header, the ERROR BANNER, the four headline tiles and the armed-state
// sentence render ABOVE the strip on EVERY tab, and ALL ELEVEN READS RUN ON
// EVERY TAB.
//
// A banner that rendered only on the tab owning the broken widget would be a
// failure invisible from the other two — this codebase's signature bug wearing a
// tab. Reading per-tab would make it structurally impossible to report: a read
// that never ran cannot fail, so "the watchlist could not be read" would simply
// stop being said to anybody looking at Overview, and the page would look its
// most reassuring exactly when it was least trustworthy.
//
// ⛔ SO THERE IS NO READ SAVING HERE, DELIBERATELY, AND THAT DIFFERS FROM
// lib/vpnTabs.js ON PURPOSE. Tabs there exist partly for COST — the VPN log
// queries take ~7s on a cold cache, so stacking them made everyone pay. These
// eleven reads are the cost the page already pays today on a single render, so
// splitting the LAYOUT costs nothing extra; and the saving a per-tab read would
// buy is not worth the price above. If a read here ever becomes expensive enough
// to want deferring, the thing to defer is the WIDGET, never the ERROR.

// ⛔ THE MERGE IS `lib/urlFilters.js`'S, NEVER RE-IMPLEMENTED HERE. See
// `indicatorTabHref` below for what a local rebuild costs.
const { mergeFilterQuery } = require('./urlFilters');

// ⛔ `key` IS A URL VALUE, SO TREAT THIS LIST AS A PUBLIC CONTRACT: append and
// deprecate, never rename in place, or every bookmark and every URL pasted into
// a ticket lands somewhere else. The order is the order of the strip.
const INDICATOR_TABS = Object.freeze([
  Object.freeze({
    key: 'overview',
    label: 'Overview',
    // ⛔ FIRST, AND THEREFORE THE DEFAULT. A bookmark to plain /indicators
    // should land on the question an operator arrives with — "has anything
    // matched" — not on a 1,266-row list of what we are looking for.
    description: 'When and where matches were recorded, and what this watchlist can see',
  }),
  Object.freeze({
    key: 'watchlist',
    label: 'Watchlist',
    description: 'The indicators themselves, grouped by source and filterable',
  }),
  Object.freeze({
    key: 'matches',
    label: 'Matches',
    description: 'The recorded match evidence, row by row',
  }),
]);

const DEFAULT_INDICATOR_TAB = INDICATOR_TABS[0].key;

const INDICATOR_TAB_KEYS = Object.freeze(INDICATOR_TABS.map((t) => t.key));

/** Next hands a repeated parameter back as an array; take the first entry. */
function firstValue(raw) {
  return Array.isArray(raw) ? raw[0] : raw;
}

/**
 * Resolve a raw `?tab=` value.
 *
 * ⛔ IT ALWAYS RETURNS A VALID KEY. A URL is user input, and a page that renders
 * nothing for an unknown tab is indistinguishable from an outage.
 *
 * ⛔ BUT AN UNRECOGNISED VALUE IS REPORTED RATHER THAN SWALLOWED, which is the
 * half lib/analysisTabs.js records the cost of: /devices/[id]/analysis carried a
 * second copy of its tab list beside its links, and "forgetting the second fell
 * through to `summary` silently". A bookmark to a retired tab must not quietly
 * show something else — the reader concludes the product moved their data.
 *
 * ⛔ THE MATCH IS EXACT, AND THAT DIVERGES FROM lib/vpnTabs.js DELIBERATELY.
 * `resolveTab` there trims and lowercases, which is a silent repair; this page's
 * own `resolveIndicatorQuery` refuses to do that for its enum filters, in its own
 * words because "a silent repair is a second opinion about what the operator
 * meant, and this module does not hold one". One page may not hold two opinions
 * about what an unrecognised URL value means, and the cost of exactness is
 * bounded: `?tab=Watchlist` lands on Overview AND says on screen that the tab it
 * was given does not exist, which is strictly more informative than quietly
 * repairing it.
 *
 * ⛔ AN ABSENT PARAMETER IS NOT UNRECOGNISED. Nothing was requested, so
 * `recognised` is true and `requested` is null — otherwise every ordinary first
 * render would carry a warning, and a warning that fires when nothing is wrong
 * is one an operator learns to ignore.
 *
 * @param {string|string[]|undefined|null} value  the raw `?tab=` value
 * @returns {{key: string, requested: string|null, recognised: boolean}}
 */
function resolveIndicatorTab(value) {
  const raw = firstValue(value);
  if (raw === undefined || raw === null || raw === '') {
    return { key: DEFAULT_INDICATOR_TAB, requested: null, recognised: true };
  }
  if (typeof raw !== 'string') {
    // Not a string at all (an object, a number) — nothing a strip could have
    // produced, so it is reported for exactly the same reason a wrong name is.
    return { key: DEFAULT_INDICATOR_TAB, requested: String(raw), recognised: false };
  }
  if (INDICATOR_TAB_KEYS.includes(raw)) {
    return { key: raw, requested: raw, recognised: true };
  }
  return { key: DEFAULT_INDICATOR_TAB, requested: raw, recognised: false };
}

/** The tab's own row, for a label or a description. Never null. */
function indicatorTab(key) {
  return INDICATOR_TABS.find((t) => t.key === key) || INDICATOR_TABS[0];
}

/**
 * A plain object of query parameters as a `URLSearchParams`.
 *
 * ⛔ EMPTY VALUES ARE DROPPED, for the reason `mergeFilterQuery` drops them: an
 * `?type=` in a URL is a filter the server then has to decide how to read, and
 * the two sides eventually disagree.
 */
function toParams(searchParams) {
  const out = new URLSearchParams();
  for (const [k, v] of Object.entries(searchParams || {})) {
    const value = firstValue(v);
    if (value === undefined || value === null || value === '') continue;
    out.set(k, String(value));
  }
  return out;
}

/**
 * The href for one tab, built from the query string as it stands.
 *
 * ⛔ IT MERGES AND CHANGES ONLY `tab`. Rebuilding the query from the parameters
 * one control knows about is the defect `components/exposure/ExposureFilters.js`
 * documented against itself — choosing a firewall silently reset a reader who had
 * selected 200 rows back to 50 — and `lib/urlFilters.js` exists so no page has to
 * get it right twice. So this routes through `mergeFilterQuery` rather than
 * assembling its own `URLSearchParams`, and a reader's search term, type filter,
 * page number and rows-per-page all survive a tab click.
 *
 * ⛔ `{reset: []}` IS LOAD-BEARING. `mergeFilterQuery` drops `page` by default,
 * which is right when a FILTER changes (a page number from a larger result set
 * lands past the end of a smaller one) and wrong here: the set beneath the
 * watchlist tab is not narrowed by moving to Matches and back, so dropping the
 * page number would silently return a reader on page 40 of 51 to the top of the
 * list. The frozen contract asks for exactly this.
 *
 * ⛔ `tab` IS WRITTEN EXPLICITLY FOR EVERY KEY, INCLUDING THE DEFAULT, rather
 * than being omitted for a clean URL the way `buildVpnTabHrefs` does. Two
 * reasons, and the second is the one that decides it: a bookmark should say which
 * tab it is for, and `TabBar` picks the active tab by comparing hrefs EXACTLY —
 * so with the default's `tab` omitted, an `?tab=nonsense` URL (which resolves to
 * the default) would produce an activeHref matching no tab in the strip and the
 * page would render Overview with nothing underlined.
 *
 * @param {string} key  a tab key; an unrecognised one resolves to the default
 * @param {object|null|undefined} searchParams  Next's own searchParams object
 * @returns {string} an absolute path with its query string
 */
function indicatorTabHref(key, searchParams) {
  const resolved = resolveIndicatorTab(key).key;
  const qs = mergeFilterQuery(toParams(searchParams), { tab: resolved }, { reset: [] });
  return qs ? `/indicators?${qs}` : '/indicators';
}

/**
 * The whole strip, ready for `components/ui/TabBar.js`.
 *
 * ⛔ THE ACTIVE HREF IS BUILT BY THE SAME FUNCTION AS THE TABS' OWN, so the two
 * cannot disagree about which tab is showing. A second spelling of the active
 * URL is how a strip comes to underline nothing.
 *
 * @param {string|string[]|undefined|null} rawTab
 * @param {object|null|undefined} searchParams
 */
function indicatorTabStrip(rawTab, searchParams) {
  const resolved = resolveIndicatorTab(rawTab);
  return {
    tabs: INDICATOR_TABS.map((t) => ({
      key: t.key,
      label: t.label,
      href: indicatorTabHref(t.key, searchParams),
    })),
    activeHref: indicatorTabHref(resolved.key, searchParams),
    active: resolved.key,
    requested: resolved.requested,
    recognised: resolved.recognised,
  };
}

/**
 * The sentence for a `?tab=` value this product does not have.
 *
 * ⛔ IT NAMES THE REQUESTED VALUE AND THE TAB BEING SHOWN INSTEAD, and it is
 * about the REQUEST rather than about the data — the same split the stale-page
 * note keeps from the table's three empty states. It may not read as an
 * all-clear and it says nothing whatever about whether anything matched.
 */
function describeUnrecognisedTab(resolved) {
  if (!resolved || resolved.recognised !== false) return null;
  const asked = String(resolved.requested === null ? '' : resolved.requested);
  return `There is no “${asked}” view on this page, so ${indicatorTab(resolved.key).label} `
    + 'is shown instead. Nothing has been hidden and no figure above is affected — '
    + 'the three views below are all of them.';
}

module.exports = {
  INDICATOR_TABS,
  INDICATOR_TAB_KEYS,
  DEFAULT_INDICATOR_TAB,
  resolveIndicatorTab,
  indicatorTab,
  indicatorTabHref,
  indicatorTabStrip,
  describeUnrecognisedTab,
};
