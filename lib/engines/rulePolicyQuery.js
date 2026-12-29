// lib/engines/rulePolicyQuery.js
//
// How `/devices/[id]/rules` decides WHICH rules to ask for, and WHAT TO SAY
// when the answer comes back empty. Pure, dependency-free CommonJS — no pool,
// no React — so every decision below can be exercised. It used to live inline
// in the page, where `tests/jsxSyntax.test.js` can parse it and nothing can
// run it.
//
// ── ⛔ THE TWO DEFECTS THIS FILE EXISTS FOR ────────────────────────────────
// An operator reported a rule they could read off the firewall as "missing
// from SecVault". It was never missing: it sits at `sequence_number 55`, the
// page shows 50 rules at a time, and BOTH ways they tried to reach it answered
// with the same sentence — *"No rules match these filters."* — over a policy
// holding 706 rules.
//
//   1. **A PAGE PAST THE END READ AS AN EMPTY POLICY.** The page hand-rolled
//      `offset = (page - 1) * PAGE_SIZE` with no clamp, while
//      `lib/pagination.js`'s `pageWindow()` has clamped for `/changes`,
//      `/alerts` and `/vpn` all along — this was the one paginated view that
//      never adopted it. `?page=60` returned zero rows and rendered the empty
//      panel. CLAUDE.md records the identical defect on `/indicators`, where a
//      bookmarked `?page=60` printed "No indicator has been added" over 1,266
//      armed indicators.
//   2. **THE RULE YOU READ OFF THE FIREWALL WAS NOT SEARCHABLE.** The search
//      covered `rule_name`, src/dst addresses and services — not
//      `rule_id_vendor`, which is the identifier printed on the device's own
//      console and therefore the first thing an operator types, and not the
//      sequence number they can see beside it.
//
// ⛔ Both turn a fact about OUR QUERY into a confident sentence about the
// FIREWALL'S POLICY, which is this codebase's signature failure wearing a
// pagination hat. So most of what is pinned here is WORDING and which
// parameters get bound, not SQL mechanics.

'use strict';

const RULE_PAGE_SIZE = 50;

// ⛔ `sequence_number` is INTEGER (int4). A bind outside that range raises
// 22003 and the page would report that it could not read the policy — over a
// perfectly healthy ruleset. An out-of-range term is therefore searched as
// TEXT only, never bound as an integer.
const INT4_MAX = 2147483647;

const SORT_OPTIONS = {
  sequence: 'sequence_number ASC NULLS LAST',
  // NULLS LAST is required, not cosmetic: Postgres sorts NULLs FIRST in a
  // DESC ordering, so without it every UNMEASURED rule would head the
  // "most hits" list ahead of the genuinely busiest rules.
  //
  // ⛔ THIS SORTS THE DEVICE'S OWN COUNTER, NOT THE DISPLAYED FIGURE. The Usage
  // column can also answer from the firewall's logs, and that answer lives in
  // syslog_rollup_hourly — it cannot be reached from this ORDER BY at all. So a
  // log-answered rule still sorts as a NULL, i.e. last. Stated in the option
  // label rather than left for someone to discover: a sort that quietly means
  // something narrower than the column it names is the same class of mistake as
  // a number whose window is smaller than its sentence claims.
  hits: 'hit_count DESC NULLS LAST',
};

const DEFAULT_SORT = 'sequence';

// ⛔ FOUR STATES, WORDED APART, BECAUSE THEY SEND AN OPERATOR TO FOUR DIFFERENT
// PLACES. One sentence served the first two, and that conflation IS the
// reported symptom: a collection gap and a filter miss both rendered as "No
// rules match these filters.", which a reader takes as "this rule is not in the
// policy".
//
// ⛔ NONE OF THEM MAY CLAIM THE FIREWALL'S POLICY IS EMPTY, claim freshness, or
// read as an all-clear. `no_rules_collected` above all: an absent ruleset is a
// gap in OUR collection, and a firewall nothing was collected from produces no
// CVEs, no failing checks and no rule findings — it is silently the cleanest
// device on the fleet, which is the one impression this copy must not create.
const EMPTY_STATES = {
  no_rules_collected: {
    title: 'No ruleset has been collected from this firewall',
    message:
      'SecVault holds no rules for this device, so there is nothing to list here. '
      + 'That is a gap in collection, not a description of what this firewall permits — '
      + 'its policy is unread rather than known to be short. Check the management '
      + 'credentials and reachability, then run a collection.',
  },
  no_match: {
    title: 'No rule matches the current filters',
    message:
      'This firewall has a collected ruleset and the filters above are narrowing it to '
      + 'nothing. Widen or clear them to see the whole policy. A rule you can read off '
      + 'the device is also findable by its rule id or sequence number.',
  },
  page_past_end: {
    title: 'That page number is past the end of this ruleset',
    message:
      'The page requested does not exist for the current filters. The rules are still '
      + 'there — return to the first page to list them.',
  },
  unknown: {
    title: 'The size of this ruleset could not be read',
    message:
      'SecVault could not count the rules stored for this firewall, so it cannot say '
      + 'whether this view is blank because the filters matched nothing or because the '
      + 'read itself failed. Try again, and check the server log if it persists.',
  },
};

/**
 * Builds a parameterized WHERE clause + params array — never interpolates raw
 * query param values into SQL, only bound parameters.
 *
 * `action` accepts a comma-separated list (e.g. `action=deny,drop,reject`),
 * matched via `= ANY($N::text[])` instead of plain `=`, so the Rule hygiene
 * "Denied Rules" tile can link to a filtered view that matches what it counted.
 * A bare single value still works exactly as before — ANY() over a 1-element
 * array is equivalent to `=`.
 */
function buildFilters(deviceId, searchParams) {
  const conditions = ['device_id = $1'];
  const params = [deviceId];
  const sp = searchParams || {};

  const action = sp.action;
  if (action) {
    const actions = String(action).split(',').map((a) => a.trim()).filter(Boolean);
    if (actions.length > 0) {
      params.push(actions);
      conditions.push(`action = ANY($${params.length}::text[])`);
    }
  }

  const enabled = sp.enabled;
  if (enabled === 'true' || enabled === 'false') {
    params.push(enabled === 'true');
    conditions.push(`enabled = $${params.length}`);
  }

  const nat = sp.nat;
  if (nat === 'true' || nat === 'false') {
    params.push(nat === 'true');
    conditions.push(`nat_enabled = $${params.length}`);
  }

  const zone = sp.zone;
  if (zone) {
    params.push(JSON.stringify([zone]));
    const idx = params.length;
    conditions.push(`(src_zones @> $${idx}::jsonb OR dst_zones @> $${idx}::jsonb)`);
  }

  const search = sp.search;
  if (search) {
    params.push(`%${search}%`);
    const idx = params.length;
    const arms = [
      `rule_name ILIKE $${idx}`,
      // ⛔ THE IDENTIFIER THE OPERATOR ACTUALLY HAS. `rule_id_vendor` is the
      // firewall's own rule id, printed on its console — the first thing
      // somebody types when asking "is this rule in SecVault?" — and it was
      // not searched at all.
      `rule_id_vendor ILIKE $${idx}`,
      `comment ILIKE $${idx}`,
      `src_addresses::text ILIKE $${idx}`,
      `dst_addresses::text ILIKE $${idx}`,
      `services::text ILIKE $${idx}`,
    ];

    // ⛔ AN INTEGER TERM MATCHES THE SEQUENCE NUMBER **EXACTLY**, AND THE
    // OBVIOUS ALTERNATIVE IS WRONG RATHER THAN LOOSER. `sequence_number::text
    // ILIKE '%55%'` also matches 155, 550 and 1550, so somebody looking for
    // rule 55 gets a list containing it plus rules they did not ask about —
    // a different answer that looks like a working search. The integer is
    // bound separately and compared with `=`.
    //
    // ⛔ A NON-INTEGER TERM BINDS NO INTEGER AT ALL, so `5.5`, `-55` and
    // `rule-55` never reach this column.
    const term = String(search).trim();
    if (/^\d+$/.test(term)) {
      const n = Number(term);
      if (Number.isSafeInteger(n) && n <= INT4_MAX) {
        params.push(n);
        arms.push(`sequence_number = $${params.length}`);
      }
    }

    conditions.push(`(${arms.join(' OR ')})`);
  }

  return { where: `WHERE ${conditions.join(' AND ')}`, params };
}

/**
 * Resolve `?sort=` to one of the KNOWN literals.
 *
 * ⛔ The returned `orderBy` is always a value from SORT_OPTIONS and never
 * anything derived from the caller's string — it is interpolated into the
 * statement, so an unrecognised key must fall back rather than pass through.
 */
function resolveSort(searchParams) {
  const raw = searchParams && searchParams.sort;
  const sortKey = Object.prototype.hasOwnProperty.call(SORT_OPTIONS, raw) ? raw : DEFAULT_SORT;
  return { sortKey, orderBy: SORT_OPTIONS[sortKey] };
}

function readCount(value) {
  if (value === null || value === undefined) return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

/**
 * Why is this view empty? One of `no_rules_collected` | `no_match` |
 * `page_past_end`, or `null` when no claim can be made.
 *
 * `total` is the device's UNFILTERED rule count and `filtered` the count
 * matching the current filters. ⛔ Only the PAIR can tell "this firewall has no
 * ruleset collected" from "your filters match none of its rules", and
 * conflating the two is the reported symptom.
 *
 * ⛔ AN UNREADABLE COUNT YIELDS `null`, NEVER `no_rules_collected`. A failed
 * COUNT is not a measurement of zero, and reporting it as one would state a
 * collection gap that may not exist — the page says it could not tell instead
 * (`EMPTY_STATES.unknown`).
 */
function emptyReason(input) {
  const o = input || {};
  const total = readCount(o.total);
  const filtered = readCount(o.filtered);
  if (total === null || filtered === null) return null;

  if (total === 0) return 'no_rules_collected';

  // ⛔ KEPT RATHER THAN ASSUMED AWAY. Once the page clamps through
  // `pageWindow()` this is unreachable — but a future caller that forgets to
  // clamp must still get "that page does not exist" and not "no rules".
  const pages = readCount(o.totalPages);
  const asked = readCount(o.requestedPage !== undefined ? o.requestedPage : o.page);
  if (pages !== null && asked !== null && asked > pages) return 'page_past_end';

  if (filtered === 0) return 'no_match';
  return null;
}

/**
 * The sentence shown when a requested page was clamped to one that exists.
 *
 * ⛔ IT IS ABOUT THE PAGE NUMBER AND NOTHING ELSE, and it names BOTH numbers.
 * Same contract as `lib/engines/indicatorWindow.js`'s stale-page note: it may
 * not read as an all-clear, and it may not imply anything was deleted from the
 * firewall. Returns `''` when no clamp happened, so a caller can render it
 * unconditionally.
 */
function describeClampedPage(input) {
  const o = input || {};
  const requested = readCount(o.requestedPage);
  const shown = readCount(o.shownPage);
  if (requested === null || shown === null || requested === shown) return '';
  return (
    `Page ${requested} is beyond the end of this list, so page ${shown} is shown instead. `
    + 'Only the page number was out of range.'
  );
}

module.exports = {
  RULE_PAGE_SIZE,
  SORT_OPTIONS,
  EMPTY_STATES,
  buildFilters,
  resolveSort,
  emptyReason,
  describeClampedPage,
};
